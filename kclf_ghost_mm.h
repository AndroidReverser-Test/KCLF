/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Private implementation include, compiled and fault-tested with the allocator.
 * mmu_notifier_register holds mm_count until unregister. release runs before
 * exit_mmap can free page tables. No struct layout is inferred from kver.
 * get_unmapped_area/stack/brk guards keep kernel VMA ownership disjoint, and
 * free_pgd_range excludes live ghost windows from page-table reclamation.
 * Fixed mmap requests are not touched during address selection: they must
 * reach do_mmap()'s own permission/type checks unchanged.  The guard at
 * mmap_region() reproduces the remaining failures that the kernel performs
 * before it would unmap/create a VMA (write seal, may_expand_vm, and the
 * stable memfd future-write seal), then refuses replacement of an installed
 * leaf. */
static int ghost_mm_users_off, ghost_vma_mm_off;
static int ghost_notifier_ops_off, ghost_tlb_mm_off, ghost_tlb_size, ghost_tlb_old;
/* mmap_region() rejects a shared writable mapping of a write-sealed file with
 * EPERM before it unmaps or creates anything.  The final admission guard runs
 * earlier, at the entry of that function, so it must reproduce the same early
 * answer for a reservation: otherwise a sealed memfd turns the unmodified
 * generic failure into a ghost-specific EEXIST and gives address-free
 * detection.  The same applies to may_expand_vm(), which the kernel evaluates
 * after the seal check and still before do_mas_munmap().  Both helpers only
 * act on a conflicting range; requests that do not intersect a reservation
 * never observe them. */
static int ghost_file_mapping_off = -1, ghost_mapping_writable_off = -1;
static int ghost_file_op_off = -1, ghost_file_inode_off = -1;
static int ghost_shmem_seals_off = -1, ghost_shmem_inode_off = -1;
static void *ghost_shmem_fops;
static int (*ghost_may_expand_vm)(struct mm_struct *, unsigned long, unsigned long);
static u64 ghost_notifier_ops[32];
static void *ghost_area_hook, *ghost_stack_hook, *ghost_brk_hook, *ghost_free_hook;
static void *ghost_mmap_hook, *ghost_mmap_inner_hook, *ghost_copy_hook;
struct ghost_area_target { void *fn; unsigned argc; };
static struct ghost_area_target ghost_areas[10];
static unsigned ghost_narea;
static unsigned ghost_hooks;
static int ghost_brk_new, ghost_brk_argc, ghost_area_new;
static struct task_struct *ghost_reaper;
static struct pid *ghost_reaper_pid;
static int ghost_reaper_stop;
static int (*ghost_notifier_register)(void *, struct mm_struct *);
static void (*ghost_notifier_unregister)(void *, struct mm_struct *);
static unsigned long (*ghost_vmalloc_to_pfn)(void *);
static void (*ghost_tlb_gather)(void *, struct mm_struct *);
static void (*ghost_tlb_gather_old)(void *, struct mm_struct *, unsigned long, unsigned long);
static void (*ghost_tlb_finish)(void *);
static void (*ghost_tlb_finish_old)(void *, unsigned long, unsigned long);
static void (*ghost_free_pgd)(void *, unsigned long, unsigned long, unsigned long, unsigned long);
#ifndef KCLF_GHOST_HOST
/* Old KP hooks overwrite the original PAC/BTI landing instruction. A BLR to
 * such an entry traps on BTI CPUs. Use the same return-type transfer as KP's
 * relocation tail; keep LR intact so the kernel signs/authenticates it once. */
extern void kclf_ghost_call_free_pgd(void *, unsigned long, unsigned long,
                                    unsigned long, unsigned long, void *);
#endif

static int ghost_mmget(struct mm_struct *mm)
{
    int *users = (int *)((char *)mm + ghost_mm_users_off);
    int old = __atomic_load_n(users, __ATOMIC_RELAXED);
    while (old > 0 && old < 0x7fffffff) {
        if (__atomic_compare_exchange_n(users, &old, old + 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 1;
    }
    return 0;
}
static int ghost_normal_attr(u64 desc)
{
#ifdef KCLF_GHOST_HOST
    return ghost_host_normal_attr(desc);
#else
    u64 mair;
    asm volatile("mrs %0, mair_el1" : "=r"(mair));
    /* Alias must be normal write-back memory; never copy tagged/device MAIR. */
    return ((mair >> (((desc >> 2) & 7) * 8)) & 255) == 255;
#endif
}
/* MM callers hold its mmap lock (or own final exit). A reservation cannot
 * appear in this mm between the negative fast-path and the MM operation.
 * Unrelated processes must never fail mmap or skip table reclamation merely
 * because a target's registry is briefly busy on another CPU. */
static int ghost_mm_present(struct mm_struct *mm)
{
    int i;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE)) return 0;
    for (i = 0; i < KCLF_GHOST_SLOTS; i++)
        if (__atomic_load_n(&ghosts[i].state, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&ghosts[i].mm, __ATOMIC_ACQUIRE) == mm) return 1;
    return 0;
}
/* Linux uapi/mman.h values, kept local to avoid pulling user ABI headers into
 * the KPM.  MAP_TYPE must be one of these three; do_mmap() rejects every other
 * value with EINVAL after address selection, without creating a mapping. */
#define GHOST_MAP_TYPE_MASK 0xfUL
#define GHOST_MAP_SHARED 0x1UL
#define GHOST_MAP_PRIVATE 0x2UL
#define GHOST_MAP_SHARED_VALIDATE 0x3UL
#define GHOST_MAP_FIXED 0x10UL
#define GHOST_MAP_FIXED_NOREPLACE 0x100000UL
/* Linux vm_flags and seal values used by the checks between mmap_region()
 * entry and VMA insertion. */
#define GHOST_VM_WRITE 0x2UL
#define GHOST_VM_SHARED 0x8UL
#define GHOST_F_SEAL_FUTURE_WRITE 0x0010U
static int ghost_mmap_type_ok(u64 flags)
{
    u64 type = flags & GHOST_MAP_TYPE_MASK;
    return type == GHOST_MAP_SHARED || type == GHOST_MAP_PRIVATE ||
           type == GHOST_MAP_SHARED_VALIDATE;
}
/* `whole' also treats the untouched padding and segment holes of a reservation
 * as owned.  Internal placement needs that to keep two reservations disjoint,
 * and ordinary (non-fixed) allocation must never place a VMA between owned
 * leaves.  Explicit MAP_FIXED/MAP_FIXED_NOREPLACE requests use owned leaves
 * only: an uninstalled page inside a reservation must behave like an ordinary
 * hole, while an installed leaf still refuses to be replaced.  Fixed requests
 * are checked exclusively by ghost_mmap_before(): address selection must not
 * reveal ownership before do_mmap() has validated the request. */
static int ghost_conflict(struct mm_struct *mm, u64 start, u64 end, u64 *next, int whole)
{
    unsigned long irq;
    int i, found = 0;
    if (!ghost_mm_present(mm)) return 0;
    ghost_lock_wait(&irq);
    for (i = 0; i < KCLF_GHOST_SLOTS; i++) {
        struct kclf_ghost *g = &ghosts[i];
        u64 ge;
        u32 k;
        if (!__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) || g->mm != mm ||
            __atomic_load_n(&g->unmapped, __ATOMIC_ACQUIRE) || !g->npages) continue;
        if (whole || g->span_overflow) {
            ge = g->vaddr + g->npages * ghost_page();
            if (start < ge && g->vaddr < end) {
                if (next && *next < ge) *next = ge;
                found = 1;
            }
            continue;
        }
        for (k = 0; k < g->nspan; k++) {
            ge = g->spans[k].end;
            if (start < ge && g->spans[k].start < end) {
                if (next && *next < ge) *next = ge;
                found = 1;
            }
        }
    }
    ghost_lock_drop(irq);
    return found;
}
/* True when a real VMA intersects [start,end).  do_mmap() runs this check for
 * MAP_FIXED_NOREPLACE before MAP_TYPE validation, so a ghost conflict must
 * reproduce the same error priority: EEXIST when a VMA also overlaps the
 * request, EINVAL (the kernel's invalid-type error) otherwise. */
static int ghost_vma_overlap(struct mm_struct *mm, u64 start, u64 end)
{
    struct vm_area_struct *prev = 0;
    struct vm_area_struct *v = kclf_ks.find_vma_prev(mm, start, &prev);
    return v && kclf_vma_start(v) < end;
}
/* mmap_region() starts with:
 *
 *   if (file && (vm_flags & VM_SHARED))
 *           error = mapping_map_writable(file->f_mapping);
 *
 * A write-sealed memfd (or any mapping with a denied writable count) therefore
 * returns EPERM before __mmap_region() is reached.  Reproduce that predicate
 * from the validated BTF layout so a conflicting ghost range gets the same
 * EPERM instead of the guard's EEXIST.  Only the sign is needed: an ordinary
 * hole reaches the same check and returns EPERM.
 *
 * i_mmap_writable is an atomic_t updated without the mmap lock.  This is a
 * read-only observation: a racing F_ADD_SEALS may change the value after the
 * read, but the guard then only answers EPERM where the kernel could have
 * answered EPERM too; it never releases an installed leaf. */
static int ghost_mapping_sealed(void *file, u64 vm_flags)
{
    struct address_space *mapping;
    int writable;
    if (!file || !(vm_flags & GHOST_VM_SHARED) || ghost_file_mapping_off < 0 ||
        ghost_mapping_writable_off < 0) return 0;
    mapping = *(void **)((char *)file + ghost_file_mapping_off);
    if (!mapping) return 0;
    writable = __atomic_load_n((int *)((char *)mapping + ghost_mapping_writable_off), __ATOMIC_RELAXED);
    return writable < 0;
}
/* F_SEAL_FUTURE_WRITE is checked later, inside shmem_mmap().  Reproduce its
 * EPERM for a range without ordinary VMAs: the file handler failure path
 * unmaps/frees page tables over the failed range and must not be allowed to
 * touch an unlinked ghost leaf.  Memfd files use shmem_file_operations; other
 * file types stay on the EEXIST path. */
static int ghost_shmem_future_write(void *file, u64 vm_flags)
{
    void *inode, *info;
    u32 seals;
    if (!file || !(vm_flags & GHOST_VM_SHARED) || !(vm_flags & GHOST_VM_WRITE) ||
        !ghost_shmem_fops || ghost_file_op_off < 0 || ghost_file_inode_off < 0 ||
        ghost_shmem_seals_off < 0 || ghost_shmem_inode_off <= 0) return 0;
    if (*(void **)((char *)file + ghost_file_op_off) != ghost_shmem_fops) return 0;
    inode = *(void **)((char *)file + ghost_file_inode_off);
    if (!inode) return 0;
    info = (char *)inode - ghost_shmem_inode_off;
    seals = __atomic_load_n((u32 *)((char *)info + ghost_shmem_seals_off), __ATOMIC_RELAXED);
    return !!(seals & GHOST_F_SEAL_FUTURE_WRITE);
}
/* The kernel's may_expand_vm() fallback subtracts pages that MAP_FIXED would
 * unmap.  count_vma_pages_range() is not a resolvable symbol, so walk the same
 * VMA set under the mmap write lock. */
static unsigned long ghost_vma_pages(struct mm_struct *mm, u64 start, u64 end)
{
    struct vm_area_struct *prev = 0, *v;
    unsigned long pages = 0, steps = 0;
    v = kclf_ks.find_vma_prev(mm, start, &prev);
    while (v) {
        u64 vs = kclf_vma_start(v), ve = kclf_vma_end(v);
        if (vs >= end || ++steps > (1UL << 20)) break;
        if (ve > start) {
            u64 first = vs > start ? vs : start;
            u64 last = ve < end ? ve : end;
            pages += (last - first) >> ghost_shift;
        }
        if (ve >= end) break;
        v = kclf_ks.find_vma_prev(mm, ve, &prev);
    }
    return pages;
}
/* may_expand_vm() is evaluated after the seal check and before the first
 * address-space modification.  Calling the kernel helper keeps its RLIMIT_AS /
 * RLIMIT_DATA and ignore_rlimit_data policy exact, including the MAP_FIXED
 * fallback that subtracts pages covered by old VMAs. */
static int ghost_may_expand_fails(struct mm_struct *mm, u64 start, u64 end, u64 vm_flags)
{
    unsigned long npages, charged;
    if (!ghost_may_expand_vm) return 0;
    npages = (unsigned long)((end - start) >> ghost_shift);
    if (ghost_may_expand_vm(mm, vm_flags, npages)) return 0;
    charged = npages - ghost_vma_pages(mm, start, end);
    return !ghost_may_expand_vm(mm, vm_flags, charged);
}
/* Address selection must stay invisible for every fixed request do_mmap() can
 * still reject.  The architecture/file selector runs before the kernel's own
 * MAP_FIXED_NOREPLACE check and before MAP_TYPE, file-permission and
 * file-operation validation.  Returning a ghost-specific error here turns a
 * request that would fail with EINVAL, EACCES, EOPNOTSUPP or ENODEV on any
 * ordinary hole into an EEXIST on a reservation, which is the address-free
 * signal an ordinary App uses to find VMA-less pages.
 *
 * Fixed requests with a valid MAP_TYPE are therefore left completely
 * untouched here and are stopped by ghost_mmap_before() only after do_mmap()
 * accepted them and is about to create a VMA.
 *
 * An invalid MAP_TYPE normally reaches do_mmap()'s EINVAL untouched.  A fixed
 * request still has to be checked against installed leaves, because the same
 * flag shape (MAP_FIXED without MAP_TYPE) is used by vma_expandable() and
 * check_brk_limits(), which do not go through mmap_region(): letting them pass
 * would let mremap grow an ordinary VMA over the hidden image and read it.
 * The answer mirrors the kernel's priority: MAP_FIXED_NOREPLACE over a VMA
 * yields EEXIST, everything else yields EINVAL.  Both are exactly what the
 * same request produces on an ordinary hole, so no new signal is introduced,
 * while the internal selectors fail closed.
 *
 * Non-fixed allocation still has to avoid the whole reservation: the kernel
 * chooses that address, and a VMA between owned leaves would break the
 * page-table ownership model.  Retain the original arguments and retry the
 * original selector with a hint after the window; the kernel revalidates it. */
static void ghost_area_after(hook_fargs6_t *a, void *abi)
{
    struct mm_struct *mm;
    u64 addr = a->ret, len = a->arg2, flags = a->arg4;
    int fixed = !!(flags & (GHOST_MAP_FIXED | GHOST_MAP_FIXED_NOREPLACE));
    int rc, retry;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) || addr >= (u64)-4095 || !len) return;
    if (!ghost_mmap_type_ok(flags)) {
        /* A non-fixed invalid-type request is rejected by do_mmap() with
         * EINVAL regardless of address; leave the hint alone. */
        if (!fixed) return;
        mm = kclf_task_mm(current);
        if (!mm || addr > ~0UL - len) return;
        if (!ghost_conflict(mm, addr, addr + len, 0, 0)) return;
        if ((flags & GHOST_MAP_FIXED_NOREPLACE) &&
            ghost_vma_overlap(mm, addr, addr + len))
            a->ret = (u64)(long)-EEXIST;
        else
            a->ret = (u64)(long)-EINVAL;
        return;
    }
    if (fixed) return;
    mm = kclf_task_mm(current);
    if (!mm || addr > ~0UL - len) return;
    for (retry = 0; retry <= KCLF_GHOST_SLOTS; retry++) {
        u64 next = addr;
        rc = ghost_conflict(mm, addr, addr + len, &next, 1);
        if (!rc) { a->ret = addr; return; }
        if (rc < 0) break;
        /* Retain every original argument, including vm_flags on new kernels.
         * The kernel validates the new hint against VMAs and address limits. */
        if ((unsigned long)abi == 6) {
            unsigned long (*origin)(void *, unsigned long, unsigned long, unsigned long, unsigned long, unsigned long);
            origin = (typeof(origin))wrap_get_origin_func(a);
            addr = origin((void *)a->arg0, next, len, a->arg3, a->arg4, a->arg5);
        } else {
            unsigned long (*origin)(void *, unsigned long, unsigned long, unsigned long, unsigned long);
            origin = (typeof(origin))wrap_get_origin_func(a);
            addr = origin((void *)a->arg0, next, len, a->arg3, a->arg4);
        }
        if (addr >= (u64)-4095) { a->ret = addr; return; }
        if (addr > ~0UL - len) break;
    }
    a->ret = (u64)(long)(rc < 0 ? rc : -ENOMEM);
}
static void ghost_stack_before(hook_fargs2_t *a, void *unused)
{
    struct vm_area_struct *vma = (void *)a->arg0;
    struct mm_struct *mm;
    u64 start = a->arg1 & ~(ghost_page() - 1), end;
    int rc;
    (void)unused;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE)) return;
    mm = *(struct mm_struct **)((char *)vma + ghost_vma_mm_off);
    end = kclf_vma_start(vma);
    if (start >= end) return;
    rc = ghost_conflict(mm, start, end, 0, 1);
    if (rc) { a->skip_origin = 1; a->ret = (u64)(long)(rc < 0 ? rc : -ENOMEM); }
}
static void ghost_brk_before(hook_fargs5_t *a, void *unused)
{
    struct mm_struct *mm;
    u64 addr = ghost_brk_new ? a->arg2 : a->arg0;
    u64 len = ghost_brk_new ? a->arg3 : a->arg1;
    int rc;
    (void)unused;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) || !len) return;
    mm = kclf_task_mm(current);
    if (!mm || addr > ~0UL - len) return;
    rc = ghost_conflict(mm, addr, addr + len, 0, 1);
    if (rc) { a->skip_origin = 1; a->ret = (u64)(long)(rc < 0 ? rc : -ENOMEM); }
}
/* Final admission check and the only guard for valid fixed requests.  do_mmap()
 * has already performed its MAP_FIXED_NOREPLACE conflict check, MAP_TYPE check,
 * file-permission checks and file-operation checks, and is now about to
 * unmap/create a VMA.  Refuse before anything is modified, so an installed
 * leaf is never replaced and an uninstalled page inside the window remains a
 * normal hole.
 *
 * mmap_region() itself can still reject the request before modifying anything:
 * a shared writable mapping of a write-sealed file gets EPERM from
 * mapping_map_writable(), and may_expand_vm() can return ENOMEM for
 * RLIMIT_AS/RLIMIT_DATA.  Both are observable on any ordinary hole, so the
 * guard must reproduce them instead of answering EEXIST.  Otherwise an
 * ordinary App can issue one fixed request over a wide address range and use
 * the differing errno to locate the reservation without knowing any payload
 * address.  These checks only run for a conflicting range and are exact for a
 * hole: the seal predicate is the same one the kernel evaluates, and
 * may_expand_vm() is called with the same count_vma_pages_range() fallback
 * that MAP_FIXED uses.
 *
 * The future-write seal is evaluated after do_mas_munmap() inside shmem_mmap().
 * For a range without ordinary VMAs that intervening unmap is a no-op, so the
 * same EPERM can be reproduced before the guard.  Letting the kernel run to
 * shmem_mmap() is not an option even though it is guaranteed to fail: the VMA
 * error path calls unmap_region()/free_pgtables() over the failed range and
 * can zap the reservation's unlinked PTEs.  A range that also contains an
 * ordinary VMA keeps EEXIST, because proceeding would unmap it before the file
 * handler fails.
 *
 * Anything else the kernel evaluates after do_mas_munmap() (security
 * accounting, vm_area_alloc, call_mmap for other file types) cannot be
 * reproduced safely here.  Those remain documented post-mutation residuals;
 * the documented address-free check targets the generic pre-mutation seal
 * path. */
static void ghost_mmap_before(hook_fargs6_t *a, void *unused)
{
    struct mm_struct *mm;
    u64 start = a->arg1, len = a->arg2, vm_flags = a->arg3;
    int rc;
    (void)unused;
    if (!len || start > ~0UL - len) return;
    mm = kclf_task_mm(current);
    rc = ghost_conflict(mm, start, start + len, 0, 0);
    if (!rc) return;
    a->skip_origin = 1;
    if (ghost_mapping_sealed((void *)a->arg0, vm_flags)) {
        a->ret = (u64)(long)-EPERM;
        return;
    }
    if (mm && ghost_may_expand_fails(mm, start, start + len, vm_flags)) {
        a->ret = (u64)(long)-ENOMEM;
        return;
    }
    /* The future-write seal is evaluated after do_mas_munmap() inside
     * shmem_mmap().  Do not let the kernel run for a ghost range even though
     * shmem_mmap() is guaranteed to fail: the VMA error path calls
     * unmap_region()/free_pgtables() over the failed range, which can zap the
     * reservation's unlinked PTEs.  Reproduce EPERM here when there is no
     * ordinary VMA (then nothing in the kernel path would have had a lasting
     * side effect); a range that also contains a VMA keeps EEXIST because
     * proceeding would unmap it before the file handler fails. */
    if (mm && !ghost_vma_overlap(mm, start, start + len) &&
        ghost_shmem_future_write((void *)a->arg0, vm_flags)) {
        a->ret = (u64)(long)-EPERM;
        return;
    }
    a->ret = (u64)(long)-EEXIST;
}
static void ghost_copy_before(hook_fargs5_t *a, void *unused)
{
    struct vm_area_struct *vma;
    struct mm_struct *mm;
    u64 start = a->arg1, len = a->arg2;
    (void)unused;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) || !len || start > ~0UL - len) return;
    vma = *(struct vm_area_struct **)a->arg0;
    mm = *(struct mm_struct **)((char *)vma + ghost_vma_mm_off);
    if (ghost_conflict(mm, start, start + len, 0, 1)) { a->skip_origin = 1; a->ret = 0; }
}
/* The kernel rounds free_pgd_range down to table boundaries. Ghost windows
 * must act as floor/ceiling constraints, even just OUTSIDE [addr,end). */
static void ghost_free_before(hook_fargs5_t *a, void *unused)
{
    unsigned long irq;
    struct mm_struct *mm;
    void (*origin)(void *, unsigned long, unsigned long, unsigned long, unsigned long);
    u64 addr = a->arg1, end = a->arg2, floor = a->arg3, ceiling = a->arg4;
    int steps;
    (void)unused;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE)) return;
    mm = *(struct mm_struct **)((char *)a->arg0 + ghost_tlb_mm_off);
    if (!ghost_mm_present(mm)) return;
    origin = (typeof(origin))wrap_get_origin_func(a);
    a->skip_origin = 1;
    if (!end) end = ~0UL; /* valid user addresses are strictly below this */
    if (!ceiling) ceiling = ~0UL;
    for (steps = 0; steps <= KCLF_GHOST_SLOTS; steps++) {
        u64 gs = ceiling, ge = ceiling;
        int i, found = 0;
        /* Dropping this operation would strand empty tables on final exit. */
        ghost_lock_wait(&irq);
        for (i = 0; i < KCLF_GHOST_SLOTS; i++) {
            struct kclf_ghost *g = &ghosts[i];
            u64 stop;
            if (!__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) || g->mm != mm ||
                __atomic_load_n(&g->unmapped, __ATOMIC_ACQUIRE) || !g->npages) continue;
            stop = g->vaddr + g->npages * ghost_page();
            if (stop <= floor || g->vaddr >= ceiling) continue;
            if (!found || g->vaddr < gs) { gs = g->vaddr; ge = stop; found = 1; }
        }
        ghost_lock_drop(irq);
        if (!found || gs >= end) {
            if (addr < end) origin((void *)a->arg0, addr, end, floor, gs);
            return;
        }
        if (gs > addr) origin((void *)a->arg0, addr, gs, floor, gs);
        if (ge > addr) addr = ge;
        floor = ge;
        if (addr >= end) return;
    }
}
static void ghost_free_tables(struct kclf_ghost *g)
{
    struct vm_area_struct *v, *prev = 0;
    u64 floor = 0, ceiling = kclf_user_limit, end = g->vaddr + g->npages * ghost_page();
    if (!g->npages) return;
    v = kclf_ks.find_vma_prev(g->mm, g->vaddr, &prev);
    if (prev) floor = kclf_vma_end(prev);
    if (v) ceiling = kclf_vma_start(v);
    if (floor > g->vaddr || ceiling < end) return;
    memset(g->tlb, 0, (unsigned long)ghost_tlb_size);
    if (ghost_tlb_old) ghost_tlb_gather_old(g->tlb, g->mm, g->vaddr, end);
    else ghost_tlb_gather(g->tlb, g->mm);
#ifdef KCLF_GHOST_HOST
    ghost_free_pgd(g->tlb, g->vaddr, end, floor, ceiling);
#else
    kclf_ghost_call_free_pgd(g->tlb, g->vaddr, end, floor, ceiling, (void *)ghost_free_pgd);
#endif
    if (ghost_tlb_old) ghost_tlb_finish_old(g->tlb, g->vaddr, end);
    else ghost_tlb_finish(g->tlb);
}
static void ghost_mm_release(void *notifier, struct mm_struct *mm)
{
    struct kclf_ghost *g = (void *)((char *)notifier - offsetof(struct kclf_ghost, notifier));
    if (g->mm != mm || __atomic_load_n(&g->dead, __ATOMIC_ACQUIRE)) return;
    /* unregister also calls release. Normal teardown has already cleared the
     * leaves; final mm exit has no mm_users and no competing MM operation. */
    if (!__atomic_load_n(&g->unmapped, __ATOMIC_ACQUIRE)) {
        if (ghost_clear_chunks(g, 0)) {
            __atomic_store_n(&ghost_broken, 1, __ATOMIC_RELEASE);
            logke("kclf: ghost PTE ownership lost at mm exit\n");
            return;
        }
        __atomic_store_n(&g->unmapped, 1, __ATOMIC_RELEASE);
        ghost_free_tables(g);
    }
    __atomic_store_n(&g->dead, 1, __ATOMIC_RELEASE);
}
/* Narrow ABI validator: 'i' int32, 'u' ulong64, 'v' void, '*' pointer,
 * or a named structure pointer. Invalid and partial BTF fail closed. */
static int ghost_btf_type(const struct kclf_btf *b, u32 id, const char *want)
{
    const struct kclf_btf_type *t = kclf_btf_resolve(b, id);
    unsigned kind = t ? (t->info >> 24) & 31 : 0;
    if (*want == '&') return kind == 2 && ghost_btf_type(b, t->size, want + 1);
    if (!strcmp(want, "v")) return !id;
    if (!strcmp(want, "i")) return kind == 1 && t->size == 4;
    if (!strcmp(want, "b")) return kind == 1 && t->size == 1;
    if (!strcmp(want, "u")) return kind == 1 && t->size == 8;
    if (!strcmp(want, "*")) return kind == 2;
    return kclf_btf_points_to(b, t, want);
}
static int ghost_btf_proto(const struct kclf_btf *b, const struct kclf_btf_type *p,
                           const char *ret, unsigned argc, const char *const *args)
{
    const u32 *params;
    unsigned i;
    if (!p || ((p->info >> 24) & 31) != 13 || (p->info & 65535) != argc ||
        !ghost_btf_type(b, p->size, ret)) return 0;
    params = (const void *)(p + 1);
    for (i = 0; i < argc; i++) if (!ghost_btf_type(b, params[2 * i + 1], args[i])) return 0;
    return 1;
}
static int ghost_btf_func(const struct kclf_btf *b, const char *name, const char *ret,
                          unsigned argc, const char *const *args)
{
    return ghost_btf_proto(b, kclf_btf_func_proto(b, name), ret, argc, args);
}
static int ghost_btf_release(const struct kclf_btf *b, int off)
{
    const struct kclf_btf_type *t = kclf_btf_find(b, "mmu_notifier_ops", 0), *p;
    const struct kclf_btf_member *m;
    const char *args[] = { "mmu_notifier", "mm_struct" };
    unsigned i;
    if (!t) return 0;
    m = (const void *)(t + 1);
    for (i = 0; i < (t->info & 65535); i++) {
        if (strcmp(kclf_btf_name(b, m[i].name), "release") || m[i].offset != (u32)off * 8) continue;
        p = kclf_btf_resolve(b, m[i].type);
        if (!p || ((p->info >> 24) & 31) != 2) return 0;
        return ghost_btf_proto(b, kclf_btf_resolve(b, p->size), "v", 2, args);
    }
    return 0;
}
static void ghost_unhook(void)
{
    if (ghost_hooks & 64) hook_unwrap(ghost_copy_hook, ghost_copy_before, 0);
    if (ghost_hooks & 32) hook_unwrap(ghost_mmap_inner_hook, ghost_mmap_before, 0);
    if (ghost_hooks & 16) hook_unwrap(ghost_mmap_hook, ghost_mmap_before, 0);
    if (ghost_hooks & 8) hook_unwrap(ghost_brk_hook, ghost_brk_before, 0);
    if (ghost_hooks & 4) hook_unwrap(ghost_stack_hook, ghost_stack_before, 0);
    while (ghost_narea) hook_unwrap(ghost_areas[--ghost_narea].fn, 0, ghost_area_after);
    if (ghost_hooks & 1) hook_unwrap(ghost_free_hook, ghost_free_before, 0);
    ghost_hooks = 0;
}
static int ghost_hook_area(const struct kclf_btf *b, const char *name, int required)
{
    const struct kclf_btf_type *proto = kclf_btf_func_proto(b, name);
    const char *args[] = {"file", "u", "u", "u", "u", "u"};
    void *fn = (void *)kclf_lookup(name);
    unsigned n = proto ? proto->info & 65535 : 0, i;
    if (!fn) return required ? -ENOENT : 0;
    if ((n != 5 && n != 6) || !ghost_btf_proto(b, proto, "u", n, args)) return -EOPNOTSUPP;
    for (i = 0; i < ghost_narea; i++) if (ghost_areas[i].fn == fn) return 0;
    if (ghost_narea == sizeof(ghost_areas) / sizeof(ghost_areas[0])) return -E2BIG;
    if (hook_wrap(fn, (int)n, 0, ghost_area_after, (void *)(unsigned long)n)) return -EOPNOTSUPP;
    ghost_areas[ghost_narea++] = (struct ghost_area_target){fn, n};
    return 0;
}
static void ghost_reap(void)
{
    unsigned long irq;
    int i;
    if (!__atomic_load_n(&ghost_detached, __ATOMIC_ACQUIRE)) return;
    for (i = 0; i < KCLF_GHOST_SLOTS; i++) {
        struct kclf_ghost *g = &ghosts[i];
        int ready;
        if (__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) != GHOST_LIVE ||
            !__atomic_load_n(&g->detached, __ATOMIC_ACQUIRE) ||
            !__atomic_load_n(&g->dead, __ATOMIC_ACQUIRE)) continue;
        if (!ghost_lock_take(&irq)) return;
        ready = __atomic_load_n(&g->state, __ATOMIC_ACQUIRE) == GHOST_LIVE &&
                __atomic_load_n(&g->detached, __ATOMIC_ACQUIRE) && __atomic_load_n(&g->dead, __ATOMIC_ACQUIRE);
        ghost_lock_drop(irq);
        /* A detached handle has no owner; only this reaper can retire it. */
        if (ready) (void)kclf_ghost_release(g);
    }
}
static int ghost_reaper_fn(void *unused)
{
    (void)unused;
    while (!__atomic_load_n(&ghost_reaper_stop, __ATOMIC_ACQUIRE) &&
           !kclf_ks.kthread_should_stop()) {
        ghost_reap();
        kclf_ks.msleep(20);
    }
    ghost_reap();
    return 0;
}
int kclf_ghost_quiesce(void)
{
    if (__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE)) return 1;
    kclf_ghost_ok = 0;
    ghost_reaper = 0;
    __atomic_store_n(&ghost_reaper_stop, 1, __ATOMIC_RELEASE);
    if (kclf_thread_alive(ghost_reaper_pid)) return 1;
    if (ghost_reaper_pid) { kclf_ks.put_pid(ghost_reaper_pid); ghost_reaper_pid = 0; }
    return 0;
}
int kclf_ghost_init(void)
{
    struct kclf_btf b;
    const struct kclf_btf_type *t, *p;
    unsigned long begin = kclf_lookup("__start_BTF"), end = kclf_lookup("__stop_BTF"), init_mm;
    const char *notifier[] = {"mmu_notifier", "mm_struct"};
    const char *freepgd[] = {"mmu_gather", "u", "u", "u", "u"};
    const char *area[] = {"file", "u", "u", "u", "u", "u"};
    const char *stack[] = {"vm_area_struct", "u"};
    const char *brk[] = {"u", "u", "u"};
    const char *brk_uf[] = {"u", "u", "u", "list_head"};
    const char *brk_mas[] = {"ma_state", "vm_area_struct", "u", "u", "u"};
    const char *brk_vmi[] = {"vma_iterator", "vm_area_struct", "u", "u", "u"};
    const char *gather[] = {"mmu_gather", "mm_struct", "u", "u"};
    const char *finish[] = {"mmu_gather", "u", "u"};
    const char *pfn[] = {"*"};
    const char *region[] = {"file", "u", "u", "u", "u", "list_head"};
    const char *copy[] = {"&vm_area_struct", "u", "u", "u", "&b"};
    const char *expand[] = {"mm_struct", "u", "u"};
    int release_off;
    u64 tcr = 0;
    kclf_ghost_ok = 0;
    ghost_file_mapping_off = ghost_mapping_writable_off = -1;
    ghost_file_op_off = ghost_file_inode_off = -1;
    ghost_shmem_seals_off = ghost_shmem_inode_off = -1;
    ghost_shmem_fops = 0;
    ghost_may_expand_vm = 0;
    if (!kclf_btf_ok || !begin || end <= begin || end - begin > 64 * 1024 * 1024 ||
        kclf_btf_open(&b, (void *)begin, end - begin)) return -EOPNOTSUPP;
    if (kclf_page_size != 4096 && kclf_page_size != 16384 && kclf_page_size != 65536) return -EOPNOTSUPP;
    ghost_shift = kclf_page_size == 4096 ? 12 : kclf_page_size == 16384 ? 14 : 16;
#ifndef KCLF_GHOST_HOST
    asm volatile("mrs %0, tcr_el1" : "=r"(tcr));
#endif
    /* KP's walker implements <=48-bit PA and no LPA2 descriptor extension. */
    if (((tcr >> 32) & 7) > 5 || (tcr & (1ULL << 59))) return -EOPNOTSUPP;
    ghost_pa_mask = ((1ULL << 48) - 1) & ~(ghost_page() - 1);
    if (!kclf_ks.apply_to_page_range || !kclf_ks.vzalloc || !kclf_ks.vmalloc || !kclf_ks.vfree ||
        !kclf_ks.copy_from_user_nofault || !kclf_ks.find_vma_prev || !kclf_vma_fields_ok() ||
        !kclf_ks.down_write || !kclf_ks.up_write || kclf_mmap_lock_off < 0 ||
        !kclf_ks.kthread_create_on_node || !kclf_ks.kthread_should_stop || !kclf_ks.kthread_stop ||
        !kclf_ks.wake_up_process || !kclf_ks.msleep || !kclf_ks.mmput_async || !kclf_ks.get_task_pid ||
        kclf_mm_pgd_off < 0 || kclf_mm_mmap_base_off < 0) return -EOPNOTSUPP;
    ghost_mm_users_off = kclf_btf_member_range(&b, "mm_struct", "mm_users", 4, 4);
    ghost_vma_mm_off = kclf_btf_member_range(&b, "vm_area_struct", "vm_mm", 8, 8);
    ghost_notifier_ops_off = kclf_btf_member_range(&b, "mmu_notifier", "ops", 8, 8);
    ghost_tlb_mm_off = kclf_btf_member_range(&b, "mmu_gather", "mm", 8, 8);
    release_off = kclf_btf_member_range(&b, "mmu_notifier_ops", "release", 8, 8);
    if (ghost_mm_users_off < 0 || ghost_vma_mm_off < 0 ||
        ghost_notifier_ops_off < 0 || ghost_tlb_mm_off < 0 || release_off < 0) return -EOPNOTSUPP;
    /* Optional early-rejection reconstruction.  A kernel without these BTF
     * fields keeps the old guard behavior instead of failing VMA-less mode. */
    ghost_file_mapping_off = kclf_btf_member_range(&b, "file", "f_mapping", 8, 8);
    ghost_mapping_writable_off = kclf_btf_member_range(&b, "address_space", "i_mmap_writable", 4, 4);
    if (ghost_file_mapping_off < 0 || ghost_mapping_writable_off < 0)
        ghost_file_mapping_off = ghost_mapping_writable_off = -1;
    ghost_file_op_off = kclf_btf_member_range(&b, "file", "f_op", 8, 8);
    ghost_file_inode_off = kclf_btf_member_range(&b, "file", "f_inode", 8, 8);
    ghost_shmem_seals_off = kclf_btf_member_range(&b, "shmem_inode_info", "seals", 4, 4);
    ghost_shmem_inode_off = kclf_btf_member_range(&b, "shmem_inode_info", "vfs_inode", 8, 8);
    ghost_shmem_fops = (void *)kclf_lookup("shmem_file_operations");
    if (ghost_file_op_off < 0 || ghost_file_inode_off < 0 || ghost_shmem_seals_off < 0 ||
        ghost_shmem_inode_off <= 0 || !ghost_shmem_fops) ghost_shmem_fops = 0;
    ghost_may_expand_vm = (void *)kclf_lookup("may_expand_vm");
    if (ghost_may_expand_vm && !ghost_btf_func(&b, "may_expand_vm", "b", 3, expand))
        ghost_may_expand_vm = 0;
    t = kclf_btf_find(&b, "mmu_notifier", 0);
    if (!t || t->size > sizeof(ghosts[0].notifier)) return -EOPNOTSUPP;
    t = kclf_btf_find(&b, "mmu_notifier_ops", 0);
    if (!t || t->size > sizeof(ghost_notifier_ops) || !ghost_btf_release(&b, release_off)) return -EOPNOTSUPP;
    t = kclf_btf_find(&b, "mmu_gather", 0);
    if (!t || t->size < 32 || t->size > 4096) return -EOPNOTSUPP;
    ghost_tlb_size = (int)t->size;
    p = kclf_btf_func_proto(&b, "tlb_gather_mmu");
    ghost_tlb_old = p && (p->info & 65535) == 4;
    ghost_brk_new = ghost_btf_func(&b, "do_brk_flags", "i", 5, brk_mas) ||
                    ghost_btf_func(&b, "do_brk_flags", "i", 5, brk_vmi);
    /* Android 5.15 also passes the userfaultfd unmap list. The address and
     * length retain the old positions; preserve all four arguments. */
    ghost_brk_argc = ghost_brk_new ? 5 :
        ghost_btf_func(&b, "do_brk_flags", "i", 4, brk_uf) ? 4 :
        ghost_btf_func(&b, "do_brk_flags", "i", 3, brk) ? 3 : 0;
    /* Prefer the new out-of-line core, even if an old wrapper also exists. */
    ghost_area_new = kclf_btf_func(&b, "__get_unmapped_area") != 0;
    if (!ghost_btf_func(&b, "mmu_notifier_register", "i", 2, notifier) ||
        !ghost_btf_func(&b, "mmu_notifier_unregister", "v", 2, notifier) ||
        !ghost_btf_func(&b, "free_pgd_range", "v", 5, freepgd) ||
        !ghost_btf_func(&b, "mmap_region", "u", 6, region) ||
        !ghost_btf_func(&b, "copy_vma", "vm_area_struct", 5, copy) ||
        !ghost_btf_func(&b, ghost_area_new ? "__get_unmapped_area" : "get_unmapped_area", "u",
                        ghost_area_new ? 6 : 5, area) ||
        !ghost_btf_func(&b, "expand_downwards", "i", 2, stack) ||
        !ghost_brk_argc ||
        !ghost_btf_func(&b, "vmalloc_to_pfn", "u", 1, pfn) ||
        !ghost_btf_proto(&b, p, "v", ghost_tlb_old ? 4 : 2, gather) ||
        !ghost_btf_func(&b, "tlb_finish_mmu", "v", ghost_tlb_old ? 3 : 1, finish)) return -EOPNOTSUPP;
#define GHOST_SYM(var, name) do { var = (typeof(var))kclf_lookup(name); if (!var) return -ENOENT; } while (0)
    GHOST_SYM(ghost_notifier_register, "mmu_notifier_register");
    GHOST_SYM(ghost_notifier_unregister, "mmu_notifier_unregister");
    GHOST_SYM(ghost_vmalloc_to_pfn, "vmalloc_to_pfn");
    GHOST_SYM(ghost_area_hook, ghost_area_new ? "__get_unmapped_area" : "get_unmapped_area");
    GHOST_SYM(ghost_stack_hook, "expand_downwards");
    GHOST_SYM(ghost_brk_hook, "do_brk_flags");
    GHOST_SYM(ghost_free_hook, "free_pgd_range");
    GHOST_SYM(ghost_mmap_hook, "mmap_region");
    GHOST_SYM(ghost_copy_hook, "copy_vma");
    ghost_mmap_inner_hook = (void *)kclf_lookup("__mmap_region");
    if (ghost_mmap_inner_hook && !ghost_btf_func(&b, "__mmap_region", "u", 6, region)) return -EOPNOTSUPP;
    ghost_free_pgd = (typeof(ghost_free_pgd))ghost_free_hook;
    if (ghost_tlb_old) {
        GHOST_SYM(ghost_tlb_gather_old, "tlb_gather_mmu");
        GHOST_SYM(ghost_tlb_finish_old, "tlb_finish_mmu");
    } else {
        GHOST_SYM(ghost_tlb_gather, "tlb_gather_mmu");
        GHOST_SYM(ghost_tlb_finish, "tlb_finish_mmu");
    }
#undef GHOST_SYM
    init_mm = kclf_lookup("init_mm");
    if (!init_mm) return -ENOENT;
    ghost_pgd = *(u64 *)(init_mm + (unsigned long)kclf_mm_pgd_off);
    if (!ghost_kernel_va(ghost_pgd)) return -EINVAL;
    ghost_cb_old = kclf_ghost_old_callback_abi();
    memset(ghost_notifier_ops, 0, sizeof(ghost_notifier_ops));
    *(void **)((char *)ghost_notifier_ops + release_off) = ghost_mm_release;
    if (hook_wrap(ghost_free_hook, 5, ghost_free_before, 0, 0)) goto fail;
    ghost_hooks |= 1;
    /* LTO can inline the generic dispatcher into do_mmap/mremap. Guard the
     * actual architecture and file-operation callbacks too; validating the
     * dispatcher's BTF prototype alone does NOT prove call-site coverage. */
    if (ghost_hook_area(&b, ghost_area_new ? "__get_unmapped_area" : "get_unmapped_area", 1) ||
        ghost_hook_area(&b, "arch_get_unmapped_area", 1) ||
        ghost_hook_area(&b, "arch_get_unmapped_area_topdown", 1) ||
        ghost_hook_area(&b, "generic_get_unmapped_area", 0) ||
        ghost_hook_area(&b, "generic_get_unmapped_area_topdown", 0) ||
        ghost_hook_area(&b, "shmem_get_unmapped_area", 0) ||
        ghost_hook_area(&b, "thp_get_unmapped_area", 0) ||
        ghost_hook_area(&b, "thp_get_unmapped_area_vmflags", 0) ||
        ghost_hook_area(&b, "hugetlb_get_unmapped_area", 0)) goto fail;
    ghost_hooks |= 2;
    if (hook_wrap(ghost_stack_hook, 2, ghost_stack_before, 0, 0)) goto fail;
    ghost_hooks |= 4;
    if (hook_wrap(ghost_brk_hook, ghost_brk_argc, ghost_brk_before, 0, 0)) goto fail;
    ghost_hooks |= 8;
    if (hook_wrap(ghost_mmap_hook, 6, ghost_mmap_before, 0, 0)) goto fail;
    ghost_hooks |= 16;
    if (ghost_mmap_inner_hook && ghost_mmap_inner_hook != ghost_mmap_hook) {
        if (hook_wrap(ghost_mmap_inner_hook, 6, ghost_mmap_before, 0, 0)) goto fail;
        ghost_hooks |= 32;
    }
    if (hook_wrap(ghost_copy_hook, 5, ghost_copy_before, 0, 0)) goto fail;
    ghost_hooks |= 64;
    ghost_reaper = kclf_ks.kthread_create_on_node(ghost_reaper_fn, 0, -1, "kclf-reclaim");
    if (!ghost_reaper || (u64)ghost_reaper >= (u64)-4095) { ghost_reaper = 0; goto fail; }
    ghost_reaper_pid = kclf_ks.get_task_pid(ghost_reaper, 0);
    if (!ghost_reaper_pid) { kclf_ks.kthread_stop(ghost_reaper); ghost_reaper = 0; goto fail; }
    ghost_reaper_stop = 0;
    kclf_ks.wake_up_process(ghost_reaper);
    kclf_ghost_ok = 1;
    logki("kclf: ghost ready shift=%d callback=%s gather=%s notifier=%d hooks=%x seal=%d expand=%d future=%d\n",
          ghost_shift, ghost_cb_old ? "old" : "new", ghost_tlb_old ? "old" : "new",
          ghost_notifier_ops_off, ghost_hooks, ghost_mapping_writable_off >= 0,
          ghost_may_expand_vm != 0, ghost_shmem_fops != 0);
    return 0;
fail:
    ghost_unhook();
    return -EOPNOTSUPP;
}
int kclf_ghost_shutdown(void)
{
    /* Never spin forever on ESTALE, revoke live users, or unregister guards
     * with owned pages left. The loader must have obtained quiesce=idle. */
    if (__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE)) return -EBUSY;
    if (ghost_reaper_stop && kclf_thread_alive(ghost_reaper_pid)) return -EAGAIN;
    kclf_ghost_ok = 0;
    if (ghost_reaper) { kclf_ks.kthread_stop(ghost_reaper); ghost_reaper = 0; }
    if (ghost_reaper_pid && !kclf_thread_alive(ghost_reaper_pid)) {
        kclf_ks.put_pid(ghost_reaper_pid);
        ghost_reaper_pid = 0;
    }
    ghost_unhook();
    return 0;
}
