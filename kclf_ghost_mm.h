/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Private implementation include, compiled and fault-tested with the allocator.
 * mmu_notifier_register holds mm_count until unregister. release runs before
 * exit_mmap can free page tables. No struct layout is inferred from kver.
 * get_unmapped_area/stack/brk guards keep kernel VMA ownership disjoint, and
 * free_pgd_range excludes live ghost windows from page-table reclamation.
 * Fixed requests with a valid MAP_TYPE are not touched during address
 * selection: they must reach do_mmap()'s own permission/type checks unchanged.
 * With the yield capability this includes non-fixed requests, whose hint is no
 * longer moved past the reservation.
 *
 * The final admission guard no longer predicts the kernel's answer.  When a
 * mapping request conflicts with installed leaves, mmap_region() runs first:
 * every rejection (type/permission, seals, RLIMIT, allocation, driver checks)
 * is the kernel's own, and the reservation is not touched on failure.  If the
 * kernel really creates the VMA, ghost_mmap_after() suspends the reservation's
 * PTEs inside the mapped range and returns that valid mapping to the caller.
 * The caller now owns the address exactly as on an ordinary hole, so neither a
 * MAP_FIXED_NOREPLACE query nor a non-fixed hint can distinguish a reservation
 * from a hole.
 *
 * Suspension keeps the backing and leaf metadata: unmap_page_range() clears
 * the range before the kernel's PTE zap (so a failed file handler never sees a
 * special PTE on a plain VMA) and the after hook reinstates the leaves once the
 * caller's VMA is removed.  A zap that keeps the VMA (madvise, truncate) leaves
 * the address owned by the caller.  Kernels without a verifiable
 * unmap_page_range() keep the older deferred-file rollback mode below.
 *
 * mremap() reaches the same admission through copy_vma(): move_vma() creates
 * the destination VMA and only then moves page tables, all under one mmap write
 * lock.  When yield and do_munmap() are both available, a destination that
 * intersects installed leaves is handed to the kernel and the leaves are
 * suspended in the copy_vma() after hook, before move_page_tables() runs.  A
 * reservation that is not LIVE (being installed or retired) cannot be walked
 * safely and is refused for that window.  A destination table that the kernel
 * would move at PMD/PUD level is released once that suspend has cleared every
 * owned leaf (a non-owned PTE aborts the admission instead), so its table-level
 * move does not warn on the reservation's own leaf table; the leaves keep their
 * metadata and the existing unmap_page_range() after hook reinstates them once
 * the caller's VMA is gone.  The address, data, maps, mincore and errno of the
 * request are the same as on an ordinary hole, so a non-fixed DONTUNMAP hint no
 * longer locates the reservation.
 *
 * An in-place mremap() expansion is the remaining VMA-creating path.  It does
 * not go through mmap_region() or copy_vma(): vma_expandable() calls
 * get_unmapped_area() with MAP_FIXED and no MAP_TYPE, and mremap() commits the
 * extension by calling vma_merge()/vma_adjust(), which both end in
 * __vma_adjust().  That address selector used to be the one place where the
 * reservation refused the request, which made a page-free range query possible:
 * mremap() answered ENOMEM on a ghost window and succeeded on a hole of the
 * same size, while /proc maps showed no VMA in either.  The selector no longer
 * refuses: an invalid MAP_TYPE request is rejected by do_mmap() with EINVAL on
 * any hole too, and __vma_adjust() is the exact commit point of the internal
 * expansion.  Its after hook (before the syscall returns to EL0) suspends the
 * owned leaves in the range the kernel really covered, so the expansion and
 * every following observation are those of an ordinary hole.  A failed adjust
 * covers nothing and changes no reservation.  The address-free range query is
 * therefore gone wherever the verified __vma_adjust() ABI is available; a
 * kernel without it keeps the previous synchronous refusal.
 *
 * The two remaining paths extend a VMA without creating one: stack growth
 * (expand_downwards(), reached from the fault path through
 * lock_mm_and_find_vma()/expand_stack_locked()) and brk (do_brk_flags()).
 * Both used to refuse a range that intersected the reservation, which is the
 * address-free locator the growth-probe self-check used: a private
 * MAP_GROWSDOWN anchor extends down to the probed address over an ordinary hole
 * but not over a hidden window, and the caller's own VMA start answers the range
 * query although /proc maps shows nothing in either case.  They are admitted
 * instead.  The kernel's own checks (mmap_min_addr, stack_guard_gap,
 * anon_vma_prepare, page-table preallocation, acct_stack_growth, may_expand_vm,
 * vm accounting) decide whether the extension commits; on success the after
 * hook withdraws the owned leaves in the range the kernel really covered, before
 * the fault is resolved and before the syscall returns to EL0, and the existing
 * unmap_page_range() after hook reinstates them once the caller's VMA is
 * removed.  The caller therefore owns exactly what an ordinary hole gives it,
 * and a failed extension covers nothing.  A reservation whose chunk metadata is
 * being installed or retired cannot be walked, so that short window keeps the
 * fail-closed answer, exactly like copy_vma(). */
static int ghost_mm_users_off, ghost_vma_mm_off;
static int ghost_notifier_ops_off, ghost_tlb_mm_off, ghost_tlb_size, ghost_tlb_old;
static int (*ghost_do_munmap)(struct mm_struct *, unsigned long, unsigned long, void *);
static int (*ghost_may_expand_vm)(struct mm_struct *, unsigned long, unsigned long);
static void *ghost_unmap_hook;
static int ghost_defer, ghost_yield, ghost_unmap_hooked, ghost_adjust;
static int ghost_pin(struct kclf_ghost *g);
static void ghost_put(struct kclf_ghost *g);
static u64 ghost_notifier_ops[32];
static void *ghost_area_hook, *ghost_stack_hook, *ghost_brk_hook, *ghost_free_hook;
static void *ghost_mmap_hook, *ghost_mmap_inner_hook, *ghost_copy_hook;
static void *ghost_adjust_hook;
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
/* VM_MIXEDMAP: vm_normal_page() must treat the reservation's PTE_SPECIAL
 * leaves as special instead of warning on a "normal" VMA.  The transient VMA
 * of a deferred file request is tagged before it can be unmapped. */
#define GHOST_VM_MIXEDMAP 0x10000000UL
/* Private marker for one hook invocation.  The hook chain's local area is the
 * only state that belongs to exactly this before/after pair, so a conflicting
 * mmap on another CPU cannot overwrite it. */
#define GHOST_ADMIT_MAGIC 0x6b636c6661646d74ULL /* "kclfadmt" */
/* Same per-invocation contract for the VMA-adjust commit point. */
#define GHOST_ADJUST_MAGIC 0x6b636c6661646a74ULL /* "kclfadjt" */
/* ... and for the two extension commit points (stack growth and brk). */
#define GHOST_STACK_MAGIC 0x6b636c6673746b74ULL /* "kclfstkt" */
#define GHOST_BRK_MAGIC 0x6b636c6662726b74ULL /* "kclfbrkt" */
/* A valid mapping is kept and the reservation's leaves are temporarily
 * withdrawn.  The rollback mode is the pre-yield deferred-file fallback used
 * when unmap_page_range() is unavailable; it still answers EEXIST. */
#define GHOST_ADMIT_YIELD 1
#define GHOST_ADMIT_ROLLBACK 2
static int ghost_mmap_type_ok(u64 flags)
{
    u64 type = flags & GHOST_MAP_TYPE_MASK;
    return type == GHOST_MAP_SHARED || type == GHOST_MAP_PRIVATE ||
           type == GHOST_MAP_SHARED_VALIDATE;
}
/* `whole' also treats the untouched padding and segment holes of a reservation
 * as owned.  Internal placement needs that to keep two reservations disjoint,
 * and the fallback (no yield capability) must not place an ordinary non-fixed
 * VMA between owned leaves.  Explicit MAP_FIXED/MAP_FIXED_NOREPLACE requests
 * use owned leaves only: an uninstalled page inside a reservation must behave
 * like an ordinary hole, while an installed leaf still refuses to be replaced.
 * Fixed requests are checked exclusively by ghost_mmap_before(): address
 * selection must not reveal ownership before do_mmap() has validated the
 * request.  In yield mode non-fixed requests take the same path. */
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
/* True when a real VMA intersects [start,end).  Used by admission and by the
 * unmap hooks: a range that is still backed by a VMA is owned by the caller,
 * so a PTE zap inside it must not resurrect the reservation's leaves. */
static int ghost_vma_overlap(struct mm_struct *mm, u64 start, u64 end)
{
    struct vm_area_struct *prev = 0;
    struct vm_area_struct *v = kclf_ks.find_vma_prev(mm, start, &prev);
    return v && kclf_vma_start(v) < end;
}
/* One walk over the installed extents of a reservation.  `suspend' clears an
 * owned PTE and marks the leaf as not installed, keeping its backing and value;
 * `restore' installs the leaf again when the PTE is zero.  Foreign PTEs (a
 * file handler that installed its own entry before failing, or a caller's
 * mapping on top of the reservation) are never overwritten.  The caller holds
 * the mmap lock, so chunks cannot grow or disappear; ghost_pin() additionally
 * excludes install/protect.  The walk is clamped to installed chunk extents,
 * so a multi-gigabyte probe range only costs the reservation's own pages. */
struct ghost_owned {
    struct kclf_ghost_chunk *chunk;
    u64 low, high;
    int suspend;
    int *foreign; /* optional: a PTE that is neither ours nor empty was seen */
};
static int ghost_owned_cb(u64 *pte, unsigned long addr, void *data)
{
    struct ghost_owned *o = data;
    struct kclf_ghost_chunk *c = o->chunk;
    struct kclf_ghost_leaf *leaf;
    u64 index = (addr - c->vaddr) / ghost_page(), expected;
    if (addr < c->vaddr || index >= c->installed) return -EFAULT;
    leaf = &c->leaf[index];
    if (!leaf->value) return 0;
    if (o->suspend) {
        if (!__atomic_load_n(&leaf->pte, __ATOMIC_ACQUIRE)) {
            /* Already suspended.  Do not touch a foreign PTE that replaced the
             * leaf while the caller owned this address. */
            expected = __atomic_load_n(pte, __ATOMIC_RELAXED);
            if (expected != leaf->value) {
                if (o->foreign && expected) *o->foreign = 1;
                return 0;
            }
        }
        expected = leaf->value;
        if (!__atomic_compare_exchange_n(pte, &expected, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (__atomic_load_n(pte, __ATOMIC_RELAXED) == leaf->value) return 0;
            if (o->foreign) *o->foreign = 1;
        } else {
            if (addr < o->low) o->low = addr;
            if (addr + ghost_page() > o->high) o->high = addr + ghost_page();
        }
        __atomic_store_n(&leaf->pte, 0, __ATOMIC_RELEASE);
        return 0;
    }
    expected = 0;
    if (__atomic_compare_exchange_n(pte, &expected, leaf->value, 0, __ATOMIC_RELEASE,
                                    __ATOMIC_RELAXED)) {
        __atomic_store_n(&leaf->pte, pte, __ATOMIC_RELEASE);
        if (addr < o->low) o->low = addr;
        if (addr + ghost_page() > o->high) o->high = addr + ghost_page();
    } else if (expected == leaf->value) {
        /* bookkeeping only; the leaf is already installed */
        __atomic_store_n(&leaf->pte, pte, __ATOMIC_RELEASE);
    }
    return 0;
}
static int ghost_owned_range(struct mm_struct *mm, u64 start, u64 end,
                             int suspend, int flush, int *foreign, int strict)
{
    int i, rc = 0;
    u64 low = ~0ULL, high = 0;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) || !mm || start >= end) return 0;
    /* exit_mmap() runs after mm_users reaches zero and current->mm is gone;
     * resurrecting or suspending leaves there would only strand page tables. */
    if (kclf_task_mm(current) != mm) return 0;
    for (i = 0; i < KCLF_GHOST_SLOTS; i++) {
        struct kclf_ghost *g = &ghosts[i];
        u32 state = __atomic_load_n(&g->state, __ATOMIC_ACQUIRE);
        u64 gend;
        u32 ci;
        int pin = -EAGAIN, tries;
        if (g->mm != mm || __atomic_load_n(&g->unmapped, __ATOMIC_ACQUIRE) || !g->npages) continue;
        gend = g->vaddr + g->npages * ghost_page();
        if (start >= gend || g->vaddr >= end) continue;
        /* A reservation whose chunk metadata is being installed or retired
         * cannot be walked.  The admission must fail instead of silently
         * leaving that reservation's installed leaves under the caller's VMA. */
        if (state != GHOST_LIVE) {
            if (strict && state && !rc) rc = -EAGAIN;
            continue;
        }
        for (tries = 0; tries < 64; tries++) {
            pin = ghost_pin(g);
            if (!pin) break;
        }
        if (pin) {
            if (!rc) rc = pin;
            continue;
        }
        for (ci = 0; ci < g->nchunk; ci++) {
            struct kclf_ghost_chunk *c = &g->chunk[ci];
            struct ghost_owned o = {.chunk = c, .low = ~0ULL, .suspend = suspend,
                                    .foreign = foreign};
            u64 lo = c->vaddr, hi = c->vaddr + (u64)c->installed * ghost_page();
            int err;
            if (!c->installed) continue;
            if (lo < start) lo = start;
            if (hi > end) hi = end;
            if (lo >= hi) continue;
            err = ghost_walk_range(g, lo, (hi - lo) / ghost_page(), ghost_owned_cb, &o);
            if (err && !rc) rc = err;
            if (o.low < low) low = o.low;
            if (o.high > high) high = o.high;
        }
        ghost_put(g);
    }
    if (flush && high) ghost_flush(low, (high - low) / ghost_page());
    return rc;
}
static int ghost_suspend_range(struct mm_struct *mm, u64 start, u64 end, int flush)
{
    return ghost_owned_range(mm, start, end, 1, flush, 0, 0);
}
/* An overlapping reservation that is not LIVE cannot be walked by the
 * admission suspend: install/retire mutate its chunk array before/without the
 * mmap write lock, so admitting a caller VMA over its installed leaves would
 * either expose them or free a live table.  Such a reservation fails the
 * admission closed for that short window, like the no-yield fallback.  Spans
 * are only appended under the mmap write lock this caller holds. */
static int ghost_admit_unstable(struct mm_struct *mm, u64 start, u64 end)
{
    int i;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE)) return 0;
    for (i = 0; i < KCLF_GHOST_SLOTS; i++) {
        struct kclf_ghost *g = &ghosts[i];
        u64 ge;
        u32 k;
        int hit = 0;
        if (!__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&g->state, __ATOMIC_ACQUIRE) == GHOST_LIVE ||
            g->mm != mm || !g->npages ||
            __atomic_load_n(&g->unmapped, __ATOMIC_ACQUIRE)) continue;
        ge = g->vaddr + g->npages * ghost_page();
        if (start >= ge || g->vaddr >= end) continue;
        if (g->span_overflow) hit = 1;
        else for (k = 0; k < g->nspan; k++)
            if (start < g->spans[k].end && g->spans[k].start < end) { hit = 1; break; }
        if (hit) return 1;
    }
    return 0;
}
/* Suspend for a just-created mremap destination.  A non-empty PTE that is not
 * the reservation's leaf means the ownership model does not hold; the caller
 * rolls the admission back instead of releasing that table. */
static int ghost_suspend_admitted(struct mm_struct *mm, u64 start, u64 end)
{
    int foreign = 0, rc;
    if (ghost_admit_unstable(mm, start, end)) return -EAGAIN;
    rc = ghost_owned_range(mm, start, end, 1, 1, &foreign, 1);
    return rc ? rc : foreign ? -EBUSY : 0;
}
/* Reinstall owned leaves whose PTE is zero.  A foreign PTE installed by a file
 * handler before it failed is never overwritten. */
static int ghost_restore_range(struct mm_struct *mm, u64 start, u64 end)
{
    return ghost_owned_range(mm, start, end, 0, 1, 0, 0);
}
/* Address selection must stay invisible for every request do_mmap() can still
 * reject.  The architecture/file selector runs before the kernel's own
 * MAP_FIXED_NOREPLACE check and before MAP_TYPE, file-permission and
 * file-operation validation.  Returning a ghost-specific error here turns a
 * request that would fail with EINVAL, EACCES, EOPNOTSUPP or ENODEV on any
 * ordinary hole into an EEXIST on a reservation, which is the address-free
 * signal an ordinary App uses to find VMA-less pages.
 *
 * Requests with a valid MAP_TYPE are therefore left completely untouched here
 * when admission can hand a real VMA back to the caller.  A fixed request is
 * decided by do_mmap()'s own checks; a non-fixed request keeps the address the
 * kernel selected, and ghost_mmap_before()/ghost_mmap_after() apply the same
 * final admission.  Moving a non-fixed hint past the window is itself an
 * address-free locator: a caller that hints at a free hole sees mmap() return
 * a different address, bisects the interval, and finds the reservation.  The
 * yield path creates the mapping the kernel asked for and withdraws the
 * reservation's leaves afterwards, so that observation disappears without
 * refusing a request the kernel accepts.
 *
 * An invalid MAP_TYPE normally reaches do_mmap()'s EINVAL untouched.  The same
 * flag shape (MAP_FIXED without MAP_TYPE) is also used by vma_expandable() and
 * check_brk_limits(), which do not go through mmap_region().  Refusing it here
 * was the last address-free locator: an in-place mremap() of a one-page anchor
 * answered ENOMEM exactly when the range covered a hidden leaf, while the same
 * request over an ordinary hole succeeded and /proc maps showed no VMA for
 * either.  The request is therefore left to the kernel as well.  do_mmap() still
 * answers EINVAL on any hole because the MAP_TYPE is invalid, and the internal
 * expansion commits its VMA in __vma_adjust(), whose after hook withdraws the
 * owned leaves of the range the kernel covered.  The selector itself must not
 * decide: the same call has no VMA to inspect yet and an error here would be
 * the signal itself.  Only a kernel whose __vma_adjust() ABI cannot be verified
 * keeps the previous synchronous answer (EINVAL, or EEXIST for a NOREPLACE
 * request over a VMA, exactly the hole's priority), because there would be no
 * safe place to withdraw the leaves after the expansion.
 *
 * Only without the yield capability does non-fixed allocation still avoid the
 * whole reservation: there is no unmap hook that could withdraw and later
 * reinstate the leaves of a caller-owned VMA, so a VMA between owned leaves
 * would break the page-table ownership model.  Retain the original arguments
 * and retry the original selector with a hint after the window; the kernel
 * revalidates it. */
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
        /* The __vma_adjust() admission owns the internal selectors: the
         * kernel's own do_mmap() answer is the hole's answer, and a committed
         * expansion has its leaves withdrawn before EL0 regains control. */
        if (ghost_adjust) return;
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
    /* The yield path can revoke and restore the reservation's own leaves under
     * the caller's VMA, so it must not pre-move a non-fixed request either:
     * the kernel's selected address is the observable result.  Admission is
     * decided after the kernel really created the VMA. */
    if (ghost_yield) return;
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
/* Commit point of every VMA range change that does not create a fresh VMA
 * through mmap_region()/copy_vma(): vma_merge() and mremap()'s vma_adjust()
 * both reach __vma_adjust(), which is what finally covers [start,end) in the
 * kernel's tree.  This is where an in-place mremap() expansion crosses the
 * reservation.  The hook cannot refuse the request any more (the address
 * selector above must answer like a hole), and it must not: __vma_adjust() is
 * called with the mmap write lock held and has already decided the merge by the
 * time the after hook runs, so the only correct policy is the one used for
 * mmap_region() and copy_vma(): the kernel's VMA wins and the owned leaves in
 * the range it really covered are withdrawn.  [start,end) is covered by the
 * resulting VMA on success in every caller (merge with predecessor, successor
 * or both; the mremap extension; a split_vma insert pair; an mprotect boundary
 * shift), so the suspend range is exact.  A failed adjust leaves the tree
 * unchanged and covers nothing, so the reservation is not touched.
 *
 * The suspend happens before __vma_adjust() returns to its caller and therefore
 * before mremap()/do_mmap() return to EL0: the expansion's result, its maps
 * entry and every following read are those of an ordinary hole.  The leaves
 * keep their backing and are reinstated by the existing unmap_page_range()
 * after hook once the caller's VMA is removed, exactly like a yield mmap. */
static void ghost_adjust_before(hook_fargs6_t *a, void *unused)
{
    struct vm_area_struct *vma = (void *)a->arg0;
    struct mm_struct *mm;
    u64 start = a->arg1, end = a->arg2;
    (void)unused;
    a->local.data[7] = 0;
    if (!ghost_adjust || !__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) ||
        !vma || start >= end) return;
    mm = *(struct mm_struct **)((char *)vma + ghost_vma_mm_off);
    /* The mmap write lock is already held; another task's mm cannot be walked
     * through the current page tables.  Skip it instead of guessing. */
    if (!mm || kclf_task_mm(current) != mm) return;
    if (!ghost_conflict(mm, start, end, 0, 0)) return;
    a->local.data[0] = (u64)mm;
    a->local.data[1] = start;
    a->local.data[2] = end;
    a->local.data[7] = GHOST_ADJUST_MAGIC;
}
static void ghost_adjust_after(hook_fargs6_t *a, void *unused)
{
    struct mm_struct *mm = (void *)a->local.data[0];
    u64 start = a->local.data[1], end = a->local.data[2];
    int rc;
    (void)unused;
    if (a->local.data[7] != GHOST_ADJUST_MAGIC) return;
    a->local.data[7] = 0;
    /* An int return of zero is the only success value; a kernel error means no
     * address was covered, so a suspended leaf would have no VMA to own it. */
    if (!mm || start >= end || a->ret) return;
    rc = ghost_suspend_range(mm, start, end, 1);
    if (!rc) return;
    /* Without a rollback primitive this window cannot be undone: stop new
     * reservations and say so instead of leaving a readable leaf under the
     * caller's VMA.  A transient pin/walk race is reported the same way as an
     * unrecoverable one because no caller can act on the distinction here. */
    __atomic_store_n(&ghost_broken, 1, __ATOMIC_RELEASE);
    kclf_ghost_ok = 0;
    logke("kclf: ghost adjust revoke failed rc=%d\n", rc);
}
/* The kernel committed a VMA over [start,end) on a path that does not create
 * one through mmap_region()/copy_vma()/__vma_adjust(): a stack extension or a
 * brk move.  Withdraw the reservation's owned leaves exactly like those
 * admissions do, keeping the backing and leaf metadata for the existing unmap
 * hook.  No rollback primitive exists here (the VMA tree is already committed
 * and the caller holds the mmap lock), so a failed walk stops new reservations
 * instead of leaving a readable leaf under the caller's VMA. */
static void ghost_commit_withdraw(struct mm_struct *mm, u64 start, u64 end)
{
    int rc;
    if (!mm || start >= end) return;
    rc = ghost_suspend_range(mm, start, end, 1);
    if (!rc) return;
    __atomic_store_n(&ghost_broken, 1, __ATOMIC_RELEASE);
    kclf_ghost_ok = 0;
    logke("kclf: ghost growth revoke failed rc=%d\n", rc);
}
/* Commit point of a VM_GROWSDOWN extension.  The arm64 fault path reaches
 * expand_downwards() through lock_mm_and_find_vma()/expand_stack_locked() (and
 * the legacy expand_stack() does the same) when the faulting address is below
 * the VMA start; its own checks decide whether the extension happens, and on
 * success the caller's VMA covers [address,old_start).  Refusing that range
 * while it intersected the reservation was the last address-free locator: a
 * private PROT_NONE map with MAP_GROWSDOWN extends down to the probed address
 * over an ordinary hole but stayed put over a hidden window, and the caller's
 * own VMA start answered the query although /proc maps shows neither range.
 * The kernel's answer is therefore left alone and the owned leaves of the
 * covered range are withdrawn in the after hook, before the fault is resolved,
 * so the extension, its maps entry and every following access are those of an
 * ordinary hole.  A failed extension covers nothing.  Without the verified
 * unmap_page_range() pair the leaves could not be reinstated, so that kernel
 * keeps the previous synchronous refusal for the whole reservation. */
static void ghost_stack_before(hook_fargs2_t *a, void *unused)
{
    struct vm_area_struct *vma = (void *)a->arg0;
    struct mm_struct *mm;
    u64 start = a->arg1 & ~(ghost_page() - 1), end;
    (void)unused;
    a->local.data[7] = 0;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) || !vma) return;
    mm = *(struct mm_struct **)((char *)vma + ghost_vma_mm_off);
    end = kclf_vma_start(vma);
    if (start >= end) return;
    if (!ghost_yield) {
        if (ghost_conflict(mm, start, end, 0, 1)) {
            a->skip_origin = 1;
            a->ret = (u64)(long)-ENOMEM;
        }
        return;
    }
    /* Uninstalled padding and segment holes are an ordinary hole here: only an
     * installed leaf needs the caller's VMA to withdraw it. */
    if (!ghost_conflict(mm, start, end, 0, 0)) return;
    /* The withdraw walks current's page tables.  A stack extension of a foreign
     * mm (an out-of-tree find_extend_vma() user) could not clear its leaves and
     * keeps the fail-closed answer. */
    if (kclf_task_mm(current) != mm) {
        a->skip_origin = 1;
        a->ret = (u64)(long)-ENOMEM;
        return;
    }
    /* A reservation being installed or retired cannot be walked safely. */
    if (ghost_admit_unstable(mm, start, end)) {
        a->skip_origin = 1;
        a->ret = (u64)(long)-ENOMEM;
        return;
    }
    a->local.data[0] = (u64)mm;
    a->local.data[1] = start;
    a->local.data[2] = end;
    a->local.data[7] = GHOST_STACK_MAGIC;
}
static void ghost_stack_after(hook_fargs2_t *a, void *unused)
{
    u64 mm = a->local.data[0], start = a->local.data[1], end = a->local.data[2];
    (void)unused;
    if (a->local.data[7] != GHOST_STACK_MAGIC) return;
    a->local.data[7] = 0;
    /* Only a success moves the VMA start down to exactly the aligned address
     * the before hook recorded; every earlier kernel rejection leaves the tree
     * unchanged, so nothing is withdrawn and no leaf is left without an owner.
     * A skip_origin set by another chain item means the kernel never ran. */
    if (!mm || a->skip_origin || a->ret || start >= end) return;
    ghost_commit_withdraw((struct mm_struct *)mm, start, end);
}
/* Commit point of a brk move.  sys_brk()/vm_brk_flags() reach do_brk_flags()
 * under the mmap write lock; ramming the break across the reservation used to
 * answer -ENOMEM where an ordinary hole accepted the same range, which is the
 * same kind of range query as the stack extension above (only reachable after
 * a very large brk jump, because brk is contiguous with the current heap).
 * The kernel keeps its own may_expand_vm()/accounting decisions and the owned
 * leaves of the range it really created are withdrawn before it returns. */
static void ghost_brk_before(hook_fargs5_t *a, void *unused)
{
    struct mm_struct *mm;
    u64 addr = ghost_brk_new ? a->arg2 : a->arg0;
    u64 len = ghost_brk_new ? a->arg3 : a->arg1;
    (void)unused;
    a->local.data[7] = 0;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) || !len) return;
    mm = kclf_task_mm(current);
    if (!mm || addr > ~0UL - len) return;
    if (!ghost_yield) {
        if (ghost_conflict(mm, addr, addr + len, 0, 1)) {
            a->skip_origin = 1;
            a->ret = (u64)(long)-ENOMEM;
        }
        return;
    }
    if (!ghost_conflict(mm, addr, addr + len, 0, 0)) return;
    if (ghost_admit_unstable(mm, addr, addr + len)) {
        a->skip_origin = 1;
        a->ret = (u64)(long)-ENOMEM;
        return;
    }
    a->local.data[0] = (u64)mm;
    a->local.data[1] = addr;
    a->local.data[2] = len;
    a->local.data[7] = GHOST_BRK_MAGIC;
}
static void ghost_brk_after(hook_fargs5_t *a, void *unused)
{
    u64 mm = a->local.data[0], addr = a->local.data[1], len = a->local.data[2];
    (void)unused;
    if (a->local.data[7] != GHOST_BRK_MAGIC) return;
    a->local.data[7] = 0;
    /* do_brk_flags() returns 0 only when [addr,addr+len) is covered by the heap
     * VMA (created or merged); every rejection leaves the tree unchanged. */
    if (!mm || a->skip_origin || !len || a->ret || addr > ~0UL - len) return;
    ghost_commit_withdraw((struct mm_struct *)mm, addr, addr + len);
}
/* Final admission.  do_mmap() has already performed its MAP_FIXED_NOREPLACE,
 * MAP_TYPE, file-permission and file-operation checks, and mmap_region() is
 * about to unmap/create a VMA.  The request may be fixed or non-fixed: in
 * yield mode address selection leaves both alone, so a kernel-selected address
 * that intersects the reservation arrives here too.  When the request
 * conflicts with installed leaves, the kernel alone decides whether a valid
 * mapping is created:
 *
 *  - success: the caller gets the mapping.  The admission after-hook suspends
 *    the reservation's own leaves in that range, so the address is genuinely
 *    the caller's and the result is the same as on an ordinary hole.  The
 *    leaves are reinstated when the caller's VMA is removed.  A rejected
 *    request never changes the reservation.
 *  - failure: every rejection (RLIMIT, accounting, allocation, driver checks)
 *    is the kernel's own error, exactly as on an ordinary hole.
 *
 * Unmap_page_range() clearing runs before the kernel zap, so a failed file
 * handler never sees a special PTE on a plain VMA.  Without a verifiable
 * unmap_page_range() the older deferred-file rollback remains: VM_MIXEDMAP on
 * the transient VMA makes its cleanup warning-free, and a request the kernel
 * accepts is removed with do_munmap() and still answers EEXIST. */
static void ghost_mmap_before(hook_fargs6_t *a, void *unused)
{
    struct mm_struct *mm;
    u64 start = a->arg1, len = a->arg2;
    int file = a->arg0 != 0, no_vma;
    (void)unused;
    a->local.data[7] = 0;
    if (!len || start > ~0UL - len) return;
    mm = kclf_task_mm(current);
    if (!mm) return;
    if (!ghost_conflict(mm, start, start + len, 0, 0)) return;
    no_vma = !ghost_vma_overlap(mm, start, start + len);
    if (ghost_yield) {
        a->local.data[0] = (u64)mm;
        a->local.data[1] = start;
        a->local.data[2] = len;
        a->local.data[3] = GHOST_ADMIT_YIELD;
        a->local.data[7] = GHOST_ADMIT_MAGIC;
        return;
    }
    if (ghost_defer && file && no_vma) {
        /* VM_MIXEDMAP prevents a merge with a neighbour and lets the kernel's
         * PTE cleanup treat the reservation's special leaves as mixed pages. */
        a->arg3 |= GHOST_VM_MIXEDMAP;
        a->local.data[0] = (u64)mm;
        a->local.data[1] = start;
        a->local.data[2] = len;
        a->local.data[3] = GHOST_ADMIT_ROLLBACK;
        a->local.data[7] = GHOST_ADMIT_MAGIC;
        return;
    }
    a->skip_origin = 1;
    /* With no ordinary VMA the kernel's may_expand_vm() fallback subtracts
     * nothing, so this call is exact and keeps an exhausted RLIMIT observable. */
    if (no_vma && ghost_may_expand_vm &&
        !ghost_may_expand_vm(mm, a->arg3, (unsigned long)(len >> ghost_shift))) {
        a->ret = (u64)(long)-ENOMEM;
        return;
    }
    a->ret = (u64)(long)-EEXIST;
}
static void ghost_mmap_after(hook_fargs6_t *a, void *unused)
{
    struct mm_struct *mm = (void *)a->local.data[0];
    u64 start = a->local.data[1], len = a->local.data[2], ret = a->ret;
    int mode = (int)a->local.data[3];
    (void)unused;
    if (a->local.data[7] != GHOST_ADMIT_MAGIC) return;
    a->local.data[7] = 0;
    if (!mm || !len) return;
    if (a->skip_origin) {
        /* Another hook answered this invocation; nothing was mapped.  A VMA
         * that was already there still owns the range, so never resurrect a
         * suspended leaf underneath it. */
        if (!ghost_vma_overlap(mm, start, start + len))
            (void)ghost_restore_range(mm, start, start + len);
        return;
    }
    if (ret >= (u64)-4095) {
        /* A kernel rejection.  If it happened after the fresh VMA was
         * allocated, unmap_page_range() has already reinstated the leaves.
         * A pre-existing VMA can only remain when the request failed before
         * the unmap step; its leaves were suspended by its own admission. */
        if (!ghost_vma_overlap(mm, start, start + len))
            (void)ghost_restore_range(mm, start, start + len);
        return;
    }
    if (!ret || (ret & (ghost_page() - 1)) || ret > ~0UL - len) {
        /* Drivers cannot move a VMA; a changed address is already a kernel
         * WARN.  Never leave an unknown mapping over an owned leaf. */
        __atomic_store_n(&ghost_broken, 1, __ATOMIC_RELEASE);
        kclf_ghost_ok = 0;
        logke("kclf: ghost admission returned %llx\n", (unsigned long long)ret);
        a->ret = (u64)(long)-EEXIST;
        return;
    }
    if (mode == GHOST_ADMIT_YIELD) {
        /* The kernel really created the caller's VMA: revoke the reservation's
         * leaves in that range, keep the mapping and its result. */
        if (!ghost_suspend_range(mm, ret, ret + len, 1)) return;
        __atomic_store_n(&ghost_broken, 1, __ATOMIC_RELEASE);
        kclf_ghost_ok = 0;
        logke("kclf: ghost revoke failed\n");
        /* Revocation is a safety requirement.  If it cannot be completed and
         * rollback is available, fail closed instead of exposing hidden PTEs. */
        if (ghost_do_munmap && !ghost_do_munmap(mm, ret, len, 0)) {
            (void)ghost_restore_range(mm, ret, ret + len);
            a->ret = (u64)(long)-EEXIST;
        }
        return;
    }
    if (!ghost_do_munmap || ghost_do_munmap(mm, ret, len, 0)) {
        __atomic_store_n(&ghost_broken, 1, __ATOMIC_RELEASE);
        kclf_ghost_ok = 0;
        logke("kclf: ghost rollback failed\n");
        /* Fail closed even when the unmap could not complete: the caller's
         * VMA must not expose the owned leaves. */
        (void)ghost_suspend_range(mm, ret, ret + len, 1);
    } else {
        (void)ghost_restore_range(mm, ret, ret + len);
    }
    a->ret = (u64)(long)-EEXIST;
}
/* unmap_page_range() is the shared PTE-clearing step of munmap, mremap and the
 * kernel's failed-mmap cleanup.  Before the zap, suspend owned leaves so the
 * special descriptor never reaches vm_normal_page() on a plain VMA.  After the
 * zap, reinstate them only when the caller's VMA is gone: a madvise/truncate
 * zap keeps the VMA and therefore keeps the caller's ownership.  Both hooks
 * run under the mmap lock; the gather that follows flushes the range. */
static void ghost_unmap_before(hook_fargs5_t *a, void *unused)
{
    struct vm_area_struct *vma = (void *)a->arg1;
    struct mm_struct *mm;
    u64 start = a->arg2, end = a->arg3;
    (void)unused;
    if (!ghost_yield || !__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) ||
        !vma || start >= end) return;
    mm = *(struct mm_struct **)((char *)vma + ghost_vma_mm_off);
    if (!mm || !ghost_conflict(mm, start, end, 0, 0)) return;
    (void)ghost_suspend_range(mm, start, end, 0);
}
static void ghost_unmap_after(hook_fargs5_t *a, void *unused)
{
    struct vm_area_struct *vma = (void *)a->arg1;
    struct mm_struct *mm;
    u64 start = a->arg2, end = a->arg3;
    (void)unused;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) || !vma || start >= end) return;
    mm = *(struct mm_struct **)((char *)vma + ghost_vma_mm_off);
    if (!mm || !ghost_conflict(mm, start, end, 0, 0)) return;
    if (ghost_yield && ghost_vma_overlap(mm, start, end)) return;
    (void)ghost_restore_range(mm, start, end);
}
/* mremap moves the page tables after copy_vma() returns.  A full PMD (or PUD)
 * destination is moved at that level, and move_normal_pmd()/move_normal_pud()
 * warn when that destination entry is already present -- which it is whenever
 * the reservation's own leaf table lives there.  The destination is a maps
 * hole: no VMA covers it, so every PTE in it belongs to this reservation, and
 * the admission suspend clears all of them (a non-owned PTE aborts the
 * admission instead).  The emptied tables can therefore be released exactly as
 * the kernel's own free_pgtables() does after the last VMA left.  floor and
 * ceiling equal the targeted span, so free_pgd_range() never drops a
 * higher-level table that still serves another ghost or VMA.  A page-level
 * move needs no release: the suspended destination slots are already zero. */
static u64 ghost_pmd_bytes(void) { return ghost_page() * (ghost_page() / 8); }
static u64 ghost_pud_bytes(void) { return ghost_pmd_bytes() * (ghost_page() / 8); }
/* Installed-extent test.  Spans are published under the same mmap write lock
 * this caller holds, so no registry lock is needed. */
static int ghost_g_hit(const struct kclf_ghost *g, u64 start, u64 end)
{
    u64 ge = g->vaddr + g->npages * ghost_page();
    u32 k;
    if (g->span_overflow) return start < ge && g->vaddr < end;
    for (k = 0; k < g->nspan; k++)
        if (start < g->spans[k].end && g->spans[k].start < end) return 1;
    return 0;
}
static void ghost_free_table_range(struct kclf_ghost *g, u64 start, u64 end)
{
    memset(g->tlb, 0, (unsigned long)ghost_tlb_size);
    if (ghost_tlb_old) ghost_tlb_gather_old(g->tlb, g->mm, start, end);
    else ghost_tlb_gather(g->tlb, g->mm);
    g->pass_start = start;
    g->pass_end = end;
    g->pass = 1;
#ifdef KCLF_GHOST_HOST
    ghost_free_pgd(g->tlb, start, end, start, end);
#else
    kclf_ghost_call_free_pgd(g->tlb, start, end, start, end, (void *)ghost_free_pgd);
#endif
    g->pass = 0;
    if (ghost_tlb_old) ghost_tlb_finish_old(g->tlb, start, end);
    else ghost_tlb_finish(g->tlb);
}
/* Called with the mmap write lock held after ghost_suspend_admitted() cleared
 * every owned leaf in [start,end).  Only VMA-free, full-size spans that
 * intersect this reservation are touched; spans already released by an earlier
 * ghost are simply absent and free_pgd_range() is a no-op for them. */
static void ghost_drop_empty_tables(struct mm_struct *mm, u64 start, u64 end)
{
    u64 pmd = ghost_pmd_bytes(), pud = ghost_pud_bytes(), p;
    int i;
    if (!ghost_yield || start >= end) return;
    for (i = 0; i < KCLF_GHOST_SLOTS; i++) {
        struct kclf_ghost *g = &ghosts[i];
        u64 ge, lo;
        if (__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) != GHOST_LIVE || g->mm != mm ||
            !g->npages || __atomic_load_n(&g->unmapped, __ATOMIC_ACQUIRE) || !g->tlb) continue;
        ge = g->vaddr + g->npages * ghost_page();
        if (end <= g->vaddr || start >= ge) continue;
        lo = start > g->vaddr ? start : g->vaddr;
        if (ge > end) ge = end;
        /* PUD-sized spans: release the empty PMD table as well, otherwise a
         * PUD-level move would still warn on a present destination entry. */
        for (p = (lo + pud - 1) & ~(pud - 1); p + pud <= end && p < ge; p += pud)
            if (ghost_g_hit(g, p, p + pud)) ghost_free_table_range(g, p, p + pud);
        for (p = (lo + pmd - 1) & ~(pmd - 1); p + pmd <= end && p < ge; p += pmd)
            if (ghost_g_hit(g, p, p + pmd)) ghost_free_table_range(g, p, p + pmd);
    }
}
static void ghost_copy_before(hook_fargs5_t *a, void *unused)
{
    struct vm_area_struct *vma;
    struct mm_struct *mm;
    u64 start = a->arg1, len = a->arg2;
    (void)unused;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) || !len || start > ~0UL - len ||
        !a->arg0) return;
    vma = *(struct vm_area_struct **)a->arg0;
    if (!vma) return;
    mm = *(struct mm_struct **)((char *)vma + ghost_vma_mm_off);
    if (!mm) return;
    if (ghost_yield && ghost_do_munmap) {
        /* The kernel selected this destination.  Admit it exactly like a
         * non-fixed mmap(): the caller owns the address and only installed
         * leaves are a conflict.  An uninstalled pad/segment hole behaves like
         * an ordinary hole; a later ghost_install() fails on the caller's VMA
         * as before.  The leaves are suspended in the after hook, before
         * move_page_tables() runs.  A reservation that is being installed or
         * retired cannot be walked safely and is refused for that window. */
        if (!ghost_conflict(mm, start, start + len, 0, 0)) return;
        if (ghost_admit_unstable(mm, start, start + len)) { a->skip_origin = 1; a->ret = 0; return; }
        a->local.data[0] = (u64)mm;
        a->local.data[1] = start;
        a->local.data[2] = len;
        a->local.data[3] = GHOST_ADMIT_YIELD;
        a->local.data[7] = GHOST_ADMIT_MAGIC;
        return;
    }
    /* Without revoke/restore (or without do_munmap() for the failure path) no
     * caller VMA may sit between owned leaves; keep the original whole-window
     * fail-closed answer. */
    if (ghost_conflict(mm, start, start + len, 0, 1)) { a->skip_origin = 1; a->ret = 0; }
}
static void ghost_copy_after(hook_fargs5_t *a, void *unused)
{
    struct mm_struct *mm = (void *)a->local.data[0];
    u64 start = a->local.data[1], len = a->local.data[2];
    int rc, rolled = 0;
    (void)unused;
    if (a->local.data[7] != GHOST_ADMIT_MAGIC) return;
    a->local.data[7] = 0;
    if (!mm || !len || start > ~0UL - len || a->skip_origin) return;
    if (!a->ret || a->ret >= (u64)-4095) return; /* copy_vma() created nothing */
    rc = ghost_suspend_admitted(mm, start, start + len);
    if (rc) {
        /* The destination VMA really exists.  With a rollback primitive remove
         * it and make copy_vma() look failed, so the kernel returns its own
         * -ENOMEM and moves no page tables.  A transient walk/pin failure is
         * fully undone by that rollback and must not disable the feature. */
        if (ghost_do_munmap && !ghost_do_munmap(mm, start, len, 0)) {
            (void)ghost_restore_range(mm, start, start + len);
            a->ret = 0;
            rolled = 1;
        }
        if (!rolled || rc == -EBUSY) {
            __atomic_store_n(&ghost_broken, 1, __ATOMIC_RELEASE);
            kclf_ghost_ok = 0;
            logke("kclf: ghost remap revoke failed rc=%d\n", rc);
        }
        return;
    }
    if (!((start | len) & (ghost_page() - 1)))
        ghost_drop_empty_tables(mm, start, start + len);
}
/* The kernel rounds free_pgd_range down to table boundaries. Ghost windows
 * must act as floor/ceiling constraints, even just OUTSIDE [addr,end). */
static void ghost_free_before(hook_fargs5_t *a, void *unused)
{
    unsigned long irq;
    struct mm_struct *mm;
    void (*origin)(void *, unsigned long, unsigned long, unsigned long, unsigned long);
    u64 addr = a->arg1, end = a->arg2, floor = a->arg3, ceiling = a->arg4;
    int steps, pass;
    (void)unused;
    if (!__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE)) return;
    mm = *(struct mm_struct **)((char *)a->arg0 + ghost_tlb_mm_off);
    if (!ghost_mm_present(mm)) return;
    origin = (typeof(origin))wrap_get_origin_func(a);
    /* Admission released one empty destination table that lies inside its own
     * reservation.  That call must reach the origin unfiltered for exactly the
     * requested span; the mmap write lock excludes any other release of this
     * mm while the token is set. */
    for (pass = 0; pass < KCLF_GHOST_SLOTS; pass++) {
        struct kclf_ghost *g = &ghosts[pass];
        if (!g->pass || g->mm != mm || g->pass_start != addr || g->pass_end != end) continue;
        g->pass = 0;
        a->skip_origin = 1;
        origin((void *)a->arg0, addr, end, floor, ceiling);
        return;
    }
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
    if (ghost_hooks & 256) hook_unwrap(ghost_adjust_hook, ghost_adjust_before, ghost_adjust_after);
    if (ghost_hooks & 128) hook_unwrap(ghost_unmap_hook, ghost_unmap_before, ghost_unmap_after);
    if (ghost_hooks & 64) hook_unwrap(ghost_copy_hook, ghost_copy_before, ghost_copy_after);
    if (ghost_hooks & 32) hook_unwrap(ghost_mmap_inner_hook, ghost_mmap_before, ghost_mmap_after);
    if (ghost_hooks & 16) hook_unwrap(ghost_mmap_hook, ghost_mmap_before, ghost_mmap_after);
    if (ghost_hooks & 8) hook_unwrap(ghost_brk_hook, ghost_brk_before, ghost_brk_after);
    if (ghost_hooks & 4) hook_unwrap(ghost_stack_hook, ghost_stack_before, ghost_stack_after);
    while (ghost_narea) hook_unwrap(ghost_areas[--ghost_narea].fn, 0, ghost_area_after);
    if (ghost_hooks & 1) hook_unwrap(ghost_free_hook, ghost_free_before, 0);
    ghost_hooks = 0;
    ghost_unmap_hooked = 0;
    ghost_adjust = 0;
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
    const char *unmap[] = {"mmu_gather", "vm_area_struct", "u", "u", "*"};
    const char *munmap[] = {"mm_struct", "u", "u", "*"};
    const char *expand[] = {"mm_struct", "u", "u"};
    const char *adjust[] = {"vm_area_struct", "u", "u", "u", "vm_area_struct", "vm_area_struct"};
    int release_off;
    u64 tcr = 0;
    kclf_ghost_ok = 0;
    ghost_do_munmap = 0;
    ghost_unmap_hook = 0;
    ghost_may_expand_vm = 0;
    ghost_defer = 0;
    ghost_yield = 0;
    ghost_unmap_hooked = 0;
    ghost_adjust = 0;
    ghost_adjust_hook = 0;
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
    /* Optional capabilities.  unmap_page_range() provides the revoke/restore
     * pair for a valid mapping (preferred); without it do_munmap() keeps the
     * older deferred-file rollback.  With neither, the synchronous EEXIST
     * answer remains. */
    ghost_do_munmap = (void *)kclf_lookup("do_munmap");
    if (ghost_do_munmap && !ghost_btf_func(&b, "do_munmap", "i", 4, munmap))
        ghost_do_munmap = 0;
    ghost_defer = ghost_do_munmap != 0;
    ghost_may_expand_vm = (void *)kclf_lookup("may_expand_vm");
    if (ghost_may_expand_vm && !ghost_btf_func(&b, "may_expand_vm", "b", 3, expand))
        ghost_may_expand_vm = 0;
    ghost_unmap_hook = (void *)kclf_lookup("unmap_page_range");
    if (ghost_unmap_hook && !ghost_btf_func(&b, "unmap_page_range", "v", 5, unmap))
        ghost_unmap_hook = 0;
    /* The commit point of an in-place mremap() expansion.  Optional: without a
     * verified prototype the address selector keeps its synchronous refusal
     * (the previous, address-derived behaviour) instead of admitting a range no
     * hook could withdraw.  6.6+ replaced __vma_adjust() with vma_expand()/
     * vma_merge(), which this build cannot verify, so those kernels fall back. */
    ghost_adjust_hook = (void *)kclf_lookup("__vma_adjust");
    if (ghost_adjust_hook && !ghost_btf_func(&b, "__vma_adjust", "i", 6, adjust))
        ghost_adjust_hook = 0;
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
    if (hook_wrap(ghost_stack_hook, 2, ghost_stack_before, ghost_stack_after, 0)) goto fail;
    ghost_hooks |= 4;
    if (hook_wrap(ghost_brk_hook, ghost_brk_argc, ghost_brk_before, ghost_brk_after, 0)) goto fail;
    ghost_hooks |= 8;
    if (hook_wrap(ghost_mmap_hook, 6, ghost_mmap_before, ghost_mmap_after, 0)) goto fail;
    ghost_hooks |= 16;
    if (ghost_mmap_inner_hook && ghost_mmap_inner_hook != ghost_mmap_hook) {
        if (hook_wrap(ghost_mmap_inner_hook, 6, ghost_mmap_before, ghost_mmap_after, 0)) goto fail;
        ghost_hooks |= 32;
    }
    if (ghost_unmap_hook) {
        if (hook_wrap(ghost_unmap_hook, 5, ghost_unmap_before, ghost_unmap_after, 0)) goto fail;
        ghost_hooks |= 128;
        ghost_unmap_hooked = 1;
        ghost_yield = 1;
    }
    if (hook_wrap(ghost_copy_hook, 5, ghost_copy_before, ghost_copy_after, 0)) goto fail;
    ghost_hooks |= 64;
    /* The in-place expansion admission needs the revoke/restore pair: the
     * caller's VMA is kept, so the leaves must be reinstated once it is
     * removed.  Without that capability the selector's synchronous refusal
     * stays in force.  This is an optional capability, not a load failure. */
    if (ghost_yield && ghost_adjust_hook &&
        !hook_wrap(ghost_adjust_hook, 6, ghost_adjust_before, ghost_adjust_after, 0)) {
        ghost_hooks |= 256;
        ghost_adjust = 1;
    }
    ghost_reaper = kclf_ks.kthread_create_on_node(ghost_reaper_fn, 0, -1, "kclf-reclaim");
    if (!ghost_reaper || (u64)ghost_reaper >= (u64)-4095) { ghost_reaper = 0; goto fail; }
    ghost_reaper_pid = kclf_ks.get_task_pid(ghost_reaper, 0);
    if (!ghost_reaper_pid) { kclf_ks.kthread_stop(ghost_reaper); ghost_reaper = 0; goto fail; }
    ghost_reaper_stop = 0;
    kclf_ks.wake_up_process(ghost_reaper);
    kclf_ghost_ok = 1;
    logki("kclf: ghost ready shift=%d callback=%s gather=%s notifier=%d hooks=%x defer=%d repair=%d yield=%d adjust=%d growth=%d\n",
          ghost_shift, ghost_cb_old ? "old" : "new", ghost_tlb_old ? "old" : "new",
          ghost_notifier_ops_off, ghost_hooks, ghost_defer, ghost_unmap_hooked, ghost_yield, ghost_adjust,
          ghost_yield);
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
