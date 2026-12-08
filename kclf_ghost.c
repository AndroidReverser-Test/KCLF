/* SPDX-License-Identifier: GPL-2.0-or-later */
/* VMA-less memory: registry -> alias chunks -> owned user leaves.
 * mmap lock precedes registry trylock. No allocation or sleep under registry
 * lock. A slot stays reserved throughout MUTATING/RETIRING; pins are released
 * atomically. Notifiers retain mm_count, never a lifetime mm_users reference. */
#ifdef KCLF_GHOST_HOST
#include "test/ghost_host.h"
#else
#include "kclf_internal.h"
#include <pgtable.h>
#include <cache.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <uapi/asm-generic/errno.h>
#include <kputils.h>
#endif
#include "kclf_btf.h"
#define KCLF_GHOST_SLOTS 128
#define KCLF_GHOST_CHUNK_BYTES (1024UL * 1024UL)
#define KCLF_GHOST_MAX_CHUNKS 192
#define KCLF_GHOST_MAX_BYTES (192UL * 1024 * 1024)
/* Embedded, never reallocated view of installed extents.  Guards run under the
 * target's mmap lock; ghost_install publishes a span under the same lock, so a
 * lock-free scan of this array is race-free.  Overflow (or a future install
 * path that cannot add a span) falls back to the whole reservation. */
#define KCLF_GHOST_SPANS 64 /* KE_PHNUM: at most one span per PT_LOAD */
struct kclf_ghost_span { u64 start, end; };
#ifndef KCLF_GHOST_TOTAL_BYTES
#define KCLF_GHOST_TOTAL_BYTES (256UL * 1024 * 1024)
#endif
#define KCLF_GHOST_SCAN_PAGES 262144
/* Address selection (see ghost_reserved_slot): one fit walks at most
 * KCLF_GHOST_SCAN_STEPS VMAs, a randomized attempt is abandoned after
 * KCLF_GHOST_TRY_STEPS so a fragmented process cannot spend the whole budget
 * on one origin.  KCLF_GHOST_TRIES origins are drawn per reservation. */
#define KCLF_GHOST_SCAN_STEPS 4096
#define KCLF_GHOST_TRY_STEPS 512
#define KCLF_GHOST_TRIES 4
/* A window is kept this far below a mapping above it.  An extension of such a
 * mapping now withdraws the owned leaves it covers instead of being refused
 * (see ghost_stack_before()), so the guard is no longer a correctness
 * requirement: it is a placement preference that keeps a reservation out of the
 * practical growth range of a stack, where a large stack jump would otherwise
 * suspend live module pages for as long as the caller's VMA exists.  The flag
 * layout is optional, so the guard is applied to every mapping above the
 * candidate, not only to the ones that actually grow down; a hole that is too
 * small for the guard is simply the next fallback's business.  64 MiB is eight
 * times the default Android stack rlimit, and half of the kernel's 128 MiB
 * minimum mmap/stack gap, so a randomized origin keeps the practical safety of
 * the old fixed origin at mmap_base: reaching the window under the stack needs
 * a stack far beyond any rlimit an Android process actually uses. */
#define KCLF_GHOST_GROW_GUARD (64UL * 1024 * 1024)
#define KCLF_PTE_ATTR_MASK 0x33cUL
#define GHOST_FREE 0
#define GHOST_LIVE 1
#define GHOST_MUTATING 2
#define GHOST_RETIRING 3
/* value already contains the physical address (the backend rejects >48-bit
 * PA/LPA2). pte is also the atomic live/suspended marker; it is rewalked before
 * dereferencing because an MM operation can replace the page-table storage. */
struct kclf_ghost_leaf { u64 value; u64 *pte; };
struct kclf_ghost_chunk {
    u64 vaddr, kva;
    u32 npages, installed;
};
struct kclf_ghost {
    u64 vaddr, npages;
    struct mm_struct *mm;
    struct kclf_ghost_chunk *chunk;
    u32 nchunk, cap, busy, state;
    int dead, unmapped, detached;
    /* One-shot pass-through for ghost_free_before(): the mremap admission
     * after-hook releases its own empty destination table through the same
     * free_pgd_range() entry.  The mmap write lock excludes any other release
     * of this mm while the token is set. */
    u64 pass_start, pass_end; /* pass_end == 0: no token */
    void *tlb;
    u64 notifier[32]; /* BTF-checked size and ops offset, including vendor ABI */
    struct kclf_ghost_span spans[KCLF_GHOST_SPANS];
    u32 nspan, span_overflow;
};
static struct kclf_ghost ghosts[KCLF_GHOST_SLOTS];
static int ghost_lock, ghost_count, ghost_detached;
static u64 ghost_bytes;
int kclf_ghost_ok;
static int ghost_broken, ghost_shift, ghost_cb_old, ghost_verified;
static u64 ghost_pgd, ghost_pa_mask;
static inline u64 ghost_page(void) { return (u64)kclf_page_size; }
/* One allocation owns both the zeroed payload and its leaf records. Only the
 * first npages are ever installed in userspace; the metadata tail stays in the
 * kernel alias. Derive its address rather than retaining a second owner. */
static struct kclf_ghost_leaf *ghost_leaves(const struct kclf_ghost_chunk *c)
{
    return (void *)(c->kva + (u64)c->npages * ghost_page());
}
static void ghost_irq_restore(unsigned long flags)
{
#ifndef KCLF_GHOST_HOST
    asm volatile("msr daif, %0" : : "r"(flags) : "memory");
#else
    (void)flags;
#endif
}
static int ghost_lock_take(unsigned long *flags)
{
#ifndef KCLF_GHOST_HOST
    asm volatile("mrs %0, daif\nmsr daifset, #2" : "=r"(*flags) : : "memory");
#else
    *flags = 0;
#endif
    if (!__atomic_exchange_n(&ghost_lock, 1, __ATOMIC_ACQUIRE)) return 1;
    ghost_irq_restore(*flags);
    return 0;
}
static void ghost_lock_drop(unsigned long flags)
{
    __atomic_store_n(&ghost_lock, 0, __ATOMIC_RELEASE);
    ghost_irq_restore(flags);
}
/* MM guards cannot skip checks or reclamation on transient contention.
 * Every holder has IRQs disabled, never sleeps and never calls this guard. */
static void ghost_lock_wait(unsigned long *flags)
{
    while (!ghost_lock_take(flags)) {
#ifndef KCLF_GHOST_HOST
        asm volatile("yield" : : : "memory");
#endif
    }
}
static int ghost_known(const struct kclf_ghost *g)
{
    return (u64)g >= (u64)ghosts && (u64)g < (u64)(ghosts + KCLF_GHOST_SLOTS) &&
           ((u64)g - (u64)ghosts) % sizeof(*g) == 0;
}
static int ghost_kernel_va(u64 addr)
{
#ifdef KCLF_GHOST_HOST
    return addr && !(addr & (ghost_page() - 1));
#else
    return addr >= 0xffff000000000000ULL && !(addr & (ghost_page() - 1));
#endif
}
static u64 *ghost_user_pte(struct mm_struct *mm, u64 va)
{
    u64 pgd = *(u64 *)((char *)mm + kclf_mm_pgd_off);
    return ghost_kernel_va(pgd) ? pgtable_entry(pgd, va) : 0;
}
static void ghost_flush(u64 start, u64 npages)
{
#ifdef KCLF_GHOST_HOST
    ghost_host_flush(start, npages);
#else
    u64 i;
    if (npages > 32) { flush_tlb_all(); return; }
    /* VAs across ASIDs also cover KPTI, without guessing mm->context layout. */
    dsb(ishst);
    for (i = 0; i < npages; i++) {
        u64 operand = ((start + i * ghost_page()) >> 12) & ((1ULL << 44) - 1);
        tlbi_1(vaae1is, operand);
    }
    dsb(ish);
    isb();
#endif
}
static void ghost_clean_alias(void *addr, unsigned long len)
{
#ifdef KCLF_GHOST_HOST
    __flush_dcache_area(addr, len);
#else
    u64 ctr, at, line, end = (u64)addr + len;
    asm volatile("mrs %0, ctr_el0" : "=r"(ctr));
    line = 4UL << ((ctr >> 16) & 15);
    /* CIVAC also covers cores requiring ARM64_WORKAROUND_CLEAN_CACHE.
     * Do not import a non-exported KernelPatch cache helper into the KPM ABI. */
    for (at = (u64)addr & ~(line - 1); at < end; at += line)
        asm volatile("dc civac, %0" : : "r"(at) : "memory");
    dsb(ish);
#endif
}
/* Use the kernel's PTE visitor for owned leaves, including PROT_NONE. The KP
 * translation walker returns NULL for those descriptors and also cleans the
 * root cache on every call. One visitor per chunk avoids both problems. */
struct ghost_walk {
    int (*fn)(u64 *, unsigned long, void *);
    void *data;
};
static int ghost_walk_old(u64 *pte, void *token, unsigned long addr, void *data)
{
    struct ghost_walk *walk = data;
    (void)token;
    return walk->fn(pte, addr, walk->data);
}
static int ghost_walk_range(struct kclf_ghost *g, u64 addr, u64 pages,
                            int (*fn)(u64 *, unsigned long, void *), void *data)
{
    struct ghost_walk walk = {fn, data};
    return kclf_ks.apply_to_page_range(g->mm, addr, pages * ghost_page(),
            ghost_cb_old ? (void *)ghost_walk_old : (void *)fn,
            ghost_cb_old ? &walk : data);
}
struct ghost_clear {
    struct kclf_ghost_chunk *chunk;
    u64 low, high;
    int error;
};
static int ghost_clear_cb(u64 *pte, unsigned long addr, void *data)
{
    struct ghost_clear *clear = data;
    struct kclf_ghost_chunk *c = clear->chunk;
    struct kclf_ghost_leaf *leaf;
    u64 index = (addr - c->vaddr) / ghost_page(), expected;
    if (addr < c->vaddr || index >= c->installed) return -EFAULT;
    leaf = &ghost_leaves(c)[index];
    if (!__atomic_load_n(&leaf->pte, __ATOMIC_ACQUIRE)) return 0;
    expected = leaf->value;
    if (!__atomic_compare_exchange_n(pte, &expected, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        clear->error = -ESTALE; /* keep RAM on mismatch; never erase foreign PTEs */
        return 0;
    }
    __atomic_store_n(&leaf->pte, 0, __ATOMIC_RELEASE);
    if (addr < clear->low) clear->low = addr;
    if (addr + ghost_page() > clear->high) clear->high = addr + ghost_page();
    return 0;
}
static int ghost_clear_chunks(struct kclf_ghost *g, u32 first)
{
    struct ghost_clear clear = {.low = ~0ULL};
    u32 i;
    int rc = 0;
    for (i = first; i < g->nchunk; i++) {
        struct kclf_ghost_chunk *c = &g->chunk[i];
        int err;
        if (!c->installed) continue;
        clear.chunk = c;
        err = ghost_walk_range(g, c->vaddr, c->installed, ghost_clear_cb, &clear);
        if (err) rc = err;
    }
    /* A partially failed visitor must still invalidate every changed leaf
     * before any backing can be released. Flush touched pages, not holes. */
    if (clear.high) ghost_flush(clear.low, (clear.high - clear.low) / ghost_page());
    return clear.error ? clear.error : rc;
}
static int ghost_charge(u64 bytes)
{
    u64 old = __atomic_load_n(&ghost_bytes, __ATOMIC_RELAXED);
    do {
        if (old > KCLF_GHOST_TOTAL_BYTES || bytes > KCLF_GHOST_TOTAL_BYTES - old) return -ENOMEM;
    } while (!__atomic_compare_exchange_n(&ghost_bytes, &old, old + bytes, 0,
                                          __ATOMIC_ACQ_REL, __ATOMIC_RELAXED));
    return 0;
}
static void ghost_drop_chunks(struct kclf_ghost *g, u32 first)
{
    while (g->nchunk > first) {
        struct kclf_ghost_chunk *c = &g->chunk[--g->nchunk];
        if (c->kva) {
            kclf_ks.vfree((void *)c->kva);
            __atomic_sub_fetch(&ghost_bytes, c->npages * ghost_page(), __ATOMIC_RELEASE);
        }
        memset(c, 0, sizeof(*c));
    }
}
#include "kclf_ghost_mm.h"
static int ghost_pin(struct kclf_ghost *g)
{
    unsigned long irq;
    int rc = 0;
    if (!ghost_known(g)) return -EINVAL;
    if (!ghost_lock_take(&irq)) return -EAGAIN;
    if (__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) != GHOST_LIVE) rc = -EAGAIN;
    else if (__atomic_load_n(&g->detached, __ATOMIC_ACQUIRE)) rc = -ESRCH;
    else if (__atomic_load_n(&g->dead, __ATOMIC_ACQUIRE)) rc = -ESRCH;
    else __atomic_add_fetch(&g->busy, 1, __ATOMIC_ACQUIRE);
    ghost_lock_drop(irq);
    return rc;
}
static void ghost_put(struct kclf_ghost *g) { __atomic_sub_fetch(&g->busy, 1, __ATOMIC_RELEASE); }
static int ghost_exclusive(struct kclf_ghost *g, u32 state)
{
    unsigned long irq;
    int rc = 0;
    if (!ghost_known(g)) return -EINVAL;
    if (!ghost_lock_take(&irq)) return -EAGAIN;
    if (__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) != GHOST_LIVE ||
        __atomic_load_n(&g->busy, __ATOMIC_ACQUIRE)) rc = -EAGAIN;
    else if (state == GHOST_MUTATING && (__atomic_load_n(&g->detached, __ATOMIC_ACQUIRE) ||
             __atomic_load_n(&g->dead, __ATOMIC_ACQUIRE))) rc = -ESRCH;
    else __atomic_store_n(&g->state, state, __ATOMIC_RELEASE);
    ghost_lock_drop(irq);
    return rc;
}
static void ghost_live(struct kclf_ghost *g) { __atomic_store_n(&g->state, GHOST_LIVE, __ATOMIC_RELEASE); }
static int ghost_prot_ok(u32 prot) { return !(prot & ~7U) && (!prot || (prot & KCLF_GHOST_R)); }
static u64 ghost_pte_value(u64 attr, u64 pa, u32 prot)
{
    u64 v = (attr & KCLF_PTE_ATTR_MASK) | pa | PTE_TYPE_PAGE | PTE_AF | PTE_USER |
            PTE_NG | PTE_PXN | PTE_SPECIAL;
    if (!(prot & KCLF_GHOST_W)) v |= PTE_RDONLY;
    if (!(prot & KCLF_GHOST_X)) v |= PTE_UXN;
    if (!prot) v = (v & ~PTE_VALID) | PTE_PROT_NONE;
    return v;
}
/* The caller owns the vmalloc allocation, keeping its alias tables alive.
 * Walk once per leaf table and read only within that table. KP's walker can
 * also return a block descriptor: reject it before any PTE pointer arithmetic.
 * Neither physical contiguity nor uniform attributes across pages is assumed. */
static int ghost_alias_leaves(u64 kva, u32 npages, u32 prot, struct kclf_ghost_leaf *leaves)
{
    u64 page = ghost_page(), entries = page / sizeof(u64);
    u32 done = 0;
    while (done < npages) {
        u64 va = kva + (u64)done * page, *pte = pgtable_entry(ghost_pgd, va);
        u64 desc = pte ? __atomic_load_n(pte, __ATOMIC_RELAXED) : 0;
        u32 batch = (u32)(entries - ((va >> ghost_shift) & (entries - 1))), j;
        if ((desc & PTE_TYPE_MASK) != PTE_TYPE_PAGE) return -EOPNOTSUPP;
        if (batch > npages - done) batch = npages - done;
        for (j = 0; j < batch; j++) {
            u64 pa;
            if (j) desc = __atomic_load_n(pte + j, __ATOMIC_RELAXED);
            if ((desc & PTE_TYPE_MASK) != PTE_TYPE_PAGE || !ghost_normal_attr(desc)) return -EOPNOTSUPP;
            pa = desc & ghost_pa_mask;
            if (!pa) return -EFAULT;
            leaves[done + j].value = ghost_pte_value(desc, pa, prot);
        }
        done += batch;
    }
    return 0;
}
/* Address selection is randomized inside the same region the fixed first-fit
 * used: [mmap_base, TASK_SIZE).  In the top-down layout every Android 64-bit
 * process uses, mm->mmap_base is the upper bound of the addresses the kernel's
 * allocator returns, so a reservation at or above it cannot change an ordinary
 * mmap() result.  Going below mmap_base would put the window into the
 * allocator's own search range: the kernel would keep choosing the hole that
 * contains the invisible window.  With the yield capability those ordinary
 * mappings would be admitted and suspend hidden leaves; without it the MM
 * guards would relocate them, and the relocation hint after the window cannot
 * fit when the window is the top of that hole.  The kernel would then answer
 * -ENOMEM for a request that succeeded before, which is a new address-derived
 * signal.  A legacy (bottom-up) process already used this exact region in the
 * fixed first-fit, so there the range does not change at all; only the offset
 * inside it becomes unpredictable.  The first fit from the random origin over
 * every VMA, reservation and page table guarantees that the whole reservation
 * lives in one hole that can contain it.
 *
 * The origin is drawn with get_random_u64(), so nothing the target observes
 * derives it.  A random origin that lands in the last hole, or in the growth
 * guard below an expandable mapping, is retried; the unrandomized origin at
 * mmap_base remains as the last availability fallback (with, then without, the
 * growth guard), so a layout that randomizes into no window keeps the old
 * behaviour instead of failing to load.
 *
 * ghost_fit_from() takes the first whole-image window at or after @from.  It
 * skips a VMA that would intersect the window, a reservation that would do the
 * same, a page table entry that is already installed, and a window that is
 * closer than KCLF_GHOST_GROW_GUARD to a VMA that can expand downwards.  Every
 * skipped range advances past at least one page or mapping, and the caller's
 * @scanned budget bounds the page-table reads. */
static u64 ghost_fit_from(struct mm_struct *mm, u64 from, u64 npages, int guard,
                          unsigned steps, u64 *scanned)
{
    u64 page = ghost_page(), need = npages * page, start = from;
    unsigned step;
    if (!start || (start & (page - 1)) || start >= kclf_user_limit) return 0;
    for (step = 0; step < steps && start < kclf_user_limit; step++) {
        struct vm_area_struct *vma;
        u64 next = start, i, stop;
        int rc;
        if (need > kclf_user_limit - start) return 0;
        vma = kclf_find_vma(mm, start);
        /* VMA ownership applies even when no PTE is resident. The guards keep
         * subsequent mappings disjoint in both top-down and legacy layouts. */
        if (vma && kclf_vma_start(vma) < start + need) {
            stop = kclf_vma_end(vma);
            if (stop <= start || stop >= kclf_user_limit) return 0;
            start = stop;
            continue;
        }
        /* vma is now the first mapping above the candidate.  An expanding
         * mapping consumes the hole below it; leave the guard before treating
         * the window as usable. */
        if (guard && vma && kclf_vma_start(vma) - (start + need) < KCLF_GHOST_GROW_GUARD) {
            stop = kclf_vma_end(vma);
            if (stop <= start || stop >= kclf_user_limit) return 0;
            start = stop;
            continue;
        }
        rc = ghost_conflict(mm, start, start + need, &next, 1);
        if (rc < 0) return 0;
        if (rc) { start = next; continue; }
        if (*scanned >= KCLF_GHOST_SCAN_PAGES ||
            npages > KCLF_GHOST_SCAN_PAGES - *scanned) return 0;
        for (i = 0; i < npages; i++) {
            u64 *pte = ghost_user_pte(mm, start + i * page);
            (*scanned)++;
            if (pte && __atomic_load_n(pte, __ATOMIC_RELAXED)) break;
        }
        if (i == npages) return start;
        start += (i + 1) * page;
    }
    return 0;
}
static u64 ghost_reserved_slot(struct mm_struct *mm, u64 npages)
{
    u64 page = ghost_page(), base = *(u64 *)((char *)mm + kclf_mm_mmap_base_off);
    u64 limit = kclf_user_limit, positions, origin, slot = 0;
    u64 scanned = 0;
    int tries;
    if (!base || base >= limit || base > ~0UL - (page - 1)) return 0;
    base = (base + page - 1) & ~(page - 1);
    if (!npages || npages > (limit - base) / page) return 0;
    positions = (limit - base) / page - npages + 1;
    for (tries = 0; tries < KCLF_GHOST_TRIES && !slot; tries++) {
        origin = base + (get_random_u64() % positions) * page;
        slot = ghost_fit_from(mm, origin, npages, 1, KCLF_GHOST_TRY_STEPS, &scanned);
    }
    if (!slot) slot = ghost_fit_from(mm, base, npages, 1, KCLF_GHOST_SCAN_STEPS, &scanned);
    /* The growth guard is a placement preference, not an availability rule:
     * a layout whose only fitting hole sits directly under an expandable VMA
     * keeps the pre-randomization behaviour instead of refusing the image. */
    if (!slot) slot = ghost_fit_from(mm, base, npages, 0, KCLF_GHOST_SCAN_STEPS, &scanned);
    return slot;
}
long kclf_ghost_reserve(struct mm_struct *mm, u64 npages, struct kclf_ghost **out)
{
    unsigned long irq;
    struct kclf_ghost *g = 0;
    u64 base;
    int i, rc, registered = 0;
    if (!out) return -EINVAL;
    *out = 0;
    if (!kclf_ghost_available()) return -EOPNOTSUPP;
    if (!mm || !npages || npages > KCLF_GHOST_MAX_BYTES / ghost_page()) return -EINVAL;
    /* The caller owns an mm reference. Also pin mm_users through notifier
     * registration, which requires a still-live address space. */
    if (!ghost_mmget(mm)) return -ESRCH;
    if (!ghost_lock_take(&irq)) { kclf_ks.mmput_async(mm); return -EAGAIN; }
    for (i = 0; i < KCLF_GHOST_SLOTS; i++) {
        if (__atomic_load_n(&ghosts[i].state, __ATOMIC_ACQUIRE)) continue;
        g = &ghosts[i];
        memset(g, 0, sizeof(*g));
        __atomic_store_n(&g->mm, mm, __ATOMIC_RELEASE);
        __atomic_store_n(&g->state, GHOST_MUTATING, __ATOMIC_RELEASE);
        __atomic_add_fetch(&ghost_count, 1, __ATOMIC_RELEASE);
        break;
    }
    ghost_lock_drop(irq);
    if (!g) { kclf_ks.mmput_async(mm); return -ENOSPC; }
    g->tlb = kclf_ks.vmalloc(ghost_tlb_size);
    if (!g->tlb) { rc = -ENOMEM; goto fail; }
    *(void **)((char *)g->notifier + ghost_notifier_ops_off) = ghost_notifier_ops;
    rc = ghost_notifier_register(g->notifier, mm);
    if (rc) goto fail;
    registered = 1;
    if (!kclf_mmap_write_lock(mm)) { rc = -EAGAIN; goto fail; }
    base = ghost_reserved_slot(mm, npages);
    if (!base) rc = -ENOSPC;
    else if (!ghost_lock_take(&irq)) rc = -EAGAIN;
    else {
        g->vaddr = base;
        g->npages = npages;
        __atomic_store_n(&g->state, GHOST_LIVE, __ATOMIC_RELEASE);
        ghost_lock_drop(irq);
        rc = 0;
    }
    kclf_mmap_write_unlock(mm);
    if (!rc) { *out = g; kclf_ks.mmput_async(mm); return 0; }
fail:
    if (registered) ghost_notifier_unregister(g->notifier, mm);
    if (g->tlb) kclf_ks.vfree(g->tlb);
    g->tlb = 0;
    __atomic_sub_fetch(&ghost_count, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g->state, GHOST_FREE, __ATOMIC_RELEASE);
    kclf_ks.mmput_async(mm);
    return rc;
}
static int ghost_grow(struct kclf_ghost *g, u32 need)
{
    struct kclf_ghost_chunk *p;
    u32 cap = g->cap ? g->cap : 8;
    if (need > KCLF_GHOST_MAX_CHUNKS) return -E2BIG;
    if (need <= g->cap) return 0;
    while (cap < need) cap *= 2;
    if (cap > KCLF_GHOST_MAX_CHUNKS) cap = KCLF_GHOST_MAX_CHUNKS;
    p = kclf_ks.vmalloc((unsigned long)cap * sizeof(*p));
    if (!p) return -ENOMEM;
    /* Only [0,nchunk) is published. Each appended descriptor is initialized
     * before nchunk grows, so neither the copied prefix nor spare capacity
     * needs clearing. */
    if (g->nchunk) memcpy(p, g->chunk, (unsigned long)g->nchunk * sizeof(*p));
    if (g->chunk) kclf_ks.vfree(g->chunk);
    g->chunk = p;
    g->cap = cap;
    return 0;
}
static int ghost_install_cb(u64 *ptep, unsigned long addr, void *data)
{
    struct kclf_ghost_chunk *c = data;
    struct kclf_ghost_leaf *l;
    u64 expected = 0;
    if (c->installed >= c->npages || addr != c->vaddr + c->installed * ghost_page()) return -EFAULT;
    l = &ghost_leaves(c)[c->installed];
    if (!__atomic_compare_exchange_n(ptep, &expected, l->value, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
        return -EEXIST;
    __atomic_store_n(&l->pte, ptep, __ATOMIC_RELEASE);
    c->installed++;
    return 0;
}
static void ghost_sort(struct kclf_ghost *g, u32 first)
{
    u32 i;
    /* The prefix is already sorted; only the appended install can be new. */
    for (i = first ? first : 1; i < g->nchunk; i++) {
        struct kclf_ghost_chunk c = g->chunk[i];
        u32 j = i;
        while (j && g->chunk[j - 1].vaddr > c.vaddr) { g->chunk[j] = g->chunk[j - 1]; j--; }
        g->chunk[j] = c;
    }
}
long kclf_ghost_install(struct kclf_ghost *g, u64 off, u64 npages, u32 prot)
{
    u64 page = ghost_page(), start, end, done = 0;
    u32 first, i;
    int rc, pinned = 0, locked = 0;
    if (!ghost_prot_ok(prot)) return -EINVAL;
    rc = ghost_exclusive(g, GHOST_MUTATING);
    if (rc) return rc;
    first = g->nchunk;
    if (off > g->npages || npages > g->npages - off) { rc = -EINVAL; goto out; }
    if (!npages) goto out;
    if (!kclf_ghost_available()) { rc = -EOPNOTSUPP; goto out; }
    if (!ghost_mmget(g->mm)) { rc = -ESRCH; goto out; }
    pinned = 1;
    start = g->vaddr + off * page;
    end = start + npages * page;
    for (i = 0; i < first; i++) {
        struct kclf_ghost_chunk *c = &g->chunk[i];
        if (start < c->vaddr + c->npages * page && c->vaddr < end) { rc = -EEXIST; goto out; }
    }
    rc = ghost_grow(g, first + (u32)((npages * page + KCLF_GHOST_CHUNK_BYTES - 1) / KCLF_GHOST_CHUNK_BYTES));
    if (rc) goto out;
    /* Allocate backing and leaf metadata BEFORE taking the mmap write lock. */
    while (done < npages) {
        struct kclf_ghost_chunk *c = &g->chunk[g->nchunk];
        struct kclf_ghost_leaf *leaves;
        u64 left = npages - done;
        memset(c, 0, sizeof(*c));
        c->npages = (u32)(left > KCLF_GHOST_CHUNK_BYTES / page ? KCLF_GHOST_CHUNK_BYTES / page : left);
        c->vaddr = start + done * page;
        g->nchunk++;
        rc = ghost_charge(c->npages * page);
        if (rc) goto rollback;
        c->kva = (u64)kclf_ks.vzalloc(c->npages * (page + sizeof(*leaves)));
        if (!c->kva) {
            __atomic_sub_fetch(&ghost_bytes, c->npages * page, __ATOMIC_RELEASE);
            rc = -ENOMEM;
            goto rollback;
        }
        leaves = ghost_leaves(c);
        rc = ghost_alias_leaves(c->kva, c->npages, prot, leaves);
        if (rc) goto rollback;
        done += c->npages;
    }
    if (!kclf_mmap_write_lock(g->mm)) { rc = -EAGAIN; goto rollback; }
    locked = 1;
    {
        struct vm_area_struct *v = kclf_find_vma(g->mm, start);
        if (v && kclf_vma_start(v) < end) { rc = -EEXIST; goto rollback; }
    }
    for (i = first; i < g->nchunk; i++) {
        struct kclf_ghost_chunk *c = &g->chunk[i];
        rc = ghost_walk_range(g, c->vaddr, c->npages, ghost_install_cb, c);
        if (rc || c->installed != c->npages) { if (!rc) rc = -EFAULT; goto rollback; }
    }
    ghost_flush(start, npages);
    if (prot && !__atomic_load_n(&ghost_verified, __ATOMIC_ACQUIRE)) {
        struct kclf_ghost_chunk *c = &g->chunk[first];
        u64 magic = 0x4b434c46474f5354ULL, back = 0;
        memcpy((void *)c->kva, &magic, sizeof(magic));
        rc = (int)kclf_ks.copy_from_user_nofault(&back, (void *)start, sizeof(back));
        memset((void *)c->kva, 0, sizeof(magic));
        if (rc || back != magic) {
            __atomic_store_n(&ghost_broken, 1, __ATOMIC_RELEASE);
            kclf_ghost_ok = 0;
            rc = -EFAULT;
            goto rollback;
        }
        __atomic_store_n(&ghost_verified, 1, __ATOMIC_RELEASE);
    }
    /* Publish the installed extent while the mmap write lock still excludes
     * every guard reader.  Overflow keeps the saved whole-window fallback. */
    if (!g->span_overflow) {
        if (g->nspan == KCLF_GHOST_SPANS) g->span_overflow = 1;
        else g->spans[g->nspan++] = (struct kclf_ghost_span){start, end};
    }
    kclf_mmap_write_unlock(g->mm);
    locked = 0;
    ghost_sort(g, first);
    goto out;
rollback:
    if (locked) {
        int clear_rc = ghost_clear_chunks(g, first);
        if (clear_rc) {
            rc = clear_rc; /* retain backing on ownership anomaly */
            /* The failed install has no published span, but some of its PTEs
             * may still exist. Retain the whole reservation until release. */
            g->span_overflow = 1;
            kclf_mmap_write_unlock(g->mm);
            ghost_sort(g, first);
            goto out;
        }
        kclf_mmap_write_unlock(g->mm);
    }
    /* Successful earlier installs are untouched, including higher addresses. */
    ghost_drop_chunks(g, first);
out:
    if (pinned) kclf_ks.mmput_async(g->mm);
    ghost_live(g);
    return rc;
}
static int ghost_chunk_index(struct kclf_ghost *g, u64 va)
{
    u32 lo = 0, hi = g->nchunk;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2;
        struct kclf_ghost_chunk *c = &g->chunk[mid];
        if (va < c->vaddr) hi = mid;
        else if (va - c->vaddr >= (u64)c->npages * ghost_page()) lo = mid + 1;
        else return (int)mid;
    }
    return -1;
}
/* True when every page in [addr,addr+len) is currently installed.  A leaf the
 * caller's VMA replaced (yield mode) is suspended: its PTE is gone and the
 * address must be served through the normal user-memory path, not the ghost
 * alias.  Called under ghost_lock or with the reservation pinned; leaf->pte is
 * published atomically because the syscall accessors do not hold mmap_lock. */
static int ghost_live_range(struct kclf_ghost *g, u64 addr, u64 len)
{
    u64 end, cursor = addr;
    int idx;
    if (!len || addr > ~0ULL - len) return 0;
    end = addr + len;
    if (addr < g->vaddr || end > g->vaddr + g->npages * ghost_page()) return 0;
    idx = ghost_chunk_index(g, cursor);
    if (idx < 0) return 0;
    while (cursor < end) {
        struct kclf_ghost_chunk *c;
        u64 stop, first, last, j;
        if ((u32)idx >= g->nchunk) return 0;
        c = &g->chunk[idx++];
        if (!c->installed || c->installed != c->npages || cursor < c->vaddr) return 0;
        stop = c->vaddr + (u64)c->installed * ghost_page();
        if (cursor >= stop) return 0;
        if (stop > end) stop = end;
        first = (cursor - c->vaddr) / ghost_page();
        last = (stop - 1 - c->vaddr) / ghost_page();
        for (j = first; j <= last; j++)
            if (!__atomic_load_n(&ghost_leaves(c)[j].pte, __ATOMIC_ACQUIRE)) return 0;
        cursor = stop;
    }
    return 1;
}
static int ghost_span(struct kclf_ghost *g, u64 off, u64 n)
{
    u64 size = g->npages * ghost_page();
    if (off > size || n > size - off) return -EINVAL;
    if (!n) return 0;
    return ghost_live_range(g, g->vaddr + off, n) ? 0 : -EFAULT;
}
static long ghost_copy(struct kclf_ghost *g, u64 off, void *buf, unsigned long n, int write)
{
    u64 va = g->vaddr + off;
    unsigned long done = 0;
    int idx, rc;
    if (!buf && n && !write) return -EINVAL;
    rc = ghost_span(g, off, n);
    if (rc || !n) return rc;
    idx = ghost_chunk_index(g, va);
    while (done < n) {
        struct kclf_ghost_chunk *c = &g->chunk[idx++];
        unsigned long take = (unsigned long)(c->vaddr + c->npages * ghost_page() - va);
        void *alias = (void *)(c->kva + va - c->vaddr);
        if (take > n - done) take = n - done;
        if (!buf) memset(alias, 0, take);
        else if (write) memcpy(alias, (u8 *)buf + done, take);
        else memcpy((u8 *)buf + done, alias, take);
        /* Clean the alias before the caller's instruction-cache invalidation.
         * ARM64 cores without IDC must not execute stale data from PoU. */
        if (write) ghost_clean_alias(alias, take);
        done += take;
        va += take;
    }
    return 0;
}
long kclf_ghost_write(struct kclf_ghost *g, u64 off, const void *buf, unsigned long n)
{
    long rc = ghost_pin(g);
    if (rc) return rc;
    rc = ghost_copy(g, off, (void *)buf, n, 1);
    ghost_put(g);
    return rc;
}
long kclf_ghost_read(struct kclf_ghost *g, u64 off, void *buf, unsigned long n)
{
    long rc = ghost_pin(g);
    if (rc) return rc;
    rc = ghost_copy(g, off, buf, n, 0);
    ghost_put(g);
    return rc;
}
static int ghost_find_pin(u64 addr, u64 len, struct kclf_ghost **out)
{
    unsigned long irq;
    struct mm_struct *mm;
    int i, rc = 0;
    *out = 0;
    if (!len || !__atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE)) return 0;
    if (len > ~0UL - addr) return -EINVAL;
    mm = kclf_task_mm(current);
    if (!mm) return -ESRCH;
    if (!ghost_lock_take(&irq)) return -EAGAIN;
    for (i = 0; i < KCLF_GHOST_SLOTS; i++) {
        struct kclf_ghost *g = &ghosts[i];
        u64 end = g->vaddr + g->npages * ghost_page();
        if (!__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) || g->mm != mm || !g->npages || addr >= end || addr + len <= g->vaddr) continue;
        if (__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) != GHOST_LIVE) rc = -EAGAIN;
        else if (__atomic_load_n(&g->detached, __ATOMIC_ACQUIRE) || __atomic_load_n(&g->dead, __ATOMIC_ACQUIRE)) rc = -ESRCH;
        else if (addr < g->vaddr || addr + len > end) rc = -EFAULT;
        else if (!ghost_live_range(g, addr, len)) rc = 0; /* caller owns it */
        else { __atomic_add_fetch(&g->busy, 1, __ATOMIC_ACQUIRE); *out = g; rc = 1; }
        break;
    }
    ghost_lock_drop(irq);
    return rc;
}
int kclf_ghost_access(u64 addr, void *buf, unsigned long n, int write)
{
    struct kclf_ghost *g;
    int rc;
    if (n && !buf) return -EINVAL;
    rc = ghost_find_pin(addr, n, &g);
    if (rc <= 0) return rc;
    rc = (int)ghost_copy(g, addr - g->vaddr, buf, n, write);
    ghost_put(g);
    return rc ? rc : 1;
}
static int ghost_protect_check(u64 *pte, unsigned long addr, void *data)
{
    struct kclf_ghost_chunk *c = data;
    struct kclf_ghost_leaf *leaf;
    u64 index = (addr - c->vaddr) / ghost_page();
    if (addr < c->vaddr || index >= c->installed) return -EFAULT;
    leaf = &ghost_leaves(c)[index];
    if (!__atomic_load_n(&leaf->pte, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(pte, __ATOMIC_ACQUIRE) != leaf->value) return -ESTALE;
    __atomic_store_n(&leaf->pte, pte, __ATOMIC_RELEASE); /* valid until mmap_lock drops */
    return 0;
}
static long ghost_protect_pinned(struct kclf_ghost *g, u64 off, u64 npages, u32 prot)
{
    u64 page = ghost_page(), start = g->vaddr + off * page, end, va;
    int rc, idx, first;
    if (!npages || !ghost_prot_ok(prot) || off > g->npages || npages > g->npages - off) return -EINVAL;
    rc = ghost_span(g, off * page, npages * page);
    if (rc) return rc;
    if (!ghost_mmget(g->mm)) return -ESRCH;
    if (!kclf_mmap_write_lock(g->mm)) { rc = -EAGAIN; goto out; }
    end = start + npages * page;
    first = ghost_chunk_index(g, start);
    for (idx = first, va = start; va < end; idx++) {
        struct kclf_ghost_chunk *c = &g->chunk[idx];
        u64 stop = c->vaddr + c->npages * page;
        if (stop > end) stop = end;
        rc = ghost_walk_range(g, va, (stop - va) / page, ghost_protect_check, c);
        if (rc) break;
        va = stop;
    }
    if (!rc) {
        if (prot & KCLF_GHOST_X) flush_icache_all();
        for (idx = first, va = start; va < end; idx++) {
            struct kclf_ghost_chunk *c = &g->chunk[idx];
            u64 stop = c->vaddr + c->npages * page;
            if (stop > end) stop = end;
            for (; va < stop; va += page) {
                struct kclf_ghost_leaf *l = &ghost_leaves(c)[(va - c->vaddr) / page];
                u64 *ptep = __atomic_load_n(&l->pte, __ATOMIC_ACQUIRE);
                l->value = ghost_pte_value(l->value, l->value & ghost_pa_mask, prot);
                if (ptep) __atomic_store_n(ptep, l->value, __ATOMIC_RELEASE);
            }
        }
        ghost_flush(start, npages);
    }
    kclf_mmap_write_unlock(g->mm);
out:
    kclf_ks.mmput_async(g->mm);
    return rc;
}
long kclf_ghost_protect(struct kclf_ghost *g, u64 off, u64 npages, u32 prot)
{
    long rc = ghost_pin(g);
    if (rc) return rc;
    rc = ghost_protect_pinned(g, off, npages, prot);
    ghost_put(g);
    return rc;
}
int kclf_ghost_protect_range(u64 addr, u64 len, u32 prot)
{
    struct kclf_ghost *g;
    int rc;
    if (!len || ((addr | len) & (ghost_page() - 1))) return -EINVAL;
    rc = ghost_find_pin(addr, len, &g);
    if (rc <= 0) return rc;
    rc = (int)ghost_protect_pinned(g, (addr - g->vaddr) / ghost_page(), len / ghost_page(), prot);
    ghost_put(g);
    return rc ? rc : 1;
}
long kclf_ghost_release(struct kclf_ghost *g)
{
    struct mm_struct *mm;
    int rc, pinned;
    if (!g) return 0;
    rc = ghost_exclusive(g, GHOST_RETIRING);
    if (rc) return rc;
    mm = g->mm;
    pinned = ghost_mmget(mm);
    if (!pinned && !__atomic_load_n(&g->dead, __ATOMIC_ACQUIRE)) { rc = -EAGAIN; goto retry; }
    if (pinned) {
        if (!kclf_mmap_write_lock(mm)) { rc = -EAGAIN; goto retry; }
        rc = ghost_clear_chunks(g, 0);
        if (!rc) {
            __atomic_store_n(&g->unmapped, 1, __ATOMIC_RELEASE);
            ghost_free_tables(g);
        }
        kclf_mmap_write_unlock(mm);
        if (rc) goto retry;
    }
    /* Synchronize exit callback before freeing backing or dropping mm_count. */
    /* Every published reservation owns exactly one notifier registration. */
    ghost_notifier_unregister(g->notifier, mm);
    ghost_drop_chunks(g, 0);
    if (g->chunk) kclf_ks.vfree(g->chunk);
    if (g->tlb) kclf_ks.vfree(g->tlb);
    g->chunk = 0;
    g->tlb = 0;
    if (pinned) kclf_ks.mmput_async(mm);
    if (__atomic_load_n(&g->detached, __ATOMIC_ACQUIRE))
        __atomic_sub_fetch(&ghost_detached, 1, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&ghost_count, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g->state, GHOST_FREE, __ATOMIC_RELEASE);
    return 0;
retry:
    if (pinned) kclf_ks.mmput_async(mm);
    ghost_live(g);
    return rc;
}
/* ctl0 can run under host RCU and a caller's registry lock. Do not sleep here.
 * An exited task is insufficient evidence: another task may share this mm. */
long kclf_ghost_discard(struct kclf_ghost *g)
{
    unsigned long irq;
    int rc = 0;
    if (!g) return 0;
    if (!ghost_known(g)) return -EINVAL;
    if (!ghost_lock_take(&irq)) return -EAGAIN;
    if (__atomic_load_n(&g->state, __ATOMIC_ACQUIRE) != GHOST_LIVE) rc = -EAGAIN;
    else if (!__atomic_load_n(&g->detached, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&g->detached, 1, __ATOMIC_RELEASE);
        __atomic_add_fetch(&ghost_detached, 1, __ATOMIC_RELEASE);
    }
    ghost_lock_drop(irq);
    return rc;
}
u64 kclf_ghost_base(const struct kclf_ghost *g) { return g ? g->vaddr : 0; }
u64 kclf_ghost_length(const struct kclf_ghost *g) { return g ? g->npages * ghost_page() : 0; }
int kclf_ghost_available(void) { return kclf_ghost_ok && !__atomic_load_n(&ghost_broken, __ATOMIC_ACQUIRE); }
int kclf_ghost_busy(void) { return __atomic_load_n(&ghost_count, __ATOMIC_ACQUIRE) != 0; }
u64 kclf_ghost_allocated(void) { return __atomic_load_n(&ghost_bytes, __ATOMIC_ACQUIRE); }
