/* SPDX-License-Identifier: GPL-2.0-or-later */
#define KCLF_GHOST_HOST
#include "../kclf_ghost.c"
#include "ghost_btf_fixture.h"

/* Two-level leaf-table model with the real free_pgd_range rounding contract.
 * It deliberately frees whole tables: unrelated ghosts/VMAs must protect them. */
struct table { struct mm_struct *mm; u64 base; u64 *ptes; } tables[128];
struct allocation { void *p; size_t n; int backing; } allocations[2048];
static int nalloc, alloc_step, alloc_fail, apply_step, apply_fail, apply_calls;
static int flushes, dirty_tlb, hooks, hook_calls, hook_fail, old_cb, old_tlb, clean_tables;
static int area_calls;
static unsigned long area_flags;
static int host_expand_fail;
static u64 last_flush_pages;
struct host_address_space { int writable; };
struct host_file { struct host_address_space *mapping; };
static unsigned char *btf_data;
static size_t btf_size;
static unsigned char init_bytes[8192] __attribute__((aligned(65536)));
static struct task_struct fake_thread;
static struct pid fake_pid;
static u64 table_size(void) { return (u64)kclf_page_size * (kclf_page_size / 8); }
static void *alloc_common(unsigned long n, int backing)
{
    void *p;
    assert(!ghost_lock);
    if (++alloc_step == alloc_fail) return NULL;
    assert(nalloc < 2048);
    assert(!posix_memalign(&p, kclf_page_size, (n + kclf_page_size - 1) & ~(kclf_page_size - 1UL)));
    memset(p, 0, n);
    allocations[nalloc++] = (struct allocation){p, n, backing};
    return p;
}
static void *host_vmalloc(unsigned long n) { return alloc_common(n, 0); }
static void *host_vzalloc(unsigned long n) { return alloc_common(n, 1); }
static void host_free(const void *p)
{
    int i, t;
    assert(!ghost_lock);
    for (i = 0; i < nalloc && allocations[i].p != p; i++);
    assert(i < nalloc);
    if (allocations[i].backing) {
        assert(!dirty_tlb); /* invalidation completed BEFORE physical reuse */
        for (t = 0; t < 128; t++) if (tables[t].ptes) {
            for (int j = 0; j < kclf_page_size / 8; j++) {
                u64 pa = tables[t].ptes[j] & ghost_pa_mask;
                assert(pa < (u64)p || pa >= (u64)p + allocations[i].n);
            }
        }
    }
    free((void *)p);
    allocations[i] = allocations[--nalloc];
}
static struct table *host_table(struct mm_struct *mm, u64 va, int create)
{
    int empty = -1;
    u64 base = va & ~(table_size() - 1);
    for (int i = 0; i < 128; i++) {
        if (tables[i].ptes && tables[i].mm == mm && tables[i].base == base) return &tables[i];
        if (!tables[i].ptes) empty = i;
    }
    if (!create) return NULL;
    assert(empty >= 0);
    tables[empty] = (struct table){mm, base, calloc(1, kclf_page_size)};
    assert(tables[empty].ptes);
    return &tables[empty];
}
static u64 *host_leaf_pte(u64 pgd, u64 va)
{
    static u64 alias;
    if (pgd == 0x10000) { alias = (va & ghost_pa_mask) | 0x310 | 3; return &alias; }
    struct table *t = host_table((void *)(uintptr_t)pgd, va, 0);
    return t ? &t->ptes[(va - t->base) / kclf_page_size] : NULL;
}
static u64 *pgtable_entry(u64 pgd, u64 va)
{
    u64 *pte = host_leaf_pte(pgd, va);
    /* KernelPatch's translation walker returns NULL for invalid leaves,
     * including the software-present ARM64 PROT_NONE descriptor. */
    return pte && (*pte & PTE_VALID) ? pte : NULL;
}
static int host_apply(void *mm, unsigned long addr, unsigned long len, void *fn, void *data)
{
    assert((((struct mm_struct *)mm)->locked || !((struct mm_struct *)mm)->users) && !ghost_lock);
    apply_calls++;
    for (u64 off = 0; off < len; off += kclf_page_size) {
        struct table *t = host_table(mm, addr + off, 1);
        u64 *p = &t->ptes[(addr + off - t->base) / kclf_page_size];
        u64 before = *p;
        int rc;
        if (++apply_step == apply_fail) return -ENOMEM;
        if (old_cb) rc = ((int (*)(u64 *, void *, unsigned long, void *))fn)(p, NULL, addr + off, data);
        else rc = ((int (*)(u64 *, unsigned long, void *))fn)(p, addr + off, data);
        if (rc) return rc;
        if (*p != before) dirty_tlb = 1;
    }
    return 0;
}
static void ghost_host_flush(u64 addr, u64 n)
{ assert(addr && n); dirty_tlb = 0; flushes++; last_flush_pages = n; }
static unsigned long host_pfn(void *p) { return (unsigned long)p >> ghost_shift; }
static long host_read(void *out, const void *at, unsigned long n)
{
    u64 *p = pgtable_entry(host_current->pgd, (u64)at);
    if (!p || !(*p & PTE_VALID)) return -EFAULT;
    memcpy(out, (void *)((*p & ghost_pa_mask) + ((u64)at & (kclf_page_size - 1))), n);
    return 0;
}
static struct vm_area_struct *host_vma_prev(struct mm_struct *m, unsigned long va, struct vm_area_struct **prev)
{
    *prev = NULL;
    for (int i = 0; i < m->nvma; i++) {
        if (m->vma[i].end > va) return &m->vma[i];
        *prev = &m->vma[i];
    }
    return NULL;
}
static struct vm_area_struct *kclf_find_vma(struct mm_struct *m, u64 va)
{ struct vm_area_struct *prev; return host_vma_prev(m, va, &prev); }
/* Test double for the rollback path: remove the simulated kernel VMA and zap
 * the PTEs its unmap would clear.  The real kernel holds the mmap write lock. */
static int host_do_munmap(struct mm_struct *m, unsigned long start, unsigned long len, void *uf)
{
    int n = 0;
    (void)uf;
    for (int i = 0; i < m->nvma; i++) {
        u64 lo, hi;
        struct vm_area_struct v = m->vma[i];
        if (v.end <= start || v.start >= start + len) { m->vma[n++] = v; continue; }
        lo = v.start > start ? v.start : start;
        hi = v.end < start + len ? v.end : start + len;
        for (u64 a = lo; a < hi; a += kclf_page_size) {
            u64 *p = host_leaf_pte(m->pgd, a);
            if (p && *p) { *p = 0; dirty_tlb = 1; }
        }
    }
    m->nvma = n;
    if (dirty_tlb) ghost_host_flush(start, 1);
    return 0;
}
static void host_unmap_page_range(void) {}
static int host_may_expand(struct mm_struct *m, unsigned long flags, unsigned long npages)
{ (void)flags; (void)npages; assert(m == host_current); return !host_expand_fail; }
static int host_register(void *n, struct mm_struct *m) { (void)n; assert(m->users); m->count++; return 0; }
static void host_unregister(void *n, struct mm_struct *m)
{ assert(!ghost_lock); ghost_mm_release(n, m); assert(m->count > 1); m->count--; }
static void host_mmput(struct mm_struct *m) { assert(m->users > 1); m->users--; }
static void host_gather(void *tlb, struct mm_struct *m) { *(struct mm_struct **)tlb = m; }
static void host_gather_old(void *tlb, struct mm_struct *m, unsigned long s, unsigned long e)
{ assert(old_tlb && s < e); host_gather(tlb, m); }
static void host_finish(void *tlb) { assert(*(struct mm_struct **)tlb); }
static void host_finish_old(void *tlb, unsigned long s, unsigned long e)
{ assert(old_tlb && s < e); host_finish(tlb); }
static void host_free_origin(void *tlb, unsigned long addr, unsigned long end, unsigned long floor, unsigned long ceiling)
{
    struct mm_struct *m = *(struct mm_struct **)tlb;
    u64 size = table_size();
    if (!end) end = ~0UL;
    if (!ceiling) ceiling = ~0UL;
    for (int i = 0; i < 128; i++) {
        struct table *t = &tables[i];
        if (!t->ptes || t->mm != m || t->base + size <= addr || t->base >= end ||
            t->base < floor || t->base + size > ceiling) continue;
        for (int j = 0; j < kclf_page_size / 8; j++) assert(!t->ptes[j]);
        free(t->ptes); memset(t, 0, sizeof(*t)); clean_tables++;
    }
}
static void host_free_pgd(void *tlb, unsigned long s, unsigned long e, unsigned long f, unsigned long c)
{
    hook_fargs5_t a = {.arg0=(u64)tlb, .arg1=s, .arg2=e, .arg3=f, .arg4=c, .origin=host_free_origin};
    ghost_free_before(&a, NULL);
    if (!a.skip_origin) host_free_origin(tlb, s, e, f, c);
}
static unsigned long host_area_new(void *file, unsigned long hint, unsigned long len,
                                    unsigned long off, unsigned long flags, unsigned long vmflags)
{
    assert(file == (void *)0x1234 && hint && len == (unsigned long)kclf_page_size);
    assert(off == 17 && flags == area_flags && vmflags == 0xabcdef);
    area_calls++;
    return hint;
}
static unsigned long host_area_old(void *file, unsigned long hint, unsigned long len,
                                    unsigned long off, unsigned long flags)
{ return host_area_new(file,hint,len,off,flags,0xabcdef); }
static int hook_wrap(void *at, int argc, void *before, void *after, void *data)
{ (void)at; (void)argc; (void)before; (void)after; (void)data;
  if (++hook_calls==hook_fail) return -1;
  hooks++; return 0; }
static void hook_unwrap(void *at, void *before, void *after) { (void)at; (void)before; (void)after; hooks--; }
static struct task_struct *host_create(int (*fn)(void *), void *arg, int node, const char *name, ...)
{ assert(fn && !arg && node == -1 && name); fake_pid.alive=1; return &fake_thread; }
static int host_thread(struct task_struct *task) { assert(task == &fake_thread); return 0; }
static int host_thread_stop(struct task_struct *task) { host_thread(task); fake_pid.alive=0; return 0; }
static struct pid *host_get_pid(struct task_struct *task, int type)
{ assert(task == &fake_thread && !type); fake_pid.refs++; return &fake_pid; }
static void host_put_pid(struct pid *p) { assert(p == &fake_pid && p->refs); p->refs--; }
static bool host_stop(void) { return true; }
static void host_sleep(unsigned int ms) { assert(ms); }
static void host_lock(void *p) { (void)p; }
static int kclf_ghost_old_callback_abi(void) { return old_cb; }
static unsigned long kclf_lookup(const char *name)
{
    if (!strcmp(name, "__start_BTF")) return (unsigned long)btf_data;
    if (!strcmp(name, "__stop_BTF")) return (unsigned long)btf_data + btf_size;
    if (!strcmp(name, "init_mm")) return (unsigned long)init_bytes;
    if (strstr(name, "get_unmapped_area") || strstr(name, "mmap_region") ||
        !strcmp(name, "copy_vma") || !strcmp(name, "__vma_adjust")) {
        struct kclf_btf b;
        assert(!kclf_btf_open(&b, btf_data, btf_size));
        return (unsigned long)kclf_btf_func_proto(&b, name);
    }
#define SYM(s, fn) if (!strcmp(name, s)) return (unsigned long)fn
    SYM("mmu_notifier_register", host_register); SYM("mmu_notifier_unregister", host_unregister);
    SYM("vmalloc_to_pfn", host_pfn); SYM("free_pgd_range", host_free_pgd);
    SYM("tlb_gather_mmu", host_gather); SYM("tlb_finish_mmu", host_finish);
    SYM("do_munmap", host_do_munmap); SYM("unmap_page_range", host_unmap_page_range);
    SYM("may_expand_vm", host_may_expand);
#undef SYM
    return 0x1000;
}
static void setup(struct mm_struct *m, int page, int old)
{
    assert(!nalloc && !ghost_count && !ghost_bytes);
    memset(ghosts, 0, sizeof(ghosts)); memset(m, 0, sizeof(*m));
    kclf_page_size = page; ghost_shift = page == 4096 ? 12 : page == 16384 ? 14 : 16;
    ghost_pa_mask = ((1ULL << 48) - 1) & ~(page - 1ULL);
    ghost_pgd = 0x10000; ghost_broken = ghost_verified = ghost_lock = 0;
    kclf_ghost_ok = 1; old_cb = ghost_cb_old = old; old_tlb = ghost_tlb_old = old;
    kclf_mm_pgd_off = offsetof(struct mm_struct, pgd);
    kclf_mm_mmap_base_off = offsetof(struct mm_struct, base);
    ghost_mm_users_off = offsetof(struct mm_struct, users);
    ghost_vma_mm_off = offsetof(struct vm_area_struct, mm);
    ghost_notifier_ops_off = ghost_tlb_mm_off = 0; ghost_tlb_size = 128;
    ghost_do_munmap = host_do_munmap; ghost_defer = 1;
    ghost_may_expand_vm = host_may_expand; host_expand_fail = 0;
    ghost_unmap_hook = host_unmap_page_range; ghost_unmap_hooked = 1; ghost_yield = 1;
    ghost_adjust = 0; ghost_adjust_hook = 0;
    ghost_notifier_register = host_register; ghost_notifier_unregister = host_unregister;
    ghost_vmalloc_to_pfn = host_pfn; ghost_free_pgd = host_free_pgd;
    ghost_tlb_gather = host_gather; ghost_tlb_finish = host_finish;
    ghost_tlb_gather_old = host_gather_old; ghost_tlb_finish_old = host_finish_old;
    kclf_ks.vmalloc = host_vmalloc; kclf_ks.vzalloc = host_vzalloc; kclf_ks.vfree = host_free;
    kclf_ks.apply_to_page_range = host_apply; kclf_ks.copy_from_user_nofault = host_read;
    kclf_ks.find_vma_prev = host_vma_prev; kclf_ks.mmput_async = host_mmput;
    kclf_ks.down_write = kclf_ks.up_write = host_lock;
    kclf_ks.kthread_create_on_node = host_create; kclf_ks.kthread_should_stop = host_stop;
    kclf_ks.kthread_stop = host_thread_stop; kclf_ks.wake_up_process = host_thread; kclf_ks.msleep = host_sleep;
    kclf_ks.get_task_pid = host_get_pid; kclf_ks.put_pid = host_put_pid;
    m->pgd = (u64)m; m->base = 4 * table_size(); m->area = (void *)0x1000; m->users = m->count = 1;
    host_current = m; alloc_step = alloc_fail = apply_step = apply_fail = apply_calls = flushes = dirty_tlb = 0;
    host_random_state = 0x243f6a8885a308d3ULL;
}
static void drained(struct mm_struct *m)
{
    assert(!kclf_ghost_busy() && !ghost_bytes && !nalloc && m->count == 1 && m->users == 1);
    for (int i = 0; i < 128; i++) assert(!tables[i].ptes);
}
static void exercise(int page, int old)
{
    struct mm_struct m __attribute__((aligned(65536))), other __attribute__((aligned(65536)));
    struct kclf_ghost *g, *h;
    char src[32], dst[32]; memset(src, 0x5a, sizeof(src));
    setup(&m, page, old);
    assert(!kclf_ghost_reserve(&m, 0, 1024 * 1024 / page + 16, &g));
    assert(!kclf_ghost_install(g, 0, 1024 * 1024 / page + 8, 3));
    assert(apply_calls == 2); /* one walk per chunk, not one per page */
    int calls = apply_calls;
    assert(!kclf_ghost_protect(g, 0, 1024 * 1024 / page + 8, 3));
    assert(apply_calls - calls == 2); /* protection also batches the walk */
    assert(!kclf_ghost_write(g, 1024 * 1024 - 16, src, 32));
    assert(!kclf_ghost_read(g, 1024 * 1024 - 16, dst, 32) && !memcmp(src,dst,32));
    assert(kclf_ghost_read(g, kclf_ghost_length(g)-16,dst,32) == -EINVAL);
    memset(dst, 0x11, 32);
    assert(kclf_ghost_read(g, 1024 * 1024 + 8 * page - 16,dst,32) == -EFAULT && dst[0] == 0x11);
    assert(kclf_ghost_read(g,0,NULL,1) == -EINVAL);
    assert(kclf_ghost_install(g,0,1,3) == -EEXIST);
    assert(kclf_ghost_install(g,10,1,2) == -EINVAL);
    assert(!kclf_ghost_protect(g,0,1,0));
    assert(!(*host_leaf_pte(m.pgd,g->vaddr) & PTE_VALID));
    assert(!pgtable_entry(m.pgd,g->vaddr));
    assert(kclf_ghost_protect_range(g->vaddr,page,1) == 1);
    assert(kclf_ghost_access(g->vaddr-1,dst,2,0) == -EFAULT);
    other=m; other.pgd=(u64)&other; host_current=&other;
    ghost_lock=1;
    assert(!ghost_conflict(&other,g->vaddr,g->vaddr+page,NULL,0));
    assert(!ghost_conflict(&other,g->vaddr,g->vaddr+page,NULL,1));
    ghost_lock=0;
    assert(!kclf_ghost_access(g->vaddr,dst,1,0));
    assert(!kclf_ghost_reserve(&other,0,1,&h));
    assert(!(h->vaddr & (page - 1)) && h->vaddr >= other.base && h->vaddr < kclf_user_limit);
    assert(!kclf_ghost_release(h)); host_current=&m;
    assert(!ghost_pin(g)); ghost_lock=1; ghost_put(g); ghost_lock=0;
    assert(!g->busy); /* put cannot lose the reference on lock contention */
    assert(!ghost_pin(g) && kclf_ghost_release(g)==-EAGAIN); ghost_put(g);
    calls = apply_calls;
    assert(!kclf_ghost_release(g) && apply_calls - calls == 2); drained(&m);

    /* PROT_NONE is software-present: restore, direct release and final mm
     * exit must all find it even though the KP translation walker cannot. */
    setup(&m,page,old); assert(!kclf_ghost_reserve(&m,0,64,&g));
    assert(!kclf_ghost_install(g,8,1,0));
    assert(!pgtable_entry(m.pgd,g->vaddr+8*page));
    assert(!kclf_ghost_release(g) && last_flush_pages==1); drained(&m);
    setup(&m,page,old); assert(!kclf_ghost_reserve(&m,0,2,&g));
    assert(!kclf_ghost_install(g,0,2,3));
    u64 first_value=*host_leaf_pte(m.pgd,g->vaddr);
    apply_fail=apply_step+2;
    assert(kclf_ghost_protect(g,0,2,0)==-ENOMEM);
    assert(*host_leaf_pte(m.pgd,g->vaddr)==first_value); /* preflight is atomic */
    apply_fail=0; assert(!kclf_ghost_protect(g,0,2,0));
    apply_fail=apply_step+2;
    assert(kclf_ghost_release(g)==-ENOMEM && ghost_bytes==2*(u64)page && !dirty_tlb);
    apply_fail=0; assert(!kclf_ghost_release(g)); drained(&m);
    setup(&m,page,old); assert(!kclf_ghost_reserve(&m,0,2,&g));
    assert(!kclf_ghost_install(g,0,2,0));
    assert(!kclf_ghost_discard(g)); m.users=0;
    ghost_mm_release(g->notifier,&m); ghost_reap(); m.users=1; drained(&m);

    /* Earlier high-address installation survives every failed lower install. */
    for (int failure=1; failure<=6; failure++) {
        setup(&m,page,old); assert(!kclf_ghost_reserve(&m,0,32,&g));
        assert(!kclf_ghost_install(g,20,1,3));
        u64 used=ghost_bytes;
        alloc_step=0; alloc_fail=failure;
        int rc=kclf_ghost_install(g,0,8,3);
        if (rc) assert(g->nchunk==1 && ghost_bytes==used && *pgtable_entry(m.pgd,g->vaddr+20*page));
        alloc_fail=0; assert(!kclf_ghost_release(g)); drained(&m);
    }
    for (int failure=1; failure<=8; failure++) {
        setup(&m,page,old); assert(!kclf_ghost_reserve(&m,0,32,&g));
        assert(!kclf_ghost_install(g,20,1,3));
        apply_step=0; apply_fail=failure;
        assert(kclf_ghost_install(g,0,8,3)==-ENOMEM && g->nchunk==1);
        assert(*pgtable_entry(m.pgd,g->vaddr+20*page));
        apply_fail=0; assert(!kclf_ghost_install(g,0,8,3));
        assert(!kclf_ghost_release(g)); drained(&m);
    }
    setup(&m,page,old); assert(!kclf_ghost_reserve(&m,0,4,&g));
    assert(!kclf_ghost_reserve(&m,0,4,&h));
    assert(!kclf_ghost_install(g,0,4,3) && !kclf_ghost_install(h,0,4,3));
    assert(!kclf_ghost_release(g)); /* shared table must remain for h */
    assert(*pgtable_entry(m.pgd,h->vaddr));
    u64 *pte=pgtable_entry(m.pgd,h->vaddr), saved=*pte;
    *pte ^= PTE_RDONLY;
    assert(kclf_ghost_release(h)==-ESTALE && ghost_bytes);
    assert(kclf_ghost_shutdown()==-EBUSY && ghost_bytes); /* bounded refusal, not an infinite retry */
    *pte=saved;
    /* A table replacement must not leave the allocator dereferencing freed
     * page-table storage. The next operation rewalks the current mm. */
    struct table *replacement=host_table(&m,h->vaddr,0);
    u64 *newpt=malloc(page); assert(newpt);
    memcpy(newpt,replacement->ptes,page); free(replacement->ptes); replacement->ptes=newpt;
    assert(!kclf_ghost_protect(h,0,1,1));
    assert(!kclf_ghost_release(h)); drained(&m);

    setup(&m,page,old);
    m.users=0; assert(kclf_ghost_reserve(&m,0,4,&g)==-ESRCH); m.users=1;
    assert(!kclf_ghost_reserve(&m,0,4,&g));
    ghost_bytes=KCLF_GHOST_TOTAL_BYTES-page;
    assert(kclf_ghost_install(g,0,2,3)==-ENOMEM && !g->nchunk);
    assert(ghost_bytes==KCLF_GHOST_TOTAL_BYTES-page);
    assert(!kclf_ghost_install(g,0,1,3) && ghost_bytes==KCLF_GHOST_TOTAL_BYTES);
    assert(kclf_ghost_install(g,1,1,3)==-ENOMEM && g->nchunk==1);
    ghost_bytes=page; assert(!kclf_ghost_release(g)); drained(&m);

    setup(&m,page,old); m.vma[0]=(struct vm_area_struct){m.base,m.base+page,&m}; m.nvma=1;
    assert(!kclf_ghost_reserve(&m,0,1,&g) && g->vaddr>=m.base+page);
    assert(!kclf_ghost_release(g)); drained(&m);
    m.nvma=0; assert(!kclf_ghost_reserve(&m,0,4,&g));
    assert(!kclf_ghost_install(g,0,4,3));
    assert(ghost_conflict(&m,g->vaddr,g->vaddr+page,NULL,0)==1);
    assert(ghost_conflict(&m,g->vaddr,g->vaddr+page,NULL,1)==1);
    /* With yield, a non-fixed hint is kernel-decided: address selection must
     * return the hint untouched, exactly as it would on a hole.  Moving it
     * past the window is the address-free signal this round removes. */
    for (unsigned abi=5;abi<=6;abi++) {
        area_flags=GHOST_MAP_PRIVATE; area_calls=0;
        hook_fargs6_t hint={.ret=g->vaddr,.arg0=0x1234,.arg1=g->vaddr,.arg2=page,
            .arg3=17,.arg4=GHOST_MAP_PRIVATE,.arg5=0xabcdef,
            .origin=abi==6?(void *)host_area_new:(void *)host_area_old};
        ghost_area_after(&hint,(void *)(unsigned long)abi);
        assert(hint.ret==g->vaddr && !area_calls);
    }
    /* Without the unmap hook there is no safe way to withdraw and restore a
     * caller VMA's leaves; the fallback keeps the whole-window avoidance and
     * all ABI arguments survive the retry. */
    ghost_yield=0;
    for (unsigned abi=5;abi<=6;abi++) {
        area_flags=GHOST_MAP_PRIVATE; area_calls=0;
        hook_fargs6_t hint={.ret=g->vaddr,.arg0=0x1234,.arg1=g->vaddr,.arg2=page,
            .arg3=17,.arg4=GHOST_MAP_PRIVATE,.arg5=0xabcdef,
            .origin=abi==6?(void *)host_area_new:(void *)host_area_old};
        ghost_area_after(&hint,(void *)(unsigned long)abi);
        assert(hint.ret==g->vaddr+4*page && area_calls==1);
    }
    ghost_yield=1;
    area_flags=0; area_calls=0;
    hook_fargs5_t a={.ret=g->vaddr,.arg2=page,.arg4=GHOST_MAP_FIXED_NOREPLACE};
    ghost_area_after(&a,NULL);
    /* do_mmap() returns EINVAL for an invalid MAP_TYPE; an installed leaf must
     * answer EINVAL too, not a ghost EEXIST.  vma_expandable() and
     * check_brk_limits() use the same shape and must be refused. */
    assert((long)a.ret==-EINVAL && !area_calls);
    /* do_mmap()'s NOREPLACE check runs before the MAP_TYPE check: a VMA over
     * the same range must keep EEXIST, while a plain MAP_FIXED invalid-type
     * request stays EINVAL.  This preserves the hole's error priority. */
    m.vma[0]=(struct vm_area_struct){g->vaddr,g->vaddr+page,&m}; m.nvma=1;
    a=(hook_fargs5_t){.ret=g->vaddr,.arg2=page,.arg4=GHOST_MAP_FIXED_NOREPLACE};
    ghost_area_after(&a,NULL); assert((long)a.ret==-EEXIST && !area_calls);
    a=(hook_fargs5_t){.ret=g->vaddr,.arg2=page,.arg4=GHOST_MAP_FIXED};
    ghost_area_after(&a,NULL); assert((long)a.ret==-EINVAL && !area_calls);
    m.nvma=0;
    a=(hook_fargs5_t){.ret=g->vaddr,.arg2=page,
        .arg4=GHOST_MAP_FIXED_NOREPLACE|GHOST_MAP_PRIVATE,.origin=(void *)host_area_new};
    ghost_area_after(&a,NULL);
    /* Address selection must not observe the reservation: the kernel's own
     * do_mmap() checks run first and may still reject this request. */
    assert(a.ret==g->vaddr && !area_calls);
    /* A conflicting request is deferred to the kernel.  A rejected request
     * leaves the reservation untouched and returns the kernel's own errno; a
     * request the kernel really accepted keeps the caller's VMA and suspends
     * the reservation's leaves for its lifetime. */
    {
        hook_fargs6_t m6;
        hook_fargs5_t u;
        struct vm_area_struct v = {g->vaddr, g->vaddr + page, &m};
        u64 fake_file = 0x1234;
        u64 *gp = host_leaf_pte(m.pgd, g->vaddr);
        assert(gp && *gp == g->chunk[0].leaf[0].value);
        m6 = (hook_fargs6_t){.arg0=(u64)&fake_file, .arg1=g->vaddr, .arg2=page};
        m6.local.data[7] = 0xdead; /* stale frame content must be overwritten */
        ghost_mmap_before(&m6, NULL);
        assert(!m6.skip_origin && m6.local.data[7] == GHOST_ADMIT_MAGIC);
        assert(m6.local.data[3] == GHOST_ADMIT_YIELD);
        assert(m6.local.data[1] == g->vaddr && m6.local.data[2] == (u64)page);
        assert(!(m6.arg3 & GHOST_VM_MIXEDMAP));
        /* Failed file handler: the kernel's cleanup runs unmap_page_range(),
         * which suspends before the zap and restores after it.  The leaf
         * survives and the kernel's errno is preserved. */
        u = (hook_fargs5_t){.arg1=(u64)&v, .arg2=g->vaddr, .arg3=g->vaddr + page};
        kclf_mmap_write_lock(&m);
        ghost_unmap_before(&u, NULL);
        assert(!*gp && !g->chunk[0].leaf[0].pte);
        ghost_unmap_after(&u, NULL);
        assert(*gp == g->chunk[0].leaf[0].value && g->chunk[0].leaf[0].pte == gp);
        kclf_mmap_write_unlock(&m);
        m6.ret = (u64)(long)-EINVAL;
        kclf_mmap_write_lock(&m);
        ghost_mmap_after(&m6, NULL);
        kclf_mmap_write_unlock(&m);
        assert((long)m6.ret == -EINVAL && m6.local.data[7] == 0);
        assert(*gp == g->chunk[0].leaf[0].value);
        /* The kernel really created the VMA: it stays, the leaf is suspended,
         * and the syscall result is the mapping itself. */
        m6 = (hook_fargs6_t){.arg0=(u64)&fake_file, .arg1=g->vaddr, .arg2=page, .ret=g->vaddr};
        ghost_mmap_before(&m6, NULL);
        assert(!m6.skip_origin && m6.local.data[3] == GHOST_ADMIT_YIELD);
        m.vma[0] = v; m.nvma = 1; /* the kernel links the VMA between the hooks */
        kclf_mmap_write_lock(&m);
        ghost_mmap_after(&m6, NULL);
        kclf_mmap_write_unlock(&m);
        assert((u64)m6.ret == g->vaddr && m.nvma == 1);
        assert(!*gp && !g->chunk[0].leaf[0].pte);
        /* munmap detaches the VMA before unmap_page_range(); the after hook
         * reinstates the leaves because the caller's ownership ended. */
        m.nvma = 0;
        kclf_mmap_write_lock(&m);
        ghost_unmap_before(&u, NULL); /* already suspended */
        ghost_unmap_after(&u, NULL);
        kclf_mmap_write_unlock(&m);
        assert(*gp == g->chunk[0].leaf[0].value && g->chunk[0].leaf[0].pte == gp);
        /* A zap that keeps the VMA (madvise, truncate) must not resurrect the
         * reservation: the caller still owns the address. */
        m.vma[0] = v; m.nvma = 1;
        kclf_mmap_write_lock(&m);
        assert(!ghost_suspend_range(&m, g->vaddr, g->vaddr + page, 1));
        /* A suspended leaf must not be served through the ghost alias: the
         * caller's VMA owns the address and the normal user path must run. */
        assert(!kclf_ghost_access(g->vaddr, dst, 1, 0));
        assert(!kclf_ghost_protect_range(g->vaddr, page, 1));
        ghost_unmap_before(&u, NULL);
        ghost_unmap_after(&u, NULL);
        kclf_mmap_write_unlock(&m);
        assert(!*gp && !g->chunk[0].leaf[0].pte);
        m.nvma = 0;
        kclf_mmap_write_lock(&m);
        ghost_unmap_after(&u, NULL);
        kclf_mmap_write_unlock(&m);
        assert(*gp == g->chunk[0].leaf[0].value && g->chunk[0].leaf[0].pte == gp);
        assert(kclf_ghost_access(g->vaddr, dst, 1, 0) == 1);
        assert(kclf_ghost_protect_range(g->vaddr, page, 1) == 1);
        /* Anonymous requests are decided by the kernel too. */
        m6 = (hook_fargs6_t){.arg1=g->vaddr, .arg2=page, .ret=g->vaddr};
        ghost_mmap_before(&m6, NULL);
        assert(!m6.skip_origin && m6.local.data[3] == GHOST_ADMIT_YIELD);
        m.vma[0] = v; m.nvma = 1;
        kclf_mmap_write_lock(&m);
        ghost_mmap_after(&m6, NULL);
        kclf_mmap_write_unlock(&m);
        assert((u64)m6.ret == g->vaddr && m.nvma == 1 && !*gp);
        m.nvma = 0;
        kclf_mmap_write_lock(&m);
        ghost_unmap_after(&u, NULL);
        kclf_mmap_write_unlock(&m);
        assert(*gp == g->chunk[0].leaf[0].value);
        /* The old deferred-file mode is kept when unmap_page_range() is not
         * available: VM_MIXEDMAP protects the failure cleanup and an accepted
         * request is rolled back to EEXIST. */
        ghost_yield = 0; ghost_defer = 1;
        m6 = (hook_fargs6_t){.arg0=(u64)&fake_file, .arg1=g->vaddr, .arg2=page};
        ghost_mmap_before(&m6, NULL);
        assert(!m6.skip_origin && m6.local.data[3] == GHOST_ADMIT_ROLLBACK);
        assert(m6.arg3 & GHOST_VM_MIXEDMAP);
        *gp = 0;
        m6.ret = (u64)(long)-EINVAL;
        kclf_mmap_write_lock(&m);
        ghost_mmap_after(&m6, NULL);
        kclf_mmap_write_unlock(&m);
        assert((long)m6.ret == -EINVAL && *gp == g->chunk[0].leaf[0].value);
        m6 = (hook_fargs6_t){.arg0=(u64)&fake_file, .arg1=g->vaddr, .arg2=page, .ret=g->vaddr};
        ghost_mmap_before(&m6, NULL);
        assert(!m6.skip_origin && m6.local.data[3] == GHOST_ADMIT_ROLLBACK);
        m.vma[0] = v; m.nvma = 1;
        kclf_mmap_write_lock(&m);
        ghost_mmap_after(&m6, NULL);
        kclf_mmap_write_unlock(&m);
        assert((long)m6.ret == -EEXIST && m.nvma == 0);
        assert(*gp == g->chunk[0].leaf[0].value);
        /* Without either capability the synchronous answer remains, with the
         * RLIMIT failure still reproduced as ENOMEM. */
        ghost_yield = 0; ghost_defer = 0;
        m6 = (hook_fargs6_t){.arg0=(u64)&fake_file, .arg1=g->vaddr, .arg2=page};
        ghost_mmap_before(&m6, NULL);
        assert(m6.skip_origin && (long)m6.ret == -EEXIST && !m6.local.data[7]);
        m6 = (hook_fargs6_t){.arg1=g->vaddr, .arg2=page};
        ghost_mmap_before(&m6, NULL);
        assert(m6.skip_origin && (long)m6.ret == -EEXIST && !m6.local.data[7]);
        host_expand_fail = 1;
        m6 = (hook_fargs6_t){.arg1=g->vaddr, .arg2=page};
        ghost_mmap_before(&m6, NULL);
        assert(m6.skip_origin && (long)m6.ret == -ENOMEM);
        host_expand_fail = 0;
        ghost_yield = 1; ghost_defer = 1;
    }
    a=(hook_fargs5_t){.arg0=0x1234,.arg1=g->vaddr,.arg2=page};
    ghost_mmap_before(&a,NULL); assert(a.local.data[7]==GHOST_ADMIT_MAGIC);
    /* Uninstalled padding and segment holes carry no PTE and must not collide
     * with a user mapping; only the whole-window internal view sees them. */
    assert(!kclf_ghost_reserve(&m,0,8,&h));
    assert(!kclf_ghost_install(h,0,4,3));
    assert(!ghost_conflict(&m,h->vaddr+6*page,h->vaddr+7*page,NULL,0));
    assert(ghost_conflict(&m,h->vaddr+6*page,h->vaddr+7*page,NULL,1));
    area_flags=0; area_calls=0;
    a=(hook_fargs5_t){.ret=h->vaddr+6*page,.arg2=page,
        .arg4=GHOST_MAP_FIXED_NOREPLACE|GHOST_MAP_PRIVATE,.origin=(void *)host_area_new};
    ghost_area_after(&a,NULL); assert(a.ret==h->vaddr+6*page && !area_calls);
    a=(hook_fargs5_t){.ret=h->vaddr+6*page,.arg2=page,.arg4=GHOST_MAP_FIXED_NOREPLACE};
    ghost_area_after(&a,NULL); assert(a.ret==h->vaddr+6*page && !area_calls);
    a=(hook_fargs5_t){.ret=h->vaddr+page,.arg2=page,
        .arg4=GHOST_MAP_FIXED_NOREPLACE|GHOST_MAP_PRIVATE,.origin=(void *)host_area_new};
    ghost_area_after(&a,NULL); assert(a.ret==h->vaddr+page && !area_calls);
    a=(hook_fargs5_t){.ret=h->vaddr+page,.arg2=page,.arg4=GHOST_MAP_FIXED_NOREPLACE};
    ghost_area_after(&a,NULL); assert((long)a.ret==-EINVAL && !area_calls);
    a=(hook_fargs5_t){.arg0=0x1234,.arg1=h->vaddr+page,.arg2=page};
    ghost_mmap_before(&a,NULL); assert(!a.skip_origin && a.local.data[7]==GHOST_ADMIT_MAGIC);
    /* A non-fixed hint is not moved in yield mode, even when it points at an
     * uninstalled gap: the whole reservation is no longer a visible obstacle.
     * The kernel's selected address is admitted by ghost_mmap_before(). */
    area_flags=GHOST_MAP_PRIVATE; area_calls=0;
    a=(hook_fargs5_t){.ret=h->vaddr+6*page,.arg0=0x1234,.arg1=h->vaddr+6*page,
        .arg2=page,.arg3=17,.arg4=GHOST_MAP_PRIVATE,.origin=(void *)host_area_old};
    ghost_area_after(&a,NULL); assert(a.ret==h->vaddr+6*page && !area_calls);
    a=(hook_fargs5_t){.ret=h->vaddr+page,.arg0=0x1234,.arg1=h->vaddr+page,
        .arg2=page,.arg3=17,.arg4=GHOST_MAP_PRIVATE,.origin=(void *)host_area_old};
    ghost_area_after(&a,NULL); assert(a.ret==h->vaddr+page && !area_calls);
    /* The fallback still protects the whole window. */
    ghost_yield=0;
    area_flags=GHOST_MAP_PRIVATE; area_calls=0;
    a=(hook_fargs5_t){.ret=h->vaddr+6*page,.arg0=0x1234,.arg1=h->vaddr+6*page,
        .arg2=page,.arg3=17,.arg4=GHOST_MAP_PRIVATE,.origin=(void *)host_area_old};
    ghost_area_after(&a,NULL); assert(a.ret==h->vaddr+8*page && area_calls);
    ghost_yield=1;
    a=(hook_fargs5_t){.arg1=h->vaddr+6*page,.arg2=page};
    ghost_mmap_before(&a,NULL); assert(!a.skip_origin);
    a=(hook_fargs5_t){.arg0=0x1234,.arg1=h->vaddr+page,.arg2=page};
    ghost_mmap_before(&a,NULL); assert(!a.skip_origin && a.local.data[7]==GHOST_ADMIT_MAGIC);
    assert(!kclf_ghost_release(h));
    a=(hook_fargs5_t){.arg0=0x1234,.arg1=g->vaddr,.arg2=page};
    ghost_mmap_before(&a,NULL); assert(!a.skip_origin && a.local.data[7]==GHOST_ADMIT_MAGIC);
    a=(hook_fargs5_t){.arg1=g->vaddr+4*page,.arg2=page};
    ghost_mmap_before(&a,NULL); assert(!a.skip_origin);
    /* mremap() runs copy_vma() and then move_page_tables() under the same mmap
     * write lock.  In yield mode a destination over installed leaves is handed
     * to the kernel; the after hook suspends those leaves after copy_vma()
     * succeeded and before the page-table move.  The old whole-window refusal
     * (the address-free remap locator) remains only without revoke/restore. */
    {
        struct vm_area_struct source={g->vaddr-2*page,g->vaddr-page,&m}, *sp=&source;
        u64 *gp=host_leaf_pte(m.pgd,g->vaddr);
        hook_fargs5_t c;
        assert(gp && *gp==g->chunk[0].leaf[0].value);
        c=(hook_fargs5_t){.arg0=(u64)&sp,.arg1=g->vaddr,.arg2=page};
        ghost_copy_before(&c,NULL);
        assert(!c.skip_origin && c.local.data[7]==GHOST_ADMIT_MAGIC);
        assert(c.local.data[0]==(u64)&m && c.local.data[1]==g->vaddr &&
               c.local.data[2]==(u64)page);
        /* copy_vma() returned NULL: the kernel created nothing. */
        ghost_copy_after(&c,NULL);
        assert(c.local.data[7]==0 && *gp==g->chunk[0].leaf[0].value);
        /* The kernel created the destination VMA and keeps it: the owned leaf
         * is withdrawn until the caller's VMA is gone. */
        c=(hook_fargs5_t){.arg0=(u64)&sp,.arg1=g->vaddr,.arg2=page};
        ghost_copy_before(&c,NULL);
        assert(c.local.data[7]==GHOST_ADMIT_MAGIC);
        c.ret=g->vaddr;
        kclf_mmap_write_lock(&m);
        ghost_copy_after(&c,NULL);
        kclf_mmap_write_unlock(&m);
        assert(c.local.data[7]==0 && !*gp && !g->chunk[0].leaf[0].pte);
        kclf_mmap_write_lock(&m);
        assert(!ghost_restore_range(&m,g->vaddr,g->vaddr+page));
        kclf_mmap_write_unlock(&m);
        assert(*gp==g->chunk[0].leaf[0].value && g->chunk[0].leaf[0].pte==gp);
        /* A destination that only touches uninstalled padding is an ordinary
         * hole: no admission record and no leaf work. */
        c=(hook_fargs5_t){.arg0=(u64)&sp,.arg1=g->vaddr+(1024*1024/page+8)*page,
            .arg2=page};
        ghost_copy_before(&c,NULL);
        assert(!c.skip_origin && !c.local.data[7]);
        /* Without unmap_page_range() there is no restore primitive: the whole
         * reservation stays a fail-closed copy_vma() obstacle. */
        ghost_yield=0;
        c=(hook_fargs5_t){.arg0=(u64)&sp,.arg1=g->vaddr,.arg2=page};
        ghost_copy_before(&c,NULL);
        assert(c.skip_origin && !c.ret && !c.local.data[7]);
        ghost_yield=1;
        /* Without do_munmap() a failed suspend could not remove the VMA that
         * copy_vma() already created, so admission keeps the old refusal. */
        ghost_do_munmap=0;
        c=(hook_fargs5_t){.arg0=(u64)&sp,.arg1=g->vaddr,.arg2=page};
        ghost_copy_before(&c,NULL);
        assert(c.skip_origin && !c.ret && !c.local.data[7]);
        ghost_do_munmap=host_do_munmap;
        /* A reservation that is being installed or retired cannot be walked;
         * the destination is refused for that window and no table is freed. */
        g->state=GHOST_MUTATING;
        c=(hook_fargs5_t){.arg0=(u64)&sp,.arg1=g->vaddr,.arg2=page};
        ghost_copy_before(&c,NULL);
        assert(c.skip_origin && !c.ret && !c.local.data[7]);
        kclf_mmap_write_lock(&m);
        assert(ghost_suspend_admitted(&m,g->vaddr,g->vaddr+page)==-EAGAIN);
        assert(ghost_owned_range(&m,g->vaddr,g->vaddr+page,1,1,0,1)==-EAGAIN);
        ghost_drop_empty_tables(&m,g->vaddr,g->vaddr+(u64)page*(page/8));
        kclf_mmap_write_unlock(&m);
        assert(*gp==g->chunk[0].leaf[0].value && g->chunk[0].leaf[0].pte==gp);
        g->state=GHOST_LIVE;
    }
    /* In-place mremap() expansion: vma_expandable() calls get_unmapped_area()
     * with MAP_FIXED and no MAP_TYPE, so the selector must answer like a hole
     * and the commit point (__vma_adjust) withdraws the leaves the kernel really
     * covered.  Refusing the selector was the address-free expansion locator. */
    {
        struct vm_area_struct av = {g->vaddr, g->vaddr + page, &m};
        u64 *gp = host_leaf_pte(m.pgd, g->vaddr);
        hook_fargs6_t adj;
        hook_fargs5_t nu;
        assert(gp && *gp == g->chunk[0].leaf[0].value);
        area_calls = 0;
        ghost_adjust = 1;
        a = (hook_fargs5_t){.ret=g->vaddr, .arg2=page, .arg4=GHOST_MAP_FIXED};
        ghost_area_after(&a, NULL);
        assert(a.ret == g->vaddr && !area_calls);
        a = (hook_fargs5_t){.ret=g->vaddr, .arg2=page, .arg4=GHOST_MAP_FIXED_NOREPLACE};
        ghost_area_after(&a, NULL);
        assert(a.ret == g->vaddr && !area_calls);
        /* A failed adjust covered nothing: the leaf must keep serving the image. */
        adj = (hook_fargs6_t){.arg0=(u64)&av, .arg1=g->vaddr,
                              .arg2=g->vaddr + page, .ret=(u64)(long)-ENOMEM};
        ghost_adjust_before(&adj, NULL);
        assert(adj.local.data[7] == GHOST_ADJUST_MAGIC);
        assert(adj.local.data[0] == (u64)&m && adj.local.data[1] == g->vaddr);
        kclf_mmap_write_lock(&m);
        ghost_adjust_after(&adj, NULL);
        kclf_mmap_write_unlock(&m);
        assert(adj.local.data[7] == 0 && *gp == g->chunk[0].leaf[0].value);
        /* A success means a VMA covers the range: withdraw the leaf until that
         * VMA is removed, then reinstate it through the existing unmap hook. */
        adj = (hook_fargs6_t){.arg0=(u64)&av, .arg1=g->vaddr,
                              .arg2=g->vaddr + page};
        ghost_adjust_before(&adj, NULL);
        assert(adj.local.data[7] == GHOST_ADJUST_MAGIC);
        m.vma[0] = av; m.nvma = 1;
        kclf_mmap_write_lock(&m);
        ghost_adjust_after(&adj, NULL);
        kclf_mmap_write_unlock(&m);
        assert(adj.local.data[7] == 0 && !*gp && !g->chunk[0].leaf[0].pte);
        assert(!kclf_ghost_access(g->vaddr, dst, 1, 0));
        m.nvma = 0;
        kclf_mmap_write_lock(&m);
        nu = (hook_fargs5_t){.arg1=(u64)&av, .arg2=g->vaddr, .arg3=g->vaddr + page};
        ghost_unmap_after(&nu, NULL);
        kclf_mmap_write_unlock(&m);
        assert(*gp == g->chunk[0].leaf[0].value && g->chunk[0].leaf[0].pte == gp);
        /* Uninstalled padding is not a conflict: no admission record at all. */
        {
            struct kclf_ghost *pad;
            assert(!kclf_ghost_reserve(&m, 0, 8, &pad));
            assert(!kclf_ghost_install(pad, 0, 4, 3));
            adj = (hook_fargs6_t){.arg0=(u64)&av, .arg1=pad->vaddr + 6 * page,
                                  .arg2=pad->vaddr + 7 * page};
            ghost_adjust_before(&adj, NULL);
            assert(!adj.local.data[7]);
            assert(!kclf_ghost_release(pad));
        }
        /* Without the capability the selector keeps the old synchronous answer,
         * which is exactly the expansion locator this change removes. */
        ghost_adjust = 0;
        a = (hook_fargs5_t){.ret=g->vaddr, .arg2=page, .arg4=GHOST_MAP_FIXED};
        ghost_area_after(&a, NULL);
        assert((long)a.ret == -EINVAL && !area_calls);
        ghost_adjust = 1;
        /* A suspend that cannot complete must stop new reservations instead of
         * leaving a readable leaf under the caller's VMA. */
        adj = (hook_fargs6_t){.arg0=(u64)&av, .arg1=g->vaddr,
                              .arg2=g->vaddr + page};
        ghost_adjust_before(&adj, NULL);
        assert(adj.local.data[7] == GHOST_ADJUST_MAGIC);
        apply_step = 0; apply_fail = 1;
        kclf_mmap_write_lock(&m);
        ghost_adjust_after(&adj, NULL);
        kclf_mmap_write_unlock(&m);
        assert(ghost_broken && !kclf_ghost_ok && *gp == g->chunk[0].leaf[0].value);
        apply_fail = 0; ghost_broken = 0; kclf_ghost_ok = 1;
        ghost_adjust = 0;
    }
    /* Stack growth and brk are the last two VMA-extension commit points.  They
     * no longer refuse a range that intersects the reservation: the kernel
     * commits first and the after hook withdraws the owned leaves the committed
     * VMA really covers; unmap_page_range() reinstates them afterwards.  The
     * refusal was the address-free locator (a growth probe answered by its own
     * VMA start), so only the fail-closed capability fallback may skip. */
    {
        hook_fargs5_t s, nu;
        struct vm_area_struct st = {g->vaddr + 8 * page, g->vaddr + 9 * page, &m};
        u64 *gp = host_leaf_pte(m.pgd, g->vaddr);
        assert(gp && *gp == g->chunk[0].leaf[0].value);
        m.vma[0] = st; m.nvma = 1;
        s = (hook_fargs5_t){.arg0 = (u64)&m.vma[0], .arg1 = g->vaddr};
        ghost_stack_before(&s, NULL);
        assert(!s.skip_origin && s.local.data[7] == GHOST_STACK_MAGIC);
        assert(s.local.data[0] == (u64)&m && s.local.data[1] == g->vaddr &&
               s.local.data[2] == g->vaddr + 8 * page);
        /* A rejected extension covers nothing and must not withdraw a leaf. */
        s.ret = (u64)(long)-ENOMEM;
        kclf_mmap_write_lock(&m);
        ghost_stack_after(&s, NULL);
        kclf_mmap_write_unlock(&m);
        assert(s.local.data[7] == 0 && *gp == g->chunk[0].leaf[0].value);
        /* The kernel really moved the start down: the covered leaves go away
         * for the lifetime of the caller's VMA. */
        s = (hook_fargs5_t){.arg0 = (u64)&m.vma[0], .arg1 = g->vaddr};
        ghost_stack_before(&s, NULL);
        assert(s.local.data[7] == GHOST_STACK_MAGIC);
        m.vma[0].start = g->vaddr;
        kclf_mmap_write_lock(&m);
        ghost_stack_after(&s, NULL);
        kclf_mmap_write_unlock(&m);
        assert(s.local.data[7] == 0 && !*gp && !g->chunk[0].leaf[0].pte);
        assert(!kclf_ghost_access(g->vaddr, dst, 1, 0));
        /* The caller's VMA is removed: the existing unmap hook restores it. */
        m.nvma = 0;
        nu = (hook_fargs5_t){.arg1 = (u64)&m.vma[0], .arg2 = g->vaddr,
                             .arg3 = g->vaddr + 8 * page};
        kclf_mmap_write_lock(&m);
        ghost_unmap_after(&nu, NULL);
        kclf_mmap_write_unlock(&m);
        assert(*gp == g->chunk[0].leaf[0].value && g->chunk[0].leaf[0].pte == gp);
        /* A range that only touches uninstalled padding has no admission
         * record: the extension must keep its ordinary hole result. */
        m.vma[0] = (struct vm_area_struct){g->vaddr + 80 * page, g->vaddr + 81 * page, &m};
        s = (hook_fargs5_t){.arg0 = (u64)&m.vma[0], .arg1 = g->vaddr + 64 * page};
        ghost_stack_before(&s, NULL);
        assert(!s.skip_origin && !s.local.data[7]);
        /* Without unmap_page_range() the leaves could not be reinstated: that
         * kernel keeps the previous whole-reservation refusal. */
        ghost_yield = 0;
        s = (hook_fargs5_t){.arg0 = (u64)&m.vma[0], .arg1 = g->vaddr};
        ghost_stack_before(&s, NULL);
        assert(s.skip_origin && (long)s.ret == -ENOMEM && !s.local.data[7]);
        ghost_yield = 1;
        /* A reservation being installed or retired cannot be walked. */
        g->state = GHOST_MUTATING;
        s = (hook_fargs5_t){.arg0 = (u64)&m.vma[0], .arg1 = g->vaddr};
        ghost_stack_before(&s, NULL);
        assert(s.skip_origin && (long)s.ret == -ENOMEM && !s.local.data[7]);
        g->state = GHOST_LIVE;
        /* The withdraw walks current's page tables: an extension of a foreign
         * mm cannot clear its leaves and keeps the fail-closed answer. */
        host_current = &other;
        s = (hook_fargs5_t){.arg0 = (u64)&m.vma[0], .arg1 = g->vaddr};
        ghost_stack_before(&s, NULL);
        assert(s.skip_origin && (long)s.ret == -ENOMEM && !s.local.data[7]);
        host_current = &m;
        /* A withdrawal that cannot complete must stop new reservations instead
         * of leaving a readable leaf under the caller's VMA. */
        s = (hook_fargs5_t){.arg0 = (u64)&m.vma[0], .arg1 = g->vaddr};
        ghost_stack_before(&s, NULL);
        assert(s.local.data[7] == GHOST_STACK_MAGIC);
        apply_step = 0; apply_fail = 1;
        kclf_mmap_write_lock(&m);
        ghost_stack_after(&s, NULL);
        kclf_mmap_write_unlock(&m);
        assert(ghost_broken && !kclf_ghost_ok && *gp == g->chunk[0].leaf[0].value);
        apply_fail = 0; ghost_broken = 0; kclf_ghost_ok = 1;
        /* brk goes through the same policy: the kernel's do_brk_flags() decides
         * and the committed heap range is withdrawn before it returns. */
        for (int abi = 0; abi < 2; abi++) {
            ghost_brk_new = abi;
            s = abi ? (hook_fargs5_t){.arg2 = g->vaddr, .arg3 = page}
                    : (hook_fargs5_t){.arg0 = g->vaddr, .arg1 = page};
            ghost_brk_before(&s, NULL);
            assert(!s.skip_origin && s.local.data[7] == GHOST_BRK_MAGIC);
            assert(s.local.data[1] == g->vaddr && s.local.data[2] == (u64)page);
            s.ret = (u64)(long)-ENOMEM;
            kclf_mmap_write_lock(&m);
            ghost_brk_after(&s, NULL);
            kclf_mmap_write_unlock(&m);
            assert(s.local.data[7] == 0 && *gp == g->chunk[0].leaf[0].value);
            s = abi ? (hook_fargs5_t){.arg2 = g->vaddr, .arg3 = page}
                    : (hook_fargs5_t){.arg0 = g->vaddr, .arg1 = page};
            ghost_brk_before(&s, NULL);
            assert(s.local.data[7] == GHOST_BRK_MAGIC);
            s.ret = 0; /* do_brk_flags() committed the range */
            kclf_mmap_write_lock(&m);
            ghost_brk_after(&s, NULL);
            kclf_mmap_write_unlock(&m);
            assert(s.local.data[7] == 0 && !*gp && !g->chunk[0].leaf[0].pte);
            nu = (hook_fargs5_t){.arg1 = (u64)&m.vma[0], .arg2 = g->vaddr,
                                 .arg3 = g->vaddr + page};
            kclf_mmap_write_lock(&m);
            ghost_unmap_after(&nu, NULL);
            kclf_mmap_write_unlock(&m);
            assert(*gp == g->chunk[0].leaf[0].value);
        }
        ghost_brk_new = 1;
        m.nvma = 0;
    }
    assert(!kclf_ghost_discard(g)); ghost_reap(); assert(ghost_bytes); /* shared mm still live */
    m.users=0; ghost_mm_release(g->notifier,&m); ghost_reap(); m.users=1; drained(&m);

    /* Span overflow is conservative: the reservation falls back to the whole
     * window instead of silently losing an installed extent. */
    setup(&m,page,old); assert(!kclf_ghost_reserve(&m,0,(KCLF_GHOST_SPANS+1)*2,&g));
    for (unsigned i=0;i<=KCLF_GHOST_SPANS;i++) assert(!kclf_ghost_install(g,i*2,1,3));
    assert(g->span_overflow && g->nspan==KCLF_GHOST_SPANS);
    assert(ghost_conflict(&m,g->vaddr+page,g->vaddr+2*page,NULL,0)==1);
    assert(!kclf_ghost_release(g)); drained(&m);
    printf("ghost allocator page=%d callback=%s gather=%s: PASS\n",page,old?"old":"new",old?"old":"new");
}
/* Randomized address selection: every reservation must still be one whole-image
 * hole at or above mmap_base, the growth guard must keep it away from a mapping
 * that can expand down, and a layout without any guarded window must keep the
 * pre-randomization availability instead of failing. */
static void randomized(int page, int old)
{
    struct mm_struct m __attribute__((aligned(65536)));
    struct kclf_ghost *g;
    u64 i, previous = 0, hole;
    int distinct = 0;

    /* Wide empty address space: page-aligned windows above mmap_base that move
     * between reservations instead of reproducing the first-fit address. */
    setup(&m, page, old);
    for (i = 0; i < 32; i++) {
        assert(!kclf_ghost_reserve(&m, 0, 1, &g));
        assert(g->vaddr >= m.base && g->vaddr < kclf_user_limit);
        assert(!(g->vaddr & (page - 1)));
        if (i && g->vaddr != previous) distinct++;
        previous = g->vaddr;
        assert(!kclf_ghost_release(g));
    }
    assert(distinct);
    drained(&m);

    /* The image has to fit as one reservation: both ends are installed. */
    setup(&m, page, old);
    assert(!kclf_ghost_reserve(&m, 0, 64, &g));
    assert(!kclf_ghost_install(g, 0, 64, 3));
    assert(*pgtable_entry(m.pgd, g->vaddr));
    assert(*pgtable_entry(m.pgd, g->vaddr + 63 * page));
    assert(!kclf_ghost_release(g));
    drained(&m);

    /* Growth guard: the 8-page hole below the VMA fits, but it is inside the
     * guard, so every reservation has to start above the VMA. */
    setup(&m, page, old);
    m.vma[0] = (struct vm_area_struct){m.base + 8 * page, m.base + 9 * page, &m};
    m.nvma = 1;
    for (i = 0; i < 32; i++) {
        assert(!kclf_ghost_reserve(&m, 0, 1, &g));
        assert(g->vaddr >= m.base + 9 * page);
        assert(!kclf_ghost_release(g));
    }
    m.nvma = 0;
    drained(&m);

    /* Availability fallback: the only hole that fits is inside the guard and
     * above it the address space is occupied, so the unguarded first fit must
     * still place the window exactly where the old implementation did. */
    setup(&m, page, old);
    hole = m.base + 8 * page;
    m.vma[0] = (struct vm_area_struct){m.base, hole, &m};
    m.vma[1] = (struct vm_area_struct){hole + page, kclf_user_limit, &m};
    m.nvma = 2;
    assert(!kclf_ghost_reserve(&m, 0, 1, &g) && g->vaddr == hole);
    assert(!kclf_ghost_release(g));
    m.nvma = 0;
    drained(&m);
    printf("randomized selection page=%d callback=%s: PASS\n", page, old ? "old" : "new");
}
/* Full-size mremap destinations.  move_page_tables() moves page tables at PMD
 * or PUD level when the destination span is aligned and full sized; a present
 * reservation leaf table there makes the kernel warn before falling back.  The
 * admission after-hook releases that table only when every entry is zero, and
 * the pass-through lets free_pgd_range() act inside the ghost window without
 * dropping a higher-level table. */
static void copy_tables(int page, int old)
{
    struct mm_struct m __attribute__((aligned(65536)));
    struct kclf_ghost *g;
    struct vm_area_struct source, *sp=&source;
    hook_fargs5_t c;
    u64 pmd=(u64)page*(page/8), pud=pmd*(page/8), start=1ULL<<30;
    setup(&m,page,old);
    assert(!kclf_ghost_reserve(&m,0,8,&g));
    g->vaddr=start; /* test-only PUD-boundary placement for both branches */
    assert(!kclf_ghost_install(g,0,2,3));
    source=(struct vm_area_struct){start-page,start,&m};
    /* PMD-sized destination: the empty leaf table is released, so the kernel's
     * PMD-level move cannot warn on a present destination entry. */
    c=(hook_fargs5_t){.arg0=(u64)&sp,.arg1=start,.arg2=pmd};
    ghost_copy_before(&c,NULL);
    assert(!c.skip_origin && c.local.data[7]==GHOST_ADMIT_MAGIC);
    c.ret=start;
    kclf_mmap_write_lock(&m);
    ghost_copy_after(&c,NULL);
    kclf_mmap_write_unlock(&m);
    assert(c.local.data[7]==0 && !host_table(&m,start,0) && !pgtable_entry(m.pgd,start));
    kclf_mmap_write_lock(&m);
    assert(!ghost_restore_range(&m,start,start+pmd));
    kclf_mmap_write_unlock(&m);
    assert(host_table(&m,start,0) && pgtable_entry(m.pgd,start));
    /* PUD-sized destination: the now empty PMD table is released too. */
    c=(hook_fargs5_t){.arg0=(u64)&sp,.arg1=start,.arg2=pud};
    ghost_copy_before(&c,NULL);
    assert(c.local.data[7]==GHOST_ADMIT_MAGIC);
    c.ret=start;
    kclf_mmap_write_lock(&m);
    ghost_copy_after(&c,NULL);
    kclf_mmap_write_unlock(&m);
    assert(c.local.data[7]==0 && !host_table(&m,start,0));
    kclf_mmap_write_lock(&m);
    assert(!ghost_restore_range(&m,start,start+pud));
    kclf_mmap_write_unlock(&m);
    assert(host_table(&m,start,0));
    assert(!kclf_ghost_release(g));
    drained(&m);
    printf("copy_vma table release page=%d callback=%s: PASS\n",page,old?"old":"new");
}
int main(int argc, char **argv)
{
    for(int p=4096;p<=65536;p*=4) for(int old=0;old<2;old++) exercise(p,old);
    for(int p=4096;p<=65536;p*=4) for(int old=0;old<2;old++) randomized(p,old);
    for(int p=4096;p<=65536;p*=4) for(int old=0;old<2;old++) copy_tables(p,old);
    for(int profile=0;profile<7;profile++) {
        struct btf_fixture fixture; struct kclf_btf b;
        btf_size=gf_build(&fixture,profile);btf_data=fixture.bytes;
        assert(!kclf_btf_open(&b,btf_data,btf_size));
        assert(kclf_btf_apply_pt_abi(&b)==(profile==0));
        old_cb=profile==0;kclf_mm_pgd_off=0;kclf_mm_mmap_base_off=8;
        *(u64 *)init_bytes=0x10000;kclf_page_size=4096;
        for(int fail=0;fail<=8;fail++) {
            hooks=hook_calls=0;hook_fail=fail;
            int rc=kclf_ghost_init();
            if(fail) assert(rc && !ghost_hooks && !hooks && !kclf_ghost_ok);
            else {
                assert(!rc && ghost_cb_old==(profile==0) && ghost_tlb_old==(profile<=1));
                assert(ghost_brk_new==(profile>=3 && profile<6) && ghost_area_new==(profile==5));
                assert(ghost_brk_argc==(profile==6?4:profile>=3?5:3));
                /* __vma_adjust() exists up to 6.1; 6.6+ expands through
                 * vma_merge()/vma_merge_extend() and must keep the fallback. */
                assert(ghost_adjust==(profile!=4 && profile!=5));
                assert(kclf_ghost_quiesce()); /* flag alone is NOT proof of thread exit */
                assert(!ghost_reaper_fn(NULL));
                assert(kclf_ghost_quiesce()); /* function returned, kernel exit still pending */
                fake_pid.alive=0;
                assert(!kclf_ghost_quiesce() && !fake_pid.refs);
                kclf_ghost_shutdown();assert(!hooks);
            }
        }
        struct kclf_btf_type *proto=(void *)kclf_btf_func_proto(&b,"apply_to_page_range");
        u32 apply_return_type=proto->size;
        proto->size=0;assert(kclf_btf_apply_pt_abi(&b)==-1);
        proto->size=apply_return_type;
        /* Wrong brk parameter count must never be treated as the Android
         * userfaultfd variant just because the first three parameters fit. */
        proto=(void *)kclf_btf_func_proto(&b,"do_brk_flags");
        proto->info=(proto->info & ~65535U) | 2;
        hooks=hook_calls=hook_fail=0;
        assert(kclf_ghost_init()==-EOPNOTSUPP && !hooks);
        printf("BTF MM profile %d + hook-install failure rollback: PASS\n",profile);
    }
    btf_data=NULL;btf_size=0;
    if(argc>1) {
        FILE *f=fopen(argv[1],"rb"); assert(f); fseek(f,0,SEEK_END); btf_size=ftell(f); rewind(f);
        btf_data=malloc(btf_size); assert(btf_data && fread(btf_data,1,btf_size,f)==btf_size); fclose(f);
        struct kclf_btf b; assert(!kclf_btf_open(&b,btf_data,btf_size));
        kclf_mm_pgd_off=kclf_btf_member_range(&b,"mm_struct","pgd",8,8);
        kclf_mm_mmap_base_off=kclf_btf_member_range(&b,"mm_struct","mmap_base",8,8);
        *(u64 *)(init_bytes+kclf_mm_pgd_off)=0x10000; hooks=hook_calls=hook_fail=0;
        int rc=kclf_ghost_init(); printf("device BTF allocator init=%d hooks=%x brk=%s argc=%d\n",rc,ghost_hooks,ghost_brk_new?"new":"old",ghost_brk_argc);
        assert(!rc); kclf_ghost_shutdown(); assert(!hooks); free(btf_data);
    }
    return 0;
}
