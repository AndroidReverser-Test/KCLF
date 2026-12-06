/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Kernel boundary for executing the WHOLE production allocator under sanitizers. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t u8;
#define PTE_VALID 1ULL
#define PTE_TYPE_PAGE 3ULL
#define PTE_TYPE_MASK 3ULL
#define PTE_USER (1ULL << 6)
#define PTE_RDONLY (1ULL << 7)
#define PTE_AF (1ULL << 10)
#define PTE_NG (1ULL << 11)
#define PTE_PXN (1ULL << 53)
#define PTE_UXN (1ULL << 54)
#define PTE_SPECIAL (1ULL << 56)
#define PTE_PROT_NONE (1ULL << 58)
#define KCLF_GHOST_R 1
#define KCLF_GHOST_W 2
#define KCLF_GHOST_X 4
#define logki(...) ((void)0)
#define logke(...) ((void)0)
struct mm_struct;
struct vm_area_struct { u64 start, end; struct mm_struct *mm; };
struct mm_struct {
    u64 pgd, base;
    void *area;
    int users, count, locked;
    struct vm_area_struct vma[8];
    int nvma;
};
struct task_struct { int dummy; };
struct pid { int alive, refs; };
static int kclf_thread_alive(struct pid *p) { return p && p->alive; }
struct kclf_ghost;
typedef struct { u64 data[8]; } hook_local_t;
typedef struct {
    u64 arg0, arg1, arg2, arg3, arg4, arg5, ret;
    int skip_origin;
    hook_local_t local;
    void *origin;
} hook_fargs5_t;
typedef hook_fargs5_t hook_fargs2_t;
typedef hook_fargs5_t hook_fargs6_t;
static inline void *wrap_get_origin_func(hook_fargs5_t *a) { return a->origin; }
static int hook_wrap(void *, int, void *, void *, void *);
static void hook_unwrap(void *, void *, void *);
static int kclf_page_size, kclf_btf_ok = 1;
static u64 kclf_user_limit = 1ULL << 39;
static int kclf_mm_pgd_off, kclf_mm_mmap_base_off, kclf_mmap_lock_off;
static struct mm_struct *host_current;
/* Deterministic stand-in for the kernel RNG: the allocator's address choice is
 * random in production and reproducible in tests.  SplitMix64. */
static u64 host_random_state = 0x243f6a8885a308d3ULL;
static u64 get_random_u64(void)
{
    u64 z = (host_random_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
#define current ((struct task_struct *)1)
static struct mm_struct *kclf_task_mm(struct task_struct *task) { (void)task; return host_current; }
static int kclf_vma_fields_ok(void) { return 1; }
static struct vm_area_struct *kclf_find_vma(struct mm_struct *, u64);
static u64 kclf_vma_start(const struct vm_area_struct *v) { return v->start; }
static u64 kclf_vma_end(const struct vm_area_struct *v) { return v->end; }
static int kclf_mmap_write_lock(struct mm_struct *m) { assert(!m->locked); m->locked = 1; return 1; }
static void kclf_mmap_write_unlock(struct mm_struct *m) { assert(m->locked); m->locked = 0; }
static int kclf_ghost_old_callback_abi(void);
static unsigned long kclf_lookup(const char *);
static u64 *pgtable_entry(u64, u64);
static void ghost_host_flush(u64, u64);
static int ghost_host_normal_attr(u64 v) { return (v & 0x1c) == 0x10; }
static void __flush_dcache_area(void *p, size_t n) { assert(p && n); }
static void flush_icache_all(void) {}
long kclf_ghost_release(struct kclf_ghost *);
int kclf_ghost_available(void);
static struct {
    void *(*vmalloc)(unsigned long);
    void *(*vzalloc)(unsigned long);
    void (*vfree)(const void *);
    void (*mmput_async)(struct mm_struct *);
    int (*apply_to_page_range)(void *, unsigned long, unsigned long, void *, void *);
    long (*copy_from_user_nofault)(void *, const void *, unsigned long);
    struct vm_area_struct *(*find_vma_prev)(struct mm_struct *, unsigned long, struct vm_area_struct **);
    void (*down_write)(void *), (*up_write)(void *);
    struct task_struct *(*kthread_create_on_node)(int (*)(void *), void *, int, const char *, ...);
    bool (*kthread_should_stop)(void);
    int (*kthread_stop)(struct task_struct *), (*wake_up_process)(struct task_struct *);
    void (*msleep)(unsigned int);
    struct pid *(*get_task_pid)(struct task_struct *, int);
    void (*put_pid)(struct pid *);
} kclf_ks;
