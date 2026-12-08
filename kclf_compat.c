/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <kclf_internal.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <common.h>
#include <log.h>
#include <uapi/asm-generic/errno.h>
#include "kclf_btf.h"

int kclf_regs_size;
int kclf_btf_ok;
int kclf_vma_start_off = -1;
int kclf_vma_end_off = -1;
int kclf_mmap_lock_off = -1;
int kclf_vma_file_off = -1;
int kclf_vma_pgoff_off = -1;
int kclf_vma_flags_off = -1;
int kclf_file_path_off = -1;
int kclf_mm_pgd_off = -1;
int kclf_mm_mmap_base_off = -1;
int kclf_vma_direct;
int kclf_wake_supported;
int kclf_tmp_backing;
u64 kclf_trace_mask, kclf_vector_mask;
const char *kclf_wake_abi = "version";
unsigned int kclf_foll_write, kclf_foll_force;
const char *kclf_gup_abi = "version";
/* apply_to_page_range callback ABI: 1 = pgtable token, 0 = no token. */
static int kclf_apply_pt_old = -1;

int kclf_vma_fields_ok(void)
{
    return kclf_vma_direct && kclf_vma_start_off >= 0 && kclf_vma_end_off >= 0 &&
           kclf_vma_start_off != kclf_vma_end_off;
}

struct vm_area_struct *kclf_find_vma(struct mm_struct *mm, u64 addr)
{
    struct vm_area_struct *prev = 0;

    if (!mm) return 0;
    if (kclf_ks.find_vma) return kclf_ks.find_vma(mm, (unsigned long)addr);
    if (kclf_ks.find_vma_prev) return kclf_ks.find_vma_prev(mm, (unsigned long)addr, &prev);
    return 0;
}

u64 kclf_vma_start(const struct vm_area_struct *vma)
{
    if (!vma || kclf_vma_start_off < 0) return 0;
    return *(const u64 *)((const char *)vma + kclf_vma_start_off);
}

u64 kclf_vma_end(const struct vm_area_struct *vma)
{
    if (!vma || kclf_vma_end_off < 0) return 0;
    return *(const u64 *)((const char *)vma + kclf_vma_end_off);
}

int kclf_ghost_old_callback_abi(void)
{
    return kclf_apply_pt_old; /* never substitute a version guess for BTF */
}

int kclf_mmap_write_lock(struct mm_struct *mm)
{
    if (!mm) return 0;
    if (kclf_mmap_lock_off >= 0) {
        if (!kclf_ks.down_write || !kclf_ks.up_write) return 0;
        kclf_ks.down_write((char *)mm + kclf_mmap_lock_off);
        return 1;
    }
    return 0;
}

void kclf_mmap_write_unlock(struct mm_struct *mm)
{
    if (!mm || kclf_mmap_lock_off < 0) return;
    if (kclf_ks.up_write) kclf_ks.up_write((char *)mm + kclf_mmap_lock_off);
}


struct mm_struct *kclf_task_mm(struct task_struct *task)
{
    struct mm_struct *mm;

    if (!task) return 0;
    /* get_task_mm() deliberately hides a PF_KTHREAD's borrowed mm. The worker
     * already holds this reference; no BTF layout is needed to return it. */
    if (task == current && kclf_io_worker == current && kclf_io_mm) return kclf_io_mm;
    if (kclf_mm_off > 0)
        return __atomic_load_n((struct mm_struct **)((char *)task + kclf_mm_off), __ATOMIC_ACQUIRE);
    /* Older KP hosts do not discover task_struct.mm without BTF. Use the
     * kernel accessor instead of scanning an unknown task allocation. */
    mm = kclf_ks.get_task_mm(task);
    if (mm) kclf_ks.mmput_async(mm);
    return mm;
}

int kclf_scnprintf(char *out, int size, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (size <= 0) return 0;
    va_start(ap, fmt);
    n = vsnprintf(out, (size_t)size, fmt, ap);
    va_end(ap);
    return n < 0 ? 0 : (n >= size ? size - 1 : n);
}

/* Keep selection identical for lock/unlock. An LTO kernel may retain the
 * wrappers but inline one of the rwsem entry points, even with usable BTF. */
static int kclf_mmap_read_uses_rwsem(void)
{
    return kclf_mmap_lock_off >= 0 && kclf_ks.down_read && kclf_ks.up_read;
}

void kclf_mmap_read_lock(struct mm_struct *mm)
{
    if (kclf_mmap_read_uses_rwsem())
        kclf_ks.down_read((char *)mm + kclf_mmap_lock_off);
    else
        kclf_ks.mmap_read_lock(mm);
}

void kclf_mmap_read_unlock(struct mm_struct *mm)
{
    if (kclf_mmap_read_uses_rwsem())
        kclf_ks.up_read((char *)mm + kclf_mmap_lock_off);
    else
        kclf_ks.mmap_read_unlock(mm);
}

int kclf_compat_init(void)
{
    unsigned long start = kclf_lookup("__start_BTF");
    unsigned long end = kclf_lookup("__stop_BTF");
    struct kclf_btf b;
    struct mm_struct *mm;
    int valid, cancel_abi = 0, file_abi = 0;

    kclf_apply_pt_old = -1;

#ifdef KCLF_TEST_NO_BTF
    start = end = 0; /* exercise accessor/procfs/wrapper fallback on a BTF kernel */
#endif

    /* Supported ABI family, not a promise for every vendor configuration. */
    if (kver < VERSION(5, 0, 0) || kver >= VERSION(7, 0, 0)) return -EOPNOTSUPP;
    kclf_wake_abi = "version";
    /* FOLL_TOUCH was removed and the flags repacked in upstream 6.3.
     * 0x10 means NOWAIT there, not FORCE. BTF overrides this baseline below. */
    kclf_foll_write = 1;
    kclf_foll_force = kver >= VERSION(6, 3, 0) ? 8 : 16;
    kclf_gup_abi = "version";
    /* Upstream 5.8 already has the integer TWA_SIGNAL ABI. Older bool
     * implementations only understand RESUME=1. Do not pass 2 to those. */
    kclf_wake_supported = kver >= VERSION(5, 8, 0);
    /* TIF_* are macros, not BTF data. arm64 lazy preemption moved UPROBE
     * from bit 4 to bit 5 in 6.16. Do not use the build host's old headers.
     * A vendor that backports this renumbering needs its own verified profile. */
    kclf_trace_mask = (1ULL << 8) | (1ULL << 12) | (1ULL << 21) |
                      (1ULL << (kver >= VERSION(6, 16, 0) ? 5 : 4));
    /* Bit 27 is reserved before SME; checking it unconditionally also covers
     * vendor SME backports. The generated code only preserves base FPSIMD. */
    kclf_vector_mask = (1ULL << 23) | (1ULL << 27);
    /* A half-present BTF range is corrupt evidence, not absence of BTF. */
    if (!!start != !!end) return -EOPNOTSUPP;
    if (start && end) {
        const struct kclf_btf_type *t;
        int signal_abi, gup_abi;
        if (end <= start || end - start > 64 * 1024 * 1024 || kclf_btf_open(&b, (const void *)start, end - start))
            return -EOPNOTSUPP;
        gup_abi = kclf_btf_gup_flags(&b, &kclf_foll_write, &kclf_foll_force);
        if (gup_abi < 0) return -EOPNOTSUPP;
        if (gup_abi) kclf_gup_abi = "btf";
        signal_abi = kclf_btf_signal_abi(&b);
        if (signal_abi == -2) return -EOPNOTSUPP;
        if (signal_abi >= 0) {
            kclf_wake_supported = signal_abi;
            kclf_wake_abi = "btf";
        }
        cancel_abi = kclf_btf_cancel_abi(&b);
        file_abi = kclf_btf_file_abi(&b);
        kclf_mm_off = kclf_btf_member_range(&b, "task_struct", "mm", 8, 8);
        kclf_vma_start_off = kclf_btf_member_range(&b, "vm_area_struct", "vm_start", 8, 8);
        kclf_vma_end_off = kclf_btf_member_range(&b, "vm_area_struct", "vm_end", 8, 8);
        /* Pathname, file offset and permission metadata for the locked walker.
         * The target may be non-dumpable (PR_SET_DUMPABLE, 0), so procfs maps
         * is not readable with its credentials.  vm_file + f_path + d_path()
         * gives the same pathname procfs would print, and vm_pgoff gives the
         * file offset needed to parse provider ELF metadata from the page cache
         * instead of touching the target's mapped pages. */
        kclf_vma_file_off = kclf_btf_member_range(&b, "vm_area_struct", "vm_file", 8, 8);
        kclf_vma_pgoff_off = kclf_btf_member_range(&b, "vm_area_struct", "vm_pgoff", 8, 8);
        kclf_vma_flags_off = kclf_btf_member_range(&b, "vm_area_struct", "vm_flags", 8, 8);
        kclf_file_path_off = kclf_btf_member_range(&b, "file", "f_path", 16, 8);
        /* VMA-less backend: mm->pgd is the top-level table KernelPatch's
         * pgtable_entry/pgtable_phys walk, and mmap_base is the origin of the
         * address search. */
        kclf_mm_pgd_off = kclf_btf_member_range(&b, "mm_struct", "pgd", 8, 8);
        kclf_mm_mmap_base_off = kclf_btf_member_range(&b, "mm_struct", "mmap_base", 8, 8);
        kclf_apply_pt_old = kclf_btf_apply_pt_abi(&b);
        if (kclf_apply_pt_old < 0) {
            kclf_apply_pt_old = -1;
            /* An unknown prototype only disables the VMA-less backend. */
            kclf_ks.apply_to_page_range = 0;
        }
        t = kclf_btf_find(&b, "rw_semaphore", 0);
        if (t && t->size >= 16 && t->size <= 512) {
            kclf_mmap_lock_off = kclf_btf_member_range(&b, "mm_struct", "mmap_lock", t->size, 8);
            if (kclf_mmap_lock_off < 0)
                kclf_mmap_lock_off = kclf_btf_member_range(&b, "mm_struct", "mmap_sem", t->size, 8);
        }
        t = kclf_btf_find(&b, "pt_regs", 0);
        if (t && (t->size < 288 || t->size > 512 || (t->size & 15) ||
            kclf_btf_member_range(&b, "pt_regs", "regs", 31 * 8, 8) != 0 ||
            kclf_btf_member_range(&b, "pt_regs", "sp", 8, 8) != 248 ||
            kclf_btf_member_range(&b, "pt_regs", "pc", 8, 8) != 256 ||
            kclf_btf_member_range(&b, "pt_regs", "pstate", 8, 8) != 264 ||
            kclf_btf_member_range(&b, "pt_regs", "orig_x0", 8, 8) != 272 ||
            kclf_btf_member_range(&b, "pt_regs", "syscallno", 4, 4) != 280))
            return -EOPNOTSUPP;
        if (t) kclf_regs_size = t->size;
        t = kclf_btf_find(&b, "thread_info", 0);
        if (t && kclf_btf_member_range(&b, "thread_info", "flags", 8, 8) != 0)
            return -EOPNOTSUPP;
        kclf_btf_ok = 1;
    }
    if (!kclf_ks.task_work_cancel_match && !kclf_ks.task_work_cancel_func) {
        unsigned long cancel = kclf_lookup("task_work_cancel");
        if (cancel_abi == 2)
            kclf_ks.task_work_cancel_object = (typeof(kclf_ks.task_work_cancel_object))cancel;
        else if (cancel_abi == 1 || (!cancel_abi && kver < VERSION(5, 13, 0)))
            kclf_ks.task_work_cancel_func = (typeof(kclf_ks.task_work_cancel_func))cancel;
        /* After upstream 5.13 introduced cancel_match, missing both unambiguous
         * names is not evidence that the remaining symbol has the old ABI. */
        if (!kclf_ks.task_work_cancel_object && !kclf_ks.task_work_cancel_func) {
            logki("kclf: task_work_cancel ABI unavailable/unsupported\n");
            return -EOPNOTSUPP;
        }
    }
    /* Old hosts can export a shorter task_struct_offset table. Do not read
     * newer fields from that host object: no BTF means accessor-only mm. */
    if (kclf_mm_off <= 0 || kclf_mm_off > 0x4000 || (kclf_mm_off & 7)) kclf_mm_off = -1;
    /* Cross-check a BTF-derived offset against the kernel's own accessor. */
    mm = kclf_ks.get_task_mm(current);
    if (!mm) return -ESRCH;
    valid = kclf_mm_off > 0 && kclf_task_mm(current) == mm;
    kclf_ks.mmput_async(mm);
    if (!valid) kclf_mm_off = -1;

    /* With no verified VMA/lock layout, procfs provides a kernel-locked VMA
     * iterator. No mmap_sem offsets or rb-tree/maple-tree internals are guessed. */
    kclf_vma_direct = kclf_btf_ok && kclf_vma_start_off >= 0 && kclf_vma_end_off >= 0 &&
                      kclf_vma_start_off != kclf_vma_end_off &&
                      (kclf_ks.find_vma || kclf_ks.find_vma_prev) &&
                      (kclf_mmap_read_uses_rwsem() ||
                       (kclf_ks.mmap_read_lock && kclf_ks.mmap_read_unlock));
    /* These exported prototypes are stable in the inspected 5.x..6.16 family.
     * Newer kernels need both BTF prototypes; a vendor ABI mismatch always
     * disables this optional path without breaking ordinary file loading. */
    kclf_tmp_backing = kclf_ks.shmem_file_setup && kclf_ks.kernel_write &&
                       (file_abi == 1 || (!file_abi && kver < VERSION(6, 17, 0)));
#ifdef KCLF_TEST_NO_TMP_BACKING
    kclf_tmp_backing = 0; /* exercise ordinary private PT_LOAD / anonymous .bss */
#endif
    logki("kclf: kernel=%x btf=%d mm=%d mmap_lock=%d regs=%d vma=%s\n", kver, kclf_btf_ok, kclf_mm_off,
          kclf_mmap_lock_off, kclf_regs_size, kclf_vma_direct ? "locked" : "proc_maps");
    logki("kclf: pgd_off=%d mmap_base_off=%d apply_pt_abi=%d\n", kclf_mm_pgd_off, kclf_mm_mmap_base_off,
          kclf_apply_pt_old);
    return 0;
}
