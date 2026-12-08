#!/usr/bin/env python3
"""Compile the actual VMA iterator with mocked kernel accessors under ASan/UBSan."""
from pathlib import Path
import subprocess
import tempfile

MODULE = Path(__file__).resolve().parents[1]
execution = (MODULE / "kclf_exec.c").read_text()
iterator = execution[execution.index("struct kclf_vma\n"):execution.index("static long kclf_resolve(")]
PRELUDE = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kclf_maps.h"
typedef uint64_t u64;
typedef int64_t loff_t;
#define KCLF_O_RDONLY 0
#define KCLF_USER_MAX (1ULL << 48)
#define KCLF_MAX_VMA 16384
struct mm_struct { int unused; } mm;
#define current ((void *)1)
/* Preparation-worker io context: zero in this fixture, so the iterator opens
 * the target-thread procfs file exactly as before. */
static void *kclf_io_worker;
static int kclf_io_tgid;
static struct mm_struct *kclf_task_mm(void *task) { assert(task == current); return &mm; }
struct kclf_vm_range { u64 start, end; int prot; };
struct fake_file { char pad[16]; char path[64]; };
static struct fake_file fake_file = { .path = "/system/lib64/libfoo.so" };
struct vm_area_struct { u64 start, end, file, pgoff, flags; } vmas[] = {
    {0x1000, 0x2000, 0, 0, 5}, {0x3000, 0x4000, (u64)&fake_file, 3, 7}, {0x5000, 0x6000, 0, 0, 0}
};
struct file { int unused; } file;
static int kclf_vma_direct, kclf_vma_start_off, kclf_vma_end_off = 8;
static int kclf_vma_file_off = -1, kclf_vma_pgoff_off = -1, kclf_vma_flags_off = -1;
static int kclf_file_path_off = -1;
static int kclf_page_size = 4096;
static int locks, opened, closed, io_error, open_error, copy_error, prev_calls, read_fault;
static int generated = -1;
static unsigned allocations, fail_at;
static size_t live_bytes, peak_bytes;
static void *fake_alloc(unsigned long size) {
    assert(!locks);
    if (++allocations == fail_at) return NULL;
    size_t *p = malloc(sizeof(*p) + size);
    assert(p); *p = size; live_bytes += size;
    if (live_bytes > peak_bytes) peak_bytes = live_bytes;
    memset(p + 1, 0xa5, size);
    return p + 1;
}
static void fake_free(const void *p) {
    assert(p && !locks);
    size_t *base = (size_t *)p - 1;
    assert(live_bytes >= *base); live_bytes -= *base; free(base);
}
static size_t chunk = 512;
static char text[KCLF_MAPS_LINE_MAX + 1024], scratch[512];
static int kclf_is_err(const void *p) { return (uintptr_t)p >= (uintptr_t)-4095; }
static struct file *fake_open(const char *path, int flags, unsigned short mode) {
    assert(!strcmp(path, kclf_io_worker == current ? "/proc/42/maps" : "/proc/thread-self/maps"));
    assert(!flags && !mode);
    if (open_error) return (void *)(intptr_t)open_error;
    opened++;
    return &file;
}
static void fake_close(struct file *f) { assert(f == &file); closed++; }
static long fake_read(struct file *f, char *to, unsigned long count, loff_t *pos) {
    assert(!locks && f == &file && to == scratch && count <= sizeof(scratch));
    if (io_error) return io_error;
    if (read_fault == 4) return (long)count + 1;
    if (read_fault == 5) { ++*pos; return 0; }
    if (read_fault == 6) { *pos = INT64_MAX; return 8; }
    size_t n = strlen(text) - (size_t)*pos;
    if (n > count) n = count;
    if (n > chunk) n = chunk;
    memcpy(to, text + *pos, n);
    if (read_fault == 2) --*pos;
    else if (read_fault != 1) *pos += (loff_t)n + (read_fault == 3);
    return (long)n;
}
static int kclf_urds(u64 addr, void *buf, int len) {
    assert(!locks && addr == (uintptr_t)scratch && len >= 0 && len <= 512);
    if (copy_error) return copy_error;
    memcpy(buf, scratch, (size_t)len);
    return 0;
}
static void kclf_mmap_read_lock(struct mm_struct *m) { assert(m == &mm); locks++; }
static void kclf_mmap_read_unlock(struct mm_struct *m) { assert(m == &mm && locks == 1); locks--; }
static struct vm_area_struct *fake_find(struct mm_struct *m, unsigned long addr) {
    assert(m == &mm && locks == 1);
    if (generated >= 0) {
        static struct vm_area_struct v;
        unsigned i = (unsigned)(addr / 0x2000);
        if (i >= (unsigned)generated) return NULL;
        v = (struct vm_area_struct){(2ULL * i + 1) * 4096, (2ULL * i + 2) * 4096, 0, 0, 5};
        return &v;
    }
    for (unsigned int i = 0; i < 3; i++) if (vmas[i].end > addr) return &vmas[i];
    return NULL;
}
static struct vm_area_struct *fake_find_prev(struct mm_struct *m, unsigned long addr,
                                            struct vm_area_struct **prev) {
    assert(prev && !*prev);
    struct vm_area_struct *v = fake_find(m, addr);
    *prev = v ? (v == vmas ? NULL : v - 1) : &vmas[2];
    prev_calls++;
    return v;
}
static char *fake_d_path(const void *path, char *buf, int len)
{
    assert(len == 256);
    snprintf(buf, (size_t)len, "%s", (const char *)path);
    return buf;
}
static struct {
    struct file *(*filp_open)(const char *, int, unsigned short);
    long (*vfs_read)(struct file *, char *, unsigned long, loff_t *);
    void (*fput)(struct file *);
    struct vm_area_struct *(*find_vma)(struct mm_struct *, unsigned long);
    struct vm_area_struct *(*find_vma_prev)(struct mm_struct *, unsigned long, struct vm_area_struct **);
    char *(*d_path)(const void *, char *, int);
    void *(*vmalloc)(unsigned long);
    void (*vfree)(const void *);
} kclf_ks = {fake_open, fake_read, fake_close, fake_find, fake_find_prev, fake_d_path, fake_alloc, fake_free};
'''
MAIN = r'''
static unsigned visits, stop_at;
static int visit_result;
static int visit_range(u64 start, const char *path, u64 offset, void *ctx) {
    assert(ctx == &visits && start && path && !offset);
    visits++;
    return visits == stop_at ? visit_result : 0;
}
int main(void) {
    struct kclf_vma_iter it;
    struct kclf_vma v;
    u64 first, last;
    assert(!kclf_maps_range("0-1000 r--p", KCLF_USER_MAX, &first, &last));
    assert(!kclf_maps_range("A000-b000 r-xp", KCLF_USER_MAX, &first, &last));
    assert(first == 0xa000 && last == 0xb000);
    const char *bad[] = {"", "1- ", "-2 ", "1-1 ", "2-1 ", "1-2x", "1-2", "10000000000000000-2 ",
                         "1-ffffffffffffffff ", "1:2 ", "1-1000000000001 "};
    for (unsigned int i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        assert(kclf_maps_range(bad[i], KCLF_USER_MAX, &first, &last));
    puts("maps hex/range/overflow/delimiter checks: PASS");
    u64 fileoff = 0;
    assert(!kclf_maps_offset("1000-2000 r-xp 00001000 00:00 0 /x", &fileoff) && fileoff == 0x1000);
    assert(!kclf_maps_offset("1000-2000 r-xp 0 00:00 0", &fileoff) && fileoff == 0);
    assert(kclf_maps_offset("1000-2000 r-xp", &fileoff));
    assert(kclf_maps_offset("1000-2000 r-xp zz 00:00 0", &fileoff));
    assert(kclf_maps_offset("1000-2000 r-xp 1x", &fileoff));
    puts("maps file-offset parsing: PASS");
    strcpy(text, "1000-2000 r-xp 00000000 00:00 0 ");
    size_t n = strlen(text);
    memset(text + n, 'x', 3000); /* path longer than every buffer */
    strcpy(text + n + 3000, "\n3000-4000 rw-p 00001000 00:00 0 /system/lib64/libc.so\n5000-6000 ---p 0 00:00 0"); /* no final newline */
    const size_t chunks[] = {1, 2, 7, 31, 47, 48, 511, 512};
    for (unsigned int c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
        chunk = chunks[c];
        assert(!kclf_vma_iter_open(&it, &mm, (uintptr_t)scratch, 0));
        for (unsigned int i = 0; i < 3; i++) {
            assert(kclf_vma_next(&it, &v) == 1);
            assert(v.start == vmas[i].start && v.end == vmas[i].end);
            assert(v.offset == (i == 1 ? 0x1000 : 0));
            if (i == 1) assert(!strcmp(v.path, "/system/lib64/libc.so"));
            else assert(!v.path[0]);
        }
        assert(!kclf_vma_next(&it, &v));
        kclf_vma_iter_close(&it);
        assert(opened == closed);
        assert(!kclf_vma_at(&mm, 0x2800, &v, (uintptr_t)scratch) && v.start == 0x3000);
        assert(kclf_vma_at(&mm, 0x7000, &v, (uintptr_t)scratch) == -ENOENT);
    }
    puts("actual proc iterator: short reads, split lines, long paths, EOF, holes: PASS");
    for (read_fault = 1; read_fault <= 6; read_fault++) {
        assert(kclf_vma_at(&mm, 0, &v, (uintptr_t)scratch) == -EIO);
        assert(opened == closed);
    }
    read_fault = 0;
    struct kclf_vm_range *ranges = NULL;
    assert(kclf_snapshot_vmas((uintptr_t)scratch, &ranges, 3) == 3);
    assert(ranges[0].prot == 5 && ranges[1].prot == 3 && ranges[2].prot == 0);
    fake_free(ranges); ranges = NULL;
    assert(kclf_snapshot_vmas((uintptr_t)scratch, &ranges, 2) == -E2BIG && !ranges && !live_bytes);
    io_error = -EIO;
    assert(kclf_snapshot_vmas((uintptr_t)scratch, &ranges, 3) == -EIO && !ranges && !live_bytes);
    assert(kclf_vma_at(&mm, 0, &v, (uintptr_t)scratch) == -EIO);
    io_error = 0; copy_error = -EFAULT;
    assert(kclf_vma_at(&mm, 0, &v, (uintptr_t)scratch) == -EFAULT);
    copy_error = 0; open_error = -EACCES;
    assert(kclf_vma_at(&mm, 0, &v, (uintptr_t)scratch) == -EACCES);
    open_error = 0;
    strcpy(text, "invalid\n");
    assert(kclf_vma_at(&mm, 0, &v, (uintptr_t)scratch) == -EINVAL);
    text[0] = 0;
    assert(kclf_vma_at(&mm, 0, &v, (uintptr_t)scratch) == -ENOENT);
    assert(opened == closed);
    puts("maps errors remain errors, never mistaken for successful reclamation: PASS");
    const unsigned path_lengths[] = {KCLF_MAPS_PATH - 1, KCLF_MAPS_PATH, KCLF_MAPS_LINE + 1};
    for (unsigned j = 0; j < sizeof(path_lengths) / sizeof(path_lengths[0]); j++) {
        strcpy(text, "1000-2000 r--p 0 00:00 0 "); n = strlen(text);
        memset(text + n, 'x', path_lengths[j]); text[n] = '/';
        strcpy(text + n + path_lengths[j], "\n3000-4000 r--p 0 00:00 0 /next\n");
        assert(!kclf_vma_iter_open(&it, &mm, (uintptr_t)scratch, 0));
        assert(kclf_vma_next(&it, &v) == 1);
        assert(strlen(v.path) == (j ? 0 : path_lengths[j]));
        assert(kclf_vma_next(&it, &v) == 1 && !strcmp(v.path, "/next"));
        kclf_vma_iter_close(&it);
    }
    memset(text, 'x', KCLF_MAPS_LINE_MAX + 1); text[KCLF_MAPS_LINE_MAX + 1] = 0;
    assert(kclf_vma_at(&mm, 0, &v, (uintptr_t)scratch) == -E2BIG && opened == closed);
    puts("maps progress/position faults, complete path identity, bounded long lines: PASS");
    kclf_vma_direct = 1;
    kclf_vma_file_off = 16; kclf_vma_pgoff_off = 24; kclf_vma_flags_off = 32;
    kclf_file_path_off = 16;
    assert(!kclf_vma_iter_open(&it, &mm, 0, 0));
    for (unsigned int i = 0; i < 3; i++) {
        assert(kclf_vma_next(&it, &v) == 1 && !locks);
        assert(v.start == vmas[i].start && v.end == vmas[i].end);
        assert(v.offset == vmas[i].pgoff * 4096);
        assert(v.prot == (int)vmas[i].flags);
        if (i == 1) assert(!strcmp(v.path, "/system/lib64/libfoo.so"));
        else assert(!v.path[0]);
    }
    assert(!kclf_vma_next(&it, &v) && !locks);
    kclf_vma_iter_close(&it);
    assert(!kclf_vma_at(&mm, 0x3800, &v, 0) && v.start == 0x3000);
    assert(kclf_vma_at(&mm, 0x8000, &v, 0) == -ENOENT);
    assert(!prev_calls); /* Prefer the two-argument accessor when present. */
    open_error = -EACCES;
    assert(kclf_snapshot_vmas(0, &ranges, 3) == 3 && ranges[0].prot == 5);
    fake_free(ranges); ranges = NULL;
    /* Android 5.15 LTO: find_vma absent, find_vma_prev retained. The worker
     * sees ENOENT/EACCES for a live non-dumpable target's /proc/<tgid>/maps. */
    kclf_ks.find_vma = NULL;
    kclf_io_worker = current; kclf_io_tgid = 42;
    for (unsigned i = 0; i < 2; i++) {
        open_error = i ? -EACCES : -ENOENT;
        assert(kclf_snapshot_vmas(0, &ranges, 3) == 3);
        assert(ranges[0].prot == 5 && ranges[1].prot == 7 && ranges[2].prot == 0);
        fake_free(ranges); ranges = NULL;
        assert(kclf_snapshot_vmas(0, &ranges, 2) == -E2BIG && !ranges && !live_bytes);
        assert(!kclf_vma_at(&mm, 0x2800, &v, 0) && v.start == 0x3000);
        assert(v.offset == 3 * 4096 && !strcmp(v.path, "/system/lib64/libfoo.so"));
        assert(!kclf_vma_at(&mm, 0x3800, &v, 0) && v.start == 0x3000);
        assert(kclf_vma_at(&mm, 0x8000, &v, 0) == -ENOENT && !locks);
    }
    assert(prev_calls && opened == closed);
    puts("find_vma_prev fallback: non-dumpable worker, holes, EOF, permissions, lock balance: PASS");
    kclf_io_worker = NULL; kclf_io_tgid = 0;
    open_error = 0;
    vmas[0].end = KCLF_USER_MAX + 1;
    assert(kclf_vma_at(&mm, 0, &v, 0) == -EFAULT && !locks);
    assert(opened == closed);
    puts("actual BTF/locked iterator: snapshots and lock balance: PASS");
    open_error = -EACCES; kclf_ks.find_vma = fake_find;
    const unsigned counts[] = {0, 1, 128, 129, 1000, KCLF_MAX_VMA};
    for (unsigned c = 0; c < sizeof(counts) / sizeof(counts[0]); c++) {
        generated = (int)counts[c]; peak_bytes = 0;
        assert(kclf_snapshot_vmas(0, &ranges, KCLF_MAX_VMA) == generated);
        unsigned capacity = generated ? 128 : 0;
        while (capacity < counts[c]) capacity *= 2;
        assert(live_bytes == capacity * sizeof(*ranges));
        for (unsigned i = 0; i < counts[c]; i++)
            assert(ranges[i].start == (2ULL * i + 1) * 4096 && ranges[i].prot == 5);
        printf("VMA count=%u retained=%zu peak=%zu previous_fixed=%zu bytes\n", counts[c],
               live_bytes, peak_bytes, KCLF_MAX_VMA * sizeof(*ranges));
        if (ranges) fake_free(ranges);
        ranges = NULL;
        assert(!live_bytes && !locks && opened == closed);
    }
    generated = KCLF_MAX_VMA + 1;
    assert(kclf_snapshot_vmas(0, &ranges, KCLF_MAX_VMA) == -E2BIG && !ranges && !live_bytes);
    for (unsigned i = 0; i < 3; i++) {
        generated = KCLF_MAX_VMA - 1 + (int)i; visits = stop_at = 0;
        assert(kclf_walk_vmas(0, visit_range, &visits) == (i == 2 ? -E2BIG : 0));
        assert(visits == (unsigned)(i == 2 ? KCLF_MAX_VMA : generated));
    }
    generated = KCLF_MAX_VMA; stop_at = KCLF_MAX_VMA;
    for (visit_result = -1; visit_result <= 1; visit_result += 2) {
        visits = 0;
        assert(kclf_walk_vmas(0, visit_range, &visits) == visit_result && visits == stop_at);
    }
    assert(kclf_walk_vmas(0, NULL, NULL) == -EINVAL);
    assert(!locks && opened == closed);
    puts("VMA walker: exact limit accepted, excess rejected, callback result retained: PASS");
    generated = 257;
    for (unsigned failure = 1; failure <= 3; failure++) {
        fail_at = allocations + failure;
        assert(kclf_snapshot_vmas(0, &ranges, KCLF_MAX_VMA) == -ENOMEM && !ranges && !live_bytes);
    }
    fail_at = 0;
    assert(kclf_snapshot_vmas(0, NULL, 3) == -EINVAL);
    assert(kclf_snapshot_vmas(0, &ranges, 0) == -EINVAL && !ranges);
    assert(kclf_snapshot_vmas(0, &ranges, KCLF_MAX_VMA + 1) == -EINVAL && !ranges);
    assert(!live_bytes && !locks && opened == closed);
    puts("dynamic VMA snapshot: growth, hard limit and allocation failure cleanup: PASS");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="kclf-maps-") as directory:
    source = Path(directory) / "test.c"
    executable = Path(directory) / "test"
    source.write_text(PRELUDE + iterator + MAIN)
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", "-I", str(MODULE), str(source), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
