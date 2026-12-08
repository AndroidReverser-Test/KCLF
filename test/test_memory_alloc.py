#!/usr/bin/env python3
"""Exercise production snapshot/cache allocation with poisoned storage and failed I/O."""
from pathlib import Path
import os
import subprocess
import tempfile

MODULE = Path(__file__).resolve().parents[1]
source = (MODULE / "kclf_manual.c").read_text()


def function(signature):
    begin = source.index(signature)
    cursor = source.index("{", begin)
    depth = 1
    while depth:
        cursor += 1
        depth += (source[cursor] == "{") - (source[cursor] == "}")
    return source[begin:cursor + 1]


PRELUDE = r'''
#include "kclf_elf.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#define KM_FILE_MAX (64UL * 1024 * 1024)
struct file { int unused; } file;
struct kclf_req { char path[32], err[64]; } req;
struct km_context {
    struct kclf_req *r;
    struct ke_object object;
    struct file *file;
    void *snapshot;
    unsigned long file_size;
    u64 *values;
    u8 *resolved;
};
static unsigned calls, live, closes;
static int fail_alloc, read_mode, read_calls;
static loff_t source_size = 65539;
static unsigned long chunk = 65536, bytes;
static void *alloc(unsigned long size) {
    calls++;
    if (fail_alloc) return NULL;
    void *p = malloc(size);
    assert(p); live++; bytes = size;
    memset(p, 0xa5, size);
    return p;
}
static void release(const void *p) { assert(p && live); free((void *)p); live--; }
static struct file *open_file(const char *path, int flags, unsigned mode) {
    assert(path == req.path && !flags && !mode); return &file;
}
static loff_t seek_file(struct file *f, loff_t off, int whence) {
    assert(f == &file && !off && whence == 2); return source_size;
}
static void close_file(struct file *f) { assert(f == &file); closes++; }
static long read_file(struct file *f, void *p, unsigned long n, loff_t *pos) {
    assert(f == &file && *pos >= 0 && *pos < source_size && n <= 65536);
    assert(n <= (unsigned long)(source_size - *pos));
    read_calls++;
    if (read_mode == 1) return 0;
    if (read_mode == 2) return -EIO;
    if (read_mode == 3) return (long)n + 1;
    if (n > chunk) n = chunk;
    memset(p, 0x3c, n);
    if (read_mode != 4) *pos += n;
    if (read_mode == 5) *pos = -1;
    if (read_mode == 6) (*pos)++;
    return (long)n;
}
static void kclf_set_err(struct kclf_req *r, const char *fmt, ...) {
    (void)fmt; strcpy(r->err, "failure");
}
static struct {
    void *(*vmalloc)(unsigned long);
    struct file *(*filp_open)(const char *, int, unsigned);
    loff_t (*vfs_llseek)(struct file *, loff_t, int);
    long (*kernel_read)(struct file *, void *, unsigned long, loff_t *);
    void (*fput)(struct file *);
} kclf_ks = {alloc, open_file, seek_file, read_file, close_file};
'''

MAIN = r'''
static void snapshot_case(int mode, int allocation_failure) {
    struct km_context c = {.r = &req};
    read_mode = mode; fail_alloc = allocation_failure; closes = read_calls = 0;
    req.err[0] = 0;
    int rc = read_snapshot(&c);
    if (source_size < 64 || source_size > (loff_t)KM_FILE_MAX)
        assert(rc == -ENOEXEC && !c.snapshot && closes == 1);
    else if (allocation_failure)
        assert(rc == -ENOMEM && !c.snapshot && closes == 1);
    else if (mode)
        assert(rc == (mode == 2 ? -EIO : -ENOEXEC) && !c.file && closes == 1 && read_calls == 1);
    else {
        assert(!rc && c.file == &file && !closes);
        for (unsigned long i = 0; i < c.file_size; i++) assert(((u8 *)c.snapshot)[i] == 0x3c);
        close_file(c.file);
    }
    if (c.snapshot) release(c.snapshot);
    assert(!live);
}
int main(void) {
    const unsigned counts[] = {1, 200000};
    for (unsigned i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        struct km_context c = {0};
        c.object.symcount = counts[i];
        unsigned prior = calls;
        assert(!init_symbol_cache(&c) && calls == prior + 1);
        assert(c.resolved == (u8 *)(c.values + counts[i]) && bytes == counts[i] * 9UL);
        for (unsigned n = 0; n < counts[i]; n++) {
            assert(c.values[n] == 0xa5a5a5a5a5a5a5a5ULL); /* no redundant value memset */
            assert(!c.resolved[n]);
        }
        assert(!init_symbol_cache(&c) && calls == prior + 1);
        release(c.values); /* one owning pointer, never free the alias */
        assert(!live);
    }
    struct km_context c = {0};
    assert(init_symbol_cache(&c) == -ENOEXEC && !c.values && !c.resolved);
    c.object.symcount = KE_SYMS + 1;
    assert(init_symbol_cache(&c) == -ENOEXEC && !c.values && !c.resolved);
    c.object.symcount = 7; fail_alloc = 1;
    assert(init_symbol_cache(&c) == -ENOMEM && !c.values && !c.resolved && !live);
    fail_alloc = 0;
    puts("symbol cache: one allocation, zeroed states, untouched values, reuse/failure: PASS");
    const unsigned chunks[] = {1, 7, 65536};
    for (unsigned i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
        chunk = chunks[i];
        for (int mode = 0; mode <= 6; mode++) snapshot_case(mode, 0);
    }
    snapshot_case(0, 1);
    source_size = 63; snapshot_case(0, 0);
    source_size = KM_FILE_MAX + 1; snapshot_case(0, 0);
    puts("snapshot: complete initialization, short reads, bad offsets, EOF/I/O/ENOMEM cleanup: PASS");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="kclf-memory-alloc-") as directory:
    test = Path(directory) / "test.c"
    exe = Path(directory) / "test"
    test.write_text(PRELUDE + function("static int init_symbol_cache(") +
                    function("static int read_snapshot(") + MAIN)
    subprocess.run(["gcc", "-std=gnu11", "-DKCLF_ELF_HOST", "-Wall", "-Wextra", "-Werror",
                    "-g", "-fsanitize=address,undefined", "-I", str(MODULE), str(test), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True,
                   env={**os.environ, "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"})
