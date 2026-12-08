#!/usr/bin/env python3
"""Run the production HWCAP fallback with target/worker and faulty procfs I/O."""
from pathlib import Path
import subprocess
import tempfile

MODULE = Path(__file__).resolve().parents[1]
source = (MODULE / "kclf_manual.c").read_text()
implementation = source[source.index("static int read_hwcap("):source.index("static int read_snapshot(")]
PRELUDE = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint64_t u64;
typedef unsigned char u8;
typedef int64_t loff_t;
struct file { int unused; } file;
struct request { u64 param_addr, hwcap, hwcap2; } request;
struct km_context { struct request *r; } context = {&request};
#define current ((void *)1)
static void *kclf_io_worker;
static int kclf_io_tgid;
static unsigned opened, closed, reads, reports;
static int open_error, read_error, read_fault, copy_error;
static u64 entries[258];
static size_t length, chunk = 16;
static u8 scratch[16];
static void report(struct km_context *c, const char *why, const char *detail) {
    assert(c == &context && why && detail); reports++;
}
static struct file *fake_open(const char *path, int flags, unsigned short mode) {
    assert(!flags && !mode);
    assert(!strcmp(path, kclf_io_worker == current ? "/proc/42/auxv" : "/proc/thread-self/auxv"));
    if (open_error) return (void *)(intptr_t)open_error;
    opened++; return &file;
}
static void fake_close(struct file *f) { assert(f == &file); closed++; }
static unsigned long fake_hwcap(void) { return 0x1234; }
static unsigned long fake_hwcap2(void) { return 0x5678; }
static long fake_read(struct file *f, char *out, unsigned long n, loff_t *pos) {
    assert(f == &file && out == (char *)scratch && n <= sizeof(scratch));
    assert(*pos >= 0 && (size_t)*pos <= length);
    reads++;
    if (read_error) return read_error;
    if (read_fault == 4) return (long)n + 1;
    size_t take = length - (size_t)*pos;
    if (take > n) take = n;
    if (take > chunk) take = chunk;
    memcpy(out, (u8 *)entries + *pos, take);
    if (read_fault == 2) --*pos;
    else if (read_fault != 1) *pos += (loff_t)take + (read_fault == 3);
    return (long)take;
}
static int kclf_urds(u64 addr, void *out, int n) {
    assert(addr == (uintptr_t)scratch && n > 0 && n <= 16);
    if (copy_error) return -EFAULT;
    memcpy(out, scratch, (unsigned)n); return 0;
}
static struct {
    unsigned long (*cpu_get_elf_hwcap)(void), (*cpu_get_elf_hwcap2)(void);
    struct file *(*filp_open)(const char *, int, unsigned short);
    long (*vfs_read)(struct file *, char *, unsigned long, loff_t *);
    void (*fput)(struct file *);
} kclf_ks = {NULL, NULL, fake_open, fake_read, fake_close};
'''
MAIN = r'''
static void reset(void) {
    assert(opened == closed);
    memset(&request, 0, sizeof(request));
    request.param_addr = (uintptr_t)scratch;
    entries[0] = 16; entries[1] = 0x1234;
    entries[2] = 26; entries[3] = 0x5678;
    entries[4] = entries[5] = 0; length = 48;
    opened = closed = reads = reports = 0;
    open_error = read_error = read_fault = copy_error = 0;
    kclf_ks.cpu_get_elf_hwcap = kclf_ks.cpu_get_elf_hwcap2 = NULL;
    kclf_ks.vfs_read = fake_read;
    kclf_io_worker = NULL; kclf_io_tgid = 0;
    chunk = 16;
}
int main(void) {
    for (int worker = 0; worker <= 1; worker++) {
        for (size_t n = 1; n <= 16; n++) {
            reset(); chunk = n;
            if (worker) { kclf_io_worker = current; kclf_io_tgid = 42; }
            assert(!read_hwcap(&context));
            assert(request.hwcap == 0x1234 && request.hwcap2 == 0x5678);
            assert(opened == 1 && closed == 1 && !reports);
        }
    }
    puts("HWCAP: target/worker proc identity and 1..16-byte reads: PASS");
    for (int second = 0; second <= 1; second++) {
        reset(); kclf_ks.cpu_get_elf_hwcap = fake_hwcap;
        if (second) kclf_ks.cpu_get_elf_hwcap2 = fake_hwcap2;
        assert(!read_hwcap(&context) && request.hwcap == 0x1234);
        assert(request.hwcap2 == (second ? 0x5678U : 0U) && !opened && !reads);
    }
    for (int mode = 1; mode <= 4; mode++) {
        reset(); read_fault = mode;
        assert(read_hwcap(&context) == -EIO && reads == 1 && opened == closed && reports == 1);
    }
    reset(); read_error = -EACCES;
    assert(read_hwcap(&context) == -EACCES && opened == closed);
    reset(); copy_error = 1;
    assert(read_hwcap(&context) == -EFAULT && opened == closed);
    reset(); open_error = -ENOENT;
    assert(read_hwcap(&context) == -ENOENT && !opened && !reads);
    reset(); kclf_ks.vfs_read = NULL;
    assert(read_hwcap(&context) == -EOPNOTSUPP && !opened);
    puts("HWCAP: accessor preference, I/O errors retained and references balanced: PASS");
    for (size_t n = 0; n < 48; n++) {
        reset(); length = n;
        assert(read_hwcap(&context) == -ENOEXEC && opened == closed);
    }
    reset(); entries[0] = 99;
    assert(read_hwcap(&context) == -ENOEXEC && opened == closed);
    reset(); entries[2] = 0; length = 32;
    assert(!read_hwcap(&context) && request.hwcap == 0x1234 && !request.hwcap2);
    reset();
    for (unsigned i = 0; i < 129; i++) { entries[i * 2] = 16; entries[i * 2 + 1] = 1; }
    length = sizeof(entries);
    assert(read_hwcap(&context) == -ENOEXEC && reads == 128 && opened == closed);
    puts("HWCAP: truncated auxv, missing required tag, absent HWCAP2 and iteration limit: PASS");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="kclf-hwcap-") as directory:
    test = Path(directory) / "test.c"
    exe = Path(directory) / "test"
    test.write_text(PRELUDE + implementation + MAIN)
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", str(test), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
