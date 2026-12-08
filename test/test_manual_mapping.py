#!/usr/bin/env python3
"""Exercise the actual VMA allocation/mapping/release wrappers with kernel mocks."""
from pathlib import Path
import subprocess
import tempfile

MODULE = Path(__file__).resolve().parents[1]
source = (MODULE / "kclf_manual.c").read_text()


def function(signature):
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 0
    for i in range(opening, len(source)):
        depth += (source[i] == "{") - (source[i] == "}")
        if not depth:
            return source[start:i + 1]
    raise AssertionError(signature)


PRELUDE = r'''
#include "kclf_elf.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define KM_PROT_READ 1
#define KM_PROT_WRITE 2
#define KM_PROT_EXEC 4
#define KM_MAP_SHARED 1
#define KM_MAP_PRIVATE 2
#define KM_MAP_FIXED 0x10
#define KM_MAP_ANONYMOUS 0x20
#define FILE_SIZE (1024 * 1024)
struct file { int unused; } file;
struct kclf_ghost;
struct kclf_manual_image { u64 map, length, bias; struct kclf_ghost *ghost; } image;
struct kclf_req { struct kclf_manual_image *image; } request = {&image};
struct kclf_stage_segment { u64 map_len, dst_off; unsigned prot; };
struct km_context {
    struct kclf_req *r;
    struct ke_object object;
    struct file *file;
    unsigned long file_size;
    int shared;
    struct { unsigned nseg; struct kclf_stage_segment seg[KE_PHNUM]; } plan;
} context;
static int kclf_page_size = 4096;
static u64 kclf_user_limit = 1ULL << 48, draw, next_base = 0x10000000;
static unsigned reserves, maps, file_maps, anon_maps, copies, releases;
static unsigned fail_map_at;
static int reserve_error, copy_error, unmap_error;
static u64 mapped_base, mapped_size, copied_bytes;
static unsigned char file_bytes[FILE_SIZE], *memory, *permissions;
static u64 get_random_u64(void) { return draw; }
static void report(void *ctx, const char *why, const char *detail) { (void)ctx; (void)why; (void)detail; }
static void kclf_set_err(struct kclf_req *r, const char *fmt, ...) { (void)r; (void)fmt; }
static long kclf_ghost_release(struct kclf_ghost *g) { (void)g; abort(); }
static unsigned long vm_map(struct file *f, unsigned long at, unsigned long n,
                            unsigned long prot, unsigned long flags, unsigned long offset) {
    u64 page = (u64)kclf_page_size;
    assert(n && !(n & (page - 1)) && (prot & 6) != 6);
    if (!(flags & KM_MAP_FIXED)) {
        reserves++;
        assert(!memory && !f && !at && !prot && !offset && flags == 0x22);
        if (reserve_error) return (unsigned long)reserve_error;
        assert(n < 32 * 1024 * 1024);
        memory = malloc(n); permissions = calloc(1, n / page);
        assert(memory && permissions);
        memset(memory, 0xcc, n); mapped_base = next_base; mapped_size = n;
        return next_base;
    }
    maps++;
    if (maps == fail_map_at) return (unsigned long)-ENOMEM;
    assert(memory && at >= mapped_base && at - mapped_base < mapped_size);
    assert(n <= mapped_size - (at - mapped_base) && !(at & (page - 1)));
    if (f) {
        assert(f == &file && offset < FILE_SIZE && n <= FILE_SIZE - offset);
        memcpy(memory + at - mapped_base, file_bytes + offset, n); file_maps++;
    } else {
        assert((flags & KM_MAP_ANONYMOUS) && !offset);
        memset(memory + at - mapped_base, 0, n); anon_maps++;
    }
    memset(permissions + (at - mapped_base) / page, (int)prot, n / page);
    return at;
}
static int vm_unmap(unsigned long at, unsigned long n) {
    releases++;
    assert(memory && at == mapped_base && n == mapped_size);
    if (unmap_error) return unmap_error;
    free(memory); free(permissions); memory = permissions = NULL; return 0;
}
static int copy_user(u64 at, const void *buf, int n, int force) {
    copies++;
    if (copy_error) return copy_error;
    assert(memory && at >= mapped_base && n > 0 && (u64)n <= mapped_size - (at - mapped_base));
    for (int i = 0; i < n; i++) {
        unsigned prot = permissions[(at + (unsigned)i - mapped_base) / (u64)kclf_page_size];
        assert(prot & 1); assert(force || (prot & 2));
        assert(!((const u8 *)buf)[i]);
    }
    memcpy(memory + at - mapped_base, buf, (unsigned)n); copied_bytes += (unsigned)n;
    return 0;
}
static int kclf_uwr(u64 at, const void *p, int n) { return copy_user(at, p, n, 0); }
static int kclf_uwr_force(u64 at, const void *p, int n) { return copy_user(at, p, n, 1); }
static struct {
    unsigned long (*vm_mmap)(struct file *, unsigned long, unsigned long, unsigned long, unsigned long, unsigned long);
    int (*vm_munmap)(unsigned long, unsigned long);
} kclf_ks = {vm_map, vm_unmap};
'''
MAIN = r'''
static void reset(u64 page, u64 low, u64 filesz, u64 memsz, unsigned flags) {
    assert(!memory);
    kclf_page_size = (int)page;
    kclf_user_limit = 1ULL << 48; next_base = 0x10000000;
    memset(&context, 0, sizeof(context)); memset(&image, 0, sizeof(image));
    context.r = &request; context.file = &file; context.file_size = FILE_SIZE;
    context.object.phnum = 1; context.object.low = low;
    context.object.high = (low + 37 + memsz + page - 1) & ~(page - 1);
    context.object.alignment = page;
    context.object.ph[0] = (struct ke_phdr){.type = 1, .flags = flags, .offset = page + 37,
        .vaddr = low + 37, .filesz = filesz, .memsz = memsz, .align = page};
    memset(file_bytes, 0xa5, sizeof(file_bytes));
    reserves = maps = file_maps = anon_maps = copies = releases = 0;
    fail_map_at = 0; reserve_error = copy_error = unmap_error = 0;
    copied_bytes = draw = 0;
}
static void reserve(void) {
    u64 base = 0, length = 0, bias = 0;
    assert(!map_reserve(&context, &base, &length, &bias));
    assert(image.map == base && image.length == length && image.bias == bias);
    assert(!(bias & (context.object.alignment - 1)));
    assert(bias + context.object.low >= base && bias + context.object.high <= base + length);
    assert(map_reserve(&context, &base, &length, &bias) == -EBUSY && reserves == 1);
}
static void release(void) {
    assert(!image_unmap(&image) && !image.map && !image.length && !memory);
    unsigned before = releases;
    assert(!image_unmap(&image) && releases == before);
}
static void check_bytes(void) {
    struct ke_phdr *p = &context.object.ph[0];
    u64 at = image.bias + p->vaddr - image.map;
    for (u64 i = 0; i < p->filesz; i++) assert(memory[at + i] == 0xa5);
    for (u64 i = p->filesz; i < p->memsz; i++) assert(!memory[at + i]);
    for (u64 i = 0; i < image.length / (u64)kclf_page_size; i++) assert((permissions[i] & 6) != 6);
    assert(!permissions[0]); /* leading guard retained */
}
int main(void) {
    for (u64 page = 4096; page <= 65536; page *= 4) {
        for (u64 low = 0; low <= 4 * page; low += 4 * page) {
            for (u64 align = page; align <= 16 * page; align *= 4) {
                for (u64 random = 0; random < 8; random++) {
                    reset(page, low, 100, page * 2, 6);
                    draw = random; context.object.alignment = align;
                    next_base += page;
                    reserve();
                    assert(image.length == context.object.high - low + align - page + (random + 1) * page);
                    release();
                }
            }
        }
        for (unsigned pure = 0; pure <= 1; pure++) {
            reset(page, 4 * page, pure ? 0 : 100, 8 * 1024 * 1024, 6);
            reserve(); assert(!map_segment(&context, image.bias, 0, 0));
            check_bytes();
            assert(copied_bytes == (pure ? 0 : page - 137));
            assert(copies == (copied_bytes + 255) / 256);
            assert(anon_maps == 1 && file_maps == 1 - pure);
            printf("private RW bss page=%llu pure=%u old_write_calls=%llu new_write_calls=%u bytes=%llu\n",
                   (unsigned long long)page, pure,
                   (unsigned long long)((context.object.ph[0].memsz - context.object.ph[0].filesz + 255) / 256),
                   copies, (unsigned long long)copied_bytes);
            release();
        }
        reset(page, 0, 100, 300, 6); reserve();
        assert(!map_segment(&context, image.bias, 0, 0) && copied_bytes == 200 && !anon_maps);
        check_bytes(); release();
        for (unsigned flags = 4; flags <= 5; flags++) {
            reset(page, 0, 100, 2 * page, flags); reserve();
            assert(!map_segment(&context, image.bias, 0, 0));
            assert(copied_bytes == 2 * page - 100 && !anon_maps);
            check_bytes(); release();
        }
    }
    puts("4/16/64 KiB, bias alignment, nonzero low, page guards, file prefixes and BSS: PASS");
    for (unsigned fail = 1; fail <= 2; fail++) {
        reset(4096, 0, 100, 8192, 6); reserve(); fail_map_at = fail;
        assert(map_segment(&context, image.bias, 0, 0) == -ENOMEM);
        u64 base = image.map, length = image.length;
        unmap_error = -EINTR;
        assert(image_unmap(&image) == -EINTR && image.map == base && image.length == length && memory);
        unmap_error = 0; release();
    }
    reset(4096, 0, 100, 8192, 6); reserve(); copy_error = -EFAULT;
    assert(map_segment(&context, image.bias, 0, 0) == -EFAULT && image.map && memory); release();
    reset(4096, 0, 100, 8192, 6); reserve();
    const u64 wants[] = {image.map - 4096, image.map + image.length, image.map + 1};
    for (unsigned i = 0; i < 3; i++)
        assert(map_fixed(&image, wants[i], &file, 4096, 1, 0, 0) < 0 && !maps);
    assert(map_fixed(&image, image.map, &file, 0, 1, 0, 0) == -EINVAL && !maps);
    assert(map_fixed(&image, image.map, &file, 4096, 7, 0, 0) == -EINVAL && !maps);
    assert(map_fixed(&image, image.map, &file, 4096, 1, 1, 0) == -EINVAL && !maps);
    assert(map_fixed(&image, image.map, NULL, 4096, 3, 4096, 0) == -EINVAL && !maps);
    assert(map_fixed(&image, image.map, &file, 4096, 1, 0x8000000000000000ULL, 0) == -EFAULT && !maps);
    assert(map_segment(&context, image.bias, KE_PHNUM, 0) == -ENOEXEC && !maps);
    assert(map_segment(&context, image.bias + image.length, 0, 0) == -EFAULT && !maps);
    context.object.ph[0].memsz = UINT64_MAX;
    assert(map_segment(&context, image.bias, 0, 0) == -ENOEXEC && !maps); release();
    u64 a = 0, b = 0, c = 0;
    reset(4096, 0, 100, 8192, 6); reserve_error = -ENOMEM;
    assert(map_reserve(&context, &a, &b, &c) == -ENOMEM && !image.map && !memory);
    reset(4096, 0, 100, 8192, 6); context.object.alignment = 3;
    assert(map_reserve(&context, &a, &b, &c) == -ENOEXEC && !reserves);
    reset(4096, 0, 100, 8192, 6); context.object.low = 1;
    assert(map_reserve(&context, &a, &b, &c) == -ENOEXEC && !reserves);
    reset(4096, 0, 100, 8192, 6); context.object.alignment = 1ULL << 63;
    assert(map_reserve(&context, &a, &b, &c) == -E2BIG && !reserves);
    puts("API bounds before mmap, no W+X, ENOMEM/copy failure, retryable release ownership: PASS");
    return 0;
}
'''
body = "\n".join(function(name) for name in (
    "static u64 file_backed_length(", "static long map_fixed(", "static unsigned segment_prot(",
    "static int map_reserve(", "static int map_segment(", "static long image_unmap(struct kclf_manual_image *m)\n{"))
with tempfile.TemporaryDirectory(prefix="kclf-manual-mapping-") as directory:
    test, exe = Path(directory) / "test.c", Path(directory) / "test"
    test.write_text(PRELUDE + body + MAIN)
    subprocess.run(["gcc", "-std=gnu11", "-DKCLF_ELF_HOST", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", str(MODULE),
                    str(test), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
