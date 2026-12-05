#!/usr/bin/env python3
"""Production staging / shared-code-mapping fault tests (ASan/UBSan, no device)."""
from pathlib import Path
import subprocess
import tempfile

module = Path(__file__).resolve().parents[1]
header = (module / "kclf_internal.h").read_text()
stage = header[header.index("struct kclf_stage_segment"):header.index("/* Policy when the synthesized")]
backing = (module / "kclf_file.c").read_text()
backing = backing[backing.index("int kclf_tmp_path("):]
execution = (module / "kclf_exec.c").read_text()
mapping = execution[execution.index("long kclf_map_file_code("):
                    execution.index("/* bounded, NUL terminated user string")]
manual = (module / "kclf_manual.c").read_text()
reap = manual[manual.index("void kclf_manual_reap("):manual.index("int kclf_manual_busy(")]
shutdown = manual[manual.index("int kclf_manual_shutdown("):]
status = manual[manual.index("int kclf_manual_status("):manual.index("int kclf_manual_shutdown(")]
prelude = r'''
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define KCLF_PATH_MAX 256
#define KCLF_MAX_REQ 4
#define KE_PHNUM 64
''' + stage + r'''
#define KCLF_O_RDONLY 0
#define KCLF_PROT_READ 1
#define KCLF_PROT_WRITE 2
#define KCLF_PROT_EXEC 4
#define KCLF_MAP_SHARED 1
#define KCLF_MAP_PRIVATE 2
#define KCLF_STAGE_CHUNK 65536
static int kclf_page_size = 4096;
static const u8 kclf_stage_zero[256];
#define FILE_MAX (256 * 1024)
struct file {
    int refs;
    unsigned long size;
    char name[64];
    unsigned char data[FILE_MAX];
};
struct pid { int unused; } owner;
#define KM_IMAGES 3
#define KM_BUSY 1
#define KM_LIVE 2
#define KM_NODELETE_ELF 1
#define KM_NODELETE_EMUTLS 2
#define KM_NODELETE_TLS 4
struct kclf_manual_image {
    int state; struct file *backing; struct pid *owner; u64 mm;
    u64 id, map, length; unsigned refs; int original_tid, hdr_kept, nodelete;
    u8 shared_backing, tls_native;
    struct kclf_ghost *ghost, *tls_code_ghost, *tls_map_ghost;
    char path[KCLF_PATH_MAX];
} images[KM_IMAGES];
static int ghost_discards;
static long kclf_ghost_discard(struct kclf_ghost *g) { if (g) ghost_discards++; return 0; }
#define logke(...) ((void)0)
static int image_discard(struct kclf_manual_image *m) {
    kclf_ghost_discard(m->tls_map_ghost);
    kclf_ghost_discard(m->tls_code_ghost);
    kclf_ghost_discard(m->ghost);
    m->tls_map_ghost = m->tls_code_ghost = m->ghost = 0;
    m->map = m->length = 0;
    return 0;
}
static int registry_depth, lock_failure, owner_puts;
static int lock_registry(void) { if (lock_failure) return 0; assert(!registry_depth); registry_depth++; return 1; }
static void unlock_registry(void) { assert(registry_depth == 1); registry_depth--; }
static int kclf_process_mm_alive(struct pid *p, u64 mm) { assert(p == &owner && registry_depth); return mm == 1; }
static void put_pid(struct pid *p) { assert(p == &owner); owner_puts++; }
static u8 data[200003], code[65536], tiny_code[64], copy_sink[65536];
static int kclf_tmp_backing = 1;
static int creates, writes, puts_count, opens, maps, copies, unmaps, written;
static unsigned long max_write;
static int create_error, write_error, map_error, copy_error, bad_write, bad_range, unmap_error;
static int short_write, position_write;
static unsigned long quantum, refused_offset;
static char last_name[64];
static struct file staged, original;
static u64 rng = 0x9e3779b97f4a7c15ULL;
static int fixed_rng;
static u64 fixed_draw;
static u64 get_random_u64(void) {
    if (fixed_rng) return fixed_draw;
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return rng;
}
static int kclf_scnprintf(char *out, int len, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int n = vsnprintf(out, (size_t)len, fmt, ap); va_end(ap);
    return n < len ? n : len - 1;
}
static struct file *create(const char *name, loff_t size, unsigned long flags) {
    assert(!flags && size > 0 && (unsigned long)size <= FILE_MAX);
    creates++;
    strncpy(last_name, name, sizeof(last_name) - 1);
    if (create_error) return (void *)(intptr_t)create_error;
    assert(!staged.refs);
    staged.refs = 1; staged.size = (unsigned long)size;
    memset(staged.data, 0xee, sizeof(staged.data));
    strncpy(staged.name, name, sizeof(staged.name) - 1);
    return &staged;
}
static long write_file(struct file *f, const void *bytes, unsigned long n, loff_t *pos) {
    assert(f == &staged && f->refs && n <= 65536 && *pos >= 0);
    assert((unsigned long)*pos <= f->size && n <= f->size - (unsigned long)*pos);
    writes++;
    if (n > max_write) max_write = n;
    if (write_error && writes == 2) return write_error;
    if (bad_write == 1) return 0;
    if (bad_write == 2) return (long)n + 1;
    if (bad_write == 3) return (long)n;
    if (short_write && writes == 1) n = n > 1 ? n - 1 : 0;
    if (n > quantum) n = quantum;
    memcpy(f->data + *pos, bytes, n);
    written += (int)n;
    *pos += (loff_t)n;
    if (position_write) *pos += 1;
    return (long)n;
}
static void put(struct file *f) { assert(f->refs > 0 && !registry_depth); f->refs--; puts_count++; }
static struct file *open_file(const char *path, int flags, unsigned short mode) {
    assert(!strcmp(path, "/ordinary/payload.so") && !flags && !mode);
    opens++; original.refs++; return &original;
}
static u64 map_file(void *file, u64 at, u64 size, unsigned long prot, unsigned long flags, u64 offset) {
    struct file *f = file;
    (void)offset;
    assert(f && f->refs && !at && size >= 4096 && size <= 65536);
    assert(prot == 5 && flags == 2 && !offset); maps++;
    return map_error ? (u64)(long)map_error : 0x100000;
}
static u64 map_shared(void *file, u64 at, u64 size, unsigned long prot, unsigned long flags, u64 offset) {
    struct file *f = file;
    assert(f && f->refs && !at && size >= 4096 && size <= 65536);
    assert((prot & 7) == 5 && flags == KCLF_MAP_SHARED);
    assert(!(offset & 4095) && offset + size <= f->size);
    maps++; refused_offset = (unsigned long)offset;
    return map_error ? (u64)(long)map_error : 0x200000;
}
static int unmap(unsigned long addr, size_t n) {
    assert((addr == 0x100000 || addr == 0x200000) && n); unmaps++; return unmap_error;
}
static int kclf_uwr_force(u64 at, const void *bytes, int n) {
    assert(at == 0x100000 && (bytes == code || bytes == tiny_code) && n > 0 && n <= 65536);
    if (bytes == tiny_code) assert(n == sizeof(tiny_code));
    memcpy(copy_sink, bytes, (size_t)n); copies++;
    return copy_error;
}
static int kclf_user_range(u64 at, u64 len) { assert(at && len); return !bad_range; }
static int kclf_is_err(const void *p) { return (uintptr_t)p >= (uintptr_t)-4095; }
static struct {
    struct file *(*shmem_file_setup)(const char *, loff_t, unsigned long);
    long (*kernel_write)(struct file *, const void *, unsigned long, loff_t *);
    void (*fput)(struct file *);
    struct file *(*filp_open)(const char *, int, unsigned short);
    u64 (*vm_mmap)(void *, u64, u64, unsigned long, unsigned long, u64);
    int (*vm_munmap)(unsigned long, size_t);
    void (*put_pid)(struct pid *);
} kclf_ks = { create, write_file, put, open_file, map_file, unmap, put_pid };
static void reset(void) {
    assert(!staged.refs && !original.refs);
    memset(staged.data, 0, sizeof(staged.data));
    memset(staged.name, 0, sizeof(staged.name));
    memset(last_name, 0, sizeof(last_name));
    creates = writes = puts_count = opens = maps = copies = unmaps = written = 0;
    max_write = 0; refused_offset = 0;
    create_error = write_error = map_error = copy_error = bad_write = bad_range = 0;
    unmap_error = 0;
    short_write = position_write = 0;
    quantum = 65536; kclf_tmp_backing = 1;
    kclf_ks = (typeof(kclf_ks)){ create, write_file, put, open_file, map_file, unmap, put_pid };
}
static int letter_name(const char *name) {
    size_t i, n = strlen(name);
    if (strncmp(name, "memfd:", 6) || n < 15 || n > 25) return 0;
    for (i = 6; i < n; i++)
        if (!(name[i] >= 'a' && name[i] <= 'z')) return 0;
    return 1;
}
static int all_zero(const unsigned char *p, unsigned long n) {
    for (unsigned long i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}
'''
main = r'''
static struct kclf_stage_plan plan_a, plan_b;
static void build_plan_a(void) {
    memset(&plan_a, 0, sizeof(plan_a));
    plan_a.nseg = 2;
    plan_a.seg[0] = (struct kclf_stage_segment){.src_off = 0, .dst_off = 4096, .filesz = 300,
                                                .memsz = 4096, .map_len = 4096, .prot = 5};
    plan_a.seg[1] = (struct kclf_stage_segment){.src_off = 4096, .dst_off = 16384, .filesz = 4196,
                                                .memsz = 12288, .map_len = 12288, .prot = 6};
    plan_a.header_off = 4096;
    plan_a.header_len = 64;
    plan_a.tls_code_off = 28672;
    for (unsigned i = 0; i < KCLF_MAX_REQ; i++) plan_a.tramp_off[i] = 32768 + (u64)i * 4096;
    plan_a.file_size = 32768 + KCLF_MAX_REQ * 4096;
}
static void build_plan_b(void) {
    /* A pure read-only segment with a .bss tail: content is zero through the
     * hole but no page is materialized for it. */
    memset(&plan_b, 0, sizeof(plan_b));
    plan_b.nseg = 1;
    plan_b.seg[0] = (struct kclf_stage_segment){.src_off = 0, .dst_off = 8192, .filesz = 200,
                                                .memsz = 20480, .map_len = 20480, .prot = 5};
    plan_b.tls_code_off = 28672;
    for (unsigned i = 0; i < KCLF_MAX_REQ; i++) plan_b.tramp_off[i] = 32768 + (u64)i * 4096;
    plan_b.file_size = 32768 + KCLF_MAX_REQ * 4096;
}
int main(void) {
    struct file *f;
    u64 address;
    const char *path = "/data/local/tmp/nested/payload.so";
    for (unsigned i = 0; i < sizeof(data); i++) data[i] = (u8)(i * 13 + 7);
    assert(kclf_tmp_path(path) && !kclf_tmp_path(NULL));
    assert(!kclf_tmp_path("/data/local/tmpx/payload.so") && !kclf_tmp_path("/data/local/tmp/"));

    /* Reject the entire overflowing interval before issuing any I/O. */
    reset();
    assert(kclf_write_file(&staged, INT64_MAX, data, 1) == -EINVAL && !writes);
    assert(kclf_write_file(&staged, INT64_MAX - 1, data, 2) == -EINVAL && !writes);
    assert(kclf_write_file(&staged, 1, data, UINT64_MAX) == -EINVAL && !writes);
    assert(kclf_zero_file(&staged, INT64_MAX - 4096, 8192) == -EINVAL && !writes);
    assert(kclf_zero_file(&staged, UINT64_MAX, 2) == -EINVAL && !writes);

    /* Exercise every allowed length and letter, plus exact-buffer canaries. */
    fixed_rng = 1;
    for (fixed_draw = 0; fixed_draw < 11 * 26; fixed_draw++) {
        char guarded[28];
        memset(guarded, '#', sizeof(guarded));
        stage_name(guarded + 1);
        assert(guarded[0] == '#' && guarded[27] == '#');
        assert(letter_name(guarded + 1));
        assert(strlen(guarded + 1) == 6 + 9 + fixed_draw % 11);
    }
    fixed_draw = UINT64_MAX;
    char boundary[26];
    stage_name(boundary);
    assert(letter_name(boundary));
    fixed_rng = 0;

    /* --- random anonymous-file name and whole-snapshot staging --- */
    reset(); kclf_tmp_backing = 0;
    assert(kclf_stage_tmp_file(path, data, sizeof(data), &f) == -EOPNOTSUPP && !f && !creates);
    reset(); kclf_ks.kernel_write = NULL;
    assert(kclf_stage_tmp_file(path, data, sizeof(data), &f) == -EOPNOTSUPP && !f && !creates);
    reset(); create_error = -ENOMEM;
    assert(kclf_stage_tmp_file(path, data, sizeof(data), &f) == -ENOMEM && !f && !puts_count);
    for (int fault = 1; fault <= 3; fault++) {
        reset(); bad_write = fault;
        assert(kclf_stage_tmp_file(path, data, sizeof(data), &f) == -EIO && !f && puts_count == 1);
    }
    reset(); write_error = -ENOSPC;
    assert(kclf_stage_tmp_file(path, data, sizeof(data), &f) == -ENOSPC && !f && puts_count == 1);
    reset(); short_write = 1;
    assert(!kclf_stage_tmp_file(path, data, 4096, &f) && f == &staged && writes == 2);
    put(f);
    reset(); position_write = 1;
    assert(kclf_stage_tmp_file(path, data, 4096, &f) == -EIO && !f && puts_count == 1);
    reset(); assert(kclf_stage_tmp_file(path, NULL, 16, &f) == -EINVAL);
    reset(); assert(kclf_stage_tmp_file(path, data, 0, &f) == -EINVAL);
    reset(); assert(kclf_stage_tmp_file("/ordinary/payload.so", data, 16, &f) == -EINVAL);
    for (unsigned chunk = 17; chunk <= 65536; chunk = 65536) {
        char first[64];
        reset(); quantum = chunk;
        assert(!kclf_stage_tmp_file(path, data, sizeof(data), &f));
        assert(f == &staged && f->refs == 1 && !puts_count && max_write == 65536);
        assert(letter_name(last_name) && letter_name(f->name));
        assert(!strstr(f->name, "payload") && !strstr(f->name, "kclf") && !strstr(f->name, "tmp"));
        strcpy(first, f->name);
        assert(!memcmp(data, f->data, sizeof(data)));
        /* Every load obtains a fresh name, including a repeated load. */
        put(f); reset();
        assert(!kclf_stage_tmp_file(path, data, 16, &f) && strcmp(first, f->name));
        put(f);
        if (chunk == 65536) break;
    }
    reset(); assert(!kclf_stage_tmp_file("/data/local/tmp/x.so", data, 4096, &f));
    assert(f == &staged && written == 4096 && !memcmp(data, f->data, 4096)); put(f);

    /* --- plan validation and segment staging --- */
    build_plan_a();
    reset(); assert(!kclf_stage_tmp_image(path, data, 16384, &plan_a, &f));
    assert(f == &staged && f->refs == 1 && f->size == plan_a.file_size && letter_name(last_name));
    /* PT_LOAD file content, including the leading page prefix. */
    assert(!memcmp(f->data + 4096 + 64, data + 64, 300 - 64));
    /* ELF/program headers are dropped in the file before the mapping exists. */
    assert(all_zero(f->data + 4096, 64));
    assert(!memcmp(f->data + 16384, data + 4096, 4196));
    /* writable .bss tail is materialized zero; the gap pages keep the file hole */
    assert(all_zero(f->data + 16384 + 4196, 12288 - 4196));
    /* Pages outside every segment and outside the code slots are never written;
     * in the real file they are a hole and read as zero. */
    assert(f->data[0] == 0xee && f->data[8192] == 0xee);
    assert(f->data[28672] == 0xee && f->data[f->size - 1] == 0xee);
    assert(written == 300 + 12288 + 64);
    put(f);
    build_plan_b();
    reset(); assert(!kclf_stage_tmp_image(path, data, 4096, &plan_b, &f));
    assert(written == 200 && !memcmp(f->data + 8192, data, 200));
    /* a read-only .bss tail stays a file hole; no page is materialized for it */
    assert(f->data[8392] == 0xee && f->data[8192 + 20480 - 1] == 0xee);
    put(f);
    /* keepelf: no header extent is passed, so nothing is dropped. */
    build_plan_a(); plan_a.header_len = 0;
    reset(); assert(!kclf_stage_tmp_image(path, data, 16384, &plan_a, &f));
    assert(!memcmp(f->data + 4096, data, 300)); put(f);

    /* one malformed field per run must be rejected before any write */
    build_plan_a(); plan_a.seg[0].dst_off = 4097;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.seg[1].dst_off = 4096; /* overlaps the first segment */
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.seg[0].filesz = 4097;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.seg[0].src_off = 16384;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.file_size = 4096 * 8;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.nseg = 0;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.tls_code_off = plan_a.file_size - 1024;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.tls_code_off = UINT64_MAX - 4095;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.tls_code_off++;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.tls_code_off = plan_a.seg[1].dst_off;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.tramp_off[1] = plan_a.tramp_off[0];
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.tramp_off[0] = plan_a.tls_code_off;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.seg[0].memsz = UINT64_MAX;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.tramp_off[KCLF_MAX_REQ - 1] = plan_a.file_size;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.header_off = plan_a.file_size - 16;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EINVAL && !creates);
    build_plan_a(); plan_a.file_size = KCLF_STAGE_MAX + 4096;
    reset(); assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -E2BIG && !creates);
    reset(); assert(kclf_stage_tmp_image(path, NULL, 8192, &plan_a, &f) == -EINVAL);
    build_plan_a();
    reset(); assert(kclf_stage_tmp_image("/ordinary/payload.so", data, 16384, &plan_a, &f) == -EINVAL);
    reset(); kclf_tmp_backing = 0;
    assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EOPNOTSUPP && !creates);
    reset(); short_write = 1;
    /* a short kernel_write is retried at the advanced position, never a gap */
    assert(!kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) && !puts_count && f == &staged);
    assert(f->data[4096] == 0 && !memcmp(f->data + 16384, data + 4096, 4196));
    put(f);
    reset(); write_error = -EIO;
    assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -EIO && !f && puts_count == 1);
    reset(); create_error = -ENOSPC;
    assert(kclf_stage_tmp_image(path, data, 16384, &plan_a, &f) == -ENOSPC && !f && !puts_count);

    /* --- private COW code page (legacy and fallback path) --- */
    reset(); assert(!kclf_stage_tmp_file(path, data, sizeof(data), &f));
    for (u64 page = 4096; page <= 65536; page *= 4) {
        address = 0;
        assert(!kclf_map_file_code(f, path, code, page, page, &address) && address == 0x100000);
        assert(f->refs == 1 && !opens && !puts_count);
    }
    put(f);
    reset();
    assert(!kclf_map_file_code(NULL, "/ordinary/payload.so", code, 4096, 4096, &address));
    assert(opens == 1 && puts_count == 1 && copies == 1 && !original.refs);
    for (int fault = 0; fault < 3; fault++) {
        reset(); assert(!kclf_stage_tmp_file(path, data, 4096, &f)); address = 0;
        if (!fault) map_error = -EACCES;
        if (fault == 1) copy_error = -EFAULT;
        if (fault == 2) bad_range = 1;
        assert(kclf_map_file_code(f, path, code, 16384, 16384, &address) < 0 && !address);
        assert(unmaps == (fault != 0) && !puts_count && f->refs == 1);
        put(f);
    }

    /* Bounded code blob: copying page bytes would overread a TLS runtime. */
    reset(); assert(!kclf_stage_tmp_file(path, data, sizeof(data), &f));
    for (u64 page = 4096; page <= 65536; page *= 4) {
        assert(!kclf_map_file_code(f, path, tiny_code, sizeof(tiny_code), page, &address));
        assert(kclf_map_file_code(f, path, tiny_code, 0, page, &address) == -EINVAL);
        assert(kclf_map_file_code(f, path, tiny_code, page + 1, page, &address) == -EINVAL);
    }
    put(f);

    /* --- shared read+execute code page --- */
    reset(); assert(!kclf_stage_tmp_file(path, data, 4096, &f));
    copy_error = -EFAULT; unmap_error = -ENOMEM; address = 0;
    assert(kclf_map_file_code(f, path, code, 4096, 4096, &address) == -EFAULT);
    assert(address == 0x100000 && unmaps == 1); /* caller must retry teardown */
    unmap_error = 0; assert(!unmap(address, 4096)); put(f);

    build_plan_a();
    reset(); assert(!kclf_stage_tmp_image(path, data, 16384, &plan_a, &f));
    kclf_ks.vm_mmap = map_shared;
    for (unsigned slot = 0; slot < KCLF_MAX_REQ; slot++) {
        address = 0;
        assert(!kclf_map_shared_code(f, plan_a.tramp_off[slot], 4096, &address) && address == 0x200000);
        assert(map_error == 0 && refused_offset == plan_a.tramp_off[slot]);
        assert(f->refs == 1 && !puts_count && !unmaps);
    }
    /* 16/64 KiB page sizes map at an offset aligned to that page. */
    for (u64 page = 8192; page <= 16384; page *= 2) {
        u64 off = (plan_a.tls_code_off + page - 1) & ~(page - 1);
        address = 0;
        assert(!kclf_map_shared_code(f, off, page, &address) && address == 0x200000);
        assert(refused_offset == off);
    }
    address = 0;
    assert(!kclf_map_shared_code(f, plan_a.tls_code_off, 4096, &address) && address == 0x200000);
    address = 0; map_error = -EACCES;
    assert(kclf_map_shared_code(f, plan_a.tramp_off[0], 4096, &address) == -EACCES && !address);
    map_error = 0; bad_range = 1; address = 0;
    assert(kclf_map_shared_code(f, plan_a.tramp_off[0], 4096, &address) == -EFAULT && !address && unmaps == 1);
    bad_range = 0; address = 0;
    assert(kclf_map_shared_code(f, 4096 + 512, 4096, &address) == -EINVAL); /* unaligned slot */
    assert(kclf_map_shared_code(f, 0, 1024, &address) == -EINVAL); /* below the minimum page */
    assert(kclf_map_shared_code(NULL, 4096, 4096, &address) == -EINVAL);
    assert(kclf_map_shared_code(f, 4096, 4096, NULL) == -EINVAL);
    unmap_error = -ENOMEM; bad_range = 1; address = 0;
    assert(kclf_map_shared_code(f, 4096, 4096, &address) == -EFAULT && address == 0x200000);
    unmap_error = 0; assert(!unmap(address, 4096));
    put(f);
    kclf_ks.vm_mmap = map_file;

    /* --- image lifetime (reap/shutdown/status) --- */
    reset();
    staged.refs = 3;
    for (int i = 0; i < KM_IMAGES; i++)
        images[i] = (struct kclf_manual_image){.state=i + 1, .backing=&staged, .owner=&owner, .mm=2};
    lock_failure = 1; kclf_manual_reap(); assert(!puts_count && staged.refs == 3);
    lock_failure = 0; kclf_manual_reap();
    assert(puts_count == 2 && owner_puts == 2 && staged.refs == 1 && images[0].state == KM_BUSY);
    assert(!images[1].backing && !images[2].backing);
    images[0].state = 2; images[0].mm = 1;
    kclf_manual_reap(); assert(puts_count == 2 && staged.refs == 1);
    assert(kclf_manual_shutdown() == 1 && puts_count == 3 && owner_puts == 3 && !staged.refs);
    assert(!kclf_manual_shutdown() && puts_count == 3);
    reset();
    for (int i = 0; i < 2; i++) {
        images[i].state = KM_LIVE; images[i].backing = &staged;
        images[i].id = images[i].map = images[i].length = UINT64_MAX;
        images[i].refs = UINT32_MAX; images[i].original_tid = INT32_MIN;
        images[i].nodelete = KM_NODELETE_ELF | KM_NODELETE_EMUTLS;
        images[i].shared_backing = i;
        memset(images[i].path, 'a', KCLF_PATH_MAX - 1);
    }
    char report[600];
    int used = kclf_manual_status(report, sizeof(report), 0);
    assert(used > 400 && used < (int)sizeof(report) && strstr(report, "backing=memfd shared=no ghost=no\n"));
    assert(strstr(report, "next=1 (use images,1)\n"));
    used = kclf_manual_status(report, sizeof(report), 1);
    assert(used > 400 && used < (int)sizeof(report) && strstr(report, "backing=memfd shared=yes ghost=no\n"));
    assert(!strstr(report, "next="));
    memset(images, 0, sizeof(images));
    puts("staging name: memfd: + 9..19 lowercase ASCII letters, all lengths/letters, NUL and bounds: PASS");
    puts("whole-snapshot staging: exact bounded copy, short writes, faults, policy denial, references: PASS");
    puts("image staging: segment layout, header scrub, materialized writable tail, holes, limits, rollback: PASS");
    puts("code pages: private COW and shared read+execute mappings, faults, offsets, 4K/16K/64K: PASS");
    puts("image lifetime: busy/live/dead images, abandoned reap, forced shutdown, exact-once fput outside lock: PASS");
    puts("image status: backing/shared fields and maximum path/numeric fields complete across pagination: PASS");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="kclf-file-") as directory:
    source = Path(directory) / "test.c"
    executable = Path(directory) / "test"
    source.write_text(prelude + backing + mapping + reap + shutdown + status + main)
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(source),
                    "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
