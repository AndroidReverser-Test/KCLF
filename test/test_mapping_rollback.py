#!/usr/bin/env python3
"""Production shared-to-private fallback: parser state and mapping ownership."""
from pathlib import Path
import subprocess
import tempfile

MODULE = Path(__file__).resolve().parents[1]
source = (MODULE / "kclf_manual.c").read_text()
function = source[source.index("static int map_image("):source.index("static int append_call(")]

PRELUDE = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint64_t u64;
struct file { int refs; } original, shared, legacy;
struct ke_object { int valid; };
struct ke_io { int (*read)(void *, u64, void *, unsigned long); };
struct kclf_manual_image { u64 map; struct file *backing; };
struct kclf_req { struct kclf_manual_image *image; const char *path; char err[64]; };
struct km_context {
    struct ke_object object;
    struct ke_io io;
    struct kclf_req *r;
    struct file *file;
    const void *snapshot;
    unsigned long file_size;
};
static int kclf_page_size = 4096, kclf_tmp_backing = 1;
static int headers, layouts, stages, retain, reject, shared_success;
#define logki(...) ((void)0)
static void kclf_set_err(struct kclf_req *r, const char *fmt, ...) { (void)r; (void)fmt; }
static int file_read(void *ctx, u64 at, void *out, unsigned long n) {
    (void)ctx; (void)at; (void)out; (void)n; return 0;
}
static int ke_headers(struct ke_io *io, u64 at, struct ke_object *o) {
    assert(io->read == file_read && !at);
    headers++; o->valid = 1; return 0;
}
static int ke_file_layout(struct ke_io *io, struct ke_object *o, unsigned long n, u64 page) {
    (void)io; assert(o->valid && n && page == 4096); return 0;
}
static int kclf_tmp_path(const char *path) { return !strcmp(path, "/data/local/tmp/payload.so"); }
static void put(struct file *f) { assert(f->refs == 1); f->refs--; }
static struct { void (*fput)(struct file *); } kclf_ks = { put };
static int map_shared_image(struct km_context *c) {
    c->r->image->backing = &shared; shared.refs = 1;
    /* A rejected ke_open may leave only partially parsed metadata. */
    c->object.valid = 0;
    c->r->image->map = retain ? 0x1000 : 0;
    if (shared_success) { put(c->file); c->file = &shared; return 0; }
    return -EACCES;
}
static int kclf_stage_tmp_file(const char *p, const void *data, unsigned long n, struct file **f) {
    assert(p && data && n); stages++;
    if (reject) return -ENOMEM;
    legacy.refs = 1; *f = &legacy; return 0;
}
static int map_layout(struct km_context *c, int mode) {
    assert(!mode && c->object.valid); layouts++; return 0;
}
'''

MAIN = r'''
static void run(int mode) {
    struct kclf_manual_image m = {0};
    struct kclf_req r = {.image = &m, .path = "/data/local/tmp/payload.so"};
    struct km_context c = {.r = &r, .file = &original, .snapshot = "data", .file_size = 4};
    original.refs = 1; shared.refs = legacy.refs = 0;
    headers = layouts = stages = 0;
    retain = mode == 1; reject = mode == 2; shared_success = mode == 3;
    int rc = map_image(&c);
    if (shared_success) {
        assert(!rc && !original.refs && shared.refs == 1 && !stages && !layouts);
    } else if (!KCLF_SME_FALLBACK || retain) {
        assert(rc == -EACCES && original.refs == 1 && shared.refs == 1 && !stages && !layouts);
        assert(!!m.map == retain);
    } else if (reject) {
        assert(rc == -ENOMEM && original.refs == 1 && !shared.refs && !legacy.refs && !layouts);
    } else {
        assert(!rc && headers == 2 && layouts == 1 && stages == 1);
        assert(!original.refs && !shared.refs && legacy.refs == 1 && m.backing == &legacy);
    }
}
int main(void) {
    for (int mode = 0; mode < 4; mode++) run(mode);
    puts("mapping rollback: fresh parser state, retained failed unmap, strict policy, file references: PASS");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="kclf-map-rollback-") as directory:
    path, exe = Path(directory) / "test.c", Path(directory) / "test"
    path.write_text(PRELUDE + function + MAIN)
    for fallback in (0, 1):
        subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        f"-DKCLF_SME_FALLBACK={fallback}", str(path), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
