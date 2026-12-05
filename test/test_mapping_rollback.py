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
#ifndef KCLF_GHOST_FALLBACK
#define KCLF_GHOST_FALLBACK 1
#endif
struct file { int refs; } original, shared, legacy;
struct kclf_ghost { int tag; } ghost_a, ghost_b;
struct ke_object { int valid; };
struct ke_io { int (*read)(void *, u64, void *, unsigned long); };
struct kclf_manual_image { u64 map, length; struct file *backing; struct kclf_ghost *ghost; };
struct kclf_req { struct kclf_manual_image *image; const char *path; char err[64]; };
struct km_context {
    struct ke_object object;
    struct ke_io io;
    struct kclf_req *r;
    struct file *file;
    const void *snapshot;
    unsigned long file_size;
};
static int kclf_page_size = 4096, kclf_tmp_backing = 1, kclf_ghost_ok = 1;
static int headers, layouts, stages, retain, reject, shared_success;
static int ghosts, ghost_result, ghost_unmaps;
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
static long kclf_ghost_release(struct kclf_ghost *g) {
    assert(g && g->tag == 7);
    if (ghost_unmaps) return -EAGAIN; /* retain ownership for a later retry */
    ghosts--; g->tag = 0; return 0;
}
static int map_ghost_image(struct km_context *c) {
    ghosts++; c->r->image->ghost = &ghost_a; ghost_a.tag = 7;
    c->r->image->map = 0x7000;
    if (ghost_result) return ghost_result;
    c->r->image->length = 0x4000;
    return 0;
}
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
    headers = layouts = stages = ghosts = ghost_unmaps = 0;
    retain = mode == 1; reject = mode == 2; shared_success = (mode == 3 || mode == 5);
    kclf_ghost_ok = mode >= 4;
    /* 4: the window installs; 5: it fails and is released; 6: it fails and the
     * release itself is contended, so the image keeps ownership of it. */
    ghost_result = mode >= 5 ? -ENOMEM : 0;
    ghost_unmaps = mode == 6;
    int rc = map_image(&c);
    if (mode == 4) {
        assert(!rc && ghosts == 1 && m.ghost == &ghost_a && m.map == 0x7000 && m.length == 0x4000);
        assert(original.refs == 1 && !stages && !layouts);
    } else if (mode == 5 && !KCLF_GHOST_FALLBACK) {
        assert(rc == -ENOMEM && ghosts == 1 && m.ghost == &ghost_a && !stages && !layouts);
        assert(original.refs == 1);
    } else if (mode == 5) {
        assert(!rc && ghosts == 0 && !m.ghost && !m.map && !stages && !layouts);
        assert(!original.refs && shared.refs == 1);
    } else if (mode == 6) {
        assert(rc == -ENOMEM && ghosts == 1 && m.ghost == &ghost_a && !layouts && !stages);
        assert(original.refs == 1);
    } else if (mode == 3) {
        assert(!rc && !original.refs && shared.refs == 1 && !stages && !layouts && !ghosts);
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
    for (int mode = 0; mode < 7; mode++) run(mode);
    puts("mapping rollback: vma-less first, released failed window, retained failed unmap, fresh parser state, strict policy, file references: PASS");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="kclf-map-rollback-") as directory:
    path, exe = Path(directory) / "test.c", Path(directory) / "test"
    path.write_text(PRELUDE + function + MAIN)
    for fallback in (0, 1):
        for ghost in (0, 1):
            subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
                            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                            f"-DKCLF_SME_FALLBACK={fallback}", f"-DKCLF_GHOST_FALLBACK={ghost}",
                            str(path), "-o", str(exe)], check=True)
            subprocess.run([str(exe)], check=True)
