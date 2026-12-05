#!/usr/bin/env python3
"""Run production code-slot and teardown functions with deterministic failures."""
from pathlib import Path
import re
import subprocess
import tempfile

MODULE = Path(__file__).resolve().parents[1]


def function(source, name):
    match = re.search(r"^(?:int|void|long) " + name + r"\([^\n]*\)\n\{", source, re.M)
    assert match, name
    opening = source.index("{", match.start())
    depth = 0
    for i in range(opening, len(source)):
        depth += (source[i] == "{") - (source[i] == "}")
        if not depth:
            return source[match.start():i + 1]
    raise AssertionError(name)


PRELUDE = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define KCLF_MAX_REQ 4
#define KCLF_F_LINKER 1
#define KM_BUSY 1
#define current ((void *)1)
struct mm_struct { int unused; } mm;
struct kclf_vma { u64 start; };
struct kclf_manual_image {
    int state, shared_backing;
    u32 tramp_used;
    u64 tramp_off[KCLF_MAX_REQ];
};
struct kclf_req {
    int flags, code_shared;
    struct kclf_manual_image *image;
    u32 code_slot;
    struct kclf_ghost *map_ghost, *code_ghost;
    u64 code_file_off, code_addr, code_len, map_addr, map_len, param_addr, err_user;
    char err[64];
};
static int locked, lock_failure, unmaps, unmap_failure, commits;
static int lock_registry(void) {
    if (lock_failure) return 0;
    assert(!locked); locked = 1; return 1;
}
static void unlock_registry(void) { assert(locked); locked = 0; }
static u64 get_random_u64(void) { return 2; }
static struct mm_struct *kclf_task_mm(void *task) { assert(task == current); return &mm; }
static long kclf_vma_at(struct mm_struct *m, u64 at, struct kclf_vma *v, u64 buffer) {
    (void)at; (void)v; (void)buffer; assert(m == &mm); return -ENOENT;
}
static long kclf_urd_strs(u64 at, char *out, int n) { (void)at; (void)out; (void)n; return -EFAULT; }
static int ghost_release_failure;
static long kclf_ghost_release(struct kclf_ghost *g) { assert(g); return ghost_release_failure; }
static int unmap(u64 at, u64 n) {
    assert(at && n && !locked); unmaps++;
    return unmap_failure;
}
static struct { int (*vm_munmap)(u64, u64); } kclf_ks = { unmap };
static long kclf_manual_finish(struct kclf_req *r) {
    assert(!locked && !r->code_addr && !r->code_slot);
    assert(r->image && !r->image->tramp_used);
    commits++; r->image = NULL; return 0;
}
'''

MAIN = r'''
int main(void) {
    struct kclf_manual_image m = {.state = KM_BUSY, .shared_backing = 1,
                                 .tramp_off = {4096, 8192, 12288, 16384}};
    struct kclf_req r = {.image = &m};
    assert(!kclf_manual_code_slot(&r) && r.code_slot && m.tramp_used);
    u32 slot = r.code_slot, used = m.tramp_used;
    u64 offset = r.code_file_off;
    lock_failure = 1;
    kclf_manual_release_code(&r);
    assert(r.code_slot == slot && r.code_file_off == offset && r.code_shared);
    assert(m.tramp_used == used); /* keep both sides of ownership on contention */
    lock_failure = 0;
    kclf_manual_release_code(&r);
    assert(!r.code_slot && !r.code_shared && !r.code_file_off && !m.tramp_used);
    kclf_manual_release_code(&r); /* idempotent */
    for (int i = 0; i < 32; i++) {
        assert(!kclf_manual_code_slot(&r));
        kclf_manual_release_code(&r);
        assert(!r.code_slot && !m.tramp_used);
    }
    assert(!kclf_manual_code_slot(&r));
    r.code_addr = 0x10000; r.code_len = 4096;
    r.map_addr = 0x20000; r.map_len = 8192;
    unmap_failure = -ENOMEM;
    assert(kclf_exec_finish(&r, 0) == -ENOMEM);
    assert(r.code_addr && r.code_slot && m.tramp_used && !commits && unmaps == 1);
    unmap_failure = 0; lock_failure = 1;
    assert(kclf_exec_finish(&r, 0) == -EAGAIN);
    assert(!r.code_addr && r.code_slot && m.tramp_used && r.map_addr && !commits && unmaps == 2);
    lock_failure = 0;
    assert(!kclf_exec_finish(&r, 0));
    assert(!r.code_addr && !r.code_slot && !m.tramp_used && !r.image && !r.map_addr);
    assert(commits == 1 && unmaps == 3);
    puts("code lifetime: lock contention, retry, exact-once commit, unmap failure, repeated slot reuse: PASS");
    return 0;
}
'''

manual = (MODULE / "kclf_manual.c").read_text()
execution = (MODULE / "kclf_exec.c").read_text()
code = "\n".join((PRELUDE, function(manual, "kclf_manual_code_slot"),
                   function(manual, "kclf_manual_release_code"),
                   function(execution, "kclf_exec_finish"), MAIN))
with tempfile.TemporaryDirectory(prefix="kclf-lifetime-") as directory:
    source, executable = Path(directory) / "test.c", Path(directory) / "test"
    source.write_text(code)
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    str(source), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
