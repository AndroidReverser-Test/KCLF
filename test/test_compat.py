#!/usr/bin/env python3
"""Exercise actual runtime compatibility selection with mock kernel accessors.

Optional argument: a saved device vmlinux BTF blob. This is a host test, not
a substitute for booting any of the tested kernel-version labels.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

MODULE = Path(__file__).resolve().parents[1]
source = (MODULE / "kclf_compat.c").read_text()
implementation = source[source.index("int kclf_regs_size;"):]
PRELUDE = r'''
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kclf_btf.h"
#include "test/btf_fixture.h"
#define VERSION(a,b,c) (((a) << 16) | ((b) << 8) | (c))
#define logki(...) ((void)0)
typedef uint64_t u64;
struct callback_head { int unused; } work;
struct mm_struct { int unused; } target_mm;
struct task_struct { unsigned char bytes[16384]; } mock_current;
#define current (&mock_current)
static struct task_struct *kclf_io_worker;
static struct mm_struct *kclf_io_mm;
static unsigned int kver;
static int kclf_mm_off = -1, gets, puts_count;
static unsigned char *btf;
static size_t btf_len;
static int cancel_symbol, missing_btf_boundary, lock_calls, wrapper_calls;
static struct callback_head *fake_cancel(struct task_struct *p, void (*fn)(struct callback_head *))
{ (void)p; (void)fn; return &work; }
static struct mm_struct *fake_get(struct task_struct *p) {
    assert(p == current); gets++;
    return kclf_io_worker == current ? NULL : &target_mm;
}
static void fake_put(struct mm_struct *mm) { assert(mm == &target_mm); puts_count++; }
static void fake_lock(void *p) { (void)p; lock_calls++; }
static void fake_mmap_lock(struct mm_struct *p) { assert(p == &target_mm); wrapper_calls++; }
typedef struct vm_area_struct *(*mock_find_vma_t)(struct mm_struct *, unsigned long);
typedef struct vm_area_struct *(*mock_find_vma_prev_t)(struct mm_struct *, unsigned long,
                                                       struct vm_area_struct **);
/* Non-NULL placeholders: the selection only tests for presence, never calls. */
#define MOCK_FIND_VMA ((mock_find_vma_t)(void *)1)
#define MOCK_FIND_VMA_PREV ((mock_find_vma_prev_t)(void *)1)
static struct {
    struct mm_struct *(*get_task_mm)(struct task_struct *);
    void (*mmput_async)(struct mm_struct *);
    void (*down_read)(void *), (*up_read)(void *);
    void (*down_write)(void *), (*up_write)(void *);
    void (*mmap_read_lock)(struct mm_struct *), (*mmap_read_unlock)(struct mm_struct *);
    mock_find_vma_t find_vma;
    mock_find_vma_prev_t find_vma_prev;
    void *apply_to_page_range;
    void *shmem_file_setup, *kernel_write;
    struct callback_head *(*task_work_cancel_func)(struct task_struct *, void (*)(struct callback_head *));
    void *task_work_cancel_match;
    bool (*task_work_cancel_object)(struct task_struct *, struct callback_head *);
} kclf_ks = { .get_task_mm = fake_get, .mmput_async = fake_put };
static unsigned long kclf_lookup(const char *name) {
    if (!strcmp(name, "task_work_cancel")) return cancel_symbol ? (unsigned long)fake_cancel : 0;
    if (!btf) return 0;
    if (!strcmp(name, "__start_BTF")) return missing_btf_boundary == 1 ? 0 : (unsigned long)btf;
    if (!strcmp(name, "__stop_BTF")) return missing_btf_boundary == 2 ? 0 : (unsigned long)(btf + btf_len);
    return 0;
}
'''
MAIN = r'''
static size_t regs_fixture(struct btf_fixture *f, int bad) {
    struct kclf_btf_header h = { .magic=0xeb9f, .version=1, .hdr_len=24 };
    unsigned e[18], word, small, array;
    const char *names[] = {"regs", "sp", "pc", "pstate", "orig_x0", "syscallno"};
    const unsigned offsets[] = {0, 248, 256, 264, 272, 280};
    memset(f, 0, sizeof(*f)); f->used = sizeof(h); f->string_used = 1;
    e[0] = 64; word = bf_type(f, "u64", 1, 8, 0, e, 1);
    e[0] = 32; small = bf_type(f, "u32", 1, 4, 0, e, 1);
    e[0] = word; e[1] = small; e[2] = bad == 1 ? 30 : 31;
    array = bf_type(f, "", 3, 0, 0, e, 3);
    for (unsigned i = 0; i < 6; i++) {
        e[i * 3] = bf_string(f, names[i]);
        e[i * 3 + 1] = i == 0 ? array : i == 5 || bad == (int)i + 1 ? small : word;
        e[i * 3 + 2] = offsets[i] * 8;
    }
    if (bad == 6) e[16] = 0; /* void syscall number at an otherwise correct offset */
    bf_type(f, "pt_regs", 4, 336, 6, e, 18);
    h.type_len = f->used - sizeof(h); h.str_off = h.type_len; h.str_len = f->string_used;
    memcpy(f->bytes, &h, sizeof(h)); memcpy(f->bytes + f->used, f->strings, f->string_used);
    return f->used + f->string_used;
}
static size_t vma_fixture(struct btf_fixture *f) {
    struct kclf_btf_header h = { .magic=0xeb9f, .version=1, .hdr_len=24 };
    unsigned int e[6], word, lock;
    memset(f, 0, sizeof(*f)); f->used = sizeof(h); f->string_used = 1;
    e[0] = 64;
    word = bf_type(f, "unsigned long", 1, 8, 0, e, 1);
    e[0] = bf_string(f, "vm_start"); e[1] = word; e[2] = 0;
    e[3] = bf_string(f, "vm_end"); e[4] = word; e[5] = 64;
    bf_type(f, "vm_area_struct", 4, 16, 2, e, 6);
    lock = bf_type(f, "rw_semaphore", 4, 16, 0, NULL, 0);
    e[0] = bf_string(f, "mmap_lock"); e[1] = lock; e[2] = 64;
    bf_type(f, "mm_struct", 4, 24, 1, e, 3);
    h.type_len = f->used - sizeof(h); h.str_off = h.type_len; h.str_len = f->string_used;
    memcpy(f->bytes, &h, sizeof(h));
    memcpy(f->bytes + f->used, f->strings, f->string_used);
    return f->used + f->string_used;
}
/* bad: 1 struct flags, 2 by-value write offset, 3 wrong arity, 4 missing writer,
 * 5/6 present setup/writer declarations that reference a non-prototype type. */
static size_t file_fixture(struct btf_fixture *f, int bad) {
    struct kclf_btf_header h = { .magic=0xeb9f, .version=1, .hdr_len=24 };
    unsigned int e[8] = {0}, file, pf, word, pw, byte, pc, pv, flags, proto;
    memset(f, 0, sizeof(*f)); f->used = sizeof(h); f->string_used = 1;
    file = bf_type(f, "file", 4, 32, 0, NULL, 0);
    pf = bf_type(f, "", 2, file, 0, NULL, 0);
    e[0] = 64; word = bf_type(f, "long", 1, 8, 0, e, 1);
    pw = bf_type(f, "", 2, word, 0, NULL, 0);
    e[0] = 8; byte = bf_type(f, "char", 1, 1, 0, e, 1);
    byte = bf_type(f, "", 10, byte, 0, NULL, 0);
    pc = bf_type(f, "", 2, byte, 0, NULL, 0);
    pv = bf_type(f, "", 2, 0, 0, NULL, 0);
    flags = bad == 1 ? bf_type(f, "vma_flags_t", 4, 16, 0, NULL, 0) : word;
    memset(e, 0, sizeof(e)); e[1] = pc; e[3] = word; e[5] = flags;
    proto = bf_type(f, "", 13, pf, bad == 3 ? 2 : 3, e, bad == 3 ? 4 : 6);
    bf_type(f, "shmem_file_setup", 12, bad == 5 ? word : proto, 1, NULL, 0);
    e[1] = pf; e[3] = pv; e[5] = word; e[7] = bad == 2 ? word : pw;
    proto = bf_type(f, "", 13, word, 4, e, 8);
    if (bad != 4) bf_type(f, "kernel_write", 12, bad == 6 ? word : proto, 1, NULL, 0);
    h.type_len = f->used - sizeof(h); h.str_off = h.type_len; h.str_len = f->string_used;
    memcpy(f->bytes, &h, sizeof(h));
    memcpy(f->bytes + f->used, f->strings, f->string_used);
    return f->used + f->string_used;
}
/* Anonymous GUP enum, with malformed/partial/vendor variants. */
static size_t gup_fixture(struct btf_fixture *f, unsigned force, int wide, int bad) {
    struct kclf_btf_header h = { .magic=0xeb9f, .version=1, .hdr_len=24 };
    unsigned e[6] = {0}, stride = wide ? 3 : 2;
    memset(f, 0, sizeof(*f)); f->used = sizeof(h); f->string_used = 1;
    e[0] = bf_string(f, "FOLL_WRITE"); e[1] = 1;
    e[stride] = bf_string(f, "FOLL_FORCE"); e[stride + 1] = force;
    if (bad == 1) e[stride + 1] = 0;
    if (bad == 2) e[stride + 1] = 3;
    if (bad == 3) e[stride + 1] = 1;
    if (bad == 6) e[2] = 1; /* enum64 exceeds unsigned int */
    if (bad == 8) e[stride + 1] = 0x80000000U;
    bf_type(f, "", wide ? 19 : 6, bad == 7 ? 2 : wide ? 8 : 4,
            bad == 4 ? 1 : 2, e, (bad == 4 ? 1 : 2) * stride);
    if (bad == 8) ((struct kclf_btf_type *)(f->bytes + sizeof(h)))->info |= 1U << 31;
    if (bad == 5) { /* conflicting duplicate declaration */
        e[stride + 1] = force << 1;
        bf_type(f, "", wide ? 19 : 6, wide ? 8 : 4, 2, e, 2 * stride);
    }
    h.type_len = f->used - sizeof(h); h.str_off = h.type_len; h.str_len = f->string_used;
    memcpy(f->bytes, &h, sizeof(h));
    memcpy(f->bytes + f->used, f->strings, f->string_used);
    return f->used + f->string_used;
}
static void reset(unsigned int version) {
    kver = version;
    kclf_mm_off = kclf_vma_start_off = kclf_vma_end_off = kclf_mmap_lock_off = -1;
    kclf_btf_ok = kclf_regs_size = kclf_vma_direct = kclf_wake_supported = 0;
    kclf_wake_abi = "version";
    kclf_ks.task_work_cancel_match = (void *)1;
    kclf_ks.task_work_cancel_func = NULL;
    kclf_ks.task_work_cancel_object = NULL;
    cancel_symbol = 1;
    kclf_ks.down_read = kclf_ks.up_read = fake_lock;
    kclf_ks.down_write = kclf_ks.up_write = fake_lock;
    kclf_ks.mmap_read_lock = kclf_ks.mmap_read_unlock = NULL;
    kclf_ks.find_vma = MOCK_FIND_VMA;
    kclf_ks.find_vma_prev = NULL;
    kclf_ks.apply_to_page_range = (void *)1;
    kclf_mm_pgd_off = kclf_mm_mmap_base_off = -1;
    kclf_ks.shmem_file_setup = kclf_ks.kernel_write = (void *)1;
    gets = puts_count = 0;
}
int main(int argc, char **argv) {
    const unsigned int versions[] = { VERSION(5,0,0), VERSION(5,4,0), VERSION(5,7,0), VERSION(5,8,0),
        VERSION(5,10,66), VERSION(5,11,0), VERSION(5,12,0), VERSION(5,13,0), VERSION(5,15,0), VERSION(5,19,0), VERSION(6,1,0), VERSION(6,2,0), VERSION(6,3,0), VERSION(6,6,0),
        VERSION(6,12,0), VERSION(6,15,0), VERSION(6,16,0), VERSION(6,18,0) };
    for (unsigned int i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
        reset(versions[i]);
        assert(!kclf_compat_init());
        assert(kclf_foll_write == 1 && kclf_foll_force == (kver >= VERSION(6,3,0) ? 8U : 16U));
        assert(!strcmp(kclf_gup_abi, "version"));
        assert(kclf_tmp_backing == (kver < VERSION(6,17,0)));
        assert(!kclf_btf_ok && !kclf_vma_direct && !kclf_regs_size && kclf_mm_off == -1);
        assert(kclf_ghost_old_callback_abi() == -1); /* no version-only guess */
        assert(kclf_wake_supported == (kver >= VERSION(5,8,0)));
        assert(kclf_trace_mask & (1ULL << (kver >= VERSION(6,16,0) ? 5 : 4)));
        assert(!(kclf_trace_mask & (1ULL << (kver >= VERSION(6,16,0) ? 4 : 3))));
        assert(kclf_trace_mask & (1ULL << 21));
        assert(!(kclf_trace_mask & (1ULL << 11))); /* seccomp stays allowed */
        assert(kclf_vector_mask == ((1ULL << 23) | (1ULL << 27)));
        assert(kclf_task_mm(current) == &target_mm);
        assert(gets == puts_count && gets > 0);
    }
    puts("5.0-6.18 notify/TIF selection: PASS (mock versions, not devices)");
    struct btf_fixture gup;
    for (int wide = 0; wide <= 1; wide++) {
        for (unsigned force = 8; force <= 16; force *= 2) {
            for (int bad = 0; bad <= 8; bad++) {
                if ((bad == 6 && !wide) || (bad == 8 && wide)) continue;
                btf_len = gup_fixture(&gup, force, wide, bad); btf = gup.bytes;
                reset(force == 8 ? VERSION(5,15,0) : VERSION(6,12,0));
                if (bad) assert(kclf_compat_init() == -EOPNOTSUPP);
                else {
                    assert(!kclf_compat_init() && kclf_foll_write == 1 && kclf_foll_force == force);
                    assert(!strcmp(kclf_gup_abi, "btf"));
                }
            }
        }
    }
    btf = NULL;
    puts("GUP: 6.2/6.3 boundary, BTF enum/enum64 overrides, partial/invalid/conflicting evidence: PASS");
    for (int bad = 0; bad <= 6; bad++) {
        btf_len = regs_fixture(&gup, bad); btf = gup.bytes;
        reset(VERSION(5,15,0));
        assert(kclf_compat_init() == (bad ? -EOPNOTSUPP : 0));
        if (!bad) assert(kclf_regs_size == 336);
    }
    btf = NULL;
    puts("pt_regs: offsets alone cannot authorize undersized arrays/scalars or void members: PASS");
    reset(VERSION(6,1,0)); kclf_ks.kernel_write = NULL;
    assert(!kclf_compat_init() && !kclf_tmp_backing);
    reset(VERSION(5,4,0)); kclf_ks.shmem_file_setup = NULL;
    assert(!kclf_compat_init() && !kclf_tmp_backing);
    struct btf_fixture files;
    for (int bad = 0; bad <= 6; bad++) {
        btf_len = file_fixture(&files, bad); btf = files.bytes;
        reset(VERSION(6,18,0));
        assert(!kclf_compat_init() && kclf_tmp_backing == (bad == 0));
        reset(VERSION(5,4,0));
        assert(!kclf_compat_init() && kclf_tmp_backing == (bad == 0 || bad == 4));
    }
    btf = NULL;
    puts("tmpfs ABI: 5.x-6.16 baseline, missing APIs, newer BTF, incompatible vendor prototypes: PASS");
    reset(VERSION(4,19,0)); assert(kclf_compat_init() == -EOPNOTSUPP);
    reset(VERSION(7,0,0)); assert(kclf_compat_init() == -EOPNOTSUPP);
    reset(VERSION(5,4,0));
    kclf_ks.task_work_cancel_match = NULL;
    assert(!kclf_compat_init() && kclf_ks.task_work_cancel_func);
    reset(VERSION(5,11,0));
    kclf_ks.task_work_cancel_match = NULL;
    assert(!kclf_compat_init() && kclf_ks.task_work_cancel_func);
    reset(VERSION(5,12,0));
    kclf_ks.task_work_cancel_match = NULL;
    assert(!kclf_compat_init() && kclf_ks.task_work_cancel_func);
    reset(VERSION(5,13,0));
    kclf_ks.task_work_cancel_match = NULL;
    assert(kclf_compat_init() == -EOPNOTSUPP);
    reset(VERSION(6,6,0));
    kclf_ks.task_work_cancel_match = NULL;
    assert(kclf_compat_init() == -EOPNOTSUPP);
    reset(VERSION(5,4,0));
    kclf_ks.task_work_cancel_match = NULL; cancel_symbol = 0;
    assert(kclf_compat_init() == -EOPNOTSUPP);
    puts("missing/ambiguous cancel symbol fails closed: PASS");
    struct btf_fixture fixture;
    for (int notify = 0; notify < 4; notify++) {
        for (int cancel = 1; cancel <= 3; cancel++) {
            btf_len = bf_build(&fixture, notify, cancel); btf = fixture.bytes;
            reset(notify == 2 ? VERSION(5,4,0) : VERSION(6,18,0));
            kclf_ks.task_work_cancel_match = NULL;
            if (notify == 3 || cancel == 3) {
                assert(kclf_compat_init() == -EOPNOTSUPP);
            } else {
                assert(!kclf_compat_init());
                assert(kclf_wake_supported == (notify != 0));
                assert(!!kclf_ks.task_work_cancel_func == (cancel == 1));
                assert(!!kclf_ks.task_work_cancel_object == (cancel == 2));
                assert(!strcmp(kclf_wake_abi, notify == 1 ? "version" : "btf"));
            }
        }
    }
    puts("BTF wins over version labels; bool/enum backports and both cancel ABIs: PASS");
    btf_len = vma_fixture(&fixture); btf = fixture.bytes;
    for (missing_btf_boundary = 1; missing_btf_boundary <= 2; missing_btf_boundary++) {
        reset(VERSION(5,15,0));
        assert(kclf_compat_init() == -EOPNOTSUPP);
    }
    missing_btf_boundary = 0;
    reset(VERSION(5,15,74));
    assert(!kclf_compat_init() && kclf_vma_direct);
    lock_calls = 0;
    assert(kclf_mmap_write_lock(&target_mm) == 1 && lock_calls == 1);
    kclf_mmap_write_unlock(&target_mm);
    assert(lock_calls == 2);
    kclf_ks.up_write = NULL;
    assert(!kclf_mmap_write_lock(&target_mm) && lock_calls == 2);
    kclf_ks.up_write = fake_lock; kclf_ks.down_write = NULL;
    assert(!kclf_mmap_write_lock(&target_mm) && lock_calls == 2);
    kclf_ks.down_write = fake_lock;
    kclf_ks.find_vma = NULL;
    assert(!kclf_compat_init() && !kclf_vma_direct);
    kclf_ks.find_vma_prev = MOCK_FIND_VMA_PREV;
    assert(!kclf_compat_init() && kclf_vma_direct);
    kclf_ks.up_read = NULL;
    assert(!kclf_compat_init() && !kclf_vma_direct);
    for (int missing = 0; missing < 3; missing++) {
        kclf_ks.down_read = missing == 0 ? fake_lock : NULL;
        kclf_ks.up_read = missing == 1 ? fake_lock : NULL;
        kclf_ks.mmap_read_lock = kclf_ks.mmap_read_unlock = fake_mmap_lock;
        assert(!kclf_compat_init() && kclf_vma_direct && kclf_mmap_lock_off >= 0);
        lock_calls = wrapper_calls = 0;
        kclf_mmap_read_lock(&target_mm); kclf_mmap_read_unlock(&target_mm);
        assert(!lock_calls && wrapper_calls == 2);
        kclf_ks.mmap_read_unlock = NULL;
        assert(!kclf_compat_init() && !kclf_vma_direct);
        kclf_ks.mmap_read_unlock = fake_mmap_lock; kclf_ks.mmap_read_lock = NULL;
        assert(!kclf_compat_init() && !kclf_vma_direct);
    }
    puts("BTF + missing rwsem entry point: use complete mmap wrapper pair, never mix locks: PASS");
    btf = NULL;
    reset(VERSION(5,15,74));
    kclf_ks.find_vma = NULL; kclf_ks.find_vma_prev = MOCK_FIND_VMA_PREV;
    assert(!kclf_compat_init() && !kclf_vma_direct);
    puts("find_vma_prev selection requires verified VMA layout and both lock operations: PASS");
    struct {
        struct kclf_btf_header h;
        char strings[4];
    } empty = { .h = {.magic=0xeb9f, .version=1, .hdr_len=24, .str_len=4} };
    btf = (void *)&empty; btf_len = sizeof(empty);
    reset(VERSION(6,1,0));
    assert(!kclf_compat_init());
    assert(kclf_btf_ok && !kclf_vma_direct && !kclf_regs_size && kclf_mm_off == -1);
    assert(gets == puts_count);
    puts("partial BTF uses accessor/procfs/wrapper fallbacks independently: PASS");
    kclf_io_worker = current;
    kclf_io_mm = &target_mm;
    int worker_gets = gets;
    assert(kclf_task_mm(current) == &target_mm && gets == worker_gets);
    kclf_io_worker = NULL;
    kclf_io_mm = NULL;
    puts("no-BTF preparation worker uses its pinned mm without get_task_mm(PF_KTHREAD): PASS");
    if (argc == 2) {
        FILE *f = fopen(argv[1], "rb");
        long size;
        struct kclf_btf b;
        struct mm_struct *mm = &target_mm;
        int offset;
        assert(f && !fseek(f, 0, SEEK_END));
        size = ftell(f);
        assert(size > 0 && size < 64 * 1024 * 1024);
        rewind(f);
        btf = malloc((size_t)size); btf_len = (size_t)size;
        assert(btf && fread(btf, 1, btf_len, f) == btf_len);
        fclose(f);
        assert(!kclf_btf_open(&b, btf, btf_len));
        offset = kclf_btf_member_range(&b, "task_struct", "mm", 8, 8);
        assert(offset > 0 && offset < (int)sizeof(mock_current) - 8);
        memcpy(mock_current.bytes + offset, &mm, sizeof(mm));
        reset(VERSION(6,1,134));
        assert(!kclf_compat_init() && kclf_btf_ok && kclf_vma_direct && kclf_regs_size == 336);
        assert(kclf_btf_file_abi(&b) == 1 && kclf_tmp_backing);
        puts("saved device BTF: exact tmpfs/write prototypes verified: PASS");
        assert(kclf_mm_off == offset && gets == puts_count);
        kclf_mmap_read_lock(&target_mm); kclf_mmap_read_unlock(&target_mm);
        reset(VERSION(6,1,134));
        kclf_ks.down_read = NULL;
        assert(!kclf_compat_init() && !kclf_vma_direct && kclf_regs_size == 336);
        assert(gets == puts_count);
        reset(VERSION(6,1,134));
        kclf_ks.find_vma = NULL;
        assert(!kclf_compat_init() && !kclf_vma_direct);
        kclf_ks.find_vma_prev = MOCK_FIND_VMA_PREV;
        assert(!kclf_compat_init() && kclf_vma_direct);
        kclf_ks.down_read = NULL;
        assert(!kclf_compat_init() && !kclf_vma_direct);
        puts("saved device BTF: find_vma_prev enables locked fallback only with verified locking: PASS");
        reset(VERSION(6,1,134));
        memset(mock_current.bytes + offset, 0, sizeof(mm));
        assert(!kclf_compat_init() && kclf_mm_off == -1);
        assert(kclf_task_mm(current) == &target_mm && gets == puts_count);
        free(btf);
        puts("saved device BTF: real layout selection, missing-symbol fallback, balanced mm references: PASS");
    }
    kclf_mmap_lock_off = -1;
    kclf_ks.mmap_read_lock = kclf_ks.mmap_read_unlock = fake_mmap_lock;
    kclf_mmap_read_lock(&target_mm); kclf_mmap_read_unlock(&target_mm);
    char out[4];
    assert(kclf_scnprintf(out, sizeof(out), "%s", "abcdef") == 3 && !strcmp(out,"abc"));
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="kclf-compat-") as directory:
    test = Path(directory) / "test.c"
    exe = Path(directory) / "test"
    test.write_text(PRELUDE + implementation + MAIN)
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-fsanitize=address,undefined",
                    "-I", str(MODULE), str(test), "-o", str(exe)], check=True)
    subprocess.run([str(exe)] + sys.argv[1:], check=True)
