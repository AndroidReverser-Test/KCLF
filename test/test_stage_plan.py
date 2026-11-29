#!/usr/bin/env python3
"""Synthesized image plan: 4/16/64 KiB pages, unaligned p_offset, .bss, keepelf."""
from pathlib import Path
import subprocess
import tempfile

MODULE = Path(__file__).resolve().parents[1]


def function(source, signature):
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 0
    for i in range(opening, len(source)):
        depth += (source[i] == "{") - (source[i] == "}")
        if depth == 0:
            return source[start:i + 1]
    raise AssertionError(signature)


manual = (MODULE / "kclf_manual.c").read_text()
header_text = (MODULE / "kclf_internal.h").read_text()
stage_structs = header_text[header_text.index("struct kclf_stage_segment"):
                             header_text.index("/* Policy when the synthesized")]
view_struct = manual[manual.index("struct km_image_view\n{"):manual.index("/* Provider metadata is read")]
stage_pad = function(manual, "static u64 stage_pad_pages(")
header_len = function(manual, "static u64 header_block_len(")
segment_prot = function(manual, "static unsigned segment_prot(")
plan = function(manual, "static int build_stage_plan(")
view_read = function(manual, "static int image_view_read(")

PRELUDE = r'''
#include "kclf_elf.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#define KCLF_MAX_REQ 4
#define KCLF_F_KEEPELF 0x40
#define KM_PROT_READ 0x1
#define KM_PROT_WRITE 0x2
#define KM_PROT_EXEC 0x4
struct km_context;
''' + stage_structs + view_struct + r'''
struct kclf_req { unsigned flags; };
struct km_context {
    struct kclf_req *r;
    struct ke_object object;
    const void *snapshot;
    unsigned long file_size;
};
static struct kclf_req request;
static struct km_context context;
static u64 rng = 0x243f6a8885a308d3ULL;
static int fixed_random;
static u64 get_random_u64(void) {
    if (fixed_random) return 0;
    rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
    return rng * 0x2545f4914f6cdd1dULL;
}
'''

MAIN = r'''
static unsigned char snapshot[1024 * 1024];
static struct ke_phdr headers[KE_PHNUM];

static void reset(unsigned phnum, u64 file_size, unsigned flags) {
    memset(&request, 0, sizeof(request));
    memset(&context, 0, sizeof(context));
    memset(&headers, 0, sizeof(headers));
    request.flags = flags;
    context.r = &request;
    context.snapshot = snapshot;
    context.file_size = file_size;
    context.object.phnum = (u16)phnum;
    context.object.low = 0;
    context.object.high = 0;
}
static void load(unsigned index, u32 type, u32 flags, u64 offset, u64 vaddr, u64 filesz, u64 memsz, u64 align) {
    headers[index] = (struct ke_phdr){.type = type, .flags = flags, .offset = offset, .vaddr = vaddr,
                                      .filesz = filesz, .memsz = memsz, .align = align};
    memcpy(&context.object.ph[index], &headers[index], sizeof(headers[index]));
}

int main(void) {
    struct kclf_stage_plan p;
    struct ke_ehdr *eh = (struct ke_ehdr *)snapshot;

    for (unsigned i = 0; i < sizeof(snapshot); i++) snapshot[i] = (unsigned char)(i * 7 + 3);
    /* A minimal but valid ELF header + program-header table at file offset 0;
     * the loader has already consumed it when the plan is built. */
    memcpy(eh->ident, "\177ELF\2\1\1", 7);
    eh->type = 3; eh->machine = 183; eh->version = 1;
    eh->ehsize = sizeof(*eh); eh->phentsize = sizeof(struct ke_phdr); eh->phnum = 3; eh->phoff = 64;

    for (u64 page = 4096; page <= 65536; page *= 4) {
        reset(5, sizeof(snapshot), 0);
        /* R header segment at file/virtual offset zero */
        load(0, 1, 4, 0, 0, 0x200, 0x400, page);
        /* RX segment with a non-page-aligned file offset (offset % page == vaddr % page) */
        load(1, 1, 5, page + 0x34, 2 * page + 0x34, 0x300, page, page);
        /* pure .bss writable segment */
        load(2, 1, 6, 3 * page, 4 * page, 0, page + 0x500, page);
        /* non-load headers must be skipped entirely */
        load(3, 2, 4, 0, 0, 0x40, 0x40, 8);
        load(4, 7, 4, page, page, 0x20, 0x40, 16);
        for (int random_mode = 0; random_mode < 2; random_mode++) {
            fixed_random = random_mode;
            assert(!build_stage_plan(&context, &p, page));
            assert(p.nseg == 3 && p.file_size > 0 && !(p.file_size & (page - 1)));
            assert(p.file_size <= KCLF_STAGE_MAX);
            /* segment 0 carries the header at its own first byte */
            assert(p.header_off == p.seg[0].dst_off && p.header_len == 64 + 3 * sizeof(struct ke_phdr));
            assert(p.seg[0].src_off == 0 && p.seg[0].filesz == 0x200 && p.seg[0].map_len == page);
            assert(p.seg[0].prot == 1);
            /* segment 1 keeps the leading page prefix of p_offset */
            assert(p.seg[1].src_off == page && p.seg[1].filesz == 0x34 + 0x300);
            assert(p.seg[1].map_len == 2 * page);
            assert(p.seg[1].prot == 5);
            /* segment 2 is pure .bss: nothing is copied, the mapping covers it */
            assert(p.seg[2].src_off == 3 * page && p.seg[2].filesz == 0);
            assert(p.seg[2].map_len == 2 * page && p.seg[2].prot == 3);
            for (unsigned i = 0; i < p.nseg; i++) {
                assert(!(p.seg[i].dst_off & (page - 1)));
                assert(!(p.seg[i].map_len & (page - 1)));
                assert(p.seg[i].filesz <= p.seg[i].map_len);
                assert(p.seg[i].dst_off + p.seg[i].map_len <= p.file_size);
                if (i) {
                    u64 gap = p.seg[i].dst_off - (p.seg[i - 1].dst_off + p.seg[i - 1].map_len);
                    assert(gap <= 8 * page); /* random 0..7 pages of padding */
                }
            }
            assert(p.tls_code_off >= p.seg[p.nseg - 1].dst_off + p.seg[p.nseg - 1].map_len);
            assert(!(p.tls_code_off & (page - 1)) && p.tls_code_off + page <= p.file_size);
            for (unsigned slot = 0; slot < KCLF_MAX_REQ; slot++) {
                assert(!(p.tramp_off[slot] & (page - 1)));
                assert(p.tramp_off[slot] + page <= p.file_size);
                if (slot) assert(p.tramp_off[slot] == p.tramp_off[slot - 1] + page);
                else assert(p.tramp_off[slot] == p.tls_code_off + page);
            }
            assert(p.file_size == p.tramp_off[KCLF_MAX_REQ - 1] + page);
        }
        /* keepelf keeps the header block in place */
        fixed_random = 0;
        reset(3, sizeof(snapshot), KCLF_F_KEEPELF);
        load(0, 1, 4, 0, 0, 0x200, 0x400, page);
        load(1, 1, 5, page, page, 0x100, 0x200, page);
        load(2, 1, 6, 2 * page, 3 * page, 0x80, 0x400, page);
        assert(!build_stage_plan(&context, &p, page));
        assert(p.header_len == 0 && p.header_off != 0);
        /* two different loads must not produce an identical layout */
        {
            struct kclf_stage_plan q;
            assert(!build_stage_plan(&context, &q, page));
            int same = q.seg[0].dst_off == p.seg[0].dst_off && q.file_size == p.file_size;
            if (page == 4096) assert(!same);
        }
    }

    /* the plan is rejected when the synthesized file would exceed the cap */
    fixed_random = 0;
    reset(1, sizeof(snapshot), 0);
    load(0, 1, 6, 0, 0, 0x200, KCLF_STAGE_MAX, 4096);
    assert(build_stage_plan(&context, &p, 4096) == -EFBIG);
    /* and when the PT_LOAD file range exceeds the snapshot */
    reset(1, sizeof(snapshot), 0);
    load(0, 1, 4, 0, 0, sizeof(snapshot) + 1, 0x2000, 4096);
    assert(build_stage_plan(&context, &p, 4096) == -ENOEXEC);
    /* a payload with no loadable segment has no plan */
    reset(1, sizeof(snapshot), 0);
    load(0, 2, 4, 0, 0, 0x40, 0x40, 8);
    assert(build_stage_plan(&context, &p, 4096) == -ENOEXEC);
    /* no offset-zero header segment: nothing to scrub, but the slots still fit */
    reset(1, sizeof(snapshot), 0);
    fixed_random = 0;
    load(0, 1, 4, 4096, 8192, 0x200, 0x400, 4096);
    assert(!build_stage_plan(&context, &p, 4096) && p.header_len == 0 && p.nseg == 1);

    puts("stage plan: 4/16/64 KiB pages, unaligned offset, .bss, header scrub, keepelf: PASS");
    puts("stage plan: randomized gaps/slots, distinct layouts, file cap and bounds: PASS");

    /* --- loaded-image view: virtual address back to snapshot offset --- */
    {
        struct km_image_view view;
        unsigned char out[1024];
        const u64 bias = 0x7000000000ULL;
        /* segment 0: ELF header at vaddr 0 / file offset 0; its file offset is
         * not equal to its vaddr for the other segments */
        struct ke_phdr ph[2] = {
            {.type = 1, .flags = 4, .offset = 0, .vaddr = 0, .filesz = 0x200, .memsz = 0x400},
            {.type = 1, .flags = 6, .offset = 0x1800, .vaddr = 0x2000, .filesz = 0x100, .memsz = 0x300},
        };
        memset(&view, 0, sizeof(view));
        view.phnum = 2; view.bias = bias; view.snapshot = snapshot; view.size = sizeof(snapshot);
        memcpy(view.ph, ph, sizeof(ph));
        assert(!image_view_read(&view, bias, out, 64));
        assert(!memcmp(out, snapshot, 64));
        assert(!image_view_read(&view, bias + 0x80, out, 16));
        assert(!memcmp(out, snapshot + 0x80, 16));
        /* the second segment translates through p_offset, not p_vaddr */
        assert(!image_view_read(&view, bias + 0x2000, out, 0x100));
        assert(!memcmp(out, snapshot + 0x1800, 0x100));
        /* p_memsz > p_filesz reads as the loader's zero fill */
        assert(!image_view_read(&view, bias + 0x2000 + 0x100, out, 0x200));
        for (unsigned i = 0; i < 0x200; i++) assert(!out[i]);
        /* a read spanning the file end and the .bss tail */
        assert(!image_view_read(&view, bias + 0x2000 + 0xf0, out, 0x20));
        assert(!memcmp(out, snapshot + 0x18f0, 0x10));
        for (unsigned i = 0x10; i < 0x20; i++) assert(!out[i]);
        /* addresses outside every loadable segment are rejected, never guessed */
        assert(image_view_read(&view, bias + 0x1000, out, 1) == -ENOEXEC);
        assert(image_view_read(&view, bias + 0x2400, out, 1) == -ENOEXEC);
        assert(image_view_read(&view, bias - 1, out, 1) == -ENOEXEC);
        assert(image_view_read(&view, bias + 0x1fff, out, 2) == -ENOEXEC);
        puts("loaded image view: header/phdr/file-offset/.bss translation, bounds: PASS");
    }
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="kclf-stage-") as directory:
    path = Path(directory)
    body = "\n\n".join((stage_pad, header_len, segment_prot, plan, view_read, MAIN))
    (path / "test.c").write_text(PRELUDE + body)
    subprocess.run(["gcc", "-std=gnu11", "-DKCLF_ELF_HOST", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", str(MODULE),
                    str(path / "test.c"), "-o", str(path / "test")], check=True)
    subprocess.run([str(path / "test")], check=True)
