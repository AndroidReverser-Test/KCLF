/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Bionic private TLS ABI discovery, from register_tls_module's instructions.
 * No Android release or kernel-version heuristic and no guessed default.
 * The caller supplies u32/u64 and a bounded, aligned instruction buffer. */
#ifndef KCLF_TLS_LAYOUT_H
#define KCLF_TLS_LAYOUT_H
struct kclf_tls_layout {
    u64 soinfo_off, segment_size;
    u64 count_off, table_off, generation_off, lock_off;
};

static inline unsigned kclf_tls_landing(const u32 *code, unsigned body)
{
    return body && (code[body - 1] == 0xd503245f || code[body - 1] == 0xd503233f)
           ? body - 1 : body;
}

static inline int kclf_tls_layout_decode(const u32 *code, unsigned words,
                                         struct kclf_tls_layout *out)
{
    struct kclf_tls_layout found = {0};
    unsigned i, j, k, n = words;
    /* Never take evidence from the next function. */
    for (i = 0; i < words; i++)
        if (code[i] == 0xd65f03c0) { n = i; break; }
    for (i = 0; i < n; i++) {
        u32 w = code[i], off = ((w >> 10) & 0xfff) * 8;
        if ((w & 0xffc003e0) != 0xf9400260 || off < 0x40 || off > 0x2f0)
            continue; /* ldr xRt, [x19 = soinfo, #tls] */
        for (j = i + 1; j < n && j <= i + 8; j++) {
            u32 v = code[j], size = ((v >> 10) & 0xfff) * 8;
            if ((v & 0xffc00000) != 0xf9000000 ||
                ((v >> 5) & 31) != (w & 31) || (size != 32 && size != 40))
                continue;
            /* module_id follows TlsSegment (32 bytes before first-byte
             * alignment support, 40 after). Corroborate the table record's
             * soinfo_ptr store and static_offset/first_generation pair. */
            for (k = j + 1; k < n; k++) {
                u32 s = code[k];
                unsigned t;
                if ((s & 0xffc0001f) != 0xf9000013 ||
                    ((s >> 10) & 0xfff) * 8 != size + 16) continue;
                for (t = j + 1; t < k; t++) {
                    u32 pair = code[t];
                    if ((pair & 0xffc00000) == 0xa9000000 &&
                        ((pair >> 15) & 0x7f) * 8 == size &&
                        ((pair >> 5) & 31) == ((s >> 5) & 31)) {
                        if (found.soinfo_off && (found.soinfo_off != off ||
                            found.segment_size != size)) return 0;
                        found.soinfo_off = off;
                        found.segment_size = size;
                    }
                }
            }
        }
    }
    if (!found.soinfo_off) return 0;
    /* TlsModules has generation, generation_libc_so, a 56-byte rwlock,
     * count, static_count, table. Require both globals stores and both
     * address calculations, using the same globals base register. */
    for (i = 0; i < n; i++) {
        u32 w = code[i], off = ((w >> 10) & 0xfff) * 8;
        if ((w & 0xffc003e0) != 0xf9000000 || off < 0x100 || off > 0x2000)
            continue;
        for (j = i + 1; j < n && j <= i + 16; j++) {
            u32 v = code[j];
            if ((v & 0xffc003e0) != 0xf9000000 ||
                ((v >> 10) & 0xfff) * 8 != off + 16) continue;
            for (k = 0; k < n; k++) {
                u32 a = code[k];
                unsigned t;
                if ((a & 0xffc00000) != 0x91000000 ||
                    ((a >> 10) & 0xfff) != off - 72) continue;
                for (t = 0; t < n; t++) {
                    u32 b = code[t];
                    if ((b & 0xffc003e0) != (0x91000000 | (a & 0x3e0)) ||
                        ((b >> 10) & 0xfff) != off - 56) continue;
                    if (found.count_off && found.count_off != off) return 0;
                    found.count_off = off;
                    found.table_off = off + 16;
                    found.generation_off = off - 72;
                    found.lock_off = off - 56;
                }
            }
        }
    }
    if (!found.count_off) return 0;
    *out = found;
    return 1;
}
#endif
