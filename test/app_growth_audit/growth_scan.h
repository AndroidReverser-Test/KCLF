/* Experimental range search, only run in the dedicated test package.
 * No management address enters this routine. Each step owns all of its
 * temporary VMAs and removes only VMAs carrying its own name and exact end.
 * Adjacent probes run from high to low so their growth guard gaps do not
 * block one another. A fresh maps snapshot identifies every owned extent.
 * This is an active mapping probe, not a side-effect-free production SDK. */
#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif
#define GS_BATCH 64
#define GS_MAX_GAPS 65536
#define GS_MAX_PENDING 32768
#define GS_MAX_HITS 1024
struct gs_range { uintptr_t lo, hi; };
struct gs_probe { struct gs_range r; uintptr_t start; int mapped, copied, found, readable_anchor; uint64_t born; };
static struct {
    struct gs_range gaps[GS_MAX_GAPS], pending[GS_MAX_PENDING];
    unsigned n, index, pending_n, active, fatal, sweep;
    uintptr_t next, limit, heap_marker;
    size_t chunk;
    uint64_t planned, processed, omitted, visible, excluded, queries, point_pages;
    uint64_t cpu, wall, max_hold, maps_ns, maps_reads, growth_ok, growth_refused, point_rejects;
} gs;
static uintptr_t gs_limit(void) {
    unsigned char v;
    if (syscall(SYS_mincore, NULL, 0, &v)) return 0;
    for (unsigned bit = 32; bit <= 52; ++bit) {
        uintptr_t edge = UINT64_C(1) << bit;
        if (!syscall(SYS_mincore, (void *)(edge + page), 0, &v)) continue;
        if (errno != ENOMEM || syscall(SYS_mincore, (void *)edge, 0, &v) ||
            syscall(SYS_mincore, (void *)(edge - page), 0, &v)) return 0;
        return edge;
    }
    return 0;
}
static int gs_add(uintptr_t lo, uintptr_t hi) {
    if (lo >= hi) return 1;
    if (gs.n == GS_MAX_GAPS) return 0;
    gs.gaps[gs.n++] = (struct gs_range){lo, hi};
    gs.planned += hi - lo;
    return 1;
}
static int gs_plan(void) {
    unsigned sweep = gs.sweep + 1;
    memset(&gs, 0, sizeof(gs)); gs.sweep = sweep;
    struct rlimit rl;
    gs.limit = gs_limit();
    gs.heap_marker = (uintptr_t)syscall(SYS_brk, 0) & ~(page - 1);
    if (!gs.limit || getrlimit(RLIMIT_STACK, &rl) || rl.rlim_cur < 4 * page ||
        rl.rlim_cur > (64ULL << 20)) return 0;
    gs.chunk = rl.rlim_cur < (8ULL << 20) ? (size_t)rl.rlim_cur : (8UL << 20);
    gs.chunk &= ~(page - 1);
    struct snapshot m = maps_read();
    gs.maps_ns += m.ns; ++gs.maps_reads;
    if (!m.complete || m.rows[m.n - 1].hi > gs.limit) { free(m.rows); return 0; }
    /* Discover all observed VM_GROWSDOWN mappings, not just [stack]. */
    struct gs_range growth[256]; unsigned ng = 0;
    FILE *f = fopen("/proc/self/smaps", "re");
    char line[8192], io[32768]; uintptr_t vlo = 0, vhi = 0;
    int flags_seen = 1, good = f != NULL;
    if (f) {
        setvbuf(f, io, _IOFBF, sizeof(io));
        while (fgets(line, sizeof(line), f)) {
            uintptr_t lo, hi;
            if (!strchr(line, '\n')) { good = 0; break; }
            if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR, &lo, &hi) == 2) {
                if (!flags_seen || lo >= hi) { good = 0; break; }
                vlo = lo; vhi = hi; flags_seen = 0;
            } else if (!strncmp(line, "VmFlags:", 8)) {
                flags_seen = 1;
                if (strstr(line, " gd ")) {
                    if (ng == 256 || !vhi) { good = 0; break; }
                    growth[ng++] = (struct gs_range){vlo > (64ULL << 20) ? vlo - (64ULL << 20) : 0, vlo};
                }
            }
        }
        good = good && flags_seen && feof(f) && !ferror(f);
        fclose(f);
    }
    if (!good) { free(m.rows); return 0; }
    uintptr_t low = 64 * 1024;
    FILE *minimum = fopen("/proc/sys/vm/mmap_min_addr", "re");
    unsigned long observed = 0;
    if (minimum) { if (fscanf(minimum, "%lu", &observed) == 1 && observed > low) low = observed; fclose(minimum); }
    low = (low + page - 1) & ~(page - 1);
    gs.excluded = low;
    uintptr_t cursor = low;
    for (unsigned i = 0; i <= m.n; ++i) {
        uintptr_t end = i < m.n ? m.rows[i].lo : gs.limit;
        if (end > cursor) {
            uintptr_t begin = cursor;
            for (unsigned j = 0; j < ng && begin < end; ++j) {
                if (growth[j].hi <= begin || growth[j].lo >= end) continue;
                uintptr_t cutlo = growth[j].lo > begin ? growth[j].lo : begin;
                uintptr_t cuthi = growth[j].hi < end ? growth[j].hi : end;
                if (!gs_add(begin, cutlo)) good = 0;
                gs.excluded += cuthi - cutlo; begin = cuthi;
            }
            if (!gs_add(begin, end)) good = 0;
        }
        if (i < m.n) {
            gs.visible += m.rows[i].hi - m.rows[i].lo;
            if (m.rows[i].hi > cursor) cursor = m.rows[i].hi;
        }
    }
    free(m.rows);
    if (!good || !gs.n) return 0;
    gs.next = gs.gaps[0].lo; gs.active = 1;
    return 1;
}
static int gs_take(struct gs_range *r) {
    if (gs.pending_n) { *r = gs.pending[--gs.pending_n]; return 1; }
    while (gs.index < gs.n) {
        struct gs_range gap = gs.gaps[gs.index];
        if (gs.next >= gap.hi) {
            ++gs.index;
            if (gs.index < gs.n) gs.next = gs.gaps[gs.index].lo;
            continue;
        }
        r->lo = gs.next;
        r->hi = gap.hi - gs.next > gs.chunk ? gs.next + gs.chunk : gap.hi;
        /* procfs prints [heap] ahead of the anonymous VMA name at the brk
         * marker, even with no allocated heap VMA there. Point-probe this
         * three-page boundary instead of losing the ownership label. */
        if (gs.heap_marker > page && gs.heap_marker < gs.limit - 2*page) {
            uintptr_t a = gs.heap_marker - page, b = gs.heap_marker + 2*page;
            if (r->lo < a && r->hi > a) r->hi = a;
            else if (r->lo >= a && r->lo < b && r->hi > b) r->hi = b;
        }
        gs.next = r->hi; return 1;
    }
    return 0;
}
static void gs_split(struct gs_range r) {
    if (gs.pending_n + 2 > GS_MAX_PENDING) {
        gs.omitted += r.hi - r.lo; gs.processed += r.hi - r.lo; return;
    }
    uintptr_t mid = r.lo + ((r.hi - r.lo) / (2 * page)) * page;
    if (mid <= r.lo || mid >= r.hi) { gs.fatal = 1; return; }
    gs.pending[gs.pending_n++] = (struct gs_range){r.lo, mid};
    gs.pending[gs.pending_n++] = (struct gs_range){mid, r.hi};
}
static int gs_hit(const int pipes[2], uintptr_t a) {
    struct snapshot b = maps_read();
    gs.maps_ns += b.ns; ++gs.maps_reads;
    int yes = absent(&b, a) && mc(a) == ENOMEM && copy_one(pipes, a) == 1 && mc(a) == ENOMEM;
    free(b.rows);
    if (!yes) return 0;
    struct snapshot e = maps_read();
    gs.maps_ns += e.ns; ++gs.maps_reads;
    yes = absent(&e, a) && mc(a) == ENOMEM;
    free(e.rows); return yes;
}
static void gs_point(const int pipes[2], struct gs_range r, uintptr_t hits[], unsigned *nh) {
    for (uintptr_t a = r.lo; a < r.hi; a += page) {
        ++gs.point_pages;
        int m = mc(a);
        if (m && m != ENOMEM) gs.omitted += page;
        if (m == ENOMEM) {
            int rc = copy_one(pipes, a);
            if (rc == 1 && gs_hit(pipes, a)) {
                if (*nh < GS_MAX_HITS) hits[(*nh)++] = a;
                else gs.omitted += page;
            } else if (rc != 1 && rc != -EFAULT) gs.omitted += page;
        } else ++gs.point_rejects;
    }
    gs.processed += r.hi - r.lo;
}
static int gs_compare(const void *l, const void *r) {
    uintptr_t a = ((const struct gs_probe *)l)->r.lo, b = ((const struct gs_probe *)r)->r.lo;
    return a < b ? 1 : a > b ? -1 : 0;
}
static void growth_scan_step(FILE *out, const int pipes[2], unsigned budget) {
    uint64_t wall = ns(CLOCK_MONOTONIC), cpu = ns(CLOCK_THREAD_CPUTIME_ID);
    unsigned nh = 0, used = 0;
    uintptr_t hits[GS_MAX_HITS];
    if ((!gs.active && !gs_plan()) || gs.fatal) {
        fprintf(out, "\"error\":\"growth plan or previous cleanup failed\""); return;
    }
    while (used < budget && !gs.fatal) {
        struct gs_probe batch[GS_BATCH] = {0}; unsigned n = 0;
        while (n < GS_BATCH && used < budget && nh < GS_MAX_HITS) {
            struct gs_range r;
            if (!gs_take(&r)) break;
            ++used;
            if (r.hi - r.lo <= 4 * page) { gs_point(pipes, r, hits, &nh); continue; }
            batch[n++].r = r;
        }
        if (!n) break;
        qsort(batch, n, sizeof(batch[0]), gs_compare);
        /* Finish all anchor reads before creating ANY growing VMA. Otherwise
         * a lower anchor read could expand the preceding higher probe. */
        for (unsigned i = 0; i < n; ++i) {
            struct gs_probe *p = &batch[i];
            uintptr_t anchor = p->r.hi - page;
            ++gs.queries;
            /* Avoid suspending a stable readable leaf at our anchor. */
            int m = mc(anchor);
            if (m != ENOMEM) continue;
            int rc = copy_one(pipes, anchor);
            if (rc == 1) { p->readable_anchor = 1; continue; }
            if (rc != -EFAULT) continue;
            p->readable_anchor = -1;
        }
        for (unsigned i = 0; i < n; ++i) {
            struct gs_probe *p = &batch[i];
            uintptr_t anchor = p->r.hi - page;
            if (p->readable_anchor != -1) continue;
            void *a = mmap((void *)anchor, page, PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN | MAP_FIXED_NOREPLACE | MAP_NORESERVE, -1, 0);
            if (a == MAP_FAILED) continue;
            if (a != (void *)anchor) { munmap(a, page); continue; }
            p->born = ns(CLOCK_MONOTONIC);
            /* Distinct names prevent PR_SET_VMA itself from merging adjacent
             * probe VMAs after assigning otherwise identical attributes. */
            char name[64];
            snprintf(name, sizeof(name), "vma-growth-probe:%" PRIxPTR, anchor);
            if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, anchor, page, name)) {
                fprintf(out, "\"naming_errno\":%d,", errno);
                munmap(a, page); gs.fatal = 1; break;
            }
            p->mapped = 1;
            p->copied = copy_one(pipes, p->r.lo);
        }
        struct snapshot owned = maps_read();
        gs.maps_ns += owned.ns; ++gs.maps_reads;
        for (unsigned i = 0; i < n; ++i) {
            struct gs_probe *p = &batch[i];
            if (!p->mapped) continue;
            for (unsigned j = 0; owned.complete && j < owned.n; ++j)
                if (owned.rows[j].owned && owned.rows[j].hi == p->r.hi &&
                    owned.rows[j].lo >= p->r.lo && owned.rows[j].lo <= p->r.hi - page) {
                    p->start = owned.rows[j].lo; p->found = 1; break;
                }
            if (!p->found) {
                if (!gs.fatal) {
                    FILE *diagnostic = fopen("/proc/self/maps", "re");
                    char raw[8192]; uintptr_t a, b;
                    if (diagnostic) {
                        while (fgets(raw, sizeof(raw), diagnostic))
                            if (sscanf(raw, "%" SCNxPTR "-%" SCNxPTR, &a, &b) == 2 &&
                                a <= p->r.hi-page && b > p->r.hi-page) {
                                fprintf(out, "\"cleanup_line\":\"");
                                for (char *c = raw; *c; ++c) {
                                    if (*c == '\n' || *c == '\r') continue;
                                    if (*c == '\\' || *c == '"') fputc('\\', out);
                                    fputc(*c, out);
                                }
                                fprintf(out, "\","); break;
                            }
                        fclose(diagnostic);
                    }
                    fprintf(out, "\"cleanup_diagnostic\":{\"low\":\"%" PRIxPTR "\",\"high\":\"%" PRIxPTR
                        "\",\"maps_complete\":%d,\"owned_rows\":[", p->r.lo, p->r.hi, owned.complete);
                    unsigned count = 0;
                    for (unsigned j = 0; j < owned.n; ++j)
                        if (owned.rows[j].owned || (owned.rows[j].lo <= p->r.hi-page && owned.rows[j].hi > p->r.hi-page)) {
                            fprintf(out, "%s[\"%" PRIxPTR "\",\"%" PRIxPTR "\",%d]", count++ ? "," : "",
                                owned.rows[j].lo, owned.rows[j].hi, owned.rows[j].owned);
                        }
                    fprintf(out, "]},");
                }
                gs.fatal = 1; continue;
            }
            if (munmap((void *)p->start, p->r.hi - p->start)) gs.fatal = 1;
            uint64_t hold = ns(CLOCK_MONOTONIC) - p->born;
            if (hold > gs.max_hold) gs.max_hold = hold;
        }
        free(owned.rows);
        if (gs.fatal) break;
        for (unsigned i = 0; i < n; ++i) {
            struct gs_probe *p = &batch[i];
            if (p->found && p->start == p->r.lo) {
                ++gs.growth_ok; gs.processed += p->r.hi - p->r.lo;
            } else {
                ++gs.growth_refused;
                gs_split(p->r);
            }
        }
        /* Bound each broadcast to a soft 3-second slice. */
        if (ns(CLOCK_MONOTONIC) - wall > UINT64_C(3000000000) || nh == GS_MAX_HITS) break;
    }
    uint64_t wc = ns(CLOCK_MONOTONIC) - wall, cc = ns(CLOCK_THREAD_CPUTIME_ID) - cpu;
    gs.cpu += cc; gs.wall += wc;
    int finished = gs.processed == gs.planned && !gs.pending_n;
    if (finished) gs.active = 0;
    fprintf(out, "\"kind\":\"address_free_growth_sweep\",\"sweep\":%u,\"limit\":\"%" PRIxPTR
        "\",\"chunk_bytes\":%zu,\"batch_size\":%u,\"planned_bytes\":%" PRIu64
        ",\"processed_bytes\":%" PRIu64 ",\"omitted_bytes\":%" PRIu64 ",\"visible_bytes\":%" PRIu64
        ",\"excluded_bytes\":%" PRIu64 ",\"queries\":%" PRIu64 ",\"point_pages\":%" PRIu64
        ",\"growth_ok\":%" PRIu64 ",\"growth_refused\":%" PRIu64 ",\"normal_page_skips\":%" PRIu64
        ",\"step_cpu_ns\":%" PRIu64 ",\"step_wall_ns\":%" PRIu64 ",\"cpu_ns\":%" PRIu64
        ",\"wall_ns\":%" PRIu64 ",\"max_vma_hold_ns\":%" PRIu64 ",\"maps_reads\":%" PRIu64
        ",\"maps_ns\":%" PRIu64 ",\"finished\":%d,\"scope_complete\":%d,\"cleanup_failed\":%u,\"hits\":[",
        gs.sweep, gs.limit, gs.chunk, GS_BATCH, gs.planned, gs.processed, gs.omitted, gs.visible, gs.excluded,
        gs.queries, gs.point_pages, gs.growth_ok, gs.growth_refused, gs.point_rejects, cc, wc, gs.cpu, gs.wall,
        gs.max_hold, gs.maps_reads, gs.maps_ns, finished, finished && !gs.omitted && !gs.fatal, gs.fatal);
    for (unsigned i = 0; i < nh; ++i) fprintf(out, "%s\"%" PRIxPTR "\"", i ? "," : "", hits[i]);
    fputc(']', out);
}
