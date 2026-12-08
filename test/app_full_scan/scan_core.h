/* Ordinary-process diagnostic experiment. No management addresses enter the
 * sweep. Never changes target mappings or installs a signal handler. A read
 * probe can still fault or race mapping changes: this is not a zero-impact SDK.
 * rt_sigprocmask's Linux/arm64 error order MUST pass calibration first. */
#include <signal.h>
#include <sys/resource.h>
#include "workload.h"
#define FS_ROWS 65536
#define FS_HITS 256
struct fs_row { uintptr_t lo, hi; int down, up; };
struct fs_map { struct fs_row *r; unsigned n; int ok; uint64_t wall, stack_soft, stack_hard; };
struct fs_hit { uintptr_t a; unsigned repeats; uint64_t first, last; };
struct fs_state {
    int running, done, stopped, fatal, supported, duty, mask_unchanged;
    unsigned cycle, nr, index, nh, snapshots;
    uintptr_t limit, cursor;
    uint64_t stack_soft, stack_hard;
    uint64_t planned, visible, excluded, visited, probed, faults, mapped;
    uint64_t dynamic_excluded, unknown, candidate_events, overflow, unstable;
    uint64_t cpu, wall, began, first_probe, last_probe, max_slice, maps_ns;
    struct fs_hit hits[FS_HITS];
};
static pthread_mutex_t fs_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int fs_cancel;
static struct fs_state fs_published;
static struct interval fs_scope[FS_ROWS + 1];
static unsigned fs_scope_n;
static pthread_t fs_thread;
static int fs_joinable;

/* Invalid 'how' reaches the read but returns EINVAL before changing the mask.
 * Use the kernel's 64-signal, 8-byte arm64 ABI, not libc's sigset_t size.
 * Offset 8 ensures even page zero has a non-null input; never crosses a page. */
static int read8(uintptr_t a) {
    long rc = syscall(__NR_rt_sigprocmask, -1, (const void *)(a + 8), NULL, 8);
    return rc == -1 ? errno : 0;
}
static int mask64(uint64_t *v) {
    return syscall(__NR_rt_sigprocmask, SIG_SETMASK, NULL, v, 8) == 0;
}
static uintptr_t fs_limit(void) {
    unsigned char v;
    if (syscall(__NR_mincore, NULL, 0, &v)) return 0;
    for (unsigned bit = 32; bit <= 52; bit++) {
        uintptr_t edge = UINT64_C(1) << bit;
        if (!syscall(__NR_mincore, (void *)(edge + page), 0, &v)) continue;
        if (errno != ENOMEM || syscall(__NR_mincore, (void *)edge, 0, &v) ||
            syscall(__NR_mincore, (void *)(edge - page), 0, &v)) return 0;
        if (!syscall(__NR_mincore, (void *)(2 * edge), 0, &v) || errno != ENOMEM) return 0;
        return edge;
    }
    return 0;
}
static struct fs_map fs_maps(void) {
    uint64_t start = ns(CLOCK_MONOTONIC);
    struct fs_map m = {0};
    struct rlimit rl;
    if (getrlimit(RLIMIT_STACK, &rl)) { m.wall = ns(CLOCK_MONOTONIC) - start; return m; }
    m.stack_soft = rl.rlim_cur; m.stack_hard = rl.rlim_max;
    m.r = calloc(FS_ROWS, sizeof(*m.r));
    FILE *f = m.r ? fopen("/proc/self/smaps", "re") : NULL;
    if (!f) goto end;
    char io[65536], line[16384]; int flags = 1;
    setvbuf(f, io, _IOFBF, sizeof(io));
    while (fgets(line, sizeof(line), f)) {
        uintptr_t lo, hi;
        if (!strchr(line, '\n')) goto close;
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR, &lo, &hi) == 2) {
            if (!flags || m.n == FS_ROWS || lo >= hi || lo % page || hi % page ||
                (m.n && lo < m.r[m.n - 1].hi)) goto close;
            m.r[m.n++] = (struct fs_row){lo, hi, 0, 0}; flags = 0;
        } else if (!strncmp(line, "VmFlags:", 8)) {
            if (!m.n || flags) goto close;
            struct fs_row *r = &m.r[m.n - 1];
            char *save = NULL;
            for (char *p = strtok_r(line + 8, " \t\r\n", &save); p;
                 p = strtok_r(NULL, " \t\r\n", &save)) {
                if (!strcmp(p, "gd")) r->down = 1;
                if (!strcmp(p, "gu")) r->up = 1;
            }
            flags = 1;
        }
    }
    m.ok = m.n && flags && feof(f) && !ferror(f);
close:
    fclose(f);
end:
    m.wall = ns(CLOCK_MONOTONIC) - start;
    return m;
}
/* Intersect the gap with all growth permitted by the HARD limit. Ordinary
 * code cannot raise a finite hard limit. Infinity excludes the whole gap.
 * A new/relocated VMA after the snapshot remains an unavoidable race. */
static uintptr_t fs_gap_low(const struct fs_map *m, unsigned i, uintptr_t lo, uintptr_t hi) {
    if (i && m->r[i-1].up) {
        uint64_t hard = m->stack_hard;
        if (hard == RLIM_INFINITY || hard > UINTPTR_MAX - m->r[i-1].lo) return hi;
        uintptr_t edge = m->r[i-1].lo + hard;
        if (edge > UINTPTR_MAX - (page - 1)) return hi;
        edge = (edge + page - 1) & ~(page - 1);
        if (edge > lo) lo = edge < hi ? edge : hi;
    }
    return lo;
}
static uintptr_t fs_gap_high(const struct fs_map *m, unsigned i, uintptr_t lo, uintptr_t hi) {
    if (i < m->n && m->r[i].down) {
        uint64_t hard = m->stack_hard;
        uintptr_t edge = hard >= m->r[i].hi ? 0 : (m->r[i].hi - hard) & ~(page - 1);
        if (edge < hi) hi = edge > lo ? edge : lo;
    }
    return hi;
}
/* 1: a visible mapping, 2: address in an observed potential growth area. */
static int fs_class(const struct fs_map *m, uintptr_t a) {
    unsigned lo = 0, hi = m->n;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        if (m->r[mid].hi <= a) lo = mid + 1; else hi = mid;
    }
    if (lo < m->n && m->r[lo].lo < a + page) return 1;
    if (fs_gap_low(m, lo, a, a + page) != a || fs_gap_high(m, lo, a, a + page) != a + page) return 2;
    return 0;
}
static int fs_calibrate(int *readable, int *none, int *hole, int *unchanged) {
    uint64_t b = 0, e = 0;
    char *r = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (r == MAP_FAILED) return 0;
    memset(r, 0xa5, page);
    int ok = mask64(&b) && !mprotect(r + page, page, PROT_NONE);
    *readable = read8((uintptr_t)r);
    *none = read8((uintptr_t)r + page);
    int released = munmap(r + 2 * page, page) == 0;
    ok = ok && released;
    *hole = released ? read8((uintptr_t)r + 2 * page) : 0;
    *unchanged = mask64(&e) && b == e;
    ok = ok && *readable == EINVAL && *none == EFAULT && *hole == EFAULT && *unchanged;
    /* Only these two pages remain owned after releasing the third. */
    if (munmap(r, (released ? 2 : 3) * page)) ok = 0;
    return ok;
}
static void fs_publish(const struct fs_state *s) {
    pthread_mutex_lock(&fs_lock); fs_published = *s; pthread_mutex_unlock(&fs_lock);
}
/* Fresh before/after VMA views plus two different copy paths. Repetition is
 * still evidence of inconsistency, not an atomic absence proof or attribution. */
static int fs_confirm(uintptr_t a, int pipes[2], struct fs_state *s) {
    struct fs_map before = fs_maps(); s->maps_ns += before.wall; s->snapshots++;
    if (!before.ok) { free(before.r); return -1; }
    if (fs_class(&before, a)) { free(before.r); return 0; }
    int first = mc(a), r = read8(a), p = copy_one(pipes, a + 8), last = mc(a);
    struct fs_map after = fs_maps(); s->maps_ns += after.wall; s->snapshots++;
    int ok = after.ok && !fs_class(&after, a) && first == ENOMEM && last == ENOMEM &&
             r == EINVAL && p == 1;
    int complete = after.ok;
    free(before.r); free(after.r);
    return complete ? ok : -1;
}
static void fs_record(uintptr_t a, int pipes[2], struct fs_state *s) {
    s->candidate_events++;
    if (s->nh == FS_HITS) { s->overflow++; return; }
    struct fs_hit h = {a, 0, ns(CLOCK_MONOTONIC), 0};
    for (unsigned repeat = 0; repeat < 2; repeat++) {
        int rc = fs_confirm(a, pipes, s);
        if (rc < 0) { s->unknown++; break; }
        if (!rc) break;
        h.repeats++; h.last = ns(CLOCK_MONOTONIC);
        if (!repeat) { struct timespec delay = {0, 20000000}; nanosleep(&delay, NULL); }
    }
    if (h.repeats == 2) s->hits[s->nh++] = h;
    else s->unstable++;
}
static void fs_throttle(struct fs_state *s, uint64_t cpu_start) {
    uint64_t used = ns(CLOCK_THREAD_CPUTIME_ID) - cpu_start;
    uint64_t elapsed = ns(CLOCK_MONOTONIC) - s->began;
    uint64_t due = used * 1000 / (unsigned)s->duty;
    while (due > elapsed && !atomic_load(&fs_cancel)) {
        uint64_t wait = due - elapsed;
        if (wait > 100000000) wait = 100000000;
        struct timespec t = {0, (long)wait}; nanosleep(&t, NULL);
        elapsed = ns(CLOCK_MONOTONIC) - s->began;
    }
}
static void *fs_run(void *unused) {
    (void)unused;
    pthread_setname_np(pthread_self(), "page-audit");
    setpriority(PRIO_PROCESS, (id_t)syscall(__NR_gettid), 19);
    pthread_mutex_lock(&fs_lock); struct fs_state s = fs_published; pthread_mutex_unlock(&fs_lock);
    uint64_t cpu_start = ns(CLOCK_THREAD_CPUTIME_ID), mask_before = 0, mask_after = 0;
    struct interval *plan = calloc(FS_ROWS + 1, sizeof(*plan));
    struct fs_map live = {0};
    int pipes[2] = {-1, -1};
    s.began = ns(CLOCK_MONOTONIC); s.mask_unchanged = 1;
    int readable = 0, none = 0, hole = 0, unchanged = 0;
    if (!plan || !mask64(&mask_before) ||
        !fs_calibrate(&readable, &none, &hole, &unchanged) ||
        !(s.limit = fs_limit()) || pipe2(pipes, O_NONBLOCK | O_CLOEXEC)) { s.fatal = 1; goto end; }
    live = fs_maps(); s.maps_ns += live.wall; s.snapshots++;
    if (!live.ok || live.r[live.n - 1].hi > s.limit) { s.fatal = 2; goto end; }
    s.supported = 1;
    s.stack_soft = live.stack_soft; s.stack_hard = live.stack_hard;
    uintptr_t cursor = 0;
    for (unsigned i = 0; i <= live.n; i++) {
        uintptr_t top = i < live.n ? live.r[i].lo : s.limit;
        if (top > cursor) {
            uintptr_t lo = fs_gap_low(&live, i, cursor, top);
            uintptr_t hi = fs_gap_high(&live, i, lo, top);
            s.excluded += (lo - cursor) + (top - hi);
            if (hi > lo) { plan[s.nr++] = (struct interval){lo, hi}; s.planned += hi - lo; }
        }
        if (i < live.n) { s.visible += live.r[i].hi - live.r[i].lo; cursor = live.r[i].hi; }
    }
    if (s.planned + s.visible + s.excluded != s.limit) { s.fatal = 3; goto end; }
    pthread_mutex_lock(&fs_lock);
    memcpy(fs_scope, plan, s.nr * sizeof(*plan)); fs_scope_n = s.nr;
    pthread_mutex_unlock(&fs_lock);
    uint64_t refreshed = ns(CLOCK_MONOTONIC), refreshed_pages = 0;
    s.index = s.nr;
    while (s.index && !atomic_load(&fs_cancel)) {
        struct interval gap = plan[--s.index];
        s.cursor = gap.hi;
        while (s.cursor > gap.lo && !atomic_load(&fs_cancel)) {
            /* Refreshing only by wall time spends a small CPU budget entirely
             * rereading smaps after each throttle sleep. Require forward
             * progress as well. This trades snapshot age for usable coverage;
             * per-page mincore still rejects newly visible mappings, but does
             * not eliminate the race with a newly created grow-down VMA. */
            if (s.visited - refreshed_pages >= 65536 &&
                ns(CLOCK_MONOTONIC) - refreshed > UINT64_C(2000000000)) {
                free(live.r); live = fs_maps(); s.maps_ns += live.wall; s.snapshots++;
                refreshed = ns(CLOCK_MONOTONIC);
                refreshed_pages = s.visited;
                if (!live.ok) { s.fatal = 4; goto end; }
            }
            uint64_t slice_cpu = ns(CLOCK_THREAD_CPUTIME_ID), slice_wall = ns(CLOCK_MONOTONIC);
            for (unsigned n = 0; n < 128 && s.cursor > gap.lo; n++) {
                s.cursor -= page; s.visited++;
                int cls = fs_class(&live, s.cursor);
                if (cls == 1) { s.mapped++; continue; }
                if (cls == 2) { s.dynamic_excluded++; continue; }
                int m = mc(s.cursor);
                if (!m) s.mapped++;
                else if (m != ENOMEM) s.unknown++;
                else {
                    s.probed++;
                    if (!s.first_probe) s.first_probe = ns(CLOCK_MONOTONIC);
                    int r = read8(s.cursor);
                    if (r == EFAULT) s.faults++;
                    else if (r == EINVAL) fs_record(s.cursor, pipes, &s);
                    else s.unknown++;
                }
                if (!(n % 16) && ns(CLOCK_THREAD_CPUTIME_ID) - slice_cpu >= 500000) break;
            }
            s.last_probe = ns(CLOCK_MONOTONIC);
            uint64_t slice = s.last_probe - slice_wall;
            if (slice > s.max_slice) s.max_slice = slice;
            s.cpu = ns(CLOCK_THREAD_CPUTIME_ID) - cpu_start;
            s.wall = s.last_probe - s.began;
            fs_publish(&s);
            fs_throttle(&s, cpu_start);
        }
    }
    s.done = s.visited * page == s.planned;
    s.stopped = atomic_load(&fs_cancel) && !s.done;
end:
    if (!mask64(&mask_after) || mask_before != mask_after) { s.mask_unchanged = 0; s.fatal = 5; }
    free(plan); free(live.r);
    if (pipes[0] >= 0) { close(pipes[0]); close(pipes[1]); }
    s.cpu = ns(CLOCK_THREAD_CPUTIME_ID) - cpu_start;
    s.wall = ns(CLOCK_MONOTONIC) - s.began; s.running = 0; fs_publish(&s);
    return NULL;
}
static void fs_write_status(FILE *out) {
    pthread_mutex_lock(&fs_lock); struct fs_state s = fs_published; pthread_mutex_unlock(&fs_lock);
    fprintf(out, "\"scan\":{\"running\":%d,\"done\":%d,\"stopped\":%d,\"fatal\":%d,"
        "\"supported\":%d,\"duty_permille\":%d,\"mask_unchanged\":%d,\"cycle\":%u,\"limit\":\"%" PRIxPTR "\","
        "\"stack_soft\":%" PRIu64 ",\"stack_hard\":%" PRIu64 ","
        "\"plan_ranges\":%u,\"range_index\":%u,\"cursor\":\"%" PRIxPTR "\","
        "\"planned_bytes\":%" PRIu64 ",\"visible_bytes\":%" PRIu64 ",\"excluded_growth_bytes\":%" PRIu64 ","
        "\"visited_pages\":%" PRIu64 ",\"probed_pages\":%" PRIu64 ",\"fault_pages\":%" PRIu64 ","
        "\"now_mapped_pages\":%" PRIu64 ",\"dynamic_excluded_pages\":%" PRIu64 ",\"unknown\":%" PRIu64 ","
        "\"candidate_events\":%" PRIu64 ",\"overflow\":%" PRIu64 ",\"unstable\":%" PRIu64 ","
        "\"cpu_ns\":%" PRIu64 ",\"wall_ns\":%" PRIu64 ",\"began_ns\":%" PRIu64 ","
        "\"first_probe_ns\":%" PRIu64 ",\"last_probe_ns\":%" PRIu64 ",\"max_slice_ns\":%" PRIu64 ","
        "\"snapshots\":%u,\"smaps_wall_ns\":%" PRIu64 ",\"global_clean\":false,\"hits\":[",
        s.running,s.done,s.stopped,s.fatal,s.supported,s.duty,s.mask_unchanged,s.cycle,s.limit,s.stack_soft,s.stack_hard,
        s.nr,s.index,s.cursor,s.planned,s.visible,s.excluded,s.visited,s.probed,s.faults,s.mapped,
        s.dynamic_excluded,s.unknown,s.candidate_events,s.overflow,s.unstable,s.cpu,s.wall,s.began,
        s.first_probe,s.last_probe,s.max_slice,s.snapshots,s.maps_ns);
    for (unsigned i = 0; i < s.nh; i++) fprintf(out, "%s{\"address\":\"%" PRIxPTR
        "\",\"repeats\":%u,\"first_ns\":%" PRIu64 ",\"last_ns\":%" PRIu64 "}",
        i ? "," : "",s.hits[i].a,s.hits[i].repeats,s.hits[i].first,s.hits[i].last);
    fputs("]}", out);
}
static void fs_benchmark(FILE *out, unsigned count) {
    int a = 0, b = 0, c = 0, d = 0;
    int supported = fs_calibrate(&a, &b, &c, &d);
    fprintf(out, "\"calibration\":{\"supported\":%d,\"readable\":%d,\"none\":%d,\"hole\":%d,"
        "\"mask_unchanged\":%d},\"limit\":\"%" PRIxPTR "\",\"runs\":[",supported,a,b,c,d,fs_limit());
    struct fs_map m = fs_maps(); uintptr_t low = 0;
    for (unsigned i = 1; m.ok && i < m.n; i++) {
        if (!m.r[i].down && !m.r[i-1].up && m.r[i].lo - m.r[i-1].hi > (count+512)*page) {
            low = m.r[i-1].hi + 256*page; break;
        }
    }
    int pipes[2] = {-1,-1};
    if (supported && low && !pipe2(pipes, O_NONBLOCK | O_CLOEXEC)) {
        for (unsigned method = 0; method < 3; method++) {
            uint64_t cpu = ns(CLOCK_THREAD_CPUTIME_ID), wall = ns(CLOCK_MONOTONIC);
            unsigned faults = 0, unknown = 0, readable = 0, mapped = 0;
            for (unsigned i = 0; i < count; i++) {
                uintptr_t p = low + i*page;
                int v = method == 2 ? mc(p) : ENOMEM;
                if (!v) { mapped++; continue; }
                if (v != ENOMEM) { unknown++; continue; }
                int r = method ? read8(p) : copy_one(pipes, p + 8);
                if (r == (method ? EFAULT : -EFAULT)) faults++;
                else if (r == (method ? EINVAL : 1)) readable++;
                else unknown++;
            }
            fprintf(out,"%s{\"method\":%u,\"pages\":%u,\"faults\":%u,\"unknown\":%u,"
                "\"readable\":%u,\"mapped\":%u,\"cpu_ns\":%" PRIu64 ",\"wall_ns\":%" PRIu64 "}",
                method ? "," : "",method,count,faults,unknown,readable,mapped,
                ns(CLOCK_THREAD_CPUTIME_ID)-cpu,ns(CLOCK_MONOTONIC)-wall);
        }
        close(pipes[0]); close(pipes[1]);
    }
    free(m.r); fprintf(out,"],\"benchmark_low\":\"%" PRIxPTR "\"",low);
}
#include "shared_mm_probe.h"

JNIEXPORT jstring JNICALL Java_org_codex_vmafullscan_ProbeReceiver_sample(
        JNIEnv *env, jclass cls, jint mode, jlong address, jint count) {
    if (mode < 3) return legacy_sample(env, cls, mode, address, count);
    if (!prepared) return (*env)->NewStringUTF(env, "{\"error\":\"not prepared\"}");
    char *text = NULL; size_t length = 0;
    FILE *out = open_memstream(&text, &length);
    if (!out) return (*env)->NewStringUTF(env, "{\"error\":\"allocation\"}");
    fprintf(out,"{\"mode\":%d,\"page\":%zu,\"target_tid\":%d,",mode,page,atomic_load(&target_tid));
    if (mode == 3) fs_benchmark(out, (unsigned)count);
    else if (mode == 9) shared_preflight(out);
    else if (mode >= 10 && mode <= 13) shared_scan_status(out, mode, (unsigned)count);
    else {
        if (mode == 4) {
            pthread_mutex_lock(&fs_lock);
            int running = fs_published.running;
            pthread_mutex_unlock(&fs_lock);
            if (!running) {
                if (fs_joinable) pthread_join(fs_thread, NULL);
                fs_joinable = 0;
                unsigned cycle = fs_published.cycle + 1;
                memset(&fs_published, 0, sizeof(fs_published));
                fs_published.cycle = cycle; fs_published.running = 1;
                fs_published.duty = count < 1 ? 1 : (count > 1000 ? 1000 : count);
                fs_scope_n = 0;
                atomic_store(&fs_cancel, 0);
                int error = pthread_create(&fs_thread, NULL, fs_run, NULL);
                if (error) { fs_published.fatal = error; fs_published.running = 0; }
                else fs_joinable = 1;
            }
        } else if (mode == 6) {
            atomic_store(&fs_cancel, 1);
            if (fs_joinable) { pthread_join(fs_thread, NULL); fs_joinable = 0; }
        }
        if (mode == 5 || mode == 7) { struct timespec t = {1,500000000}; nanosleep(&t,NULL); }
        fs_write_status(out);
        if (mode == 8) {
            fputs(",\"scope\":[", out);
            pthread_mutex_lock(&fs_lock);
            for (unsigned i = 0; i < fs_scope_n; i++) fprintf(out,"%s[\"%" PRIxPTR "\",\"%" PRIxPTR "\"]",
                i ? "," : "",fs_scope[i].lo,fs_scope[i].hi);
            pthread_mutex_unlock(&fs_lock);
            fputc(']',out);
        }
    }
    struct workload_status w = workload_snapshot();
    fprintf(out,",\"workload\":{\"mapping_cycles\":%" PRIu64 ",\"mapping_errors\":%" PRIu64
        ",\"plugin_cycles\":%" PRIu64 ",\"plugin_errors\":%" PRIu64 ",\"calculation_cycles\":%" PRIu64
        ",\"calculation_errors\":%" PRIu64 ",\"high_cycles\":%" PRIu64 ",\"high_collisions\":%" PRIu64
        ",\"high_errors\":%" PRIu64 "}}",w.churn,w.churn_errors,w.plugins,w.plugin_errors,w.calls,
        w.calculation_errors,w.high_cycles,w.high_collisions,w.high_errors);
    fclose(out); jstring result = (*env)->NewStringUTF(env,text); free(text); return result;
}
