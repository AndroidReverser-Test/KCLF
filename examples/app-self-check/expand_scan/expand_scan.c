#define _GNU_SOURCE
#include "expand_scan.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error "This experimental scanner has only an Android ARM64 backend"
#endif

enum { MAX_MAPS = 16384, MAX_PENDING = 80 };
#define CHUNK_BYTES (UINT64_C(1) << 30)
#define STACK_MARGIN (UINT64_C(64) << 20)
#define CACHE_NS UINT64_C(2000000000)

struct range { uintptr_t lo, hi; };
struct maps {
    struct range rows[MAX_MAPS];
    struct range growth[EXPAND_MAX_GROWTH];
    unsigned count, growth_count;
    uintptr_t limit, stack;
};
struct expand_scan {
    size_t page;
    int pipes[2], active, anchor_fd;
    uintptr_t low;
    struct maps source, observed, after;
    struct range gaps[MAX_MAPS + EXPAND_MAX_GROWTH + 2], pending[MAX_PENDING];
    unsigned gap_count, gap_index, pending_count, sweep_unknown;
    uintptr_t next;
    uint64_t refreshed, sweep_id, planned, processed, omitted;
    uint64_t visible, excluded_low, excluded_growth, snapshot_ns;
};

static uint64_t now(clockid_t which) {
    struct timespec t;
    clock_gettime(which, &t);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

/* A zero-length mincore checks access_ok, but does not touch the address or
 * look up its VMA. Validate both sides of the power-of-two task limit. */
static uintptr_t user_limit(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    unsigned char vector;
    if (syscall(SYS_mincore, NULL, 0, &vector)) return 0;
    for (unsigned bit = 32; bit <= 52; ++bit) {
        uintptr_t edge = UINT64_C(1) << bit;
        if (syscall(SYS_mincore, (void *)(edge + page), 0, &vector) == 0) continue;
        if (errno != ENOMEM || syscall(SYS_mincore, (void *)edge, 0, &vector) ||
            syscall(SYS_mincore, (void *)(edge - page), 0, &vector)) return 0;
        return edge;
    }
    return 0;
}

static int range_compare(const void *left, const void *right) {
    uintptr_t a = ((const struct range *)left)->lo, b = ((const struct range *)right)->lo;
    return a < b ? -1 : a > b;
}

/* smaps is used only for planning: its VmFlags expose all observed growing
 * VMAs, including unnamed custom stacks. Confirmation uses the cheaper maps.
 * Neither file is an atomic snapshot of concurrent mapping activity. */
static int read_maps(struct maps *m, int flags) {
    memset(m, 0, sizeof(*m));
    FILE *f = fopen(flags ? "/proc/self/smaps" : "/proc/self/maps", "re");
    if (!f) return 0;
    char io[32768], line[8192];
    setvbuf(f, io, _IOFBF, sizeof(io));
    uintptr_t previous = 0;
    int valid = 1, need_flags = 0;
    size_t bytes = 0;
    while (fgets(line, sizeof(line), f)) {
        char *middle, *tail;
        size_t n = strlen(line);
        bytes += n;
        if (!n || line[n - 1] != '\n' || bytes > 64 * 1024 * 1024) { valid = 0; break; }
        if (flags && !strncmp(line, "VmFlags:", 8)) {
            if (!need_flags) { valid = 0; break; }
            need_flags = 0;
            struct range v = m->rows[m->count - 1];
            char *state, *word = strtok_r(line + 8, " \t\n", &state);
            while (word) {
                /* ARM64 stacks grow down. Modern smaps 'gu' denotes guard
                 * regions, not VM_GROWSUP, and must not be interpreted here. */
                if (!strcmp(word, "gd")) {
                    if (m->growth_count == EXPAND_MAX_GROWTH - 1) { valid = 0; break; }
                    struct range guard = {v.lo > STACK_MARGIN ? v.lo - STACK_MARGIN : 0, v.lo};
                    m->growth[m->growth_count++] = guard;
                }
                word = strtok_r(NULL, " \t\n", &state);
            }
            if (!valid) break;
            continue;
        }
        uintptr_t lo = strtoull(line, &middle, 16);
        if (middle == line || *middle != '-') {
            if (flags) continue;
            valid = 0; break;
        }
        uintptr_t hi = strtoull(middle + 1, &tail, 16);
        if (need_flags || tail == middle + 1 || *tail != ' ' ||
            lo >= hi || lo < previous || m->count == MAX_MAPS) {
            valid = 0;
            break;
        }
        m->rows[m->count++] = (struct range){lo, hi};
        need_flags = flags;
        if (strstr(line, "[stack]")) m->stack = lo;
        previous = hi;
    }
    valid = valid && !need_flags && feof(f) && !ferror(f) && m->count && m->stack;
    fclose(f);
    uintptr_t limit = user_limit();
    m->limit = limit;
    if (flags && valid) {
        m->growth[m->growth_count++] = (struct range){
            m->stack > STACK_MARGIN ? m->stack - STACK_MARGIN : 0, m->stack};
        qsort(m->growth, m->growth_count, sizeof(m->growth[0]), range_compare);
        unsigned kept = 0;
        for (unsigned i = 0; i < m->growth_count; ++i) {
            struct range g = m->growth[i];
            if (g.hi > limit) g.hi = limit;
            if (g.lo >= g.hi) continue;
            if (kept && m->growth[kept - 1].hi >= g.lo) {
                if (g.hi > m->growth[kept - 1].hi) m->growth[kept - 1].hi = g.hi;
            } else m->growth[kept++] = g;
        }
        m->growth_count = kept;
    }
    return valid && previous <= limit;
}

static int measured_maps(struct maps *m, struct expand_result *r, int flags) {
    uint64_t begin = now(CLOCK_MONOTONIC);
    int valid = read_maps(m, flags);
    r->maps_ns += now(CLOCK_MONOTONIC) - begin;
    ++r->maps_reads;
    return valid;
}

static int min_error(uintptr_t address, size_t page) {
    unsigned char vector;
    return mincore((void *)address, page, &vector) ? errno : 0;
}

/* 1 means exactly one byte copied and drained, 0 means EFAULT. The descriptors
 * are private to the serialized scanner, with the read end kept open. */
static int copy_one(struct expand_scan *s, uintptr_t address) {
    unsigned char discarded;
    ssize_t n = write(s->pipes[1], (const void *)address, 1);
    if (n == 1) return read(s->pipes[0], &discarded, 1) == 1 ? 1 : -1;
    int saved = errno;
    if (n != -1) return -1;
    n = read(s->pipes[0], &discarded, 1);
    if (n != -1 || errno != EAGAIN) return -1;
    return saved == EFAULT ? 0 : -1;
}

static int gap_at(const struct maps *m, uintptr_t at, size_t page, struct range *gap) {
    uintptr_t low = 0;
    for (unsigned i = 0; i < m->count; ++i) {
        if (m->rows[i].lo >= at + page) {
            *gap = (struct range){low, m->rows[i].lo};
            return 1;
        }
        if (at < m->rows[i].hi) return 0;
        low = m->rows[i].hi;
    }
    if (at > m->limit || page > m->limit - at) return 0;
    *gap = (struct range){low, m->limit};
    return 1;
}

static void add_gap(struct expand_scan *s, uintptr_t low, uintptr_t high) {
    if (low >= high) return;
    s->gaps[s->gap_count++] = (struct range){low, high};
    s->planned += high - low;
}

static void safe_gap(struct expand_scan *s, uintptr_t low, uintptr_t high) {
    if (low < s->low) {
        uintptr_t end = high < s->low ? high : s->low;
        s->excluded_low += end - low;
        low = end;
    }
    for (unsigned i = 0; i < s->source.growth_count && low < high; ++i) {
        struct range g = s->source.growth[i];
        if (g.hi <= low) continue;
        if (g.lo >= high) break;
        if (low < g.lo) { add_gap(s, low, g.lo); low = g.lo; }
        uintptr_t end = g.hi < high ? g.hi : high;
        s->excluded_growth += end - low;
        low = end;
    }
    add_gap(s, low, high);
}

static void prepare_sweep(struct expand_scan *s) {
    s->gap_count = s->gap_index = s->pending_count = 0;
    s->planned = s->processed = s->omitted = 0;
    s->visible = s->excluded_low = s->excluded_growth = 0;
    s->sweep_unknown = 0;
    uintptr_t at = 0;
    for (unsigned i = 0; i < s->source.count && at < s->source.limit; ++i) {
        struct range v = s->source.rows[i];
        s->visible += v.hi - v.lo;
        if (v.hi <= at) continue;
        if (at < v.lo) safe_gap(s, at, v.lo);
        at = v.hi;
    }
    if (at < s->source.limit) safe_gap(s, at, s->source.limit);
    s->next = s->gap_count ? s->gaps[0].lo : s->source.limit;
    s->active = 1;
    ++s->sweep_id;
}

static void push(struct expand_scan *s, uintptr_t low, uintptr_t high) {
    if (low < high) s->pending[s->pending_count++] = (struct range){low, high};
}

static int have_work(struct expand_scan *s) {
    if (s->pending_count) return 1;
    if (s->gap_index == s->gap_count) return 0;
    struct range gap = s->gaps[s->gap_index];
    uintptr_t end = gap.hi - s->next > CHUNK_BYTES ? s->next + CHUNK_BYTES : gap.hi;
    push(s, s->next, end);
    s->next = end;
    if (end == gap.hi) {
        ++s->gap_index;
        if (s->gap_index < s->gap_count) s->next = s->gaps[s->gap_index].lo;
    }
    return 1;
}

/* A cached hole may now hold a large ordinary VMA. Trim that VMA as a single
 * interval instead of recursively enumerating every page in it. */
static int trim_visible(struct expand_scan *s, struct range q, struct expand_result *r) {
    for (unsigned i = 0; i < s->observed.count; ++i) {
        struct range v = s->observed.rows[i];
        if (v.lo >= q.hi) break;
        if (v.hi <= q.lo) continue;
        uintptr_t low = v.lo > q.lo ? v.lo : q.lo;
        uintptr_t high = v.hi < q.hi ? v.hi : q.hi;
        push(s, high, q.hi);
        push(s, q.lo, low);
        s->processed += high - low;
        ++r->ordinary;
        return 1;
    }
    return 0;
}

/* Experimental range locator. The initial page must look like an unreadable
 * VMA hole. A unique private memfd prevents merging the anchor with business
 * VMAs. A flags=0 mremap expands only this anchor, never moves it, and refuses
 * an intersecting ordinary VMA atomically. KCLF's vma_expandable guard refuses
 * installed ghost leaves before expanding; no copy_vma/yield path is used.
 *
 * This still briefly owns empty address space. The initial copy and NOREPLACE
 * are not atomic against ghost installation. Do not claim zero interference. */
static int query(struct expand_scan *s, struct range q, struct expand_result *r) {
    uint64_t begin = now(CLOCK_MONOTONIC);
    ++r->queries;
    int error = 0, outcome = -1;
    size_t length = q.hi - q.lo;
    int mc = min_error(q.lo, s->page);
    if (!mc) { outcome = 1; goto done; }
    if (mc != ENOMEM) { error = mc; goto done; }
    int copied = copy_one(s, q.lo);
    if (copied < 0) { error = EIO; goto done; }
    if (copied) { outcome = 1; goto done; }
    if (length == s->page) { outcome = 0; goto done; }
    void *anchor = mmap((void *)q.lo, s->page, PROT_NONE,
                        MAP_PRIVATE | MAP_FIXED_NOREPLACE | MAP_NORESERVE,
                        s->anchor_fd, 0);
    if (anchor == MAP_FAILED) {
        error = errno;
        if (error == EEXIST) outcome = 1;
        goto done;
    }
    uint64_t returned = now(CLOCK_MONOTONIC);
    size_t owned = s->page;
    if (anchor != (void *)q.lo) { error = ENOTSUP; goto release; }
    void *expanded = (void *)syscall(SYS_mremap, anchor, s->page, length, 0, NULL);
    if (expanded == anchor) { owned = length; outcome = 0; ++r->accepted; }
    else if (expanded == MAP_FAILED) {
        error = errno;
        if (error == ENOMEM) {
            ++r->refused;
            void *control = mmap(NULL, length, PROT_NONE,
                                 MAP_PRIVATE | MAP_NORESERVE, s->anchor_fd, 0);
            ++r->control_queries;
            if (control != MAP_FAILED) {
                if (!munmap(control, length)) outcome = 1;
                else error = errno;
            } else error = errno;
        }
    } else { /* Impossible for flags=0 on the supported kernel. */
        error = EIO;
        munmap(expanded, length);
    }
release:
    if (munmap(anchor, owned)) { error = errno; outcome = -1; }
    uint64_t mapped = now(CLOCK_MONOTONIC) - returned;
    r->mapped_ns += mapped;
    if (mapped > r->max_mapped_ns) r->max_mapped_ns = mapped;
    if (owned > r->max_mapping_bytes) r->max_mapping_bytes = owned;
done:
    ;
    uint64_t duration = now(CLOCK_MONOTONIC) - begin;
    r->query_ns += duration;
    if (duration > r->max_query_ns) r->max_query_ns = duration;
    if (outcome < 0) r->failure_errno = error;
    return outcome;
}

static void inspect_leaf(struct expand_scan *s, uintptr_t at, struct expand_result *r) {
    int first = min_error(at, s->page);
    if (!first) { ++r->ordinary; return; }
    if (first != ENOMEM) { ++r->unknown; return; }
    int copied = copy_one(s, at);
    int last = min_error(at, s->page);
    if (!last) { ++r->ordinary; return; }
    if (last != ENOMEM || copied < 0) { ++r->unknown; return; }
    if (!copied) { ++r->unreadable; return; }
    r->addresses[r->candidates++] = at;
}

static void confirm(struct expand_scan *s, struct expand_result *r) {
    if (!r->candidates) return;
    r->fresh_verification = 1;
    if (!measured_maps(&s->observed, r, 0)) {
        ++r->unknown;
        r->candidates = 0;
        return;
    }
    unsigned retained = 0;
    for (unsigned i = 0; i < r->candidates; ++i) {
        uintptr_t at = r->addresses[i];
        struct range gap;
        if (!gap_at(&s->observed, at, s->page, &gap)) { ++r->ordinary; continue; }
        int first = min_error(at, s->page);
        int copied = first == ENOMEM ? copy_one(s, at) : 0;
        int last = min_error(at, s->page);
        if (copied < 0) { ++r->unknown; continue; }
        if (first != ENOMEM || copied != 1 || last != ENOMEM) { ++r->unstable; continue; }
        r->addresses[retained++] = at;
    }
    r->candidates = retained;
    if (!measured_maps(&s->after, r, 0)) {
        ++r->unknown;
        r->candidates = 0;
        return;
    }
    retained = 0;
    for (unsigned i = 0; i < r->candidates; ++i) {
        struct range before, after;
        uintptr_t at = r->addresses[i];
        if (!gap_at(&s->observed, at, s->page, &before) ||
            !gap_at(&s->after, at, s->page, &after) ||
            before.lo != after.lo || before.hi != after.hi ||
            min_error(at, s->page) != ENOMEM) {
            ++r->unstable;
            continue;
        }
        r->addresses[retained++] = at;
    }
    r->candidates = retained;
}

struct expand_scan *expand_scan_open(int *error) {
    *error = 0;
    long raw_page = sysconf(_SC_PAGESIZE);
    struct rlimit stack;
    if (sizeof(uintptr_t) != 8 || raw_page <= 0 || (raw_page & (raw_page - 1)) ||
        getrlimit(RLIMIT_STACK, &stack) || stack.rlim_cur > STACK_MARGIN) {
        *error = ENOTSUP;
        return NULL;
    }
    struct expand_scan *s = calloc(1, sizeof(*s));
    if (!s) { *error = ENOMEM; return NULL; }
    s->page = (size_t)raw_page;
    s->anchor_fd = -1;
    s->pipes[0] = s->pipes[1] = -1;
    s->low = 65536;
    FILE *minimum = fopen("/proc/sys/vm/mmap_min_addr", "re");
    if (minimum) {
        unsigned long value;
        if (fscanf(minimum, "%lu", &value) == 1 && value > s->low) s->low = value;
        fclose(minimum);
    }
    s->low = (s->low + s->page - 1) & ~(s->page - 1);
    s->anchor_fd = (int)syscall(SYS_memfd_create, "mapping-probe", MFD_CLOEXEC);
    if (s->anchor_fd < 0 || ftruncate(s->anchor_fd, (off_t)s->page)) { *error = errno; goto failed; }
    if (pipe2(s->pipes, O_CLOEXEC | O_NONBLOCK) || !read_maps(&s->source, 1) ||
        s->source.stack <= STACK_MARGIN || s->low >= s->source.stack - STACK_MARGIN) {
        *error = ENOTSUP;
        goto failed;
    }
    char *test = mmap(NULL, 4 * s->page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (test == MAP_FAILED) { *error = errno; goto failed; }
    if (mprotect(test, s->page, PROT_READ | PROT_WRITE)) {
        *error = errno;
        munmap(test, 4 * s->page);
        goto failed;
    }
    test[0] = 0x37;
    int calibrated = min_error((uintptr_t)test, s->page) == 0 &&
        copy_one(s, (uintptr_t)test) == 1 &&
        min_error((uintptr_t)test + 3 * s->page, s->page) == 0 &&
        copy_one(s, (uintptr_t)test + 3 * s->page) == 0;
    if (munmap(test + s->page, 2 * s->page)) {
        *error = errno;
        munmap(test, 4 * s->page);
        goto failed;
    }
    uintptr_t hole = (uintptr_t)test + s->page;
    calibrated = calibrated && min_error(hole, s->page) == ENOMEM && copy_one(s, hole) == 0;
    struct expand_result calibration = {0};
    calibrated = calibrated && query(s, (struct range){hole, hole+2*s->page}, &calibration) == 0;
    /* Existing right guard prevents growth and remains readable to mincore. */
    calibrated = calibrated && query(s, (struct range){hole, hole+3*s->page}, &calibration) == 1;
    calibrated = calibrated && min_error(hole+2*s->page,s->page) == 0;
    if (test[0] != 0x37) calibrated = 0;
    if (munmap(test, s->page) || munmap(test + 3 * s->page, s->page)) calibrated = 0;
    if (!calibrated) { *error = ENOTSUP; goto failed; }
    return s;
failed:
    expand_scan_close(s);
    return NULL;
}

void expand_scan_step(struct expand_scan *s, const struct expand_limits *limits, struct expand_result *r) {
    memset(r, 0, sizeof(*r));
    uint64_t cpu = now(CLOCK_THREAD_CPUTIME_ID);
    r->start_ns = now(CLOCK_MONOTONIC);
    uint64_t slice_start = r->start_ns;
    unsigned slice_queries = 0;
    int observed = 0;
    r->resumed = s->active;
    uint64_t initial_processed = s->processed;
    struct rlimit stack_limit;
    if (getrlimit(RLIMIT_STACK, &stack_limit) || stack_limit.rlim_cur > STACK_MARGIN) {
        r->failure_errno = ENOTSUP;
        ++r->unknown;
        goto finish;
    }
    if (!s->active) {
        if (!s->refreshed || r->start_ns - s->refreshed >= CACHE_NS) {
            if (!measured_maps(&s->source, r, 1)) {
                r->failure_errno = EIO;
                ++r->unknown;
                goto finish;
            }
            s->refreshed = r->start_ns;
            s->snapshot_ns = r->start_ns;
        }
        if (s->source.stack <= STACK_MARGIN) {
            r->failure_errno = ENOTSUP;
            ++r->unknown;
            goto finish;
        }
        prepare_sweep(s);
        initial_processed = 0;
    }
    while (have_work(s)) {
        uint64_t stamp = now(CLOCK_MONOTONIC);
        if (r->queries >= limits->max_queries || stamp - r->start_ns >= limits->wall_budget_ns) {
            r->budget_hit = 1;
            break;
        }
        if (r->candidates == EXPAND_MAX_CANDIDATES) {
            r->capacity_hit = 1;
            break;
        }
        if (r->queries - slice_queries >= 64 && stamp - slice_start >= 1000000) {
            struct timespec delay = {0, 1000000};
            nanosleep(&delay, NULL);
            ++r->yields;
            slice_queries = r->queries;
            slice_start = now(CLOCK_MONOTONIC);
            continue;
        }
        if (s->pending_count > MAX_PENDING - 2) {
            r->failure_errno = EOVERFLOW;
            ++r->unknown;
            break;
        }
        struct range q = s->pending[--s->pending_count];
        if (observed && trim_visible(s, q, r)) continue;
        int answer = query(s, q, r);
        if (answer <= 0) {
            s->processed += q.hi - q.lo;
            if (answer < 0) {
                s->omitted += q.hi - q.lo;
                ++r->unknown;
            }
            continue;
        }
        if (!observed) {
            observed = measured_maps(&s->observed, r, 0);
            if (!observed) {
                s->processed += q.hi - q.lo;
                s->omitted += q.hi - q.lo;
                ++r->unknown;
                continue;
            }
        }
        if (trim_visible(s, q, r)) continue;
        if (q.hi - q.lo > s->page) {
            uintptr_t middle = q.lo + ((q.hi - q.lo) / s->page / 2) * s->page;
            push(s, middle, q.hi);
            push(s, q.lo, middle);
        } else {
            inspect_leaf(s, q.lo, r);
            s->processed += s->page;
        }
    }
    r->sweep_finished = s->pending_count == 0 && s->gap_index == s->gap_count;
    if (r->sweep_finished) s->active = 0;
    confirm(s, r);
    if (r->ordinary || r->unstable || r->unknown) s->refreshed = 0;
    s->sweep_unknown += r->unknown;
    r->scope_complete = r->sweep_finished && !s->omitted && !s->sweep_unknown;
finish:
    r->sweep_id = s->sweep_id;
    r->planned_bytes = s->planned;
    r->processed_bytes = s->processed;
    r->omitted_bytes = s->omitted;
    r->step_bytes = s->processed >= initial_processed ? s->processed - initial_processed : 0;
    r->visible_bytes = s->visible;
    r->excluded_low_bytes = s->excluded_low;
    r->excluded_growth_bytes = s->excluded_growth;
    r->snapshot_ns = s->snapshot_ns;
    r->growth_count = s->source.growth_count;
    for (unsigned i = 0; i < r->growth_count; ++i) {
        r->growth_ranges[i][0] = s->source.growth[i].lo;
        r->growth_ranges[i][1] = s->source.growth[i].hi;
    }
    r->low = s->low;
    r->high = s->source.limit;
    r->stack_start = s->source.stack;
    r->stack_exclusion = s->source.stack > STACK_MARGIN ? s->source.stack - STACK_MARGIN : 0;
    r->next_address = s->pending_count ? s->pending[s->pending_count - 1].lo : s->next;
    r->gaps = s->gap_count;
    r->maps_rows = s->source.count;
    r->sweep_unknown = s->sweep_unknown;
    r->end_ns = now(CLOCK_MONOTONIC);
    r->cpu_ns = now(CLOCK_THREAD_CPUTIME_ID) - cpu;
}

void expand_scan_close(struct expand_scan *s) {
    if (!s) return;
    if (s->pipes[0] >= 0) close(s->pipes[0]);
    if (s->pipes[1] >= 0) close(s->pipes[1]);
    if (s->anchor_fd >= 0) close(s->anchor_fd);
    free(s);
}
