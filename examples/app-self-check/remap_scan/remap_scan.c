#define _GNU_SOURCE
#include "remap_scan.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { MAX_MAPS = 16384, MAX_PENDING = 80 };
#define CHUNK_BYTES (UINT64_C(1) << 30)
#define STACK_MARGIN (UINT64_C(64) << 20)
#define CACHE_NS UINT64_C(2000000000)

struct range { uintptr_t lo, hi; };
struct maps {
    struct range rows[MAX_MAPS];
    unsigned count;
    uintptr_t limit, stack;
};
struct remap_scan {
    size_t page;
    int pipes[2], active;
    uintptr_t low;
    void *arena;
    struct maps source, observed, after;
    struct range gaps[MAX_MAPS + 2], pending[MAX_PENDING];
    unsigned gap_count, gap_index, pending_count, sweep_unknown;
    uintptr_t next;
    uint64_t refreshed, sweep_id, planned, processed, omitted;
};

static uint64_t now(clockid_t which) {
    struct timespec t;
    clock_gettime(which, &t);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int read_maps(struct maps *m) {
    memset(m, 0, sizeof(*m));
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return 0;
    char io[32768], line[8192];
    setvbuf(f, io, _IOFBF, sizeof(io));
    uintptr_t previous = 0;
    int valid = 1;
    size_t bytes = 0;
    while (fgets(line, sizeof(line), f)) {
        char *middle, *tail;
        size_t n = strlen(line);
        uintptr_t lo = strtoull(line, &middle, 16);
        if (middle == line || *middle != '-') { valid = 0; break; }
        uintptr_t hi = strtoull(middle + 1, &tail, 16);
        bytes += n;
        if (!n || line[n - 1] != '\n' || tail == middle + 1 || *tail != ' ' ||
            lo >= hi || lo < previous || m->count == MAX_MAPS || bytes > 8 * 1024 * 1024) {
            valid = 0;
            break;
        }
        m->rows[m->count++] = (struct range){lo, hi};
        if (strstr(line, "[stack]")) m->stack = lo;
        previous = hi;
    }
    valid = valid && feof(f) && !ferror(f) && m->count && m->stack;
    fclose(f);
    uintptr_t limit = 1;
    while (limit < previous && limit < (UINT64_C(1) << 48)) limit <<= 1;
    m->limit = limit;
    return valid && previous <= limit;
}

static int measured_maps(struct maps *m, struct remap_result *r) {
    uint64_t begin = now(CLOCK_MONOTONIC);
    int valid = read_maps(m);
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
static int copy_one(struct remap_scan *s, uintptr_t address) {
    unsigned char discarded;
    ssize_t n = write(s->pipes[1], (const void *)address, 1);
    if (n == 1) return read(s->pipes[0], &discarded, 1) == 1 ? 1 : -1;
    return n == -1 && errno == EFAULT ? 0 : -1;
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

static void add_gap(struct remap_scan *s, uintptr_t low, uintptr_t high) {
    if (low >= high) return;
    s->gaps[s->gap_count++] = (struct range){low, high};
    s->planned += high - low;
}

static void safe_gap(struct remap_scan *s, uintptr_t low, uintptr_t high) {
    uintptr_t guard = s->source.stack - STACK_MARGIN;
    if (low < guard) add_gap(s, low, high < guard ? high : guard);
    if (high > s->source.stack) {
        add_gap(s, low > s->source.stack ? low : s->source.stack, high);
    }
}

static void prepare_sweep(struct remap_scan *s) {
    s->gap_count = s->gap_index = s->pending_count = 0;
    s->planned = s->processed = s->omitted = 0;
    s->sweep_unknown = 0;
    uintptr_t at = s->low;
    for (unsigned i = 0; i < s->source.count && at < s->source.limit; ++i) {
        struct range v = s->source.rows[i];
        if (v.hi <= at) continue;
        if (at < v.lo) safe_gap(s, at, v.lo);
        at = v.hi;
    }
    if (at < s->source.limit) safe_gap(s, at, s->source.limit);
    s->next = s->gap_count ? s->gaps[0].lo : s->source.limit;
    s->active = 1;
    ++s->sweep_id;
}

static void push(struct remap_scan *s, uintptr_t low, uintptr_t high) {
    if (low < high) s->pending[s->pending_count++] = (struct range){low, high};
}

static int have_work(struct remap_scan *s) {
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
static int trim_visible(struct remap_scan *s, struct range q, struct remap_result *r) {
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

/* No MREMAP_FIXED: existing VMAs cannot be replaced. On the calibrated kernel,
 * DONTUNMAP sends the fifth argument to get_unmapped_area as a non-fixed hint.
 * copy_vma runs before PTE moves; KCLF's guard refuses the entire reservation.
 * The source is our unpopulated PROT_NONE arena, never business memory.
 * Use the raw syscall: a libc variadic wrapper need not pass the fifth argument
 * when FIXED is absent. Success owns only the address the kernel returned. */
static int query(struct remap_scan *s, struct range q, struct remap_result *r) {
    uint64_t begin = now(CLOCK_MONOTONIC);
    void *p = (void *)syscall(SYS_mremap, s->arena, q.hi - q.lo, q.hi - q.lo,
                             MREMAP_MAYMOVE | MREMAP_DONTUNMAP, (void *)q.lo);
    int error = errno;
    uint64_t returned = now(CLOCK_MONOTONIC);
    ++r->queries;
    int outcome = -1;
    if (p != MAP_FAILED) {
        ++r->accepted;
        int rc = munmap(p, q.hi - q.lo);
        uint64_t duration = now(CLOCK_MONOTONIC) - returned;
        r->mapped_ns += duration;
        if (duration > r->max_mapped_ns) r->max_mapped_ns = duration;
        if (q.hi - q.lo > r->max_mapping_bytes) r->max_mapping_bytes = q.hi - q.lo;
        if (rc) error = errno;
        else outcome = p == (void *)q.lo ? 0 : 1;
    } else if (error == ENOMEM) {
        /* Resource failure is not a location signal. Compare an equal-sized
         * unconstrained allocation; if that too fails, leave the range unknown.
         * A successful control still is not proof: leaf verification is needed. */
        void *control = (void *)syscall(SYS_mremap, s->arena, q.hi - q.lo, q.hi - q.lo,
                                      MREMAP_MAYMOVE | MREMAP_DONTUNMAP, NULL);
        ++r->control_queries;
        if (control != MAP_FAILED) {
            if (!munmap(control, q.hi - q.lo)) { outcome = 1; ++r->refused; }
            else error = errno;
        } else error = errno;
    }
    uint64_t duration = now(CLOCK_MONOTONIC) - begin;
    r->query_ns += duration;
    if (duration > r->max_query_ns) r->max_query_ns = duration;
    if (outcome < 0) r->failure_errno = error;
    if (outcome == 1 && p != MAP_FAILED) ++r->redirected;
    return outcome;
}

static void inspect_leaf(struct remap_scan *s, uintptr_t at, struct remap_result *r) {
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

static void confirm(struct remap_scan *s, struct remap_result *r) {
    if (!r->candidates) return;
    r->fresh_verification = 1;
    if (!measured_maps(&s->observed, r)) {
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
    if (!measured_maps(&s->after, r)) {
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

struct remap_scan *remap_scan_open(int *error) {
    *error = 0;
    long raw_page = sysconf(_SC_PAGESIZE);
    struct rlimit stack;
    if (sizeof(uintptr_t) != 8 || raw_page <= 0 || (raw_page & (raw_page - 1)) ||
        getrlimit(RLIMIT_STACK, &stack) || stack.rlim_cur > STACK_MARGIN) {
        *error = ENOTSUP;
        return NULL;
    }
    struct remap_scan *s = calloc(1, sizeof(*s));
    if (!s) { *error = ENOMEM; return NULL; }
    s->page = (size_t)raw_page;
    s->arena = MAP_FAILED;
    s->pipes[0] = s->pipes[1] = -1;
    s->low = 65536;
    FILE *minimum = fopen("/proc/sys/vm/mmap_min_addr", "re");
    if (minimum) {
        unsigned long value;
        if (fscanf(minimum, "%lu", &value) == 1 && value > s->low) s->low = value;
        fclose(minimum);
    }
    s->low = (s->low + s->page - 1) & ~(s->page - 1);
    s->arena = mmap(NULL, CHUNK_BYTES, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (s->arena == MAP_FAILED) { *error = errno; goto failed; }
    if (pipe2(s->pipes, O_CLOEXEC | O_NONBLOCK) || !read_maps(&s->source) ||
        s->source.stack <= STACK_MARGIN || s->low >= s->source.stack - STACK_MARGIN) {
        *error = ENOTSUP;
        goto failed;
    }
    /* Verify an invalid upper boundary without touching any valid page. */
    void *boundary = (void *)syscall(SYS_mremap, s->arena, s->page, s->page,
                                    MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
                                    (void *)s->source.limit);
    int boundary_error = errno;
    if (boundary != MAP_FAILED) munmap(boundary, s->page);
    if (boundary != MAP_FAILED || boundary_error != EINVAL) {
        *error = ENOTSUP;
        goto failed;
    }
    char *test = mmap(NULL, 3 * s->page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (test == MAP_FAILED) { *error = errno; goto failed; }
    if (mprotect(test, s->page, PROT_READ | PROT_WRITE)) {
        *error = errno;
        munmap(test, 3 * s->page);
        goto failed;
    }
    test[0] = 0x37;
    int calibrated = min_error((uintptr_t)test, s->page) == 0 &&
        copy_one(s, (uintptr_t)test) == 1 &&
        min_error((uintptr_t)test + 2 * s->page, s->page) == 0 &&
        copy_one(s, (uintptr_t)test + 2 * s->page) == 0;
    if (munmap(test + s->page, s->page)) {
        *error = errno;
        munmap(test, 3 * s->page);
        goto failed;
    }
    uintptr_t hole = (uintptr_t)test + s->page;
    calibrated = calibrated && min_error(hole, s->page) == ENOMEM && copy_one(s, hole) == 0;
    void *p = (void *)syscall(SYS_mremap, s->arena, s->page, s->page,
                             MREMAP_MAYMOVE | MREMAP_DONTUNMAP, (void *)hole);
    calibrated = calibrated && p == (void *)hole;
    if (p != MAP_FAILED && munmap(p, s->page)) calibrated = 0;
    /* A mapped hint must relocate while preserving the original marker. */
    p = (void *)syscall(SYS_mremap, s->arena, s->page, s->page,
                       MREMAP_MAYMOVE | MREMAP_DONTUNMAP, (void *)test);
    calibrated = calibrated && p != MAP_FAILED && p != (void *)test;
    if (p != MAP_FAILED && munmap(p, s->page)) calibrated = 0;
    if (test[0] != 0x37) calibrated = 0;
    if (munmap(test, s->page) || munmap(test + 2 * s->page, s->page)) calibrated = 0;
    if (!calibrated) { *error = ENOTSUP; goto failed; }
    return s;
failed:
    remap_scan_close(s);
    return NULL;
}

void remap_scan_step(struct remap_scan *s, const struct remap_limits *limits, struct remap_result *r) {
    memset(r, 0, sizeof(*r));
    uint64_t cpu = now(CLOCK_THREAD_CPUTIME_ID);
    r->start_ns = now(CLOCK_MONOTONIC);
    uint64_t slice_start = r->start_ns;
    unsigned slice_queries = 0;
    int observed = 0;
    r->resumed = s->active;
    uint64_t initial_processed = s->processed;
    if (!s->active) {
        if (!s->refreshed || r->start_ns - s->refreshed >= CACHE_NS) {
            if (!measured_maps(&s->source, r)) {
                r->failure_errno = EIO;
                ++r->unknown;
                goto finish;
            }
            s->refreshed = r->start_ns;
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
        if (r->candidates == REMAP_MAX_CANDIDATES) {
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
            observed = measured_maps(&s->observed, r);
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
    r->complete = r->sweep_finished && !s->omitted && !s->sweep_unknown;
finish:
    r->sweep_id = s->sweep_id;
    r->planned_bytes = s->planned;
    r->processed_bytes = s->processed;
    r->omitted_bytes = s->omitted;
    r->step_bytes = s->processed >= initial_processed ? s->processed - initial_processed : 0;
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

void remap_scan_close(struct remap_scan *s) {
    if (!s) return;
    if (s->pipes[0] >= 0) close(s->pipes[0]);
    if (s->pipes[1] >= 0) close(s->pipes[1]);
    if (s->arena != MAP_FAILED) munmap(s->arena, CHUNK_BYTES);
    free(s);
}
