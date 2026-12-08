/* Lab coordinator. All libc/JNI operations stay in the App thread group. */
#include <asm/hwcap.h>
#include <sched.h>
#include <sys/auxv.h>
#include <sys/wait.h>
#include "shared_mm.h"

struct shared_job {
    struct shared_scan scan;
    struct shared_interval *plan;
    void *stack;
    size_t stack_len;
    struct rlimit parent_limit;
    uintptr_t limit;
    uint64_t planned, visible;
    pid_t pid;
    int running, wait_code;
};

static struct shared_job *shared_job;
static int shared_growth_calibrated;

static void shared_drop(struct shared_job *job)
{
    if (!job || job->running) return;
    if (job->stack) munmap(job->stack, job->stack_len);
    free(job->plan);
    free(job);
}

static struct shared_job *shared_prepare(unsigned duty)
{
    struct shared_job *job = calloc(1, sizeof(*job));
    if (!job) return NULL;
    if (getrlimit(RLIMIT_STACK, &job->parent_limit) || !(job->limit = fs_limit())) goto fail;
    job->stack_len = 2 * page + 64 * 1024;
    void *stack = mmap(NULL, job->stack_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) goto fail;
    job->stack = stack;
    char *usable = (char *)job->stack + page;
    if (mprotect(usable, 64 * 1024, PROT_READ | PROT_WRITE)) goto fail;
    usable[8] = 1;
    job->scan = (struct shared_scan){
        .duty = duty, .page_size = page, .parent_pid = getpid(), .readable_control = (uintptr_t)usable,
    };
    return job;
fail:
    shared_drop(job);
    return NULL;
}

static int shared_launch(struct shared_job *job)
{
    uint64_t blocked = UINT64_MAX, saved = 0;
    /* Only the calling receiver thread changes mask during clone. Its exact
     * previous mask is restored before continuing. The child inherits it
     * fully blocked and has a private signal disposition table. */
    if (syscall(__NR_rt_sigprocmask, SIG_SETMASK, &blocked, &saved, sizeof(saved))) return errno;
    char *stack_top = (char *)job->stack + job->stack_len - page;
    job->scan.ranges = job->plan;
    pid_t pid = clone(shared_scan_child, stack_top, CLONE_VM | SIGCHLD, &job->scan);
    int error = pid < 0 ? errno : 0;
    if (pid > 0) { job->pid = pid; job->running = 1; }
    if (syscall(__NR_rt_sigprocmask, SIG_SETMASK, &saved, NULL, sizeof(saved))) {
        atomic_store(&job->scan.cancelled, 1);
        return errno;
    }
    return error;
}

static void shared_poll(struct shared_job *job)
{
    if (!job->running) return;
    int status;
    pid_t rc = waitpid(job->pid, &status, WNOHANG);
    if (rc == job->pid) {
        job->running = 0;
        job->wait_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    } else if (rc < 0 && errno == ECHILD) {
        job->running = 0;
        job->wait_code = -ECHILD;
    }
}

static int shared_wait(struct shared_job *job, uint64_t timeout_ns)
{
    uint64_t deadline = ns(CLOCK_MONOTONIC) + timeout_ns;
    do {
        shared_poll(job);
        if (!job->running) return 1;
        struct timespec delay = {0, 1000000};
        nanosleep(&delay, NULL);
    } while (ns(CLOCK_MONOTONIC) < deadline);
    return 0;
}

static int parent_limits_match(const struct shared_job *job)
{
    struct rlimit now;
    return !getrlimit(RLIMIT_STACK, &now) && now.rlim_cur == job->parent_limit.rlim_cur &&
           now.rlim_max == job->parent_limit.rlim_max;
}

static int shared_plan(struct shared_job *job)
{
    struct snapshot m = maps_read();
    int error = ENOMEM;
    if (!m.complete || m.rows[m.n - 1].hi > job->limit) goto done;
    job->plan = calloc(m.n + 1, sizeof(*job->plan));
    if (!job->plan) goto done;
    uintptr_t prev = 0;
    for (unsigned i = 0; i <= m.n; ++i) {
        uintptr_t edge = i < m.n ? m.rows[i].lo : job->limit;
        if (edge > prev) {
            job->plan[job->scan.nranges++] = (struct shared_interval){prev, edge};
            job->planned += edge - prev;
        }
        if (i < m.n) {
            job->visible += m.rows[i].hi - m.rows[i].lo;
            prev = m.rows[i].hi;
        }
    }
    error = job->planned + job->visible != job->limit ? EINVAL : 0;
done:
    free(m.rows);
    return error;
}

static uintptr_t shared_test_anchor(void)
{
    struct snapshot m = maps_read();
    uintptr_t result = 0;
    uintptr_t prev = 65536;
    for (unsigned i = 0; m.complete && i < m.n; ++i) {
        if (m.rows[i].lo > prev && m.rows[i].lo - prev > 32 * 1024 * 1024) {
            result = prev + 8 * 1024 * 1024;
            break;
        }
        prev = m.rows[i].hi;
    }
    free(m.rows);
    return result;
}

static uintptr_t shared_anchor_start(uintptr_t anchor, uintptr_t bottom)
{
    struct fs_map m = fs_maps();
    uintptr_t result = 0;
    for (unsigned i = 0; m.ok && i < m.n; ++i) {
        const struct fs_row *row = &m.r[i];
        if (row->down && row->lo >= bottom && row->lo <= anchor && row->hi == anchor + page) {
            result = row->lo;
            break;
        }
    }
    free(m.r);
    return result;
}

static int open_error(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}

static void shared_preflight(FILE *out)
{
    if (shared_job) { fputs("\"error\":\"shared job already allocated\"", out); return; }
    shared_growth_calibrated = 0;
    struct shared_job *job = shared_prepare(1000);
    if (!job) { fputs("\"error\":\"shared job setup\"", out); return; }
    uintptr_t anchor = shared_test_anchor();
    uintptr_t bottom = anchor > page ? anchor - page : 0;
    void *mapping = MAP_FAILED;
    int error = EINVAL, child_mincore = 0, parent_after = 0, released = 0, complete = 0;
    uintptr_t initial = 0, after_child = 0, after_parent = 0;
    if (!bottom) goto report;
    mapping = mmap((void *)anchor, page, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapping != (void *)anchor) {
        error = mapping == MAP_FAILED ? errno : ERANGE;
        if (mapping != MAP_FAILED) munmap(mapping, page);
        goto report;
    }
    initial = shared_anchor_start(anchor, bottom);
    if (initial != anchor || (child_mincore = mc(bottom)) != ENOMEM) goto cleanup_vma;
    job->plan = calloc(1, sizeof(*job->plan));
    if (!job->plan) { error = ENOMEM; goto cleanup_vma; }
    job->plan[0] = (struct shared_interval){bottom, anchor};
    job->scan.nranges = 1;
    error = shared_launch(job);
    if (error || !shared_wait(job, 3000000000)) {
        atomic_store(&job->scan.cancelled, 1);
        if (job->running) {
            shared_job = job;
            fputs("\"error\":\"shared growth control child still running\"", out);
            return;
        }
        goto cleanup_vma;
    }
    after_child = shared_anchor_start(anchor, bottom);
    if (job->wait_code || after_child != anchor || !atomic_load(&job->scan.ready) ||
        atomic_load(&job->scan.faults) != 1 || !parent_limits_match(job)) goto cleanup_vma;
    /* Deliberately test the known private PROT_NONE growth anchor from the
     * parent, only after the child's result is known. */
    parent_after = read8(bottom);
    after_parent = shared_anchor_start(anchor, bottom);
    error = 0;
    complete = parent_after == EFAULT && after_parent == bottom;
cleanup_vma:
    {
        uintptr_t owned = shared_anchor_start(anchor, bottom);
        if (owned) released = munmap((void *)owned, anchor + page - owned) == 0;
    }
report:
    shared_growth_calibrated = complete && released && parent_limits_match(job);
    fprintf(out, "\"shared_preflight\":{\"complete\":%d,\"error\":%d,\"setup_error\":%ld,"
        "\"wait_code\":%d,\"parent_pid\":%d,\"child_pid\":%d,"
        "\"parent_soft\":%" PRIu64 ",\"parent_hard_bytes\":\"%" PRIu64 "\",\"parent_hard_infinite\":%d,"
        "\"parent_limits_match\":%d,"
        "\"child_soft\":%" PRIu64 ",\"child_hard\":%" PRIu64 ",\"child_ready\":%d,"
        "\"initial\":\"%" PRIxPTR "\",\"after_child\":\"%" PRIxPTR "\","
        "\"after_parent\":\"%" PRIxPTR "\",\"bottom\":\"%" PRIxPTR "\","
        "\"initial_mincore\":%d,\"child_faults\":%" PRIuFAST64 ",\"parent_read8\":%d,\"released\":%d,"
        "\"pagemap_open_errno\":%d,\"mem_open_errno\":%d,\"sve\":%d}",
        shared_growth_calibrated, error, job->scan.setup_error, job->wait_code, job->scan.parent_pid,
        job->scan.child_pid, (uint64_t)job->parent_limit.rlim_cur, (uint64_t)job->parent_limit.rlim_max,
        job->parent_limit.rlim_max == RLIM_INFINITY, parent_limits_match(job),
        job->scan.child_soft, job->scan.child_hard, atomic_load(&job->scan.ready),
        initial, after_child, after_parent, bottom, child_mincore, atomic_load(&job->scan.faults),
        parent_after, released, open_error("/proc/self/pagemap"), open_error("/proc/self/mem"),
        !!(getauxval(AT_HWCAP) & HWCAP_SVE));
    shared_drop(job);
}

static void shared_scan_status(FILE *out, int mode, unsigned duty)
{
    if (mode == 10) {
        if (shared_job) { fputs("\"error\":\"shared job already allocated\"", out); return; }
        if (!shared_growth_calibrated) {
            fputs("\"error\":\"shared growth control has not passed in this App process\"", out);
            return;
        }
        shared_job = shared_prepare(duty > 1000 ? 1000 : duty);
        if (!shared_job) { fputs("\"error\":\"shared job setup\"", out); return; }
        int error = shared_plan(shared_job);
        if (!error) error = shared_launch(shared_job);
        if (error) {
            fprintf(out, "\"error\":\"shared job start %d\"", error);
            if (!shared_job->running) {
                shared_drop(shared_job);
                shared_job = NULL;
            }
            return;
        }
    }
    struct shared_job *job = shared_job;
    if (!job) { fputs("\"error\":\"no shared job\"", out); return; }
    if (mode == 12) {
        atomic_store(&job->scan.cancelled, 1);
        shared_wait(job, 2000000000);
    } else if (mode == 11) {
        struct timespec delay = {1, 500000000};
        nanosleep(&delay, NULL);
    }
    shared_poll(job);
    struct shared_scan *s = &job->scan;
    int ready = atomic_load_explicit(&s->ready, memory_order_acquire);
    int exited = atomic_load_explicit(&s->finished, memory_order_acquire);
    unsigned nhits = atomic_load_explicit(&s->nhits, memory_order_acquire);
    struct snapshot m = nhits ? maps_read() : (struct snapshot){0};
    fprintf(out, "\"shared_scan\":{\"running\":%d,\"done\":%d,\"ready\":%d,\"setup_error\":%ld,"
        "\"wait_code\":%d,\"parent_limits_match\":%d,"
        "\"child_soft\":%" PRIu64 ",\"child_hard\":%" PRIu64 ","
        "\"limit\":\"%" PRIxPTR "\",\"cursor\":\"%" PRIxPTR "\",\"planned_bytes\":%" PRIu64 ","
        "\"visible_bytes\":%" PRIu64 ",\"growth_excluded_bytes\":0,\"duty_permille\":%u,"
        "\"visited\":%" PRIuFAST64 ",\"probed\":%" PRIuFAST64 ",\"faults\":%" PRIuFAST64 ","
        "\"now_mapped\":%" PRIuFAST64 ",\"unknown\":%" PRIuFAST64 ",\"unstable\":%" PRIuFAST64 ","
        "\"overflow\":%" PRIuFAST64 ",\"cpu_ns\":%" PRIuFAST64 ",\"wall_ns\":%" PRIuFAST64 ","
        "\"max_probe_slice_ns\":%" PRIuFAST64 ",\"max_verify_ns\":%" PRIuFAST64 ","
        "\"repeated_candidates\":%u,\"candidate_maps_complete\":%d,\"global_clean\":false,\"hits\":[",
        job->running, !job->running && exited && !job->wait_code &&
            atomic_load(&s->visited) * page == job->planned, ready, exited ? s->setup_error : 0,
        job->wait_code, parent_limits_match(job), ready ? s->child_soft : UINT64_MAX,
        ready ? s->child_hard : UINT64_MAX, job->limit, atomic_load(&s->cursor),
        job->planned, job->visible, s->duty, atomic_load(&s->visited), atomic_load(&s->probed),
        atomic_load(&s->faults), atomic_load(&s->visible), atomic_load(&s->unknown),
        atomic_load(&s->unstable), atomic_load(&s->overflow), atomic_load(&s->cpu_ns),
        atomic_load(&s->wall_ns), atomic_load(&s->max_probe_slice_ns), atomic_load(&s->max_verify_ns),
        nhits, m.complete);
    const char *separator = "";
    for (unsigned i = 0; i < nhits; ++i) {
        if (!absent(&m, s->hits[i].address)) continue;
        fprintf(out, "%s{\"address\":\"%" PRIxPTR "\",\"observed_ns\":%" PRIu64 "}",
            separator, s->hits[i].address, s->hits[i].observed_ns);
        separator = ",";
    }
    free(m.rows);
    fputs("]}", out);
    if (mode == 13) {
        fputs(",\"scope\":[", out);
        for (unsigned i = 0; i < s->nranges; ++i)
            fprintf(out, "%s[\"%" PRIxPTR "\",\"%" PRIxPTR "\"]",
                i ? "," : "", job->plan[i].lo, job->plan[i].hi);
        fputc(']', out);
    }
    if (mode == 12 && !job->running) {
        shared_drop(job);
        shared_job = NULL;
    }
}
