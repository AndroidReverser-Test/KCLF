#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>

#include "shared_mm.h"

/* The child shares memory with ART. It must not call libc, allocate, use
 * errno/TLS, or return to an application signal handler. ARM64 Linux only. */
static inline long raw_call(long nr, long a, long b, long c, long d)
{
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile ("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc");
    return x0;
}

static uint64_t read_clock(clockid_t clock)
{
    struct timespec value = {0, 0};
    if (raw_call(__NR_clock_gettime, clock, (long)&value, 0, 0)) return 0;
    return (uint64_t)value.tv_sec * 1000000000 + value.tv_nsec;
}

static void sleep_ns(uint64_t ns)
{
    struct timespec delay = {ns / 1000000000, ns % 1000000000};
    raw_call(__NR_nanosleep, (long)&delay, 0, 0, 0);
}

struct dirent64_prefix {
    uint64_t inode;
    int64_t offset;
    unsigned short len;
    unsigned char type;
    char name[];
};

static int close_copied_fds(void)
{
    /* CLONE_FILES is absent. Closing this table does not close App fds. */
    long fd = raw_call(__NR_openat, AT_FDCWD, (long)"/proc/self/fd", O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return (int)fd;
    _Alignas(8) unsigned char bytes[4096];
    long n;
    while ((n = raw_call(__NR_getdents64, fd, (long)bytes, sizeof(bytes), 0)) > 0) {
        /* getdents64 initialized the returned prefix through the raw syscall. */
        __asm__ volatile ("" : "=m"(bytes));
        for (long offset = 0; offset < n; ) {
            const struct dirent64_prefix *row = (const void *)(bytes + offset);
            const size_t name_offset = offsetof(struct dirent64_prefix, name);
            if ((size_t)(n - offset) <= name_offset || row->len <= name_offset ||
                row->len > n - offset || row->len % _Alignof(struct dirent64_prefix)) {
                raw_call(__NR_close, fd, 0, 0, 0);
                return -EIO;
            }
            offset += row->len;
            int value = 0;
            unsigned i = 0, name_bytes = row->len - name_offset;
            for (; i < name_bytes && row->name[i] >= '0' && row->name[i] <= '9'; ++i) {
                if (value > (INT_MAX - 9) / 10) break;
                value = value * 10 + (row->name[i] - '0');
            }
            if (i && i < name_bytes && !row->name[i] && value != fd)
                raw_call(__NR_close, value, 0, 0, 0);
        }
    }
    raw_call(__NR_close, fd, 0, 0, 0);
    return (int)n;
}

static long query_vma(uintptr_t address, size_t page_size)
{
    unsigned char vector;
    return raw_call(__NR_mincore, address, page_size, (long)&vector, 0);
}

static long query_readable(uintptr_t address)
{
    return raw_call(__NR_rt_sigprocmask, -1, address + 8, 0, sizeof(uint64_t));
}

static int pipe_readable(const int pipes[2], uintptr_t address)
{
    unsigned char discard;
    long n = raw_call(__NR_write, pipes[1], address + 8, 1, 0);
    long drained = raw_call(__NR_read, pipes[0], (long)&discard, 1, 0);
    return n == 1 && drained == 1;
}

static int confirm(struct shared_scan *scan, const int pipes[2], uintptr_t address)
{
    for (unsigned pass = 0; pass < 2; ++pass) {
        if (atomic_load_explicit(&scan->cancelled, memory_order_relaxed) ||
            query_vma(address, scan->page_size) != -ENOMEM ||
            query_readable(address) != -EINVAL || !pipe_readable(pipes, address) ||
            query_vma(address, scan->page_size) != -ENOMEM) return 0;
        if (!pass) sleep_ns(20000000);
    }
    return 1;
}

static void throttle(struct shared_scan *scan, uint64_t cpu, uint64_t start)
{
    uint64_t target = cpu * 1000 / scan->duty;
    uint64_t elapsed = read_clock(CLOCK_MONOTONIC) - start;
    while (target > elapsed && !atomic_load_explicit(&scan->cancelled, memory_order_relaxed)) {
        uint64_t delay = target - elapsed;
        sleep_ns(delay > 25000000 ? 25000000 : delay);
        elapsed = read_clock(CLOCK_MONOTONIC) - start;
    }
}

__attribute__((no_stack_protector))
int shared_scan_child(void *arg)
{
    struct shared_scan *scan = arg;
    struct { uint64_t soft, hard; } zero = {0, 0}, actual = {UINT64_MAX, UINT64_MAX};
    int pipes[2] = {-1, -1};
    uint64_t start = read_clock(CLOCK_MONOTONIC);
    uint64_t cpu_start = read_clock(CLOCK_THREAD_CPUTIME_ID);
    long error = raw_call(__NR_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0);
    if (!error && raw_call(__NR_getppid, 0, 0, 0, 0) != scan->parent_pid) error = -ESRCH;
    if (!error) error = close_copied_fds();
    if (!error) error = raw_call(__NR_prlimit64, 0, RLIMIT_STACK, (long)&zero, (long)&actual);
    if (!error) error = raw_call(__NR_prlimit64, 0, RLIMIT_STACK, 0, (long)&actual);
    scan->child_pid = (int)raw_call(__NR_getpid, 0, 0, 0, 0);
    if (!error && (scan->child_pid == scan->parent_pid || actual.soft || actual.hard ||
                   query_readable(scan->readable_control) != -EINVAL)) error = -EINVAL;
    if (!error) error = raw_call(__NR_pipe2, (long)pipes, O_NONBLOCK | O_CLOEXEC, 0, 0);
    if (error) {
        scan->setup_error = error;
        atomic_store_explicit(&scan->finished, 1, memory_order_release);
        return 1;
    }
    scan->child_soft = actual.soft;
    scan->child_hard = actual.hard;
    raw_call(__NR_setpriority, PRIO_PROCESS, 0, 19, 0);
    atomic_store_explicit(&scan->ready, 1, memory_order_release);

    uint64_t visited = 0, probed = 0, faults = 0, visible = 0, unknown = 0;
    uint64_t unstable = 0, overflow = 0, max_slice = 0, max_verify = 0;
    unsigned nhits = 0;
    for (unsigned i = scan->nranges; i && !atomic_load_explicit(&scan->cancelled, memory_order_relaxed); --i) {
        struct shared_interval interval = scan->ranges[i - 1];
        uintptr_t cursor = interval.hi;
        while (cursor > interval.lo && !atomic_load_explicit(&scan->cancelled, memory_order_relaxed)) {
            uint64_t slice_start = read_clock(CLOCK_MONOTONIC), verification = 0;
            for (unsigned n = 0; n < 128 && cursor > interval.lo; ++n) {
                cursor -= scan->page_size;
                ++visited;
                long vma = query_vma(cursor, scan->page_size);
                if (vma == 0) { ++visible; continue; }
                if (vma != -ENOMEM) { ++unknown; continue; }
                ++probed;
                long readable = query_readable(cursor);
                if (readable == -EFAULT) ++faults;
                else if (readable != -EINVAL) ++unknown;
                else if (nhits == SHARED_HIT_CAPACITY) ++overflow;
                else {
                    uint64_t began = read_clock(CLOCK_MONOTONIC);
                    if (confirm(scan, pipes, cursor)) {
                        scan->hits[nhits++] = (struct shared_hit){cursor, began};
                        atomic_store_explicit(&scan->nhits, nhits, memory_order_release);
                    } else ++unstable;
                    uint64_t duration = read_clock(CLOCK_MONOTONIC) - began;
                    verification += duration;
                    if (duration > max_verify) max_verify = duration;
                }
            }
            uint64_t wall = read_clock(CLOCK_MONOTONIC);
            uint64_t elapsed = wall - slice_start - verification;
            if (elapsed > max_slice) max_slice = elapsed;
            uint64_t cpu = read_clock(CLOCK_THREAD_CPUTIME_ID) - cpu_start;
            atomic_store(&scan->visited, visited);
            atomic_store(&scan->probed, probed);
            atomic_store(&scan->faults, faults);
            atomic_store(&scan->visible, visible);
            atomic_store(&scan->unknown, unknown);
            atomic_store(&scan->unstable, unstable);
            atomic_store(&scan->overflow, overflow);
            atomic_store(&scan->cursor, cursor);
            atomic_store(&scan->cpu_ns, cpu);
            atomic_store(&scan->wall_ns, wall - start);
            atomic_store(&scan->max_probe_slice_ns, max_slice);
            atomic_store(&scan->max_verify_ns, max_verify);
            throttle(scan, cpu, start);
        }
    }
    atomic_store(&scan->cpu_ns, read_clock(CLOCK_THREAD_CPUTIME_ID) - cpu_start);
    atomic_store(&scan->wall_ns, read_clock(CLOCK_MONOTONIC) - start);
    atomic_store_explicit(&scan->finished, 1, memory_order_release);
    return 0;
}
