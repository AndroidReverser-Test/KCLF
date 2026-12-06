#define _GNU_SOURCE
#include "gap_scan.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define MAX_MAPS 32768
struct interval { uintptr_t lo, hi; };
struct maps { struct interval *rows; unsigned n; int complete; };
struct scan {
    int fd, pipes[2]; size_t page;
    const struct gap_config *config; struct gap_result *out;
    uint64_t deadline, slice_start; unsigned slice_count;
};
static uint64_t ns(clockid_t clock) {
    struct timespec t; clock_gettime(clock, &t);
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
int gap_open_probe(void) {
    int fd = open("/dev/binder", O_RDWR|O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat s; int protocol=0; errno=0;
    if (fstat(fd, &s) || !S_ISCHR(s.st_mode) || ioctl(fd, _IOWR(0x62, 9, int), &protocol) != 0 || protocol!=8) {
        int saved = errno ? errno : ENOTSUP; close(fd); errno=saved; return -1;
    }
    /* Open only in the private helper process, then transfer via PFD. The
     * owner mismatch rejects mmap in the receiver before logging or allocation.
     * Do not reuse the runtime binder FD or open the probe in the scanner. */
    return fd;
}
int gap_probe(int fd, uintptr_t lo, uintptr_t hi, int invalid_type) {
    void *p = (void *)syscall(__NR_mmap, (void *)lo, hi-lo, PROT_READ,
        MAP_FIXED_NOREPLACE | (invalid_type ? 0 : MAP_SHARED), fd, 0);
    if (p == MAP_FAILED) return errno;
    /* Unexpected success: release only the mapping returned by this call. */
    int rc = munmap(p, hi-lo);
    return rc ? -2 : -1;
}
static struct maps maps_read(void) {
    struct maps m = {0};
    m.rows = calloc(MAX_MAPS, sizeof(*m.rows));
    if (!m.rows) return m;
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return m;
    char io[32768], line[8192];
    setvbuf(f, io, _IOFBF, sizeof(io));
    uintptr_t prior = 0; size_t bytes = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line); char *sep, *tail;
        uintptr_t lo = strtoull(line, &sep, 16);
        if (sep == line || *sep != '-') goto end;
        uintptr_t hi = strtoull(sep+1, &tail, 16);
        bytes += n;
        if (!n || line[n-1]!='\n' || tail==sep+1 || *tail!=' ' ||
            hi<=lo || lo<prior || m.n==MAX_MAPS || bytes>8*1024*1024) goto end;
        m.rows[m.n++] = (struct interval){lo,hi}; prior=hi;
    }
    m.complete = feof(f) && !ferror(f) && m.n;
end:
    fclose(f); return m;
}
static int absent(const struct maps *m, uintptr_t a, size_t page) {
    for (unsigned i=0; i<m->n; ++i) {
        if (m->rows[i].lo >= a+page) break;
        if (a < m->rows[i].hi) return 0;
    }
    return m->complete;
}
static int query(struct scan *s, uintptr_t lo, uintptr_t hi, int invalid) {
    struct gap_result *r=s->out; uint64_t current=ns(CLOCK_MONOTONIC);
    if (r->unexpected || r->budget_hit) return -ECANCELED;
    if (current>=s->deadline || r->calls>=s->config->max_calls) {
        r->budget_hit=1; return -ETIMEDOUT;
    }
    if (s->slice_count>=s->config->slice_calls || current-s->slice_start>=1000000) {
        struct timespec delay={0,1000000}; nanosleep(&delay, NULL);
        r->yields++; s->slice_count=0; s->slice_start=ns(CLOCK_MONOTONIC);
        if (s->slice_start>=s->deadline) { r->budget_hit=1; return -ETIMEDOUT; }
    }
    uint64_t begin=ns(CLOCK_MONOTONIC);
    int e=gap_probe(s->fd,lo,hi,invalid);
    uint64_t duration=ns(CLOCK_MONOTONIC)-begin;
    r->calls++; s->slice_count++;
    if (invalid) r->invalid_calls++; else r->file_calls++;
    r->syscall_ns+=duration;
    if (duration>r->max_syscall_ns) r->max_syscall_ns=duration;
    if (e<0) r->successes++;
    if (e!=EINVAL && e!=EEXIST) r->unexpected++;
    return e;
}
static int minerr(uintptr_t a, size_t page) {
    unsigned char vector;
    return mincore((void *)a,page,&vector) ? errno : 0;
}
static int copy_one(struct scan *s, uintptr_t a) {
    ssize_t n=write(s->pipes[1],(const void *)a,1);
    if (n!=1) return n<0 ? -errno : -EIO;
    unsigned char value;
    return read(s->pipes[0],&value,1)==1 ? 1 : -EIO;
}
static void leaf(struct scan *s, uintptr_t a, int valid, int invalid) {
    struct gap_result *r=s->out;
    struct gap_candidate c={.address=a,.valid={valid,0},.invalid={invalid,0}};
    c.mincore[0]=minerr(a,s->page);
    c.copied=copy_one(s,a);
    c.invalid[1]=query(s,a,a+s->page,1);
    c.valid[1]=query(s,a,a+s->page,0);
    c.mincore[1]=minerr(a,s->page);
    if (c.valid[0]!=EEXIST || c.valid[1]!=EEXIST || c.invalid[0]!=EINVAL ||
        c.invalid[1]!=EINVAL || c.mincore[0]!=ENOMEM || c.mincore[1]!=ENOMEM || c.copied!=1) {
        r->unresolved++; return;
    }
    if (r->candidates==GAP_MAX_CANDIDATES) { r->budget_hit=1; return; }
    r->pages[r->candidates++]=c;
}
static void range(struct scan *s, uintptr_t lo, uintptr_t hi) {
    int e=query(s,lo,hi,0);
    if (e==EINVAL) return;
    if (e!=EEXIST) { s->out->unresolved++; return; }
    /* Ordinary VMA overlap is EEXIST even with an invalid MAP_TYPE. The
     * current ghost guard preserves EINVAL for invalid type in a real hole.
     * Racing overlaps are deferred; never descend through a newly mapped
     * multi-gigabyte region or turn this result into a positive. */
    int invalid=query(s,lo,hi,1);
    if (invalid!=EINVAL) { s->out->unresolved++; return; }
    if (hi-lo==s->page) { leaf(s,lo,e,invalid); return; }
    uintptr_t mid=lo+((hi-lo)/s->page/2)*s->page;
    range(s,lo,mid);
    if (!s->out->unexpected && !s->out->budget_hit) range(s,mid,hi);
}
int gap_scan(int fd, const struct gap_config *config, struct gap_result *r) {
    memset(r,0,sizeof(*r));
    uint64_t start=ns(CLOCK_MONOTONIC), cpu=ns(CLOCK_THREAD_CPUTIME_ID);
    r->start_ns=start; r->low=config->low; r->high=config->high;
    long raw=sysconf(_SC_PAGESIZE);
    if (fd<0 || raw<=0 || (raw&(raw-1)) || config->low>=config->high ||
        config->low%(size_t)raw || config->high%(size_t)raw || !config->slice_calls) {
        r->setup_errno=EINVAL; return -1;
    }
    struct scan s={.fd=fd,.page=(size_t)raw,.config=config,.out=r,
        .deadline=start+config->budget_ns,.slice_start=start};
    if (pipe2(s.pipes,O_CLOEXEC|O_NONBLOCK)) { r->setup_errno=errno; return -1; }
    r->supported=1;
    struct maps before=maps_read();
    r->maps_ns=ns(CLOCK_MONOTONIC)-start; r->maps_rows[0]=before.n;
    if (!before.complete) goto finish;
    uintptr_t cursor=config->low;
    for (unsigned i=0; i<=before.n && cursor<config->high; ++i) {
        uintptr_t lo=i<before.n ? before.rows[i].lo : config->high;
        uintptr_t hi=i<before.n ? before.rows[i].hi : config->high;
        if (hi<=cursor) continue;
        if (lo>config->high) lo=config->high;
        if (lo>cursor) {
            r->gaps++;
            if (!r->budget_hit && !r->unexpected) { range(&s,cursor,lo); r->queried_gaps++; }
        }
        cursor=hi>config->high ? config->high : hi;
    }
    r->maps_complete=before.complete;
    if (r->candidates) {
        uint64_t mstart=ns(CLOCK_MONOTONIC);
        struct maps after=maps_read();
        r->maps_ns+=ns(CLOCK_MONOTONIC)-mstart;
        r->maps_rows[1]=after.n; r->maps_complete=before.complete && after.complete;
        for (unsigned i=0; i<r->candidates; ++i) {
            struct gap_candidate *c=&r->pages[i];
            c->maps_absent=absent(&before,c->address,s.page) && absent(&after,c->address,s.page);
            if (!c->maps_absent) r->unresolved++;
        }
        free(after.rows);
    }
    r->coverage_complete=r->maps_complete && !r->budget_hit && !r->unexpected &&
        !r->unresolved && r->gaps==r->queried_gaps;
finish:
    free(before.rows); close(s.pipes[0]); close(s.pipes[1]);
    r->end_ns=ns(CLOCK_MONOTONIC); r->cpu_ns=ns(CLOCK_THREAD_CPUTIME_ID)-cpu;
    return 0;
}
