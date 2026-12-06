#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <jni.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include "workload.h"

/* A measurement fixture, not a production scanner. Mode 0 never accepts an
 * address: it benchmarks an internally selected slice of a large low gap.
 * Mode 1 is explicitly a known-address laboratory confirmation experiment.
 * Mode 2 demonstrates the ordinary VMA lifecycle counterexample. */
struct interval { uintptr_t lo, hi; int owned; };
struct snapshot { struct interval *rows; unsigned n; int complete; uint64_t ns; };
static atomic_int target_tid;
static int idle_pipe[2], prepared;
static size_t page;
static uint64_t ns(clockid_t clock) {
    struct timespec t; clock_gettime(clock, &t);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static struct snapshot maps_read(void) {
    uint64_t begin = ns(CLOCK_MONOTONIC);
    struct snapshot m = {0};
    m.rows = calloc(32768, sizeof(*m.rows));
    FILE *f = m.rows ? fopen("/proc/self/maps", "re") : NULL;
    if (!f) goto done;
    char io[32768], line[8192]; uintptr_t prior = 0;
    setvbuf(f, io, _IOFBF, sizeof(io));
    while (fgets(line, sizeof(line), f)) {
        char *sep, *tail;
        uintptr_t lo = strtoull(line, &sep, 16);
        if (sep == line || *sep != '-') goto close;
        uintptr_t hi = strtoull(sep + 1, &tail, 16);
        if (tail == sep + 1 || *tail != ' ' || lo >= hi || lo < prior ||
            lo % page || hi % page || !strchr(line, '\n') || m.n == 32768) goto close;
        m.rows[m.n++] = (struct interval){lo, hi, strstr(line, "[anon:vma-growth-probe:") != NULL}; prior = hi;
    }
    m.complete = feof(f) && !ferror(f) && m.n;
close:
    fclose(f);
done:
    m.ns = ns(CLOCK_MONOTONIC) - begin;
    return m;
}
static int absent(const struct snapshot *m, uintptr_t a) {
    if (!m->complete) return 0;
    for (unsigned i = 0; i < m->n; i++) {
        if (m->rows[i].lo >= a + page) break;
        if (m->rows[i].hi > a) return 0;
    }
    return 1;
}
static int mc(uintptr_t a) {
    unsigned char vec;
    return mincore((void *)a, page, &vec) ? errno : 0;
}
static int copy_one(const int p[2], uintptr_t a) {
    unsigned char discard;
    ssize_t n = syscall(__NR_write, p[1], (const void *)a, 1);
    int saved = errno;
    if (n == 1) return read(p[0], &discard, 1) == 1 ? 1 : -EIO;
    if (n != -1) return -EIO;
    /* A failed pipe write can leave a zero-length buffer. Drain it so the
     * next probe cannot fail from capacity rather than from the address. */
    ssize_t drained = read(p[0], &discard, 1);
    if (drained != -1 || errno != EAGAIN) return -EIO;
    return -saved;
}
#include "growth_probe.h"
#include "growth_scan.h"
static int pagemap(int fd, uintptr_t a, uint64_t *value) {
    if (fd < 0) return -EBADF;
    ssize_t n = pread(fd, value, 8, (off_t)(a / page) * 8);
    return n < 0 ? -errno : (int)n;
}
/* Only classify bounds on kernels where pagemap supplies entries up to an
 * exclusive power-of-two task limit and EOF afterwards. Not a PTE oracle. */
static uintptr_t address_limit(int fd, uintptr_t mapped) {
    uint64_t value = 0;
    if (pagemap(fd, mapped, &value) != 8) return 0;
    for (unsigned bit = 32; bit <= 52; bit++) {
        uintptr_t limit = (uintptr_t)1 << bit;
        if (limit <= mapped) continue;
        int lower = pagemap(fd, limit - page, &value);
        int upper = pagemap(fd, limit, &value);
        if (lower == 8 && upper == 0) return limit;
        if (lower < 0 || upper < 0) return 0;
    }
    return 0;
}
static void *idle(void *unused) {
    (void)unused;
    pthread_setname_np(pthread_self(), "readonly-idle");
    atomic_store(&target_tid, (int)syscall(__NR_gettid));
    char byte;
    while (read(idle_pipe[0], &byte, 1) >= 0 || errno == EINTR) {}
    return NULL;
}
JNIEXPORT void JNICALL Java_org_codex_vmagrowthaudit_MainActivity_prepare(JNIEnv *env, jclass cls) {
    (void)env; (void)cls;
    if (prepared) return;
    page = (size_t)sysconf(_SC_PAGESIZE);
    if (!page || (page & (page - 1)) || pipe2(idle_pipe, O_CLOEXEC)) return;
    pthread_t tid;
    if (pthread_create(&tid, NULL, idle, NULL)) { close(idle_pipe[0]); close(idle_pipe[1]); return; }
    pthread_detach(tid); prepared = 1;
}
static void print_page(FILE *out, const int pipes[2], int pm, int mem, uintptr_t a) {
    struct snapshot before = maps_read();
    int first = mc(a), copied = copy_one(pipes, a), last = mc(a);
    uint64_t entry = 0;
    int pmrc = pagemap(pm, a, &entry);
    unsigned char discard;
    errno = 0;
    ssize_t memrc = mem < 0 ? -1 : pread(mem, &discard, 1, (off_t)a);
    int memerr = mem < 0 ? EBADF : (memrc < 0 ? errno : 0);
    struct iovec dst = {&discard, 1}, src = {(void *)a, 1};
    errno = 0;
    ssize_t vmrc = syscall(__NR_process_vm_readv, getpid(), &dst, 1, &src, 1, 0);
    int vmerr = vmrc < 0 ? errno : 0;
    struct snapshot after = maps_read();
    fprintf(out, "{\"address\":\"%" PRIxPTR "\",\"maps_complete\":%d,\"absent\":[%d,%d],"
        "\"mincore\":[%d,%d],\"pipe\":%d,\"pagemap_rc\":%d,\"pagemap\":\"%016" PRIx64 "\","
        "\"mem_rc\":%zd,\"mem_errno\":%d,\"process_vm_rc\":%zd,\"process_vm_errno\":%d}",
        a, before.complete && after.complete, absent(&before,a), absent(&after,a), first,last,copied,
        pmrc,entry,memrc,memerr,vmrc,vmerr);
    free(before.rows); free(after.rows);
}
JNIEXPORT jstring JNICALL Java_org_codex_vmagrowthaudit_ProbeReceiver_sample(
        JNIEnv *env, jclass cls, jint mode, jlong address, jint count) {
    (void)cls;
    if (!prepared) return (*env)->NewStringUTF(env, "{\"error\":\"not prepared\"}");
    int pipes[2];
    if (pipe2(pipes, O_NONBLOCK | O_CLOEXEC)) return (*env)->NewStringUTF(env, "{\"error\":\"pipe\"}");
    /* Warm our private copy destination; the byte never leaves this process. */
    char warm = 0;
    if (write(pipes[1], &warm, 1) != 1 || read(pipes[0], &warm, 1) != 1) {
        close(pipes[0]); close(pipes[1]);
        return (*env)->NewStringUTF(env, "{\"error\":\"warmup\"}");
    }
    int pm = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC), pmerr = pm < 0 ? errno : 0;
    int mem = open("/proc/self/mem", O_RDONLY | O_CLOEXEC), memerr = mem < 0 ? errno : 0;
    char *text = NULL; size_t length = 0;
    FILE *out = open_memstream(&text, &length);
    if (!out) { if (pm>=0)close(pm); if(mem>=0)close(mem); close(pipes[0]); close(pipes[1]);
        return (*env)->NewStringUTF(env, "{\"error\":\"allocation\"}"); }
    uintptr_t pc = (uintptr_t)copy_one & ~(page - 1);
    uintptr_t limit = address_limit(pm, pc);
    fprintf(out,"{\"mode\":%d,\"page\":%zu,\"target_tid\":%d,\"limit\":\"%" PRIxPTR
        "\",\"pagemap_open_errno\":%d,\"mem_open_errno\":%d,",mode,page,atomic_load(&target_tid),limit,pmerr,memerr);
    if (mode == 0) {
        /* Cost measurement only: no claim of whole-address-space coverage. */
        struct snapshot before = maps_read(); uintptr_t low = 0, high = 0;
        uint64_t gap_bytes = 0;
        uintptr_t cursor = page;
        for (unsigned i=0; before.complete && i<=before.n; i++) {
            uintptr_t end = i<before.n ? before.rows[i].lo : limit;
            if (end > cursor) {
                gap_bytes += end - cursor;
                /* The first large low-address hole is far from stack growth. */
                if (!low && end-cursor > ((uint64_t)count+512)*page) { low=cursor+256*page; high=end; }
            }
            if (i<before.n) cursor=before.rows[i].hi;
        }
        fprintf(out,"\"kind\":\"bounded_cost_sample\",\"whole_scan_complete\":false,"
            "\"maps_complete\":%d,\"maps_rows\":%u,\"maps_ns\":%" PRIu64
            ",\"gap_bytes\":%" PRIu64 ",\"low\":\"%" PRIxPTR "\",\"gap_high\":\"%" PRIxPTR "\",\"runs\":[",
            before.complete,before.n,before.ns,gap_bytes,low,high);
        for (unsigned pass=0; pass<2; pass++) {
            uint64_t wall=ns(CLOCK_MONOTONIC), cpu=ns(CLOCK_THREAD_CPUTIME_ID), slice=wall, maxslice=0;
            unsigned done=0, faults=0, readable=0, skipped=0, unknown=0;
            while (low && done<(unsigned)count) {
                uintptr_t a=low+(uintptr_t)done*page;
                int m=pass ? mc(a) : ENOMEM;
                if (!m) skipped++;
                else if (m!=ENOMEM) unknown++;
                else {
                    int c=copy_one(pipes,a);
                    if(c==1)readable++; else if(c==-EFAULT)faults++; else unknown++;
                }
                done++;
                if (!(done%64) || done==(unsigned)count) {
                    uint64_t elapsed=ns(CLOCK_MONOTONIC)-slice;
                    if(elapsed>maxslice)maxslice=elapsed;
                    if(done<(unsigned)count){ struct timespec t={0,1000000}; nanosleep(&t,NULL); }
                    slice=ns(CLOCK_MONOTONIC);
                }
            }
            fprintf(out,"%s{\"pre_mincore\":%u,\"pages\":%u,\"faults\":%u,\"readable\":%u,"
                "\"skipped\":%u,\"unknown\":%u,\"cpu_ns\":%" PRIu64 ",\"wall_ns\":%" PRIu64 ",\"max_slice_ns\":%" PRIu64 "}",
                pass?",":"",pass,done,faults,readable,skipped,unknown,ns(CLOCK_THREAD_CPUTIME_ID)-cpu,ns(CLOCK_MONOTONIC)-wall,maxslice);
        }
        fprintf(out,"],\"ordinary_pc\":"); print_page(out,pipes,pm,mem,pc);
        free(before.rows);
    } else if (mode == 1 && address>0 && count<=512 && !((uintptr_t)address&(page-1))) {
        fprintf(out,"\"kind\":\"known_address_lab_confirmation\",\"pages\":[");
        for(int i=0;i<count;i++){ if(i)fputc(',',out); print_page(out,pipes,pm,mem,(uintptr_t)address+(uintptr_t)i*page); }
        fputc(']',out);
    } else if (mode == 2) {
        /* Explicitly orchestrated legal reuse, not a natural false-positive rate. */
        char *r=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if(r==MAP_FAILED)fprintf(out,"\"error\":\"race setup\"");
        else if(munmap(r+page,page)){munmap(r,3*page);fprintf(out,"\"error\":\"race hole\"");}
        else {
            uintptr_t a=(uintptr_t)r+page; fprintf(out,"\"kind\":\"ordinary_mapping_interleaving\",\"rounds\":[");
            for(int i=0;i<3;i++) {
                struct snapshot b=maps_read(); int first=mc(a);
                void *p=mmap((void*)a,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
                int exact=p==(void*)a, copied=0, released=0;
                if(exact){ *(volatile char*)p=0x5a;copied=copy_one(pipes,a); }
                if(p!=MAP_FAILED) released=munmap(p,page)==0;
                int last=mc(a);struct snapshot e=maps_read();
                fprintf(out,"%s{\"maps_complete\":%d,\"absent\":[%d,%d],\"mincore\":[%d,%d],"
                    "\"pipe\":%d,\"ordinary_mapping_created\":%d,\"released\":%d}",
                    i?",":"",b.complete&&e.complete,absent(&b,a),absent(&e,a),first,last,copied,exact,released);
                free(b.rows);free(e.rows);
            }
            fputc(']',out);munmap(r,page);munmap(r+2*page,page);
        }
    } else if (mode == 3) {
        growth_audit(out, pipes, (uintptr_t)address, (unsigned)count);
    } else if (mode == 4) {
        growth_scan_step(out, pipes, (unsigned)count);
    } else if (mode == 5) {
        struct timespec delay = {count / 1000, (count % 1000) * 1000000L};
        while (nanosleep(&delay, &delay) && errno == EINTR) {}
        fprintf(out, "\"kind\":\"disabled_control\",\"waiting_ms\":%d", count);
    } else fprintf(out,"\"error\":\"mode or input\"");
    struct workload_status w = workload_snapshot();
    fprintf(out, ",\"workload\":{\"maps\":%" PRIu64 ",\"map_errors\":%" PRIu64
        ",\"plugins\":%" PRIu64 ",\"plugin_errors\":%" PRIu64 ",\"calculations\":%" PRIu64
        ",\"calculation_errors\":%" PRIu64 ",\"high_cycles\":%" PRIu64 ",\"high_collisions\":%" PRIu64
        ",\"high_errors\":%" PRIu64 "}", w.churn, w.churn_errors, w.plugins, w.plugin_errors,
        w.calls, w.calculation_errors, w.high_cycles, w.high_collisions, w.high_errors);
    fputc('}',out);fclose(out);if(pm>=0)close(pm);if(mem>=0)close(mem);close(pipes[0]);close(pipes[1]);
    jstring result=(*env)->NewStringUTF(env,text);free(text);return result;
}
