#define _GNU_SOURCE
#include "workload.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

static size_t page;
static int idle_pipe[2], initialized;
static atomic_int idle_tid;
static atomic_uint_fast64_t churn, churn_errors, plugins, plugin_errors, calls, calculation_errors;
static atomic_uint_fast64_t high_cycles, high_collisions, high_errors;
static uintptr_t high_hole;

static void background(const char *name) {
    pthread_setname_np(pthread_self(), name);
    setpriority(PRIO_PROCESS, (id_t)syscall(__NR_gettid), 10);
}
static void *idle_loop(void *unused) {
    (void)unused;
    background("inject-idle");
    atomic_store(&idle_tid, (int)syscall(__NR_gettid));
    char byte;
    while (read(idle_pipe[0], &byte, 1) >= 0 || errno == EINTR) {}
    return NULL;
}
static void *allocation_loop(void *unused) {
    (void)unused;
    background("mapping-work");
    for (unsigned i = 0;; i++) {
        size_t length = (1 + i % 32) * page;
        int prot = i % 2 ? PROT_NONE : PROT_READ | PROT_WRITE;
        void *mapping = mmap(NULL, length, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapping == MAP_FAILED) atomic_fetch_add(&churn_errors, 1);
        else {
            if (prot != PROT_NONE) *(volatile unsigned char *)mapping = (unsigned char)i;
            usleep(1000);
            if (munmap(mapping, length)) atomic_fetch_add(&churn_errors, 1);
        }
        atomic_fetch_add(&churn, 1);
        usleep(3000);
    }
    return NULL;
}
static void *plugin_loop(void *unused) {
    (void)unused;
    background("plugin-work");
    for (;;) {
        void *library = dlopen("libordinaryselfview.so", RTLD_LOCAL | RTLD_NOW);
        if (library) {
            uintptr_t (*function)(void) = (uintptr_t (*)(void))dlsym(library, "ordinary_selfview_pc");
            if (!function || !function()) atomic_fetch_add(&plugin_errors, 1);
            if (dlclose(library)) atomic_fetch_add(&plugin_errors, 1);
        } else atomic_fetch_add(&plugin_errors, 1);
        atomic_fetch_add(&plugins, 1);
        usleep(150000);
    }
    return NULL;
}
__attribute__((noinline)) static unsigned calculate(unsigned input) {
    return input * 3u + 7u;
}
static void *calculation_loop(void *unused) {
    (void)unused;
    background("native-work");
    for (unsigned input = 0;; input++) {
        if (calculate(input) != input * 3u + 7u) atomic_fetch_add(&calculation_errors, 1);
        atomic_fetch_add(&calls, 1);
        usleep(10000);
    }
    return NULL;
}
static int start(void *(*entry)(void *)) {
    pthread_t thread;
    int error = pthread_create(&thread, NULL, entry, NULL);
    if (!error) error = pthread_detach(thread);
    return error;
}

/* A legal fixed-address allocator races the scanner inside a 128 MiB hole.
 * It owns two boundary pages and creates/releases one interior page only after
 * a successful NOREPLACE. EEXIST is counted, never followed by an unmap. */
static void *high_loop(void *unused) {
    (void)unused;
    background("high-map-work");
    for (unsigned i = 0;; i++) {
        void *mapping = mmap((void *)high_hole, page, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (mapping == MAP_FAILED) {
            if (errno == EEXIST) atomic_fetch_add(&high_collisions, 1);
            else atomic_fetch_add(&high_errors, 1);
        } else {
            if (mapping != (void *)high_hole) atomic_fetch_add(&high_errors, 1);
            *(volatile unsigned char *)mapping = (unsigned char)i;
            usleep(100);
            if (munmap(mapping, page)) atomic_fetch_add(&high_errors, 1);
        }
        atomic_fetch_add(&high_cycles, 1);
        usleep(100);
    }
    return NULL;
}

JNIEXPORT jint JNICALL Java_org_codex_vmafullscan_MainActivity_highPressure(
        JNIEnv *env, jclass cls) {
    (void)env; (void)cls;
    if (!initialized || high_hole) return EINVAL;
    uintptr_t base = getauxval(AT_BASE);
    uintptr_t hint = (base + (UINT64_C(1) << 30)) & ~(page - 1);
    size_t span = (size_t)128 << 20;
    char *region = mmap((void *)hint, span + 2 * page, PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (region == MAP_FAILED) return errno;
    if ((uintptr_t)region <= base) { munmap(region, span + 2 * page); return ERANGE; }
    if (munmap(region + page, span)) { munmap(region, span + 2 * page); return errno; }
    high_hole = (uintptr_t)region + page + span / 2;
    return start(high_loop);
}
JNIEXPORT jint JNICALL Java_org_codex_vmafullscan_MainActivity_growthControl(
        JNIEnv *env, jclass cls) {
    (void)env; (void)cls;
    if (!initialized) return EINVAL;
    /* A real unnamed grow-down VMA. Retained until this test process exits;
     * no address is passed to the detector and no below-stack access is made. */
    char *custom = mmap(NULL, page, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);
    if (custom == MAP_FAILED) return errno;
    custom[0] = 0x52;
    return 0;
}
JNIEXPORT jint JNICALL Java_org_codex_vmafullscan_MainActivity_loadWorkload(
        JNIEnv *env, jclass cls, jboolean pressure) {
    (void)env; (void)cls;
    if (initialized) return 0;
    long raw = sysconf(_SC_PAGESIZE);
    if (raw < 1 || (raw & (raw - 1))) return EINVAL;
    page = (size_t)raw;
    if (pipe2(idle_pipe, O_CLOEXEC)) return errno;
    int error = start(idle_loop);
    if (!error && pressure) error = start(allocation_loop);
    if (!error && pressure) error = start(allocation_loop);
    if (!error) error = start(plugin_loop);
    if (!error) error = start(calculation_loop);
    if (!error) initialized = 1;
    return error;
}
struct workload_status workload_snapshot(void) {
    return (struct workload_status){
        atomic_load(&churn), atomic_load(&churn_errors),
        atomic_load(&plugins), atomic_load(&plugin_errors),
        atomic_load(&calls), atomic_load(&calculation_errors),
        atomic_load(&idle_tid),
        atomic_load(&high_cycles), atomic_load(&high_collisions), atomic_load(&high_errors)
    };
}

/* Test-target contract: pin hard RLIMIT_STACK to the unchanged soft value.
 * This modifies process policy and is NOT a production detection technique. */
JNIEXPORT jint JNICALL Java_org_codex_vmafullscan_MainActivity_finiteStackLab(
        JNIEnv *env, jclass cls) {
    (void)env; (void)cls;
    struct rlimit rl;
    if (getrlimit(RLIMIT_STACK, &rl)) return errno;
    if (rl.rlim_cur == RLIM_INFINITY) return EINVAL;
    rl.rlim_max = rl.rlim_cur;
    return setrlimit(RLIMIT_STACK, &rl) ? errno : 0;
}

