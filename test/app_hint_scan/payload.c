#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#ifndef HOLD_MS
#define HOLD_MS 0
#endif
static volatile unsigned char data[16384];
/* Test synchronization only. No address, function pointer, ELF base or symbol
 * is disclosed. The detector never reads these marker files. */
static void mark(const char *event) {
    char path[256];
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    snprintf(path, sizeof(path), "/data/user/0/org.codex.vmahintlive/files/payload-%s.json", event);
    FILE *f = fopen(path, "w");
    if (f) {
        fprintf(f, "{\"pid\":%d,\"tid\":%ld,\"monotonic_ns\":%" PRIu64 "}\n",
            getpid(), syscall(__NR_gettid), (uint64_t)time.tv_sec*1000000000 + time.tv_nsec);
        fclose(f);
    }
}
__attribute__((constructor)) static void begin(void) {
    data[8192] = 0x37;
    mark("entered");
    struct timespec pause = {HOLD_MS/1000, (HOLD_MS%1000)*1000000L};
    while (nanosleep(&pause, &pause) && errno == EINTR) {}
    mark("constructed");
}
__attribute__((destructor)) static void finish(void) {
    data[8192]++;
    mark("destroyed");
}

