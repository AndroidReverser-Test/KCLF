/* Device regression: report the TLS footprint visible to the process itself.
 * The payload is loaded once by bionic (baseline) and once through KCLF's
 * manual backend; both reports must describe the same libc-owned block. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>

extern int __libc_iterate_dynamic_tls(pid_t tid,
    void (*cb)(void *begin, void *end, void *arg), void *arg);

static _Thread_local int marker = 0x1234;
static _Thread_local unsigned char tail[80];
_Thread_local int exported = 7;

static FILE *out;

static void dump(const char *tag, const void *p)
{
    FILE *f = fopen("/proc/self/maps", "re");
    char line[1024];
    unsigned long begin, end;
    char perms[8], rest[512];
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %511[^\n]", &begin, &end, perms, rest) < 3)
            continue;
        if ((uintptr_t)p >= begin && (uintptr_t)p < end) {
            fprintf(out, "%s perms=%s%s\n", tag, perms, rest);
            break;
        }
    }
    fclose(f);
}

static void iter_cb(void *begin, void *end, void *arg)
{
    (void)arg;
    fprintf(out, "dtls len=%lu\n", (unsigned long)((char *)end - (char *)begin));
}

__attribute__((constructor)) static void inspect(void)
{
    const char *dir = getenv("KCLF_TLS_DIR");
    char path[256];
    if (!dir) dir = "/data/local/tmp";
    snprintf(path, sizeof path, "%s/inspect-%d.txt", dir, getpid());
    out = fopen(path, "w");
    if (!out) return;
    dump("marker", &marker);
    dump("exported", &exported);
    dump("tail", tail);
    fprintf(out, "marker=%x tail0=%u\n", marker, tail[0]);
    __libc_iterate_dynamic_tls(gettid(), iter_cb, NULL);

    pthread_key_t keys[160];
    unsigned n = 0;
    int rc;
    while (n < 160 && (rc = pthread_key_create(&keys[n], NULL)) == 0) n++;
    fprintf(out, "keys=%u rc=%d first=%u\n", n, rc, n ? (unsigned)keys[0] : 0);
    for (unsigned i = 0; i < n; i++) pthread_key_delete(keys[i]);
    fclose(out);
}
