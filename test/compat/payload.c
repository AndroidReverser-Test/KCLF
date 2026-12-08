/* Observable constructor/destructor pair, loaded only into compat/host.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A real external relocation: bionic's arm64 memcpy is an IFUNC on the test
 * device. The volatile pointer prevents the compiler from inlining the call. */
static void *(*volatile compat_copy)(void *, const void *, size_t) = memcpy;
#ifndef KCLF_COMPAT_BSS_BYTES
#define KCLF_COMPAT_BSS_BYTES 0
#endif
#if KCLF_COMPAT_BSS_BYTES
static volatile unsigned char payload_bss[KCLF_COMPAT_BSS_BYTES];
#endif

static void record(const char *event)
{
    const char *path = getenv("KCLF_COMPAT_MARKER");
    FILE *f = path ? fopen(path, "a") : NULL;
    if (f) {
        fprintf(f, "%s\n", event);
        fclose(f);
    }
}
__attribute__((constructor)) static void loaded(void)
{
    static const char source[] = "compat-ifunc-copy";
    char copy[sizeof(source)];
    compat_copy(copy, source, sizeof(source));
    for (size_t i = 0; i < sizeof(source); i++) {
        if (copy[i] != source[i]) { record("copy-failed"); return; }
    }
#if KCLF_COMPAT_BSS_BYTES
    for (size_t i = 0; i < sizeof(payload_bss); i++) {
        if (payload_bss[i]) { record("bss-failed"); return; }
    }
    payload_bss[0] = 0x5a;
    payload_bss[sizeof(payload_bss) - 1] = 0xa5;
#endif
    record("loaded");
}
__attribute__((destructor)) static void unloaded(void) { record("unloaded"); }
