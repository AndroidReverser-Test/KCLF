/* Exercise the exact copied EL0 initializer with both bionic TLS layouts. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "kclf_tls.h"

static uint64_t state[KT_SIZE / 8], globals[0x600 / 8];
static uint64_t fixups[4], descriptors[4];
static unsigned char initial[16] = {7, 9, [15] = 11};
static unsigned segment, held, locks, allocations, registrations, failure;
static unsigned mode;
static void *adapter;
static _Thread_local void *raw_block;
extern int check_tls_registers(void *, void *);
static long stock_resolve(void *descriptor)
{
    uint64_t *arg = (void *)((uint64_t *)descriptor)[1];
    assert(!arg[2]);
    if (!raw_block) raw_block = calloc(1, 80 + 64 + 16);
    assert(raw_block);
    uintptr_t tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return (uintptr_t)raw_block - tp;
}
static void *adapter_worker(void *unused)
{
    (void)unused;
    long (*resolve)(void *) = adapter;
    sigset_t before = {0}, after = {0};
    assert(!pthread_sigmask(SIG_SETMASK, NULL, &before));
    uintptr_t tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    unsigned char *p = (void *)(tp + resolve(descriptors) - 8);
    assert(((uintptr_t)p & 63) == 3 && !memcmp(p, initial, sizeof initial));
    for (unsigned i = sizeof initial; i < 80; i++) assert(!p[i]);
    p[0] = 123; p[79] = 45;
    assert((void *)(tp + resolve(descriptors + 2) - 24) == p && p[0] == 123 && p[79] == 45);
    assert(!check_tls_registers(descriptors, adapter));
    assert(!pthread_sigmask(SIG_SETMASK, NULL, &after));
    assert(!memcmp(&before, &after, sizeof before));
    free(raw_block); raw_block = NULL;
    return NULL;
}
static pthread_rwlock_t *lockptr(void) { return (void *)((char *)globals + 0x488); }
static void *shared_globals(void) { return globals; }
static void blocked(void)
{
    sigset_t mask;
    assert(!pthread_sigmask(SIG_SETMASK, NULL, &mask));
    assert(sigismember(&mask, SIGUSR1));
}
static int rdlock(pthread_rwlock_t *p)
{
    assert(p == lockptr() && !held);
    blocked();
    if (++locks == (failure == 2 ? 1u : failure == 3 ? 2u : 0u)) return EAGAIN;
    assert(!pthread_rwlock_rdlock(p));
    held++;
    return 0;
}
static int unlock(pthread_rwlock_t *p)
{
    assert(p == lockptr() && held == 1);
    blocked();
    held--;
    return pthread_rwlock_unlock(p);
}
static void *allocate(size_t n, size_t bytes)
{
    assert(!held && n == 1 && bytes == KT_NATIVE_BLOCK_HEADER + (mode == 2 ? 80 : 48));
    allocations++;
    return failure == 1 ? NULL : calloc(n, bytes);
}
static void register_module(void *si, size_t offset)
{
    assert(!held && offset == SIZE_MAX);
    blocked();
    assert(state[KT_MODULE_ID / 8] == UINT64_MAX);
    registrations++;
    if (failure == 4) return; /* unexpected return without publishing an ID */
    assert(!pthread_rwlock_wrlock(lockptr()));
    uint64_t *tls = *(void **)((char *)si + 0x228);
    assert(tls[0] == (mode == 2 ? 80 + 64 + 16 : 80) && tls[1] == (mode == 2 ? 16 : 64));
    assert(tls[segment / 8 - 2] == (uintptr_t)initial);
    assert(tls[segment / 8 - 1] == (mode == 2 ? 0 : sizeof initial));
    if (segment == 40) assert(tls[2] == 3);
    size_t count = globals[0x4c0 / 8], stride = segment + 24;
    void *old = (void *)globals[0x4d0 / 8];
    unsigned char *table = calloc(count + 1, stride);
    assert(table);
    if (count) memcpy(table, old, count * stride);
    free(old); /* forces the initializer to re-read the table under the lock */
    uint64_t *entry = (void *)(table + count * stride);
    memcpy(entry, tls, segment);
    entry[segment / 8] = SIZE_MAX;
    entry[segment / 8 + 1] = ++globals[0x478 / 8];
    entry[segment / 8 + 2] = (uintptr_t)si;
    if (failure == 5) entry[segment / 8 - 2] = 0;
    tls[segment / 8] = count + 1;
    globals[0x4c0 / 8] = count + 1;
    globals[0x4d0 / 8] = (uintptr_t)table;
    assert(!pthread_rwlock_unlock(lockptr()));
}
static void setup(unsigned size, unsigned fail, unsigned count)
{
    memset(state, 0, sizeof state);
    memset(globals, 0, sizeof globals);
    memset(descriptors, 0, sizeof descriptors);
    segment = size; failure = fail;
    locks = held = allocations = registrations = 0;
    assert(sizeof(pthread_rwlock_t) == 56);
    assert(!pthread_rwlock_init(lockptr(), NULL));
    globals[0x478 / 8] = 7;
    globals[0x4c0 / 8] = count;
    if (count) {
        uint64_t *table = calloc(count, size + 24);
        assert(table);
        for (unsigned i = 0; i < count; i++) {
            uint64_t *e = (void *)((char *)table + i * (size + 24));
            e[0] = 64; e[1] = 8; e[size / 8] = SIZE_MAX;
            e[size / 8 + 1] = 1;
        }
        globals[0x4d0 / 8] = (uintptr_t)table;
        if (fail == 6) table[(count - 1) * (size / 8 + 3) + 1] = 3;
    }
    state[KT_MODE / 8] = mode;
    state[KT_MEMSZ / 8] = 80;
    state[KT_FILESZ / 8] = sizeof initial;
    state[KT_ALIGN / 8] = 64;
    state[KT_FIRSTBYTE / 8] = size == 40 || mode == 2 ? 3 : 0;
    state[KT_TEMPLATE / 8] = (uintptr_t)initial;
    state[KT_REGISTER / 8] = (uintptr_t)register_module;
    state[KT_GLOBALS / 8] = (uintptr_t)shared_globals;
    state[KT_CALLOC / 8] = (uintptr_t)allocate;
    state[KT_RESOLVER / 8] = mode == 2 ? (uintptr_t)stock_resolve : 0x1234;
    state[KT_ARG_STRIDE / 8] = mode == 2 ? 40 : 24;
    state[KT_ADAPT_RESOLVER / 8] = (uintptr_t)adapter;
    state[KT_ABORT / 8] = (uintptr_t)abort;
    state[KT_NFIX / 8] = 2;
    state[KT_FIXUPS / 8] = (uintptr_t)fixups;
    state[KT_COUNT_OFF / 8] = 0x4c0;
    state[KT_TABLE_OFF / 8] = 0x4d0;
    state[KT_GEN_OFF / 8] = 0x478;
    state[KT_SOINFO_OFF / 8] = 0x228;
    state[KT_SEG_SIZE / 8] = size;
    state[KT_RDLOCK / 8] = (uintptr_t)rdlock;
    state[KT_UNLOCK / 8] = (uintptr_t)unlock;
    state[KT_LOCK_OFF / 8] = 0x488;
    fixups[0] = (uintptr_t)descriptors; fixups[1] = 8;
    fixups[2] = (uintptr_t)(descriptors + 2); fixups[3] = 24;
    if (fail == 7) state[KT_REGISTER / 8] = 0;
}
int main(void)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE), bytes = kclf_tls_end - kclf_tls_start;
    void *code = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(code != MAP_FAILED && bytes <= page);
    memcpy(code, kclf_tls_start, bytes);
    __builtin___clear_cache(code, (char *)code + bytes);
    assert(!mprotect(code, page, PROT_READ | PROT_EXEC));
    long (*init)(void *) = (void *)((char *)code + (kclf_tls_init - kclf_tls_start));
    adapter = (char *)code + (kclf_tls_native_resolve - kclf_tls_start);
    for (mode = 1; mode <= 2; mode++) {
    for (unsigned size = 32; size <= 40; size += 8) {
        if (mode == 2 && size == 40) continue;
        for (unsigned fail = 0; fail <= 7; fail++) {
            for (unsigned count = 0; count <= 2; count += 2) {
                setup(size, fail, count);
                sigset_t before = {0}, after = {0};
                assert(!pthread_sigmask(SIG_SETMASK, NULL, &before));
                int expected_failure = fail && (fail != 6 || count);
                assert(init(state) == expected_failure);
                assert(!pthread_sigmask(SIG_SETMASK, NULL, &after));
                assert(!memcmp(&before, &after, sizeof before));
                assert(!held);
                if (!expected_failure) {
                    assert(registrations == 1 && allocations == 1 && locks == 2);
                    assert(state[KT_MODULE_ID / 8] == count + 1);
                    assert(state[KT_GENERATION / 8] == 8);
                    for (unsigned i = 0; i < 2; i++) {
                        assert(descriptors[i * 2] == (mode == 2 ? (uintptr_t)adapter : 0x1234));
                        uint64_t *arg = (void *)descriptors[i * 2 + 1];
                        assert(arg[0] == 8 && arg[1] == count + 1 && arg[2] == (mode == 2 ? 0 : 8 + i * 16));
                        if (mode == 2) assert(arg[3] && arg[4] == 8 + i * 16);
                    }
                    if (mode == 2) {
                        pthread_t threads[8];
                        for (unsigned i = 0; i < 8; i++) assert(!pthread_create(&threads[i], NULL, adapter_worker, NULL));
                        for (unsigned i = 0; i < 8; i++) assert(!pthread_join(threads[i], NULL));
                    }
                } else if (fail == 3 || fail == 4 || fail == 5) {
                    assert(state[KT_MODULE_ID / 8] && state[KT_BLOCK / 8]);
                    assert(registrations == 1 && allocations == 1);
                } else {
                    assert(!state[KT_MODULE_ID / 8] && !state[KT_BLOCK / 8] && !registrations);
                    assert(allocations == (fail == 1));
                }
                /* The harness owns mock-published metadata, unlike production
                 * where bionic retains it until process exit. */
                free((void *)state[KT_BLOCK / 8]);
                free((void *)globals[0x4d0 / 8]);
                assert(!pthread_rwlock_destroy(lockptr()));
            }
        }
    }
    }
    assert(!munmap(code, page));
    puts("PASS native TLS: 32/40-byte segment, table relocation, empty table, signal/lock balance, allocation failure, publication retention, aligned native blocks in eight threads, register preservation");
    return 0;
}
