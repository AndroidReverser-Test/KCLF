#ifndef KCLF_TEST_SHARED_MM_H
#define KCLF_TEST_SHARED_MM_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define SHARED_HIT_CAPACITY 256

struct shared_interval { uintptr_t lo, hi; };
struct shared_hit { uintptr_t address; uint64_t observed_ns; };

struct shared_scan {
    const struct shared_interval *ranges;
    unsigned nranges;
    unsigned duty;
    int parent_pid;
    size_t page_size;
    uintptr_t readable_control;
    atomic_int cancelled;

    /* Published once the separate process has verified its own stack limit. */
    atomic_int ready;
    int child_pid;
    uint64_t child_soft, child_hard;
    long setup_error;
    atomic_int finished;

    atomic_uint_fast64_t visited, probed, faults, visible, unknown, unstable, overflow;
    atomic_uint_fast64_t cpu_ns, wall_ns, max_probe_slice_ns, max_verify_ns;
    atomic_uintptr_t cursor;
    atomic_uint nhits;
    struct shared_hit hits[SHARED_HIT_CAPACITY];
};

int shared_scan_child(void *arg);

#endif
