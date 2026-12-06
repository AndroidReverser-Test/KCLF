#ifndef KCLF_HINT_SCAN_H
#define KCLF_HINT_SCAN_H

#include <stddef.h>
#include <stdint.h>

#define HINT_MAX_CANDIDATES 256

struct hint_limits {
    unsigned max_queries;
    uint64_t wall_budget_ns;
};

struct hint_result {
    int sweep_finished, complete, resumed, budget_hit, capacity_hit, failure_errno;
    unsigned queries, accepted, redirected, ordinary, unreadable, unstable, unknown;
    unsigned candidates, maps_reads, fresh_verification, yields, gaps, maps_rows, sweep_unknown;
    uint64_t sweep_id, start_ns, end_ns, cpu_ns, maps_ns, query_ns, max_query_ns;
    uint64_t mapped_ns, max_mapped_ns, max_mapping_bytes;
    uint64_t planned_bytes, processed_bytes, omitted_bytes, step_bytes;
    uintptr_t low, high, stack_exclusion, stack_start, next_address;
    uintptr_t addresses[HINT_MAX_CANDIDATES];
};

struct hint_scan;

/* Calibrates this process with private ordinary pages. No payload address,
 * module identifier, callback or privileged descriptor is accepted.
 * The owner must serialize calls and close the scanner at shutdown. */
struct hint_scan *hint_scan_open(int *error);
void hint_scan_step(struct hint_scan *scan, const struct hint_limits *limits,
                    struct hint_result *result);
void hint_scan_close(struct hint_scan *scan);

#endif
