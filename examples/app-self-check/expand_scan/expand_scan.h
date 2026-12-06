#ifndef KCLF_EXPAND_SCAN_H
#define KCLF_EXPAND_SCAN_H

#include <stddef.h>
#include <stdint.h>

#define EXPAND_MAX_CANDIDATES 256
#define EXPAND_MAX_GROWTH 256

struct expand_limits {
    unsigned max_queries;
    uint64_t wall_budget_ns;
};

struct expand_result {
    int sweep_finished, scope_complete, resumed, budget_hit, capacity_hit, failure_errno;
    unsigned queries, accepted, ordinary, unreadable, unstable, unknown;
    unsigned refused, control_queries;
    unsigned candidates, maps_reads, fresh_verification, yields, gaps, maps_rows, sweep_unknown;
    uint64_t sweep_id, start_ns, end_ns, cpu_ns, maps_ns, query_ns, max_query_ns;
    uint64_t mapped_ns, max_mapped_ns, max_mapping_bytes;
    uint64_t planned_bytes, processed_bytes, omitted_bytes, step_bytes;
    uint64_t visible_bytes, excluded_low_bytes, excluded_growth_bytes, snapshot_ns;
    unsigned growth_count;
    uintptr_t growth_ranges[EXPAND_MAX_GROWTH][2];
    uintptr_t low, high, stack_exclusion, stack_start, next_address;
    uintptr_t addresses[EXPAND_MAX_CANDIDATES];
};

struct expand_scan;

/* Calibrates this process with private ordinary pages. No payload address,
 * module identifier, callback or privileged descriptor is accepted.
 * The owner must serialize calls and close the scanner at shutdown. */
struct expand_scan *expand_scan_open(int *error);
void expand_scan_step(struct expand_scan *scan, const struct expand_limits *limits,
                    struct expand_result *result);
void expand_scan_close(struct expand_scan *scan);

#endif
