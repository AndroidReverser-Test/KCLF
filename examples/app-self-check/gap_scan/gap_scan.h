#ifndef GAP_SCAN_H
#define GAP_SCAN_H
#include <stddef.h>
#include <stdint.h>
#define GAP_MAX_CANDIDATES 64
struct gap_candidate {
    uintptr_t address;
    int valid[2], invalid[2], mincore[2], copied, maps_absent;
};
struct gap_result {
    int supported, setup_errno, maps_complete, coverage_complete, budget_hit;
    unsigned maps_rows[2], gaps, queried_gaps, unresolved, unexpected;
    unsigned calls, file_calls, invalid_calls, yields, candidates, successes;
    uint64_t start_ns, end_ns, cpu_ns, syscall_ns, max_syscall_ns, maps_ns;
    uintptr_t low, high;
    struct gap_candidate pages[GAP_MAX_CANDIDATES];
};
/* A device profile, never a payload address. Caller must have audited the
 * kernel's failure/unmap ordering and MAP_FIXED_NOREPLACE behavior.
 * Negative results describe this interval and this observation window only.
 * No generic Android compatibility or adversarial-kernel guarantee. */
struct gap_config {
    uintptr_t low, high;
    uint64_t budget_ns;
    unsigned max_calls, slice_calls;
};
int gap_open_probe(void);
int gap_probe(int fd, uintptr_t lo, uintptr_t hi, int invalid_type);
int gap_scan(int fd, const struct gap_config *config, struct gap_result *result);
#endif
