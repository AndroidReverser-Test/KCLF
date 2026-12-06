#include <stdint.h>
struct workload_status {
    uint64_t churn, churn_errors, plugins, plugin_errors, calls, calculation_errors;
    int tid;
    uint64_t high_cycles, high_collisions, high_errors;
};
struct workload_status workload_snapshot(void);

