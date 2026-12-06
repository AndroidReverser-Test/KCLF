#define _GNU_SOURCE
#include "workload.h"
#include "expand_scan.h"
#include <errno.h>
#include <inttypes.h>
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

/* Accessed only by the receiver's single executor. Keeping this context across
 * requests preserves a pending sweep after either budget or capacity yields. */
static struct expand_scan *scanner;

static uint64_t ns(clockid_t which) {
    struct timespec t;
    clock_gettime(which, &t);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static void output_round(FILE *out, const struct expand_result *r) {
    fprintf(out, "{\"scope_complete\":%d,\"sweep_finished\":%d,\"sweep_id\":%" PRIu64
        ",\"resumed\":%d,\"budget_hit\":%d,\"capacity_hit\":%d"
        ",\"start_ns\":%" PRIu64 ",\"end_ns\":%" PRIu64
        ",\"cpu_us\":%" PRIu64 ",\"wall_us\":%" PRIu64 ",\"maps_us\":%" PRIu64
        ",\"queries\":%u,\"successful_mappings\":%u,\"refused_ranges\":%u,\"control_queries\":%u"
        ",\"ordinary_exclusions\":%u,\"unreadable_leaf_pages\":%u,\"unstable\":%u"
        ",\"maps_reads\":%u,\"fresh_verification\":%u,\"unknown\":%u,\"sweep_unknown\":%u"
        ",\"failure_errno\":%d,\"candidate_pages\":%u,\"query_us\":%" PRIu64
        ",\"max_query_us\":%" PRIu64 ",\"mapped_us\":%" PRIu64
        ",\"max_mapped_us\":%" PRIu64 ",\"max_mapped_bytes\":%" PRIu64
        ",\"processed_bytes\":%" PRIu64 ",\"planned_bytes\":%" PRIu64
        ",\"omitted_bytes\":%" PRIu64 ",\"step_bytes\":%" PRIu64
        ",\"yields\":%u,\"gaps\":%u,\"maps_rows\":%u"
        ",\"window_start\":\"%" PRIxPTR "\",\"window_end\":\"%" PRIxPTR
        "\",\"stack_exclusion_start\":\"%" PRIxPTR "\",\"stack_start\":\"%" PRIxPTR
        "\",\"next_address\":\"%" PRIxPTR "\",\"addresses\":[",
        r->scope_complete, r->sweep_finished, r->sweep_id, r->resumed, r->budget_hit, r->capacity_hit,
        r->start_ns, r->end_ns, r->cpu_ns / 1000, (r->end_ns - r->start_ns) / 1000,
        r->maps_ns / 1000, r->queries, r->accepted, r->refused, r->control_queries, r->ordinary,
        r->unreadable, r->unstable, r->maps_reads, r->fresh_verification, r->unknown,
        r->sweep_unknown, r->failure_errno, r->candidates, r->query_ns / 1000,
        r->max_query_ns / 1000, r->mapped_ns / 1000, r->max_mapped_ns / 1000,
        r->max_mapping_bytes, r->processed_bytes, r->planned_bytes, r->omitted_bytes,
        r->step_bytes, r->yields, r->gaps, r->maps_rows, r->low, r->high,
        r->stack_exclusion, r->stack_start, r->next_address);
    for (unsigned i = 0; i < r->candidates; ++i)
        fprintf(out, "%s\"%" PRIxPTR "\"", i ? "," : "", r->addresses[i]);
    fprintf(out, "],\"visible_vma_bytes\":%" PRIu64 ",\"excluded_low_gap_bytes\":%" PRIu64
        ",\"excluded_growth_gap_bytes\":%" PRIu64 ",\"snapshot_ns\":%" PRIu64
        ",\"bounds_verified\":%d,\"snapshot_gaps_complete\":%d,\"pending_bytes\":%" PRIu64
        ",\"growth_exclusion_ranges\":[", r->visible_bytes, r->excluded_low_bytes,
        r->excluded_growth_bytes, r->snapshot_ns, r->high != 0,
        r->scope_complete && !r->excluded_low_bytes && !r->excluded_growth_bytes,
        r->planned_bytes - r->processed_bytes);
    for (unsigned i = 0; i < r->growth_count; ++i)
        fprintf(out, "%s[\"%" PRIxPTR "\",\"%" PRIxPTR "\"]", i ? "," : "",
                r->growth_ranges[i][0], r->growth_ranges[i][1]);
    fputs("]}", out);
}

JNIEXPORT jstring JNICALL Java_org_codex_vmaexpandlive_ProbeReceiver_sample(
        JNIEnv *env, jclass type, jint rounds, jint pause_ms, jboolean enabled, jint max_queries) {
    (void)type;
    uint64_t start = ns(CLOCK_MONOTONIC), cpu = ns(CLOCK_THREAD_CPUTIME_ID);
    int setup_error = 0;
    if (enabled && !scanner) scanner = expand_scan_open(&setup_error);
    struct expand_limits limits = {(unsigned)max_queries, 300000000};
    int calibrated = !enabled || scanner != NULL;
    char *text = NULL;
    size_t length = 0;
    FILE *out = open_memstream(&text, &length);
    if (!out) return (*env)->NewStringUTF(env, "{\"error\":\"output\"}");
    struct workload_status first = workload_snapshot();
    fprintf(out, "{\"calibrated\":%d,\"setup_errno\":%d,\"page\":%ld,\"enabled\":%d,"
        "\"target_tid\":%d,\"seccomp\":%d,\"address_input\":false,\"max_queries\":%d,"
        "\"start_ns\":%" PRIu64 ",\"rounds\":[", calibrated, setup_error,
        sysconf(_SC_PAGESIZE), enabled, first.tid, prctl(PR_GET_SECCOMP), max_queries, start);
    for (int i = 0; calibrated && i < rounds; ++i) {
        if (i) {
            fputc(',', out);
            struct timespec delay = {pause_ms / 1000, (pause_ms % 1000) * 1000000L};
            while (nanosleep(&delay, &delay) && errno == EINTR) {}
        }
        if (enabled) {
            struct expand_result result;
            expand_scan_step(scanner, &limits, &result);
            output_round(out, &result);
        } else fputs("{}", out);
    }
    struct workload_status last = workload_snapshot();
    fprintf(out, "],\"end_ns\":%" PRIu64 ",\"cpu_ns\":%" PRIu64
        ",\"churn_cycles\":%" PRIu64 ",\"churn_errors\":%" PRIu64
        ",\"plugin_cycles\":%" PRIu64 ",\"plugin_errors\":%" PRIu64
        ",\"business_calls\":%" PRIu64 ",\"business_errors\":%" PRIu64
        ",\"high_cycles\":%" PRIu64 ",\"high_collisions\":%" PRIu64 ",\"high_errors\":%" PRIu64 "}",
        ns(CLOCK_MONOTONIC), ns(CLOCK_THREAD_CPUTIME_ID) - cpu,
        last.churn - first.churn, last.churn_errors, last.plugins - first.plugins,
        last.plugin_errors, last.calls - first.calls, last.calculation_errors,
        last.high_cycles - first.high_cycles, last.high_collisions - first.high_collisions,
        last.high_errors);
    fclose(out);
    jstring result = (*env)->NewStringUTF(env, text);
    free(text);
    return result;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    expand_scan_close(scanner);
    scanner = NULL;
}
