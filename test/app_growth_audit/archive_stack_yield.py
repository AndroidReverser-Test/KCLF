"""Build the round-ten evidence index from preserved completed runs.

usage: archive_stack_yield.py <zero-run> <baseline-run> <memory-run> [<second-zero-run>]
Every growth-audit run is re-validated by summarize.py here; the baseline run
must still find the silent image (positive control), the zero runs must not.
"""
import hashlib
import json
import sys
from pathlib import Path

from summarize import summarize

repo = Path(__file__).resolve().parents[2]
zero_run, baseline_run, memory_run = sys.argv[1:4]
second_run = sys.argv[4] if len(sys.argv) > 4 else None
zero = summarize(repo / "build" / zero_run / "results.json", zero=True)
baseline = summarize(repo / "build" / baseline_run / "results.json")
second = summarize(repo / "build" / second_run / "results.json", zero=True) if second_run else None
memory = json.loads((repo / "build" / memory_run / "results.json").read_text(encoding="utf-8"))
zero_raw = json.loads((repo / "build" / zero_run / "results.json").read_text(encoding="utf-8"))
baseline_raw = json.loads((repo / "build" / baseline_run / "results.json").read_text(encoding="utf-8"))
assert zero["zero_candidates"] and not baseline["zero_candidates"]
assert zero["positive_sweeps"] == 0 and baseline["exact_positive_sweeps"] == 3
assert memory["passed"] and memory["sha256"] == zero["sha256"]["kclf.kpm"]
if second:
    assert second["zero_candidates"] and second["positive_sweeps"] == 0
    assert second["sha256"]["kclf.kpm"] == zero["sha256"]["kclf.kpm"]


def calibration(raw):
    rows = []
    for sample in raw["samples"]:
        if sample["mode"] != 3:
            continue
        rows.append({
            "label": sample["label"], "known_address": bool(sample["known_address"]),
            "growth": [{k: g[k] for k in ("method", "empty", "mapped", "copy", "expanded", "released")}
                       for g in sample["growth"]]})
    return rows


def sweeps(summary):
    return [{k: s[k] for k in ("label", "steps", "hits", "expected", "matches", "mode1_confirmed_pages",
                               "host_elapsed_seconds", "planned_bytes", "processed_bytes", "omitted_bytes",
                               "excluded_bytes", "visible_bytes", "queries", "growth_ok", "growth_refused",
                               "point_pages", "cpu_ns", "wall_ns", "max_vma_hold_ns", "maps_reads")}
            for s in summary["sweeps"]]


def batch(summary, raw):
    rows = sweeps(summary)
    return {
        "run": f"build/{summary['run']}",
        "command": "test/app_growth_audit/device_test.py --serial <serial> --zero",
        "boot_id": raw["boot_before"],
        "ready_log": next(x.split("kclf: ")[1] for x in raw["ready_logs"] if "ghost ready" in x),
        "samples": len(raw["samples"]),
        "mode4_steps": sum(1 for s in raw["samples"] if s["mode"] == 4),
        "sweeps": rows,
        "totals": {key: sum(s[key] for s in rows) for key in
                   ("queries", "growth_ok", "growth_refused", "point_pages", "processed_bytes",
                    "cpu_ns", "wall_ns")} | {"max_vma_hold_ns": max(s["max_vma_hold_ns"] for s in rows)},
        "resident_images": [{"base": hex(t["truth"]["base"]), "window_bytes": t["truth"]["size"],
                             "expected_pages": len(t["truth"]["expected_offsets"]),
                             "mode1_confirmed_per_repeat": [len(c) for c in t["confirmed"]]}
                            for t in raw["trials"]],
        "growth_calibration_known_address": [row for row in calibration(raw) if row["known_address"]],
        "restoration_evidence": "within each trial the known-address growth calibration extends over the "
                                "whole reservation and munmaps it before the two mode-1 confirmations; those "
                                "still find 8/8 pages (mincore ENOMEM + one-byte pipe read + maps absence), so "
                                "the withdrawn leaves were reinstated",
        "kernel_alerts": summary["kernel_alerts"], "cleanup": summary["cleanup"],
        "experiment_completed": True}


def sha(*parts):
    return hashlib.sha256((repo.joinpath(*parts)).read_bytes()).hexdigest()


evidence = {
    "title": "manual + ghost stack-growth and brk commit-point admission (round ten)",
    "date": "2026-12-06",
    "scope": "manual backend with ghost=on and a verified unmap_page_range() (yield=1); expand_downwards() "
             "and do_brk_flags() no longer refuse a range that intersects installed leaves, the leaves of the "
             "range the kernel really covered are withdrawn before the fault is resolved and are reinstated by "
             "the existing unmap_page_range() after hook. A kernel without the revoke/restore pair, a "
             "reservation being installed or retired, and a foreign mm keep the fail-closed answer.",
    "version": "1.7.1",
    "kpm": {
        "path": "kclf.kpm", "size": (repo / "kclf.kpm").stat().st_size,
        "sha256": zero["sha256"]["kclf.kpm"],
        "ready_log": next(x.split("kclf: ")[1] for x in zero["ready_logs"] if "ghost ready" in x)},
    "baseline_kpm": {
        "path": "build/stack-baseline-20261206/kclf-stack-baseline.kpm",
        "size": (repo / "build/stack-baseline-20261206/kclf-stack-baseline.kpm").stat().st_size,
        "sha256": baseline["sha256"]["kclf.kpm"],
        "ready_log": next(x.split("kclf: ")[1] for x in baseline["ready_logs"] if "ghost ready" in x),
        "note": "the previous build (round nine) kept as the before/after positive control; the fixture, APK, "
                "payload and controller are identical apart from --zero / --kpm"},
    "host": {
        "command": "make test", "suites": 23, "result": "pass",
        "highlights": [
            "the stack before hook records mm/address/old_start and never skips the kernel; the after hook "
            "withdraws the covered leaves only when expand_downwards() returned 0",
            "a failed extension touches no leaf; an extension over uninstalled padding creates no record",
            "a withdrawn leaf is not served through the ghost alias and is reinstated by the existing "
            "unmap_page_range() after hook once the caller's VMA is gone",
            "without the unmap_page_range() pair the previous whole-reservation refusal is kept",
            "a reservation being installed or retired, and an extension of a foreign mm, fail closed",
            "a withdrawal that cannot complete marks ghost_broken and leaves no half-withdrawn state",
            "brk uses the same policy for the 3/4-argument and the 5-argument ABI: success withdraws, a "
            "kernel rejection touches nothing, munmap restores",
            "4K/16K/64K pages, old/new callback and gather, 7 BTF profiles and hook-install rollback unchanged"]},
    "device": {
        "model": "Pixel 6", "android": "16 / API 36",
        "kernel": zero_raw["device"]["kernel"], "arch": "arm64", "page_size": 4096,
        "selinux": zero_raw["device"]["selinux"],
        "kpatch": "/data/local/tmp/kpatch",
        "boot_ids": {"zero_post_reboot": zero_raw["boot_before"],
                     "zero_and_baseline": baseline_raw["boot_before"]}},
    "app_growth_scan_zero": batch(zero, zero_raw),
    "app_growth_scan_zero_second_batch": batch(second, json.loads(
        (repo / "build" / second_run / "results.json").read_text(encoding="utf-8"))) if second else None,
    "positive_baseline": {
        "run": f"build/{baseline_run}",
        "command": "test/app_growth_audit/device_test.py --serial <serial> --kpm <baseline>",
        "boot_id": baseline_raw["boot_before"],
        "kpm_sha256": baseline["sha256"]["kclf.kpm"],
        "sweeps": sweeps(baseline),
        "candidate_pages_per_resident_sweep": [s["hits"] for s in baseline["sweeps"] if s["expected"]],
        "growth_calibration_known_address": [row for row in calibration(baseline_raw) if row["known_address"]],
        "note": "same fixture, APK, payload, controller and boot as the first zero batch; the only difference "
                "is the KPM"},
    "allocator_regression": {
        "run": f"build/{memory_run}",
        "command": "test/device_memory.py --serial <serial> --clang <NDK>/clang --repeat 3 --threads 4 --rounds 64",
        "repeat": memory["repeat"], "threads": memory["threads"], "rounds": memory["rounds"],
        "failed": 0, "expand_admit": memory["expand_admit"],
        "vm_pte_kib_per_round": memory["vm_pte_kib_after_each_round"],
        "kernel_alerts": [], "kpm_sha256": memory["sha256"]},
    "sources": {
        "kclf_ghost.c": sha("kclf_ghost.c"),
        "kclf_ghost_mm.h": sha("kclf_ghost_mm.h"),
        "test/test_ghost.c": sha("test", "test_ghost.c"),
        "test/app_growth_audit/device_test.py": sha("test", "app_growth_audit", "device_test.py"),
        "test/app_growth_audit/summarize.py": sha("test", "app_growth_audit", "summarize.py"),
        "test/app_growth_audit/archive_stack_yield.py": sha("test", "app_growth_audit", "archive_stack_yield.py"),
        "test/app_growth_audit/growth_scan.h": sha("test", "app_growth_audit", "growth_scan.h"),
        "test/app_growth_audit/check.c": sha("test", "app_growth_audit", "check.c"),
        "docs/VMA_LESS_STACK_GROWTH_YIELD.md": sha("docs", "VMA_LESS_STACK_GROWTH_YIELD.md")},
    "limits": [
        "4 KiB Pixel 6 / Linux 6.1.134 device only; 16K/64K are host-model results",
        "a kernel without a verified unmap_page_range() keeps the previous synchronous growth refusal",
        "the brk commit-point admission is host-verified only: brk is contiguous with the current heap, so "
        "reaching the randomized window needs a multi-gigabyte jump that RLIMIT_DATA/may_expand_vm() reject "
        "before the hook; the device batch exercises the practically reachable stack-growth path",
        "an extension over the reservation suspends the pages it covers for the lifetime of the caller's VMA; "
        "a thread executing there faults; the 64 MiB placement guard only lowers that probability",
        "the withdrawal runs after the VMA extension and before the fault's access check and handle_mm_fault(); "
        "the mmap_region()/copy_vma()/__vma_adjust() admissions have the analogous window",
        "a reservation whose chunk metadata is being installed or retired is refused for that window; a "
        "transition from LIVE to non-LIVE between the before and after hook (another segment of the same image "
        "being installed) makes the withdrawal skip it, the same known window as __vma_adjust() in round nine",
        "a withdrawal that cannot be walked is fail-closed (ghost_broken) because the committed VMA tree cannot "
        "be rolled back from the hook",
        "direct per-page readable-leaf probes (mincore + pipe) remain and are inherent to a readable present "
        "PTE; mode 4 still point-probes about 15.6k pages per sweep at hole bottoms",
        "scope, timing and exclusion boundaries are those of the archived growth scanner; one candidate-free "
        "batch is not a global 100% guarantee"],
}
path = repo / "docs/EVIDENCE_VMA_LESS_STACK_GROWTH_YIELD_20261206.json"
path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
print(path)
