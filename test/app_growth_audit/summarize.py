"""Validate archived ordinary-App measurements without taking device actions.

`--zero` validates the build that removed the growth locator: the same fixture,
APK and payload, but a resident silent image must no longer produce candidates.
"""
import collections
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

KPM_BASELINE = "f0695141445edb8c4e3611ea055dfc43397737607f47ff944d94e770a33565b3"
KPM_ZERO = "4d548fd70036c5cd91ed21cf3459045189a4afd4f715667240b3659a3fd35468"


def metrics(values):
    values = sorted(values)
    if not values:
        return {"count": 0}
    return {"count": len(values), "min": values[0], "median": statistics.median(values),
            "p95": values[math.ceil(.95 * len(values))-1],
            "p99": values[math.ceil(.99 * len(values))-1], "max": values[-1]}


def summarize(path, zero=False):
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["experiment_completed"] and not report["kernel_alerts"]
    assert report["sha256"]["kclf.kpm"] == (KPM_ZERO if zero else KPM_BASELINE)
    assert any("yield=1 adjust=1" in x for x in report["ready_logs"])
    if zero:
        assert report["zero_candidates"] and any("growth=1" in x for x in report["ready_logs"])
    samples = report["samples"]
    for s in samples:
        assert s["uid"] >= 10000 and not s["debuggable"] and "untrusted_app" in s["domain"]
        assert int(s["CapEff"], 16) == 0 and s["Seccomp"] == "2" and s["TracerPid"] == "0"
        if s["mode"] == 4:
            assert s["kind"] == "address_free_growth_sweep" and not s["cleanup_failed"]
            assert s["limit"] == "8000000000"
    for s in report["sweeps"]:
        assert s["matches"] and set(s["hits"]) == set(s["expected"])
        assert s["final"]["scope_complete"] and s["final"]["omitted_bytes"] == 0
        assert s["final"]["processed_bytes"] == s["final"]["planned_bytes"]
        if zero:
            # A resident, silent 8-page image was inside the sweep window: it
            # must produce no candidate, and the controller's mode-1 truth shows
            # its pages were still installed and readable.
            assert not s["hits"], s
            assert s["mode1_confirmed_pages"] == (8 if "resident" in s["label"] else 0), s
    positives = [s for s in report["sweeps"] if s["expected"]]
    negatives = [s for s in report["sweeps"] if not s["expected"]]
    for s in samples:
        if s["mode"] != 3:
            continue
        for g in s["growth"]:
            assert g["empty"] and g["mapped"] and g["released"]
            if g["method"] == 1:
                assert not g["expanded"] and g["copy"] == -14
            elif zero and s["known_address"]:
                # Identical request over the reservation: the extension is
                # admitted like a hole, so only the accessed page differs.
                assert g["expanded"] and g["copy"] == (1 if g["method"] == 0 else -14)
            else:
                assert bool(g["expanded"]) == (not s["known_address"])
    summary = {
        "date": "2026-12-06", "run": report["run"], "raw_report": str(path),
        "zero_candidates": zero,
        "sha256": report["sha256"], "source_sha256": {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted((path.parent / "sources").iterdir()) if p.is_file()},
        "device": report["device"], "ready_logs": report["ready_logs"],
        "positive_sweeps": len(positives), "exact_positive_sweeps": sum(s["matches"] for s in positives),
        "negative_sweeps": len(negatives), "negative_candidates": sum(len(s["hits"]) for s in negatives),
        "sweeps": [{"label": s["label"], "steps": s["steps"], "hits": len(s["hits"]),
                    "expected": len(s["expected"]), "matches": s["matches"],
                    "mode1_confirmed_pages": s.get("mode1_confirmed_pages"),
                    "host_elapsed_seconds": s["elapsed_seconds"],
                    **{k: s["final"][k] for k in (
                        "planned_bytes", "processed_bytes", "omitted_bytes", "excluded_bytes", "visible_bytes",
                        "queries", "point_pages", "cpu_ns", "wall_ns", "max_vma_hold_ns", "maps_reads",
                        "growth_ok", "growth_refused")}}
                   for s in report["sweeps"]],
        "scan_cpu_ns": metrics([s["final"]["cpu_ns"] for s in report["sweeps"]]),
        "scan_wall_ns": metrics([s["final"]["wall_ns"] for s in report["sweeps"]]),
        "pagemap_open_errno": dict(collections.Counter(s["pagemap_open_errno"] for s in samples)),
        "mem_open_errno": dict(collections.Counter(s["mem_open_errno"] for s in samples)),
        "legal_interleaving_reproductions": sum(len(s["rounds"]) for s in samples if s["mode"] == 2),
        "cleanup": report["cleanup"], "kernel_alerts": report["kernel_alerts"], "experiment_completed": True,
        "limitations": ["Complete means the planned safe-gap sweep, not a simultaneous memory snapshot.",
                        "Growth probing creates VMAs; no claim of zero business impact.",
                        "Only this device and this KPM capability profile were tested."]}
    groups = {"scan": [s for s in samples if s["mode"] == 4],
              "off": [s for s in samples if s["mode"] == 5]}
    summary["ui"] = {}
    for key, group in groups.items():
        totals, overruns = [], []
        missed = dropped = 0
        for s in group:
            ui = s.get("ui", {})
            a, b = ui.get("frame_total_ns", []), ui.get("frame_deadline_ns", [])
            assert len(a) == len(b)
            totals.extend(a); overruns.extend(x-y for x, y in zip(a, b))
            missed += ui.get("over_deadline_frames", 0)
            dropped += ui.get("dropped_metric_reports", 0)
        summary["ui"][key] = {"frame_total_ns": metrics(totals), "frame_overrun_ns": metrics(overruns),
                              "over_deadline_frames": missed, "dropped_reports": dropped}
    counters = {}
    for s in samples:
        if "workload" in s:
            counters[str(s["pid"])] = s["workload"]
    summary["workload_last_per_process"] = counters
    by_id = {s["id"]: s for s in samples}
    summary["paired_controls"] = []
    for sweep in report["sweeps"]:
        if "control_ids" not in sweep:
            continue
        before, after = [by_id[i] for i in sweep["control_ids"]]
        last = sweep["final"]
        summary["paired_controls"].append({
            "label": sweep["label"],
            "high_collisions_during_sweep_and_controller_gaps":
                last["workload"]["high_collisions"] - before["workload"]["high_collisions"],
            "high_collisions_during_following_off_window":
                after["workload"]["high_collisions"] - last["workload"]["high_collisions"]})
    path.with_name("summary.json").write_text(json.dumps(summary, indent=2)+"\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    arguments = sys.argv[1:]
    zero = "--zero" in arguments
    for argument in [a for a in arguments if a != "--zero"]:
        result = summarize(Path(argument), zero=zero)
        print(json.dumps({k: result[k] for k in (
            "run", "zero_candidates", "positive_sweeps", "exact_positive_sweeps", "negative_sweeps",
            "negative_candidates", "scan_cpu_ns", "scan_wall_ns", "ui", "workload_last_per_process",
            "paired_controls")}, indent=2))
