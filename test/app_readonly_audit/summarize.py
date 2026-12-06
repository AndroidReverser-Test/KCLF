"""Verify and summarize device_test.py evidence; no new device actions."""
import collections
import json
import math
from pathlib import Path
import statistics
import sys

path = Path(sys.argv[1])
report = json.loads(path.read_text(encoding="utf-8"))
assert report["experiment_completed"] and not report["kernel_alerts"]
samples = report["samples"]
for sample in samples:
    assert sample["uid"] >= 10000 and not sample["debuggable"]
    assert "untrusted_app" in sample["domain"] and int(sample["CapEff"], 16) == 0
    assert sample["Seccomp"] == "2" and sample["TracerPid"] == "0"


def metrics(values):
    values = sorted(values)
    return {"min": values[0], "median": statistics.median(values),
            "p95_nearest_rank": values[math.ceil(.95 * len(values))-1], "max": values[-1]}


def distribution(pages, key):
    return dict(collections.Counter(str(page[key]) for page in pages))


cost = [s for s in samples if s["mode"] == 0]
resident = [p for s in samples if s["label"].startswith("resident-known") for p in s["pages"]]
released = [p for s in samples if s["label"].startswith("released-known") for p in s["pages"]]
hidden = [p for p in resident if p["pipe"] == 1]
padding = [p for p in resident if p["pipe"] != 1]
ordinary = [s["ordinary_pc"] for s in cost]
races = [p for s in samples if s["mode"] == 2 for p in s["rounds"]]
for p in hidden + padding + released:
    assert p["maps_complete"] and p["absent"] == [1, 1] and p["mincore"] == [12, 12]
    assert p["process_vm_rc"] == -1 and p["process_vm_errno"] == 14
for p in padding + released:
    assert p["pipe"] == -14
for p in ordinary:
    assert p["maps_complete"] and p["absent"] == [0, 0] and p["mincore"] == [0, 0]
    assert p["pipe"] == 1 and p["process_vm_rc"] == 1
for p in races:
    assert p["maps_complete"] and p["absent"] == [1, 1] and p["mincore"] == [12, 12]
    assert p["pipe"] == 1 and p["ordinary_mapping_created"] and p["released"]

summary = {"date": "2026-12-06", "run": report["run"], "raw_report": str(path),
           "device": report["device"], "sha256": report["sha256"], "ready_logs": report["ready_logs"],
           "known_address": {"loads": len(report["trials"]), "resident_page_observations": len(resident),
                             "hidden_page_observations": len(hidden), "uninstalled_page_observations": len(padding),
                             "released_page_observations": len(released)},
           "ordinary_pc_controls": len(ordinary), "legal_interleaving_reproductions": len(races),
           "pagemap_open_errno": dict(collections.Counter(s["pagemap_open_errno"] for s in samples)),
           "mem_open_errno": dict(collections.Counter(s["mem_open_errno"] for s in samples)),
           "app_discovered_limit": dict(collections.Counter(s["limit"] for s in samples)),
           "discovery_claim": report["discovery_claim"], "whole_address_space_scanned": False,
           "maps_read_ns": metrics([s["maps_ns"] for s in cost]), "cost": {},
           "cleanup": report["cleanup"], "kernel_alerts": report["kernel_alerts"], "experiment_completed": True}
for pre in (0, 1):
    runs = [r for s in cost for r in s["runs"] if r["pre_mincore"] == pre]
    assert all(r["pages"] == 4096 and r["faults"] == 4096 and
               not (r["readable"] or r["skipped"] or r["unknown"]) for r in runs)
    per_page = metrics([r["cpu_ns"] / r["pages"] for r in runs])
    seconds = (2**39 // 4096) * per_page["median"] / 1e9
    summary["cost"]["mincore_then_pipe" if pre else "pipe_only"] = {
        "batches": len(runs), "page_attempts": sum(r["pages"] for r in runs),
        "unique_address_coverage": "not summed; repeated bounded samples can reuse addresses",
        "cpu_ns_per_page": per_page, "max_64_page_slice_ns": max(r["max_slice_ns"] for r in runs),
        "extrapolation_512_GiB": {"basis": "all 4 KiB pages at sample median; not a measured full sweep",
                                  "cpu_seconds": seconds, "wall_hours_at_1pct_one_core": seconds/.01/3600,
                                  "wall_hours_at_half_pct_one_core": seconds/.005/3600}}
summary["hidden_results"] = {key: distribution(hidden, key) for key in (
    "pipe", "mincore", "pagemap_rc", "mem_rc", "process_vm_rc", "process_vm_errno")}
target = path.with_name("summary.json")
target.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
