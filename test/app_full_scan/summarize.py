"""Validate archived observations and summarize measured scope, cost and limits."""
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys


def metrics(values):
    values = sorted(values)
    if not values:
        return {"n": 0}
    return dict(n=len(values), min=values[0], median=statistics.median(values),
                p95=values[math.ceil(.95*len(values))-1],
                p99=values[math.ceil(.99*len(values))-1], max=values[-1])


def shared_sweep_summary(row, scan, page, intervals, samples):
    assert scan["done"] and scan["ready"] and not scan["running"] and not scan["global_clean"]
    assert not any(scan[key] for key in ("setup_error", "wait_code", "unknown", "overflow",
                                         "child_soft", "child_hard", "growth_excluded_bytes"))
    assert scan["parent_limits_match"]
    assert scan["visited"] * page == scan["planned_bytes"]
    assert scan["visited"] == scan["probed"] + scan["now_mapped"]
    assert scan["planned_bytes"] + scan["visible_bytes"] == int(scan["limit"], 16)
    expected = sorted(row["expected"])
    assert all(any(lo <= a < hi for lo, hi in intervals) for a in expected)
    assert row["matches"] and row["hits"] == expected
    assert len(set(row["hits"])) == len(row["hits"])
    assert not scan["repeated_candidates"] or scan["candidate_maps_complete"]
    assert scan["probed"] == scan["faults"] + scan["unstable"] + scan["repeated_candidates"]
    first_hit_sample = next((s for s in samples if s["shared_scan"]["hits"]), None)
    return dict(label=row["label"], expected_pages=len(expected), found_pages=len(row["hits"]),
                planned_bytes=scan["planned_bytes"], visible_bytes=scan["visible_bytes"],
                growth_excluded_bytes=scan["growth_excluded_bytes"], visited_pages=scan["visited"],
                probed_pages=scan["probed"], newly_visible_pages=scan["now_mapped"],
                unstable=scan["unstable"], unknown=scan["unknown"], overflow=scan["overflow"],
                cpu_seconds=scan["cpu_ns"]/1e9, wall_seconds=scan["wall_ns"]/1e9,
                first_hit_report_seconds=first_hit_sample["shared_scan"]["wall_ns"]/1e9 if first_hit_sample else None,
                max_probe_slice_ms=scan["max_probe_slice_ns"]/1e6,
                max_verify_ms=scan["max_verify_ns"]/1e6,
                extrapolated_hours_at_half_percent=scan["cpu_ns"]/1e9/.005/3600, global_clean=False)


def summarize(path, observations_only=False):
    report = json.loads(path.read_text(encoding="utf-8"))
    accepted = bool(report["experiment_completed"] and not report["kernel_alerts"])
    if not accepted and not observations_only:
        raise ValueError(f"{report['run']} failed acceptance ({len(report['kernel_alerts'])} kernel alerts). "
                         "Use --observations to export the completed measurements with the failed verdict.")
    assert report["completed"], "the measurement sequence did not finish"
    samples = report["samples"]
    by_id = {s["id"]: s for s in samples}
    assert len(by_id) == len(samples)
    for s in samples:
        assert s["uid"] >= 10000 and not s["debuggable"]
        assert "untrusted_app" in s["domain"] and int(s["CapEff"],16) == 0
        assert s["Seccomp"] == "2" and s["TracerPid"] == "0"
        assert not s.get("ui", {}).get("workload_error")
        if "workload" in s:
            assert all(s["workload"][key] == 0 for key in (
                "mapping_errors", "plugin_errors", "calculation_errors", "high_errors"))
    for name in ("app_uninstalled", "package_absent", "kpm_unloaded", "remote_removed", "same_boot", "selinux_same"):
        assert report["cleanup"][name]
    assert "ghost_bytes=0 ghost_busy=0" in report["cleanup"]["empty_probe"]
    assert "quiesce=idle" in report["cleanup"]["quiesce"]
    assert any("growth=1" in row and "yield=1" in row for row in report["ready_logs"])
    hidden = [p for s in samples if s["label"].startswith("resident-known") for p in s["pages"] if p["pipe"] == 1]
    for p in hidden:
        assert p["read8"] == 22 and p["maps_complete"] and p["absent"] == [1,1]
        assert p["mincore"] == [12,12] and p["process_vm_errno"] == 14
    released = [p for s in samples if s["label"].startswith("released-known") for p in s["pages"]]
    for p in released:
        assert p["read8"] == 14 and p["pipe"] == -14 and p["mincore"] == [12,12]
    races = [p for s in samples if s["mode"] == 2 for p in s["rounds"]]
    for p in races:
        assert p["maps_complete"] and p["absent"] == [1,1] and p["mincore"] == [12,12]
        assert p["pipe"] == 1 and p["ordinary_mapping_created"] and p["released"]
        if "read8" in p:
            assert p["read8"] == 22
    summary = dict(run=report["run"], raw_report=str(path),
                   raw_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                   finite_stack_lab=report.get("finite_stack_lab",False),
                   device=report["device"], sha256=report["sha256"], ready_logs=report["ready_logs"],
                   known_loads=len(report["trials"]), known_hidden_page_observations=len(hidden),
                   released_page_observations=len(released),
                   legal_interleaving_reproductions=len(races),
                   legal_interleaving_read8_observations=sum("read8" in p for p in races),
                   sweep_results=[], cost={}, budget_windows=[],
                   permission_errors={key:dict(collections.Counter(s[key] for s in samples if key in s))
                       for key in ("pagemap_open_errno", "mem_open_errno")},
                   whole_address_space_clean_claim=False,
                   cleanup=report["cleanup"], kernel_alerts=report["kernel_alerts"],
                   measurements_completed=report["completed"], experiment_accepted=accepted,
                   evidence_complete=accepted)
    if report.get("shared_mm"):
        assert not report.get("finite_stack_lab")
        controls = [s["shared_preflight"] for s in samples if "shared_preflight" in s]
        assert controls and all(c["complete"] and c["parent_limits_match"] and c["released"] for c in controls)
        assert all(c["parent_pid"] != c["child_pid"] and c["child_soft"] == c["child_hard"] == 0 and
                   c["child_ready"] and c["initial"] == c["after_child"] and c["after_parent"] == c["bottom"]
                   for c in controls)
        summary["shared_mm_preflights"] = controls
        comparison = path.with_name("growth-scope-comparison.json")
        if comparison.exists():
            observed = json.loads(comparison.read_text(encoding="utf-8"))
            resident = next(row for row in report["sweeps"] if row["label"] == "resident-shared-full")
            assert sorted(int(a, 16) for a in observed["scan_hits"]) == resident["hits"]
            assert observed["pid"] == by_id[resident["sample_ids"][0]]["pid"]
            assert observed["parent_hard_infinite"]
            bounds = [(int(lo, 16), int(hi, 16)) for lo, hi in observed["growth_adjacent_ranges"]]
            assert all(lo < hi for lo, hi in bounds)
            assert all(hi <= lo for (_, hi), (lo, _) in zip(bounds, bounds[1:]))
            assert sum(hi - lo for lo, hi in bounds) == observed["total_excluded_by_previous_conservative_plan_bytes"]
            inside = [a for a in resident["hits"] if any(lo <= a < hi for lo, hi in bounds)]
            assert inside == sorted(int(a, 16) for a in observed["hits_in_growth_adjacent_ranges"])
            summary["growth_scope_comparison"] = observed
            summary["growth_scope_comparison_sha256"] = hashlib.sha256(comparison.read_bytes()).hexdigest()
    for method, name in enumerate(("pipe_only", "read8_only", "mincore_then_read8")):
        runs = [r for s in samples if s["mode"] == 3 for r in s["runs"] if r["method"] == method]
        assert all(r["unknown"] == 0 and r["faults"] == r["pages"] for r in runs)
        summary["cost"][name] = dict(batches=len(runs), pages=sum(r["pages"] for r in runs),
            cpu_ns_per_page=metrics([r["cpu_ns"]/r["pages"] for r in runs]))
    for row in report["sweeps"]:
        s = row["final"]
        page = by_id[row["sample_ids"][0]]["page"]
        intervals = [(int(lo,16), int(hi,16)) for lo,hi in row["scope"]]
        assert all(lo < hi and lo % page == hi % page == 0 for lo,hi in intervals)
        assert all(a[1] <= b[0] for a,b in zip(intervals, intervals[1:]))
        assert sum(hi-lo for lo,hi in intervals) == s["planned_bytes"]
        if report.get("shared_mm"):
            polls = [by_id[i] for i in row["sample_ids"]]
            summary["sweep_results"].append(shared_sweep_summary(row, s, page, intervals, polls))
            continue
        assert s["done"] and not s["fatal"] and not s["unknown"] and not s["overflow"]
        assert s["mask_unchanged"] and s["visited_pages"] * page == s["planned_bytes"]
        assert s["planned_bytes"] + s["visible_bytes"] + s["excluded_growth_bytes"] == int(s["limit"],16)
        expected = [a for a in row["expected"] if any(lo <= a < hi for lo,hi in intervals)]
        assert row["expected_in_scope"] == expected
        assert row["matches"] and row["hits"] == sorted(expected)
        assert len(row["hits"]) == len(set(row["hits"]))
        summary["sweep_results"].append(dict(label=row["label"],
            expected_pages=len(row["expected"]), expected_in_scope=len(expected), found_pages=len(row["hits"]),
            out_of_scope_truth=len(row["expected"])-len(expected),
            cpu_seconds=s["cpu_ns"]/1e9, wall_seconds=s["wall_ns"]/1e9,
            first_hit_seconds=min([(h["first_ns"]-s["began_ns"])/1e9 for h in s["hits"]],default=None),
            planned_bytes=s["planned_bytes"], visible_bytes=s["visible_bytes"],
            growth_excluded_bytes=s["excluded_growth_bytes"], visited_pages=s["visited_pages"],
            probed_pages=s["probed_pages"], newly_visible_pages=s["now_mapped_pages"],
            dynamic_excluded_pages=s["dynamic_excluded_pages"], unstable=s["unstable"],
            unknown=s["unknown"], max_slice_ms=s["max_slice_ns"]/1e6,
            smaps_wall_ms=s["smaps_wall_ns"]/1e6, snapshots=s["snapshots"],
            extrapolated_hours_at_half_percent=s["cpu_ns"]/1e9/.005/3600,
            global_clean=False))
    for w in report.get("budget_windows", []):
        row = dict(label=w["label"], final=w["final"],
                   measured_one_core_cpu_percent=100*w["final"]["cpu_ns"]/w["final"]["wall_ns"])
        for key in ("controls", "active"):
            group = [by_id[i] for i in w[key]]
            total = [v for s in group for v in s["ui"]["frame_total_ns"]]
            missed = sum(s["ui"]["over_deadline_frames"] for s in group)
            row[key] = dict(windows=len(group), frames=len(total), frame_ms=metrics([v/1e6 for v in total]),
                over_deadline=missed, over_deadline_percent=100*missed/max(1,len(total)),
                max_tick_gap_ms=max(s["ui"]["max_tick_gap_ns"] for s in group)/1e6,
                dropped_reports=sum(s["ui"]["dropped_metric_reports"] for s in group))
        summary["budget_windows"].append(row)
    summary["workload_high_collisions_max"] = max((s.get("workload",{}).get("high_collisions",0) for s in samples),default=0)
    summary["source_snapshot_hashes"] = {p.name:hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted((path.parent / "sources").iterdir()) if p.is_file()}
    dest = path.with_name("observations.json" if observations_only else "summary.json")
    dest.write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
    print(str(dest))
    print(json.dumps({k:summary[k] for k in ("run", "sweep_results", "cost", "known_hidden_page_observations",
                                             "legal_interleaving_reproductions")},indent=2))
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", action="store_true",
                        help="also export measurements from rejected runs, preserving their failure status")
    parser.add_argument("reports", type=Path, nargs="+")
    args = parser.parse_args()
    accepted = True
    for path in args.reports:
        result = summarize(path, args.observations)
        if not result["experiment_accepted"]:
            print(f"{result['run']} failed acceptance: {len(result['kernel_alerts'])} kernel alerts", file=sys.stderr)
            accepted = False
    sys.exit(0 if accepted else 1)
