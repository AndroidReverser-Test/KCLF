"""Archive summaries and hashes; raw device logs remain in ignored run folders."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("runs", nargs="+")
parser.add_argument("--output", required=True)
args = parser.parse_args()
here = Path(__file__).resolve().parent
repo = here.parent.parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def relative(path):
    return path.resolve().relative_to(repo).as_posix()


records = []
for name in args.runs:
    folder = Path(name).resolve()
    report = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    assert summary["raw_verdict_recheck_passed"] and summary["source_hashes_verified"]
    assert report["sha256"]["kclf.kpm"] == sha(repo / "kclf.kpm")
    assert all(report["cleanup"].get(k) for k in (
        "kpm_unloaded", "app_uninstalled", "package_absent", "same_boot", "selinux_same", "remote_removed"))
    assert "ghost_bytes=0 ghost_busy=0" in report["cleanup"]["empty_probe"]
    assert "quiesce=idle" in report["cleanup"]["quiesce"]
    records.append({
        "path": relative(folder),
        "flags": {k: report.get(k) for k in ("smoke", "extended_enabled", "high_churn",
                                               "growth_control", "rounds_override")},
        "device": report["device"],
        "detector_input": report["detector_input"],
        "run_source_and_artifact_sha256": report["sha256"],
        "summary": summary,
        "evidence_files": [{"path": relative(p), "bytes": p.stat().st_size, "sha256": sha(p)}
                           for p in sorted(folder.rglob("*")) if p.is_file()],
    })

summaries = [r["summary"] for r in records]
add = lambda field: sum(s[field] for s in summaries)
sources = list((repo / "examples/app-self-check/expand_scan").glob("*"))
sources += [p for p in here.iterdir() if p.suffix in (".py", ".java", ".c", ".h", ".xml", ".md")]
sources += [repo / "docs/VMA_LESS_APP_SELF_CHECK_EXPAND_SCAN.md"]
evidence = {
    "schema": "kclf.app_expand_scan.v1",
    "date": "2026-12-06",
    "repo_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
    "kpm_sha256": sha(repo / "kclf.kpm"),
    "framework_implementation_modified": False,
    "capabilities_observed": "hooks=df defer=1 repair=1 yield=1",
    "scope": "Ordinary Android ARM64 App; address-free in-place expansion locator; current KCLF build and one 4 KiB Pixel 6 verified. Explicit low/growth exclusions, temporal observations and mutation risks remain.",
    "aggregate": {
        "formal_runs": len(records),
        "completed_runs": sum(s["experiment_completed"] for s in summaries),
        "partial_runs_preserved": [s["run"] for s in summaries if not s["experiment_completed"]],
        "processes": add("processes"), "real_loads": add("real_loads"),
        "enabled_steps": add("enabled_rounds"), "scope_complete_steps": add("scope_complete_steps"),
        "snapshot_gaps_complete_steps": add("snapshot_gaps_complete_steps"),
        "stable_single_image_rounds": add("stable_live_rounds"),
        "positive_stable_single_image_rounds": add("positive_stable_live_rounds"),
        "negative_rounds": add("expected_negative_rounds"),
        "positive_negative_rounds": add("positive_negative_rounds"),
        "fully_within_execution_lifetime": sum(t["fully_within_lifetime"] for s in summaries for t in s["short_lifetimes"]),
        "positive_within_execution_lifetime": sum(t["positive_within_lifetime"] for s in summaries for t in s["short_lifetimes"]),
        "unknown": add("unknown"), "omitted_sweep_bytes": add("omitted_sweep_bytes"),
        "logical_queries": add("queries"), "budget_hit_steps": add("budget_hit_steps"),
        "capacity_hit_steps": add("capacity_hit_steps"),
        "total_frames": add("total_frames"), "over_deadline_frames": add("over_deadline_frames"),
        "lost_frame_reports": add("lost_frame_reports"),
        "all_cleanup_verified": True,
        "all_source_and_raw_verdict_rechecks_passed": True,
    },
    "limitations": [
        "Not an unconditional all-address-space or same-instant coverage claim.",
        "The range signal depends on the current framework/kernel; ordinary-page calibration cannot verify an adversarial hidden-mapping oracle.",
        "Anchor admission and successful expansion mutate address ownership; zero business impact is not guaranteed.",
        "Leaf confirmation spans multiple syscalls and has a known legal-mapping interleaving counterexample.",
        "Short-lived executing samples were scheduled after entry was observed by the controller; random-arrival recall was not measured.",
        "High-churn mode relaxes candidate/completeness assertions; raw verdicts were separately recomputed.",
        "Per-step timings exclude initial scanner creation; frequent scans consumed a material CPU fraction.",
        "No device validation for 16K/64K pages, other OEM kernels, real production apps, long-term energy or ANR rates.",
    ],
    "final_source_sha256": {relative(p): sha(p) for p in sorted(set(sources))},
    "runs": records,
}
output = Path(args.output)
output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(evidence["aggregate"], indent=2))
print("Wrote", output)
