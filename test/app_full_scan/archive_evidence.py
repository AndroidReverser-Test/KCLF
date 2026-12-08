"""Archive summaries and hashes after all device runs have cleaned up."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--readonly", type=Path, required=True)
parser.add_argument("--default", type=Path, required=True)
parser.add_argument("--finite", type=Path, required=True)
args = parser.parse_args()
repo = Path(__file__).resolve().parents[2]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def relative(path):
    return path.resolve().relative_to(repo).as_posix()


def load_run(path):
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["experiment_completed"] and not raw["kernel_alerts"]
    summary = path.with_name("summary.json")
    data = json.loads(summary.read_text(encoding="utf-8"))
    assert data.get("raw_sha256",sha(path)) == sha(path)
    data["raw_report"] = relative(path)
    record = dict(raw_report=relative(path), raw_sha256=sha(path),
                  summary_path=relative(summary), summary_sha256=sha(summary), summary=data,
                  source_files={relative(p):sha(p) for p in sorted((path.parent / "sources").iterdir()) if p.is_file()})
    for name in ("controller.log", "package.txt", "dmesg-before.txt", "dmesg-after.txt", "dmesg-new.txt", "validation.json", "final-device-check.json"):
        p = path.parent / name
        if p.exists():
            record.setdefault("auxiliary",{})[relative(p)] = sha(p)
    return record


runs = {name:load_run(path) for name,path in (("pipe_confirmation",args.readonly),
                                            ("default_unlimited_stack",args.default),
                                            ("finite_stack_laboratory",args.finite))}
assert not runs["default_unlimited_stack"]["summary"].get("finite_stack_lab")
assert runs["finite_stack_laboratory"]["summary"]["finite_stack_lab"]
assert all(r["summary"]["sha256"]["kclf.kpm"] == sha(repo / "kclf.kpm") for r in runs.values())
changes = subprocess.check_output(["git", "diff", "--name-only"], cwd=repo, text=True).splitlines()
assert not any(p.startswith("kclf") and Path(p).suffix in (".c", ".h", ".S") for p in changes)
final_sources = args.finite.parent / "sources"
for path in final_sources.iterdir():
    assert sha(path) == sha(repo / "test/app_full_scan" / path.name), path
evidence = dict(date="2026-12-06", kpm_sha256=sha(repo / "kclf.kpm"),
    source_head=subprocess.check_output(["git","rev-parse","HEAD"],cwd=repo,text=True).strip(),
    framework_source_modified=False,
    conclusions={
        "general_zero_impact_high_recall_guarantee":False,
        "default_process_missed_all_eight_truth_pages_in_growth_exclusion":True,
        "finite_stack_profile_autonomous_discovery":"8/8 pages in the planned scope, single full resident sweep",
        "finite_stack_profile_is_modified_test_target_policy":True,
        "signal_read_probe":"calibrated invalid-how rt_sigprocmask read; no mask change observed",
        "no_clean_claim":True,
        "production_certification":False,
        "other_devices_page_sizes_mte_short_lived_payloads_tested":False},
    runs=runs,
    deliverable_sources={relative(p):sha(p) for p in sorted((repo / "test/app_full_scan").iterdir())
        if p.suffix in (".py",".c",".h",".java",".xml",".md") or p.name == ".gitignore"})
target = repo / "docs/EVIDENCE_APP_SELF_CHECK_AFTER_STACK_GROWTH_YIELD_20261206.json"
target.write_text(json.dumps(evidence,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
print(target)
