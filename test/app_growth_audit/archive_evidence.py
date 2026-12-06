"""Build the documentation evidence index from preserved completed runs."""
import json
from pathlib import Path
from summarize import summarize

repo = Path(__file__).resolve().parents[2]
runs = ["growth-audit-f264f0a451e6", "growth-audit-dabf6f54eedd"]
evidence = {
    "date": "2026-12-06",
    "title": "Ordinary-App address-free growth-range search after the ninth KCLF yield change",
    "method": {
        "framework_unchanged": True,
        "management_addresses_passed_to_discovery": False,
        "mode_4": "Own MAP_GROWSDOWN PROT_NONE anchor; private-pipe read triggers growth; compare owned VMA start; split refusals; confirm readable no-VMA candidates after removing probes.",
        "address_range": "App-derived [at least 64 KiB, 0x8000000000) minus visible VMAs and reported growth exclusions on this device",
        "range_limit_bytes": 8 * 1024 * 1024,
        "batch_size": 64,
        "maximum_temporary_virtual_bytes": 512 * 1024 * 1024,
        "coverage_semantics": "Completion of a time-distributed initial safe-gap plan; not an atomic full-address-space snapshot",
        "production_claim": "none; fixed-address allocation interference was observed"
    },
    "formal_runs": [],
    "readonly_revalidation": json.loads((repo / "build/readonly-audit-6603de7e5046/summary.json").read_text(encoding="utf-8")),
    "calibration_run": "build/growth-audit-0f328df1db84/results.json",
    "excluded_failed_prototypes": [],
    "unverified": ["other devices and kernels", "16K/64K physical devices", "multiple and large images",
                   "short and intermittent residency", "real production workload", "unconditional zero interference",
                   "population false-positive and false-negative rates"]
}
for run in runs:
    summary = summarize(repo / "build" / run / "results.json")
    summary["raw_report"] = f"build/{run}/results.json"
    evidence["formal_runs"].append(summary)
evidence["readonly_revalidation"]["raw_report"] = "build/readonly-audit-6603de7e5046/results.json"
for run in ("growth-audit-d302ae992199", "growth-audit-b06ef2a933b8",
            "growth-audit-98af7670fa30", "growth-audit-fa4b329aa2fc"):
    raw = json.loads((repo / "build" / run / "results.json").read_text(encoding="utf-8"))
    assert not raw["experiment_completed"]
    assert raw["cleanup"]["app_uninstalled"] and raw["cleanup"]["kpm_unloaded"]
    evidence["excluded_failed_prototypes"].append({
        "run": run, "experiment_completed": False, "raw_report": f"build/{run}/results.json",
        "reason": "Prototype anchor ownership check stopped the sweep; excluded from successful results.",
        "cleanup": raw["cleanup"]})
path = repo / "docs/EVIDENCE_APP_SELF_CHECK_AFTER_EXPAND_YIELD_20261206.json"
path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
print(path)
