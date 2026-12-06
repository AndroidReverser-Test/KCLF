"""Read-only validation of archived autonomous scanner runs; writes the evidence index."""
import hashlib
import json
import statistics
from pathlib import Path

here = Path(__file__).resolve().parent
repo = here.parent.parent
runs = ["remap-live-9efc6ea40ba0", "remap-live-2ff2391fbce7", "remap-live-93d127ce6717"]
expected_kpm = "d67157c9bf5a174af6441f6daaf44162dfe5e8280abf233f727d2f18763b75c0"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


assert sha(repo / "kclf.kpm") == expected_kpm
evidence = {
    "date": "2026-12-06", "scope": "Current KCLF manual+ghost+yield=1; Android ordinary-App autonomous scan",
    "kpm_sha256": expected_kpm,
    "detector_inputs": ["sample ID", "count", "pause_ms", "enabled", "max_queries"],
    "address_input": False, "payload_address_disclosure": False,
    "controller_truth": "Management reservation ranges and host ELF PT_LOAD layouts are used only to score detector output, never sent to the App",
    "kernel_path": "Raw SYS_mremap, MAYMOVE|DONTUNMAP without FIXED, non-fixed hint, copy_vma guard before PTE moves",
    "runs": [],
    "limitations": [
        "Scope excludes all ordinary VMAs, low addresses below mmap minimum and 64 MiB below the main stack",
        "Queries create temporary VMAs on ordinary holes and contend on mmap_lock; not a zero-impact guarantee",
        "An unpopulated 1 GiB source VMA is retained and a query may temporarily add another 1 GiB",
        "Repeated candidates are not a cryptographic proof; cross-interface observations can race",
        "No vendor/page-size certification beyond the recorded 4 KiB Pixel 6",
        "Frequency reduces average CPU at the expense of transient-load recall; idle production scheduling was not tested",
    ],
}
all_hashes = {}
for name in runs:
    folder = here / name
    raw = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    assert raw["completed"] and raw["experiment_completed"] and not raw["kernel_alerts"]
    assert raw["sha256"]["kclf.kpm"] == raw["remote_kpm_sha256"] == expected_kpm
    for key in ["kpm_unloaded", "app_uninstalled", "package_absent", "same_boot", "selinux_same", "remote_removed"]:
        assert raw["cleanup"][key]
    assert "ghost_bytes=0 ghost_busy=0" in raw["cleanup"]["empty_probe"]
    ready = [s for s in (folder / "dmesg-new.txt").read_text(encoding="utf-8").splitlines() if "ghost ready" in s]
    assert len(ready) == 1 and "yield=1" in ready[0]
    for source in (folder / "sources").iterdir():
        if source.name in raw["sha256"]:
            assert sha(source) == raw["sha256"][source.name], source
    for window in raw["windows"]:
        assert not window["address_input"] and window["uid"] >= 10000 and not window["debuggable"]
        assert window["seccomp"] == 2 and int(window["CapEff"], 16) == 0
        assert window["TracerPid"] == "0" and "untrusted_app" in window["domain"]
        assert window["business_errors"] == window["plugin_errors"] == window["churn_errors"] == window["high_errors"] == 0
        if not window["enabled"]:
            continue
        for row in window["rounds"]:
            assert row["candidate_pages"] == len(row["addresses"])
            assert row["covered_bytes"] <= row["planned_bytes"]
            if row["complete"]:
                assert row["covered_bytes"] == row["planned_bytes"] and not row["omitted_bytes"]
    for window in raw["windows"]:
        if "truth_comparison" in window:
            c = window["truth_comparison"]
            assert c["rounds"] == c["reservation_in_window"] == c["matching_elf_layout"]
            assert c["pages_outside_reservation"] == 0
    enabled = [r for w in raw["windows"] if w["enabled"] for r in w["rounds"]]
    complete = [r for r in enabled if r["complete"]]
    result = {
        "path": str(folder.relative_to(repo)).replace("\\", "/"),
        "smoke": raw["smoke"], "high_churn": raw["high_churn"], "extended": raw["extended_enabled"],
        "device": raw["device"], "page_size": raw["windows"][0]["page"], "ready_log": ready[0],
        "source_hashes": raw["sha256"],
        "completed_scan_timing": {
            "count": len(complete),
            "median_cpu_us": statistics.median(r["cpu_us"] for r in complete),
            "median_wall_us": statistics.median(r["wall_us"] for r in complete),
        },
        "busy_transients": [{"label": t["label"], "fully_within_lifetime": t["fully_within_lifetime"],
                             "positive_within_lifetime": t["positive_within_lifetime"],
                             "completed_iterations": t["destroyed"]["iterations"]}
                            for t in raw["trials"] if t["label"].startswith("transient")],
        "cleanup": raw["cleanup"], "kernel_alerts": raw["kernel_alerts"], "verified": True,
    }
    if (folder / "summary.json").exists():
        result["summary"] = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
    evidence["runs"].append(result)
    for path in folder.rglob("*"):
        if path.is_file():
            all_hashes[str(path.relative_to(repo)).replace("\\", "/")] = sha(path)

formal = evidence["runs"][1]["summary"]
assert formal["real_loads"] == 12 and formal["positive_live_rounds"] == formal["expected_live_rounds"] == 75
assert formal["positive_negative_rounds"] == 0 and formal["expected_negative_rounds"] == 132
assert formal["unknown"] == formal["unstable"] == formal["omitted_sweep_bytes"] == 0
for path in list((repo / "examples/app-self-check/remap_scan").glob("*")) + list(here.glob("*")):
    if path.is_file() and path.suffix in [".c", ".h", ".py", ".java", ".xml", ".md"]:
        all_hashes[str(path.relative_to(repo)).replace("\\", "/")] = sha(path)
for relative in ["kclf.kpm", "kclf_ghost.c", "kclf_ghost_mm.h", "docs/VMA_LESS_NONFIXED_YIELD.md",
                 "docs/VMA_LESS_APP_SELF_CHECK_REMAP_SCAN.md"]:
    all_hashes[relative] = sha(repo / relative)
for relative, digest in evidence["runs"][1]["source_hashes"].items():
    if relative in ["remap_scan.c", "remap_scan.h"]:
        assert sha(repo / "examples/app-self-check/remap_scan" / relative) == digest
    elif (here / relative).is_file() and relative != "kclf.kpm":
        assert sha(here / relative) == digest, relative
evidence["sha256"] = all_hashes
target = repo / "docs/EVIDENCE_APP_SELF_CHECK_REMAP_SCAN_20261206.json"
target.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps({"evidence": str(target), "runs_verified": len(runs), "hashes": len(all_hashes),
                  "formal_loads": 12, "formal_live_rounds": 75, "formal_negative_rounds": 132}, ensure_ascii=False))
