"""Ordinary-App fair page sweep and calibrated read-only probes.
Root manages the lab only; the scanner receives no payload addresses.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import time
import uuid

parser = argparse.ArgumentParser()
parser.add_argument("--serial", required=True)
parser.add_argument("--full", action="store_true", help="complete resident and released safe-scope sweeps; may take tens of minutes")
parser.add_argument("--finite-stack-lab", action="store_true", help="test target pins hard stack limit to current soft limit; not a production scanner action")
parser.add_argument("--shared-mm", action="store_true",
                    help="run the shared address space worker with the App's default stack limits")
args = parser.parse_args()
if args.shared_mm and args.finite_stack_lab:
    parser.error("--shared-mm and --finite-stack-lab are separate test profiles")
HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
KEY = os.environ["KCLF_SUPERKEY"]
SERIAL = args.serial
PACKAGE = "org.codex.vmafullscan"
FILES = "/data/user/0/" + PACKAGE + "/files"
RUN = "full-scan-" + uuid.uuid4().hex[:12]
OUT = REPO / "build" / RUN
OUT.mkdir(parents=True)
REMOTE = "/data/local/tmp/kclf-" + RUN
report = {"run": RUN, "completed": False, "samples": [], "trials": [], "cleanup": {},
          "discovery_claim": "modes 10/11/13 enumerate all initial VMA gaps in a shared-mm child without address input; mode 1 is a separate known-address control" if args.shared_mm else
          "modes 4/5/8 enumerate all initially safe gaps without address input; mode 1 alone receives management addresses; exclusions and time coverage are explicit",
          "sweeps": [], "finite_stack_lab": args.finite_stack_lab, "shared_mm": args.shared_mm}
history = []
installed = attempted = remote_created = False
sample_id = 0


def save():
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (OUT / "controller.log").write_text("\n".join(history) + "\n", encoding="utf-8")


def adb(*parts, allow=False, timeout=30):
    result = subprocess.run(["adb", "-s", SERIAL, *map(str, parts)], capture_output=True,
                            encoding="utf-8", errors="replace", timeout=timeout)
    text = (result.stdout + result.stderr).strip().replace(KEY, "<redacted>")
    if result.returncode and not allow:
        raise RuntimeError(text)
    return text


def root(command, allow=False):
    return adb("shell", "/data/local/tmp/kpatch " + KEY + " su -c " + shlex.quote(command), allow=allow)


def kpm(*parts, allow=False):
    value = adb("shell", "/data/local/tmp/kpatch", KEY, "kpm", *parts, allow=allow)
    history.append("kpm " + " ".join(parts) + " => " + value)
    return value


def ctl(command, allow=False):
    return kpm("ctl0", "kclf", command, allow=allow)


def sample(label, mode=0, address=0, pages=4096):
    global sample_id
    sample_id += 1
    adb("shell", "am", "broadcast", "--user", "0", "-n", PACKAGE + "/.ProbeReceiver",
        "--ei", "sample", sample_id, "--ei", "mode", mode,
        "--el", "address", address, "--ei", "pages", pages)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            data = json.loads(root("cat " + shlex.quote(FILES + f"/sample_{sample_id}.json"), allow=True))
            break
        except json.JSONDecodeError:
            time.sleep(.15)
    else:
        raise RuntimeError("sample timeout")
    data["label"] = label
    report["samples"].append(data)
    save()
    assert "error" not in data, data
    assert data["uid"] >= 10000 and not data["debuggable"] and "untrusted_app" in data["domain"]
    assert int(data["CapEff"], 16) == 0 and data["Seccomp"] == "2" and data["TracerPid"] == "0"
    assert data["target_tid"] > 0
    if mode >= 3:
        assert not data["ui"]["workload_error"], data
        assert all(data["workload"][x] == 0 for x in ["mapping_errors", "plugin_errors", "calculation_errors", "high_errors"]), data
    print(f"sample {sample_id} {label} mode={mode}", flush=True)
    return data


def start(label):
    adb("shell", "am", "force-stop", "--user", "0", PACKAGE)
    adb("shell", "am", "start", "-W", "--user", "0", "-n", PACKAGE + "/.MainActivity", "--ez", "high_churn", "true", "--ez", "growth_control", "true",
        "--ez", "finite_stack_lab", str(args.finite_stack_lab).lower())
    return sample(label)


def empty():
    for _ in range(60):
        ctl("reap")
        images, probe = ctl("images"), ctl("probe")
        if "no manual images" in images and "ghost_bytes=0 ghost_busy=0" in probe:
            return probe
        time.sleep(.2)
    raise RuntimeError("backing still live: " + images + probe)


def operation(command):
    ctl("reap")
    queued = ctl(command)
    assert "queued id=" in queued, queued
    for _ in range(150):
        status = ctl("status")
        if "state=failed" in status or "state=cancelled" in status:
            raise RuntimeError(status)
        if "state=done" in status and "pending=" not in status and " map=" not in status:
            assert not re.search(r"rc=-\d+", status), status
            return status
        time.sleep(.1)
    raise RuntimeError("operation timeout")


def expected_pages(page):
    binary = (HERE / "libpayload.so").read_bytes()
    offset = struct.unpack_from("<Q", binary, 32)[0]
    stride, count = struct.unpack_from("<HH", binary, 54)
    pages = set()
    for i in range(count):
        kind, flags, off, va, pa, fs, ms, alignment = struct.unpack_from("<IIQQQQQQ", binary, offset+i*stride)
        if kind == 1 and ms:
            pages.update(range(va//page*page, (va+ms+page-1)//page*page, page))
    return sorted(pages)


def budget_window(label):
    controls = []
    for i in range(3):
        controls.append(sample(f"{label}-off-before-{i}", mode=7)["id"])
    start_mode, poll_mode, stop_mode, scope_mode, key = (
        (10, 11, 12, 13, "shared_scan") if args.shared_mm else (4, 5, 6, 8, "scan"))
    sample(label + "-start", mode=start_mode, pages=5)
    active = []
    for i in range(18):
        data = sample(f"{label}-on-{i}", mode=poll_mode)
        active.append(data["id"])
        assert not data[key].get("fatal") and not data[key].get("setup_error"), data
    if args.shared_mm:
        scope = sample(label + "-scope", mode=scope_mode)
        stopped = sample(label + "-stop", mode=stop_mode)
        assert not stopped[key]["running"] and stopped[key]["ready"] and stopped[key]["parent_limits_match"]
        assert not stopped[key]["wait_code"]
    else:
        stopped = sample(label + "-stop", mode=stop_mode)
        scope = sample(label + "-scope", mode=scope_mode)
    for i in range(3):
        controls.append(sample(f"{label}-off-after-{i}", mode=7)["id"])
    report.setdefault("budget_windows", []).append(dict(label=label, controls=controls, active=active, final=stopped[key], scope=scope["scope"]))
    save()


def full_sweep(label, expected):
    # No address or scan range is transmitted here. Ground truth stays on host.
    sample(label + "-start", mode=4, pages=1000)
    started = time.monotonic()
    ids = []
    scope = None
    while time.monotonic() - started < 3600:
        data = sample(label + "-poll", mode=5)
        ids.append(data["id"])
        s = data["scan"]
        assert not s["fatal"] and not s["unknown"] and not s["overflow"], s
        if scope is None and s["supported"]:
            scope = sample(label + "-scope", mode=8)["scope"]
        progress = s["visited_pages"] * data["page"] / max(1, s["planned_bytes"])
        print(f"SWEEP {label} coverage={progress:.4%} hits={len(s['hits'])} cpu={s['cpu_ns']/1e9:.2f}s", flush=True)
        if s["done"]:
            hits = sorted(int(h["address"], 16) for h in s["hits"])
            in_scope = [a for a in expected if any(int(lo,16) <= a < int(hi,16) for lo,hi in scope)]
            record = dict(label=label, expected=expected, expected_in_scope=in_scope, hits=hits,
                          matches=hits == sorted(in_scope), final=s, scope=scope, sample_ids=ids,
                          elapsed_seconds=time.monotonic()-started)
            report["sweeps"].append(record); save()
            assert s["mask_unchanged"] and s["visited_pages"] * data["page"] == s["planned_bytes"], record
            assert s["planned_bytes"] + s["visible_bytes"] + s["excluded_growth_bytes"] == int(s["limit"],16), record
            assert sum(int(hi,16)-int(lo,16) for lo,hi in scope) == s["planned_bytes"], record
            assert record["matches"], record
            if expected and args.finite_stack_lab:
                assert in_scope == expected, "finite-stack positive control must include all ground-truth pages"
            sample(label + "-join", mode=6)
            return
        time.sleep(5)
    raise RuntimeError("full sweep exceeded one-hour laboratory ceiling")


def shared_preflight(label):
    p = sample(label, mode=9)["shared_preflight"]
    assert p["complete"] and p["released"] and p["parent_limits_match"], p
    assert p["child_ready"] and p["child_pid"] != p["parent_pid"], p
    assert p["child_soft"] == p["child_hard"] == 0 and p["parent_soft"] > 0, p
    assert p["initial"] == p["after_child"], p
    assert p["after_parent"] == p["bottom"] and p["initial"] != p["bottom"], p
    assert p["parent_read8"] == 14 and p["child_faults"] == 1, p


def shared_sweep(label):
    # No load addresses or ranges are sent in these requests.
    sample(label + "-start", mode=10, pages=1000)
    scope = sample(label + "-scope", mode=13)["scope"]
    started = time.monotonic()
    ids = []
    while time.monotonic() - started < 1800:
        data = sample(label + "-poll", mode=11)
        s = data["shared_scan"]
        ids.append(data["id"])
        assert s["ready"] and s["parent_limits_match"] and s["child_soft"] == s["child_hard"] == 0, s
        assert not any(s[k] for k in ("setup_error", "wait_code", "unknown", "overflow")), s
        progress = s["visited"] * data["page"] / s["planned_bytes"]
        print(f"SWEEP {label} coverage={progress:.4%} hits={len(s['hits'])} cpu={s['cpu_ns']/1e9:.2f}s", flush=True)
        if s["done"]:
            assert s["visited"] * data["page"] == s["planned_bytes"], s
            assert s["visited"] == s["now_mapped"] + s["probed"] and not s["growth_excluded_bytes"], s
            assert s["planned_bytes"] + s["visible_bytes"] == int(s["limit"], 16), s
            assert sum(int(hi,16) - int(lo,16) for lo,hi in scope) == s["planned_bytes"], s
            assert not s["repeated_candidates"] or s["candidate_maps_complete"], s
            final = sample(label + "-join", mode=12)["shared_scan"]
            assert not final["running"] and not final["wait_code"], final
            record = dict(label=label, final=s, scope=scope, sample_ids=ids,
                          hits=sorted(int(h["address"], 16) for h in s["hits"]))
            report["sweeps"].append(record)
            save()
            return record
        time.sleep(5)
    raise RuntimeError("shared-mm sweep exceeded laboratory ceiling")


try:
    print("EVIDENCE " + str(OUT), flush=True)
    assert "kclf" not in kpm("list").split(), "Existing KCLF; do not take over"
    assert not adb("shell", "pm", "list", "packages", "-u", PACKAGE), "Existing package; do not overwrite"
    report["boot_before"] = adb("shell", "cat", "/proc/sys/kernel/random/boot_id")
    report["device"] = {key: adb("shell", *args) for key, args in {
        "kernel": ["uname", "-r"], "fingerprint": ["getprop", "ro.build.fingerprint"],
        "selinux": ["getenforce"], "debuggable": ["getprop", "ro.debuggable"]}.items()}
    assert report["device"]["selinux"] == "Enforcing" and report["device"]["debuggable"] == "0"
    before_dmesg = root("dmesg")
    (OUT / "dmesg-before.txt").write_text(before_dmesg, encoding="utf-8")
    (OUT / "sources").mkdir()
    for p in HERE.iterdir():
        if p.suffix in (".py", ".c", ".h", ".java", ".xml", ".md"):
            shutil.copyfile(p, OUT / "sources" / p.name)
    report["sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in [REPO / "kclf.kpm", HERE / "test.apk", HERE / "libpayload.so", HERE / "check.c", HERE / "scan_core.h"]}
    adb("install", "--no-incremental", "--user", "0", HERE / "test.apk", timeout=60)
    installed = True
    (OUT / "package.txt").write_text(adb("shell", "dumpsys", "package", PACKAGE), encoding="utf-8")
    start("no-kpm-0")
    if args.shared_mm:
        shared_preflight("shared-preflight-no-kpm")
    for i in range(1, 4):
        sample(f"no-kpm-{i}")
    sample("legal-race-no-kpm", mode=2)
    for i in range(5):
        cal = sample(f"calibration-no-kpm-{i}", mode=3, pages=16384)
        assert cal["calibration"]["supported"] and len(cal["runs"]) == 3, cal
        assert all(x["unknown"] == 0 and x["faults"] == x["pages"] for x in cal["runs"]), cal
    budget_window("no-kpm-budget")
    adb("shell", "mkdir", REMOTE)
    remote_created = True
    for name in ("kclf.kpm", "libpayload.so"):
        adb("push", (REPO if name == "kclf.kpm" else HERE) / name, REMOTE + "/" + name)
    assert adb("shell", "sha256sum", REMOTE + "/kclf.kpm").split()[0] == report["sha256"]["kclf.kpm"]
    attempted = True
    kpm("load", REMOTE + "/kclf.kpm")
    assert "kclf" in kpm("list").split()
    report["module_probe"] = ctl("probe")
    assert "ghost=on" in report["module_probe"]
    sample("kpm-only")
    if args.shared_mm:
        shared_preflight("shared-preflight-kpm-only")
    cal = sample("calibration-kpm", mode=3, pages=16384)
    assert cal["calibration"]["supported"], cal
    for i in range(3):
        before = start(f"before-{i}")
        if i == 0 and args.shared_mm:
            shared_preflight("shared-preflight-resident-app")
        trial = {"index": i, "pid": before["pid"]}
        report["trials"].append(trial)
        trial["load"] = operation(f"load,{before['target_tid']},{REMOTE}/libpayload.so,manual,wake")
        images, probe = ctl("images"), ctl("probe")
        match = re.search(r"image=(\d+) state=live refs=1 original_tid=" + str(before["target_tid"]) +
                          r" base=([0-9a-f]+) size=(\d+).*ghost=yes", images)
        assert match, images
        ident, base, size = int(match[1]), int(match[2], 16), int(match[3])
        offsets = expected_pages(before["page"])
        assert int(re.search(r"ghost_bytes=(\d+)", probe)[1]) == len(offsets) * before["page"]
        trial["truth"] = dict(base=base, size=size, expected_offsets=offsets, management=images, probe=probe)
        sample(f"resident-cost-{i}")
        if i == 0 and args.shared_mm:
            budget_window("resident-budget")
            if args.full:
                # Complete the no-address sweep before supplying lab addresses
                # to the separate confirmation mode.
                resident = shared_sweep("resident-shared-full")
        for repeat in range(2):
            measured = sample(f"resident-known-{i}-{repeat}", mode=1, address=base, pages=size//before["page"])
            hits = [int(p["address"], 16) for p in measured["pages"]
                    if p["maps_complete"] and p["absent"] == [1, 1] and p["mincore"] == [12, 12] and p["pipe"] == 1 and p["read8"] == 22]
            assert len(hits) == len(offsets), hits
            assert [h-hits[0] for h in hits] == [x-offsets[0] for x in offsets]
            trial.setdefault("confirmed", []).append(hits)
        if i == 0 and args.shared_mm and args.full:
            expected = trial["confirmed"][0]
            assert trial["confirmed"][1] == expected, trial
            resident["expected"] = expected
            resident["matches"] = resident["hits"] == expected
            save()
            assert resident["matches"], resident
        if i == 0 and not args.shared_mm:
            budget_window("resident-budget")
            if args.full:
                full_sweep("resident-full", trial["confirmed"][0])
        trial["release"] = operation(f"release,{before['target_tid']},{ident},wake")
        trial["empty"] = empty()
        after = sample(f"released-known-{i}", mode=1, address=base, pages=size//before["page"])
        assert all(p["pipe"] == -14 and p["read8"] == 14 and p["mincore"] == [12, 12] and p["absent"] == [1, 1] for p in after["pages"])
        if i == 0 and args.full:
            if args.shared_mm:
                released = shared_sweep("released-shared-full")
                released["expected"] = []
                released["matches"] = not released["hits"]
                save()
                assert released["matches"], released
            else:
                full_sweep("released-full", [])
        save()
    sample("legal-race-kpm-only", mode=2)
    report["completed"] = True
except Exception as failure:
    report["error"] = str(failure).replace(KEY, "<redacted>")
    print("FAILED " + report["error"][:1200], flush=True)
finally:
    cleanup = report["cleanup"]
    try:
        if installed:
            adb("shell", "am", "force-stop", "--user", "0", PACKAGE, allow=True)
        if attempted and "kclf" in kpm("list", allow=True).split():
            cleanup["empty_probe"] = empty()
            for _ in range(60):
                quiet = ctl("quiesce", allow=True)
                if "quiesce=idle" in quiet:
                    break
                time.sleep(.2)
            assert "quiesce=idle" in quiet, quiet
            cleanup["quiesce"] = quiet
            kpm("unload", "kclf")
        cleanup["kpm_unloaded"] = "kclf" not in kpm("list").split()
        if installed:
            cleanup["app_uninstalled"] = "Success" in adb("uninstall", PACKAGE)
        cleanup["package_absent"] = not adb("shell", "pm", "list", "packages", "-u", PACKAGE)
        if "boot_before" in report:
            cleanup["same_boot"] = adb("shell", "cat", "/proc/sys/kernel/random/boot_id") == report["boot_before"]
            cleanup["selinux_same"] = adb("shell", "getenforce") == report["device"]["selinux"]
            after = root("dmesg")
            (OUT / "dmesg-after.txt").write_text(after, encoding="utf-8")
            old = set(before_dmesg.splitlines())
            delta = [line for line in after.splitlines() if line not in old]
            (OUT / "dmesg-new.txt").write_text("\n".join(delta) + "\n", encoding="utf-8")
            report["kernel_alerts"] = [line for line in delta if re.search(
                r"\b(?:BUG:|WARNING:|Oops:|Kernel panic|Unable to handle kernel|Internal error:)", line, re.I)]
            report["ready_logs"] = [line for line in delta if "kclf: ghost ready" in line]
        if remote_created and cleanup["kpm_unloaded"]:
            assert re.fullmatch(r"/data/local/tmp/kclf-full-scan-[0-9a-f]{12}", REMOTE)
            adb("shell", "rm", "-rf", REMOTE)
            cleanup["remote_removed"] = "absent" in adb("shell", "test ! -e " + shlex.quote(REMOTE) + " && echo absent")
    except Exception as failure:
        cleanup["error"] = str(failure).replace(KEY, "<redacted>")
    report["experiment_completed"] = report["completed"] and not report.get("kernel_alerts") and all(
        cleanup.get(key) for key in ["kpm_unloaded", "app_uninstalled", "package_absent", "same_boot", "selinux_same", "remote_removed"])
    save()
    print("RESULT " + str(OUT / "results.json"), flush=True)
    print("EXPERIMENT_COMPLETED " + str(report["experiment_completed"]), flush=True)
if not report["experiment_completed"]:
    raise SystemExit(1)
