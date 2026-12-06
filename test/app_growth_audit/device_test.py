"""Ordinary-App read-only cost and known-address validation, not full discovery.

Only mode 1 receives a laboratory address. Mode 0 selects its own bounded
benchmark gap. The controller never substitutes those results for a full scan.
`--zero` validates the build that removed the growth locator: a resident silent
image must no longer produce candidates, while the mode-1 known-address reads
and the mode-3 growth calibration show the mapping is intact and the extension
now behaves like one over an ordinary hole.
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
parser.add_argument("--zero", action="store_true",
                    help="expect zero candidates from the address-free growth sweep")
parser.add_argument("--kpm", help="KPM image to load (default <module>/kclf.kpm)")
parser.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL", "25091FDF60063J"))
args = parser.parse_args()
HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
KEY = os.environ["KCLF_SUPERKEY"]
SERIAL = args.serial
ZERO = args.zero
KPM = Path(args.kpm) if args.kpm else REPO / "kclf.kpm"
PACKAGE = "org.codex.vmagrowthaudit"
FILES = "/data/user/0/" + PACKAGE + "/files"
RUN = "growth-audit-" + uuid.uuid4().hex[:12]
OUT = REPO / "build" / RUN
OUT.mkdir(parents=True)
REMOTE = "/data/local/tmp/kclf-" + RUN
report = {"run": RUN, "completed": False, "samples": [], "trials": [], "cleanup": {}, "sweeps": [],
          "zero_candidates": ZERO, "kpm_path": str(KPM),
          "discovery_claim": "mode 4 is address-free growth-range discovery; modes 1 and 3 use laboratory addresses; all detected addresses are compared with management only after scanning"}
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
    deadline = time.monotonic() + 45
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
    if mode == 3:
        # Same probe, three triggers.  process_vm_readv() never expands a stack
        # (method 1).  Over an ordinary hole the MAP_GROWSDOWN anchor extends
        # down to the probed address (methods 0/2).  A laboratory address over
        # a ghost window used to be refused; with --zero it answers exactly
        # like a hole because the extension is admitted and the leaves of the
        # covered range are withdrawn, so the method-0 copy sees the caller's
        # own page instead of EFAULT.
        for g in data["growth"]:
            assert g["empty"] and g["mapped"] and g["released"], g
            if g["method"] == 1:
                assert not g["expanded"] and g["copy"] == -14, g
            elif address and not ZERO:
                assert not g["expanded"] and g["copy"] == -14, g
            else:
                assert g["expanded"], g
                assert g["copy"] == (1 if g["method"] == 0 else -14), g
    print(f"sample {sample_id} {label} mode={mode}", flush=True)
    return data


def start(label):
    adb("shell", "am", "force-stop", "--user", "0", PACKAGE)
    adb("shell", "am", "start", "-W", "--user", "0", "-n", PACKAGE + "/.MainActivity",
        "--ez", "high_churn", "true", "--ez", "growth_control", "true")
    return sample(label)


def sweep(label, expected=None):
    hits = []
    truth = sorted(expected or [])
    if ZERO:
        # The locator this fixture exploits was removed: a resident silent
        # image must no longer produce candidates, while the mode-1 truth above
        # still shows all its pages are installed and readable.
        expected = []
    off_before = sample(label + "-off-before", mode=5, pages=1500)
    started = time.monotonic()
    for step in range(160):
        data = sample(f"{label}-step-{step}", mode=4, pages=16384)
        assert not data["cleanup_failed"], data
        hits.extend(int(h, 16) for h in data["hits"])
        print(f"sweep {label} step={step} coverage={data['processed_bytes']/data['planned_bytes']:.3f} hits={len(hits)}", flush=True)
        if data["finished"]:
            record = {"label": label, "steps": step+1, "elapsed_seconds": time.monotonic()-started,
                      "hits": sorted(set(hits)), "final": data,
                      "expected": sorted(expected) if expected is not None else [],
                      "mode1_confirmed_pages": len(truth),
                      "matches": set(hits) == set(expected or [])}
            report["sweeps"].append(record); save()
            assert data["scope_complete"], record
            assert record["matches"], record
            off_after = sample(label + "-off-after", mode=5, pages=1500)
            record["control_ids"] = [off_before["id"], off_after["id"]]
            save()
            return record
    raise RuntimeError("sweep did not finish within step budget")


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
        if p.suffix in (".py", ".c", ".h", ".java", ".xml"):
            shutil.copyfile(p, OUT / "sources" / p.name)
    report["sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in [HERE / "test.apk", HERE / "libpayload.so", HERE / "check.c"]}
    report["sha256"]["kclf.kpm"] = hashlib.sha256(KPM.read_bytes()).hexdigest()
    adb("install", "--no-incremental", "--user", "0", HERE / "test.apk", timeout=60)
    installed = True
    (OUT / "package.txt").write_text(adb("shell", "dumpsys", "package", PACKAGE), encoding="utf-8")
    start("no-kpm-0")
    for i in range(1, 4):
        sample(f"no-kpm-{i}")
    sample("legal-race-no-kpm", mode=2)
    sample("growth-no-kpm", mode=3)
    sweep("no-kpm-full")
    adb("shell", "mkdir", REMOTE)
    remote_created = True
    for name in ("libpayload.so",):
        adb("push", HERE / name, REMOTE + "/" + name)
    adb("push", KPM, REMOTE + "/kclf.kpm")
    assert adb("shell", "sha256sum", REMOTE + "/kclf.kpm").split()[0] == report["sha256"]["kclf.kpm"]
    attempted = True
    kpm("load", REMOTE + "/kclf.kpm")
    assert "kclf" in kpm("list").split()
    report["module_probe"] = ctl("probe")
    assert "ghost=on" in report["module_probe"]
    sample("kpm-only")
    sample("growth-kpm-only", mode=3)
    sweep("kpm-only-full")
    for i in range(3):
        before = start(f"before-{i}")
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
        sample(f"growth-known-{i}", mode=3, address=base, pages=size//before["page"])
        sample(f"resident-cost-{i}")
        for repeat in range(2):
            measured = sample(f"resident-known-{i}-{repeat}", mode=1, address=base, pages=size//before["page"])
            hits = [int(p["address"], 16) for p in measured["pages"]
                    if p["maps_complete"] and p["absent"] == [1, 1] and p["mincore"] == [12, 12] and p["pipe"] == 1]
            assert len(hits) == len(offsets), hits
            assert [h-hits[0] for h in hits] == [x-offsets[0] for x in offsets]
            trial.setdefault("confirmed", []).append(hits)
        trial["sweep"] = sweep(f"resident-full-{i}", trial["confirmed"][0])
        trial["release"] = operation(f"release,{before['target_tid']},{ident},wake")
        trial["empty"] = empty()
        after = sample(f"released-known-{i}", mode=1, address=base, pages=size//before["page"])
        assert all(p["pipe"] == -14 and p["mincore"] == [12, 12] and p["absent"] == [1, 1] for p in after["pages"])
        if i == 0:
            sweep("released-full")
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
            assert re.fullmatch(r"/data/local/tmp/kclf-growth-audit-[0-9a-f]{12}", REMOTE)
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
