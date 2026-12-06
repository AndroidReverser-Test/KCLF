"""Ordinary-App read-only cost and known-address validation, not full discovery.

Only mode 1 receives a laboratory address. Mode 0 selects its own bounded
benchmark gap. The controller never substitutes those results for a full scan.
"""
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

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
KEY = os.environ["KCLF_SUPERKEY"]
SERIAL = os.environ.get("ANDROID_SERIAL", "25091FDF60063J")
PACKAGE = "org.codex.vmareadonlyaudit"
FILES = "/data/user/0/" + PACKAGE + "/files"
RUN = "readonly-audit-" + uuid.uuid4().hex[:12]
OUT = REPO / "build" / RUN
OUT.mkdir(parents=True)
REMOTE = "/data/local/tmp/kclf-" + RUN
report = {"run": RUN, "completed": False, "samples": [], "trials": [], "cleanup": {},
          "discovery_claim": "none; mode 0 is an autonomous bounded cost sample; mode 1 uses management-supplied reservation addresses"}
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
    print(f"sample {sample_id} {label} mode={mode}", flush=True)
    return data


def start(label):
    adb("shell", "am", "force-stop", "--user", "0", PACKAGE)
    adb("shell", "am", "start", "-W", "--user", "0", "-n", PACKAGE + "/.MainActivity")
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
        if p.suffix in (".py", ".c", ".java", ".xml"):
            shutil.copyfile(p, OUT / "sources" / p.name)
    report["sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in [REPO / "kclf.kpm", HERE / "test.apk", HERE / "libpayload.so", HERE / "check.c"]}
    adb("install", "--no-incremental", "--user", "0", HERE / "test.apk", timeout=60)
    installed = True
    (OUT / "package.txt").write_text(adb("shell", "dumpsys", "package", PACKAGE), encoding="utf-8")
    start("no-kpm-0")
    for i in range(1, 4):
        sample(f"no-kpm-{i}")
    sample("legal-race-no-kpm", mode=2)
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
        sample(f"resident-cost-{i}")
        for repeat in range(2):
            measured = sample(f"resident-known-{i}-{repeat}", mode=1, address=base, pages=size//before["page"])
            hits = [int(p["address"], 16) for p in measured["pages"]
                    if p["maps_complete"] and p["absent"] == [1, 1] and p["mincore"] == [12, 12] and p["pipe"] == 1]
            assert len(hits) == len(offsets), hits
            assert [h-hits[0] for h in hits] == [x-offsets[0] for x in offsets]
            trial.setdefault("confirmed", []).append(hits)
        trial["release"] = operation(f"release,{before['target_tid']},{ident},wake")
        trial["empty"] = empty()
        after = sample(f"released-known-{i}", mode=1, address=base, pages=size//before["page"])
        assert all(p["pipe"] == -14 and p["mincore"] == [12, 12] and p["absent"] == [1, 1] for p in after["pages"])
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
            assert re.fullmatch(r"/data/local/tmp/kclf-readonly-audit-[0-9a-f]{12}", REMOTE)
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
