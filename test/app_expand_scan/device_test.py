"""Root controls only this test APK and KPM; no address is passed to the detector."""
import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import time
import uuid
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--smoke", action="store_true")
parser.add_argument("--high-churn", action="store_true")
parser.add_argument("--extended", action="store_true")
parser.add_argument("--growth-control", action="store_true")
parser.add_argument("--zero", action="store_true",
                    help="expect zero candidate pages from the in-place expansion search")
parser.add_argument("--rounds", type=int, choices=range(1, 21), metavar="1..20")
parser.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL"))
args = parser.parse_args()
if not args.serial:
    parser.error("Select the test device with --serial or ANDROID_SERIAL")
if args.zero and args.extended:
    parser.error("--zero validates the removed expansion locator; --extended expects the old positives")
HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
KEY = os.environ["KCLF_SUPERKEY"]
SERIAL = args.serial
PACKAGE = "org.codex.vmaexpandlive"
FILES = "/data/user/0/" + PACKAGE + "/files"
RUN = "expand-live-" + uuid.uuid4().hex[:12]
OUT = HERE / RUN
OUT.mkdir()
REMOTE = "/data/local/tmp/kclf-" + RUN
report = {"run": RUN, "smoke": args.smoke, "windows": [], "trials": [], "cleanup": {},
          "high_churn": args.high_churn,
          "growth_control": args.growth_control, "rounds_override": args.rounds,
          "extended_enabled": args.extended, "zero_candidates": args.zero,
          "completed": False, "detector_input": "count, pause_ms, enabled, max_queries only",
          "method": "Autonomously derive VA limit using zero-length mincore, enumerate maps holes, establish a one-page private PROT_NONE anchor only after mincore ENOMEM and a failed one-byte copy, then attempt flags=0 in-place mremap expansion. Bisect ENOMEM ranges with same-size allocation controls and confirm readable VMA-absent leaves. The initial anchor has a race with ghost installation; empty ranges are briefly occupied. Excludes low addresses and 64 MiB guards around all growing VMAs observed in smaps. Coverage exclusions are explicit; completion is scoped. No payload address or layout is supplied to the detector."}
history = []
installed = attempted = remote_created = False
sample_id = 0


def save():
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (OUT / "controller.log").write_text("\n".join(history) + "\n", encoding="utf-8")


def log(message):
    message = str(message).replace(KEY, "<redacted>")
    history.append(message)
    print(message, flush=True)


def adb(*parts, allow=False, timeout=30):
    completed = subprocess.run(["adb", "-s", SERIAL, *map(str, parts)], capture_output=True,
                               encoding="utf-8", errors="replace", timeout=timeout)
    output = (completed.stdout + completed.stderr).strip().replace(KEY, "<redacted>")
    if completed.returncode and not allow:
        raise RuntimeError(output)
    return output


def root(command, allow=False):
    return adb("shell", "/data/local/tmp/kpatch " + KEY + " su -c " + shlex.quote(command), allow=allow)


def kpm(*parts, allow=False):
    output = adb("shell", "/data/local/tmp/kpatch", KEY, "kpm", *parts, allow=allow)
    history.append("kpm " + " ".join(parts) + " => " + output)
    return output


def ctl(command, allow=False):
    return kpm("ctl0", "kclf", command, allow=allow)


def read_json(path, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return json.loads(root("cat " + shlex.quote(path), allow=True))
        except json.JSONDecodeError:
            time.sleep(0.1)
    raise RuntimeError("Result unavailable " + path)


def sample(label, count=12, enabled=True, pause=400, max_queries=4096, require_complete=True):
    global sample_id
    sample_id += 1
    adb("shell", "am", "broadcast", "--user", "0", "-n", PACKAGE + "/.ProbeReceiver",
        "--ei", "sample", sample_id, "--ei", "count", count, "--ei", "pause_ms", pause,
        "--ez", "enabled", str(enabled).lower(), "--ei", "max_queries", max_queries)
    value = read_json(FILES + f"/sample_{sample_id}.json")
    value["label"] = label
    report["windows"].append(value)
    (OUT / f"sample-{sample_id}.json").write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    save()
    assert "error" not in value, value
    assert value["uid"] >= 10000 and not value["debuggable"] and value["seccomp"] == 2, value
    assert value["domain"].startswith("u:r:untrusted_app:") and int(value["CapEff"], 16) == 0, value
    assert value["TracerPid"] == "0" and value["address_input"] is False, value
    assert value["calibrated"] and value["target_tid"] > 0 and len(value["rounds"]) == count, value
    assert value["churn_errors"] == value["plugin_errors"] == value["business_errors"] == 0, value
    assert value["high_errors"] == 0, value
    assert not value["ui_window"]["workload_error"], value
    rows = value["rounds"]
    if enabled:
        for row in rows:
            assert row["bounds_verified"], row
            assert (row["visible_vma_bytes"] + row["excluded_low_gap_bytes"] +
                    row["excluded_growth_gap_bytes"] + row["planned_bytes"]) == int(row["window_end"], 16), row
            assert row["processed_bytes"] <= row["planned_bytes"], row
            assert row["pending_bytes"] == row["planned_bytes"] - row["processed_bytes"], row
            assert not row["snapshot_gaps_complete"], "This fixture intentionally excludes low addresses"
        value["proc_status_after"] = root(f"cat /proc/{value['pid']}/status")
        save()
    if enabled and not args.high_churn:
        assert all(not row["unknown"] and (row["scope_complete"] or not require_complete) for row in rows), rows
        if args.zero:
            assert all(not row["candidate_pages"] for row in rows), rows
        if label.startswith(("no-kpm", "kpm-only")) or "released" in label or "restart" in label:
            assert all(not row["candidate_pages"] for row in rows), rows
    log(f"{label} enabled={int(enabled)} pid={value['pid']} "
        f"rounds={len(rows)} positive={sum(bool(x.get('candidate_pages')) for x in rows)} "
        f"complete={sum(x.get('scope_complete', 0) for x in rows)} "
        f"frames={value['ui_window']['frame_total']['count']}")
    save()
    return value


def start(label, churn=True):
    adb("shell", "am", "force-stop", "--user", "0", PACKAGE)
    adb("shell", "am", "start", "-W", "--user", "0", "-n", PACKAGE + "/.MainActivity",
        "--ez", "churn", str(churn).lower(), "--ez", "high_churn", str(args.high_churn).lower(),
        "--ez", "growth_control", str(args.growth_control).lower())
    time.sleep(1.5)
    value = sample(label + "-start", 1, False, 0)
    status = root(f"cat /proc/{value['pid']}/status")
    (OUT / f"pid-{value['pid']}-status.txt").write_text(status, encoding="utf-8")
    if args.growth_control:
        smaps = root(f"cat /proc/{value['pid']}/smaps")
        (OUT / f"pid-{value['pid']}-smaps.txt").write_text(smaps, encoding="utf-8")
        value["growth_vmas"] = sum("gd" in line.split() for line in smaps.splitlines()
                                   if line.startswith("VmFlags:"))
        assert value["growth_vmas"] >= 2, value
        save()
    return value


def done(request_id=None, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = ctl("status")
        selected = value if request_id is None else "\n".join(
            line for line in value.splitlines() if re.search(r"\bid=" + str(request_id) + r"\b", line))
        if "state=failed" in selected or "state=cancelled" in selected:
            raise RuntimeError(value)
        if "state=done" in selected and "pending=" not in selected and " map=" not in selected:
            assert not re.search(r"rc=-\d+", selected), value
            return value
        time.sleep(0.1)
    raise RuntimeError("KPM operation timeout")


def empty():
    for _ in range(80):
        ctl("reap")
        images = ctl("images")
        probe = ctl("probe")
        if "no manual images" in images and "ghost_bytes=0 ghost_busy=0" in probe:
            return probe
        time.sleep(0.2)
    raise RuntimeError("Backing remains " + images + "\n" + probe)


def operation(command, wait=done):
    prior = ctl("images")
    prior_probe = ctl("probe")
    prior_bytes = int(re.search(r"ghost_bytes=(\d+)", prior_probe)[1])
    prior_busy = int(re.search(r"ghost_busy=(\d+)", prior_probe)[1])
    attempts = report.setdefault("operation_attempts", [])
    for attempt in range(3):
        queued = ctl(command)
        assert "queued id=" in queued, queued
        record = dict(command=command, attempt=attempt + 1, queue=queued)
        attempts.append(record)
        try:
            status = wait(int(re.search(r"queued id=(\d+)", queued)[1])) if wait is done else wait()
            record["status"] = status
            save()
            return queued, status
        except RuntimeError as failure:
            record["error"] = str(failure)
            save()
            if "state=failed stage=prepare" not in str(failure) or "rc=-11" not in str(failure):
                raise
            recovered = False
            for _ in range(40):
                ctl("reap")
                state = ctl("probe")
                if ctl("images") == prior and f"ghost_bytes={prior_bytes} ghost_busy={prior_busy}" in state:
                    recovered = True
                    break
                time.sleep(0.1)
            assert recovered, "Temporary preparation failure retained state"
            log(f"Retryable preparation failure for {command}, attempt {attempt + 1}, recovered")
            time.sleep(0.15)
    raise RuntimeError("Repeated EAGAIN preparing " + command)


def load_resident(tid, name):
    return operation(f"load,{tid},{REMOTE}/{name},manual,wake")


def entered():
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            return json.loads(root("cat " + shlex.quote(FILES + "/payload-entered.json"), allow=True))
        except json.JSONDecodeError:
            status = ctl("status")
            if "state=failed" in status or "state=cancelled" in status:
                raise RuntimeError(status)
            time.sleep(0.05)
    raise RuntimeError("Payload entry timeout")


def elf_pages(name, page):
    binary = (HERE / name).read_bytes()
    offset = struct.unpack_from("<Q", binary, 32)[0]
    stride, count = struct.unpack_from("<HH", binary, 54)
    pages = set()
    for i in range(count):
        kind, flags, off, va, pa, fs, ms, alignment = struct.unpack_from("<IIQQQQQQ", binary, offset + i * stride)
        if kind == 1 and ms:
            pages.update(range(va // page * page, (va + ms + page - 1) // page * page, page))
    return sorted(pages)


def truth(before, label):
    images = ctl("images")
    probe = ctl("probe")
    match = re.search(r"image=(\d+) state=live refs=1 original_tid=" + str(before["target_tid"]) +
                      r" base=([0-9a-f]+) size=(\d+).*ghost=yes", images)
    assert match, images
    base, length = int(match[2], 16), int(match[3])
    maps = root(f"cat /proc/{before['pid']}/maps")
    (OUT / (label + "-maps.txt")).write_text(maps, encoding="utf-8")
    for line in maps.splitlines():
        lo, hi = (int(x, 16) for x in line.split()[0].split("-"))
        assert hi <= base or base + length <= lo
    binary = (HERE / "libpayload.so").read_bytes()
    offset = struct.unpack_from("<Q", binary, 32)[0]
    stride, count = struct.unpack_from("<HH", binary, 54)
    pages = set()
    page = before["page"]
    for i in range(count):
        kind, flags, off, va, pa, fs, ms, alignment = struct.unpack_from("<IIQQQQQQ", binary, offset + i * stride)
        if kind == 1 and ms:
            pages.update(range(va // page * page, (va + ms + page - 1) // page * page, page))
    backing = int(re.search(r"ghost_bytes=(\d+)", probe)[1])
    assert backing == len(pages) * page, (backing, pages)
    return {"id": int(match[1]), "base": base, "length": length, "management": images, "probe": probe,
            "expected_page_offsets": sorted(pages), "expected_pages": len(pages), "backing_bytes": backing}


def truth_multiple(before, label, binaries):
    management, probe = ctl("images"), ctl("probe")
    maps = root(f"cat /proc/{before['pid']}/maps")
    (OUT / (label + "-maps.txt")).write_text(maps, encoding="utf-8")
    result = []
    for name in binaries:
        line = next(line for line in management.splitlines() if f"path={REMOTE}/{name} " in line)
        match = re.search(r"image=(\d+) state=live refs=1 original_tid=" + str(before["target_tid"]) +
                          r" base=([0-9a-f]+) size=(\d+).*ghost=yes", line)
        assert match, line
        base, length = int(match[2], 16), int(match[3])
        for line in maps.splitlines():
            low, high = (int(x, 16) for x in line.split()[0].split("-"))
            assert high <= base or base + length <= low
        offsets = elf_pages(name, before["page"])
        result.append(dict(id=int(match[1]), base=base, length=length, name=name,
                           expected_page_offsets=offsets, expected_pages=len(offsets)))
    assert int(re.search(r"ghost_bytes=(\d+)", probe)[1]) == sum(
        image["expected_pages"] * before["page"] for image in result), probe
    return dict(images=result, management=management, probe=probe)


def evaluate_sweeps(windows, truth):
    sweeps = {}
    for window in windows:
        for row in window["rounds"]:
            group = sweeps.setdefault(row["sweep_id"], dict(addresses=set(), steps=[]))
            group["addresses"].update(int(x, 16) for x in row["addresses"])
            group["steps"].append(row)
    evaluated = []
    for number, group in sweeps.items():
        rows = group["steps"]
        assert all(not r["unknown"] for r in rows), rows
        assert all(r["processed_bytes"] <= r["planned_bytes"] for r in rows), rows
        assert all(a["processed_bytes"] <= b["processed_bytes"] for a, b in zip(rows, rows[1:])), rows
        if not rows[-1]["sweep_finished"]:
            continue
        assert rows[-1]["scope_complete"] and rows[-1]["processed_bytes"] == rows[-1]["planned_bytes"], rows[-1]
        found = group["addresses"]
        matched = 0
        for image in truth["images"]:
            inside = sorted(x for x in found if image["base"] <= x < image["base"] + image["length"])
            expected = image["expected_page_offsets"]
            if len(inside) == len(expected):
                bias = min(inside) - min(expected)
                matched += [x - bias for x in inside] == expected
        outside = sum(not any(im["base"] <= x < im["base"] + im["length"] for im in truth["images"])
                      for x in found)
        assert matched == len(truth["images"]) and outside == 0, (matched, outside, group)
        evaluated.append(dict(sweep_id=number, steps=len(rows), pages=len(found),
                              matched_images=matched, outside=outside))
    assert evaluated, "No completed sweep"
    return evaluated


def extended_tests():
    report["extended"] = []
    for label, binaries in [
            ("multiple", ["libpayload.so", "libpayload2.so", "libpayload3.so"]),
            ("large", ["liblarge.so"]),
            ("budget", ["libpayload.so"])]:
        before = start(label)
        case = dict(label=label, before=before, loads=[])
        report["extended"].append(case)
        for name in binaries:
            queue, status = load_resident(before["target_tid"], name)
            case["loads"].append(dict(name=name, queue=queue, status=status))
        case["truth"] = truth_multiple(before, label, binaries)
        if label == "budget":
            first = sample(label, 2, True, 50, 128, False)
            assert all(r["budget_hit"] and not r["sweep_finished"] for r in first["rounds"]), first
            second = sample(label, 12, True, 50, 128, False)
            assert second["rounds"][0]["resumed"]
            assert second["rounds"][0]["sweep_id"] == first["rounds"][-1]["sweep_id"]
            windows = [first, second]
            case["cross_request_resume"] = True
        else:
            windows = [sample(label, 6, True, 400, 4096, label != "large")]
        case["completed_sweeps"] = evaluate_sweeps(windows, case["truth"])
        case["sample_ids"] = [window["id"] for window in windows]
        if label == "large":
            assert sum(r["capacity_hit"] for w in windows for r in w["rounds"]) > 0
        case["release"] = []
        for image in reversed(case["truth"]["images"]):
            case["release"].append(operation(f"release,{before['target_tid']},{image['id']},wake"))
        case["empty_probe"] = empty()
        # A partial sweep still refers to its old snapshot. Finish it, then
        # demand a complete empty sweep in the same process after release.
        released = sample(label + "-released", 3, True, 400, 4096, False)
        assert any(row["scope_complete"] for row in released["rounds"]), released
        assert all(not row["candidate_pages"] for row in released["rounds"]), released
        log(label + " sweeps " + json.dumps(case["completed_sweeps"]))
        save()


def evaluate(value, image):
    expected = image["expected_page_offsets"]
    rows = value["rounds"]
    matching = covered = outside = 0
    for row in rows:
        lo, hi = int(row["window_start"], 16), int(row["window_end"], 16)
        covered += lo <= image["base"] and image["base"] + image["length"] <= hi
        found = [int(x, 16) for x in row["addresses"]]
        outside += sum(x < image["base"] or x >= image["base"] + image["length"] for x in found)
        found = [x for x in found if image["base"] <= x < image["base"] + image["length"]]
        if len(found) == len(expected):
            bias = min(found) - min(expected)
            matching += sorted(x - bias for x in found) == expected
    value["truth_comparison"] = {"rounds": len(rows), "reservation_in_window": covered,
                                 "matching_elf_layout": matching, "pages_outside_reservation": outside}
    if not args.high_churn:
        if args.zero:
            # The removed locator must not report the reservation's pages; the
            # same rounds must still have the reservation inside their window.
            assert matching == 0 and outside == 0 and covered == len(rows), value["truth_comparison"]
            assert all(not row["candidate_pages"] for row in rows), rows
        else:
            assert matching == len(rows) and outside == 0 and covered == len(rows), value["truth_comparison"]
    log("ground truth " + json.dumps(value["truth_comparison"]))
    save()
    return value


try:
    log("EVIDENCE " + str(OUT))
    report["kpm_list_before"] = kpm("list")
    assert "kclf" not in report["kpm_list_before"].split(), "KCLF was already loaded"
    assert not adb("shell", "pm", "list", "packages", "-u", PACKAGE), "Test package already exists"
    report["boot_before"] = adb("shell", "cat", "/proc/sys/kernel/random/boot_id")
    report["device"] = {name: adb("shell", *command) for name, command in {
        "fingerprint": ["getprop", "ro.build.fingerprint"], "kernel": ["uname", "-r"],
        "debuggable": ["getprop", "ro.debuggable"], "selinux": ["getenforce"]}.items()}
    assert report["device"]["selinux"] == "Enforcing" and report["device"]["debuggable"] == "0"
    for name, command in [("dmesg", "dmesg"), ("thermal", "dumpsys thermalservice"),
                          ("events", "logcat -b events -d -s am_crash am_anr")]:
        (OUT / (name + "-before.txt")).write_text(root(command), encoding="utf-8")
    (OUT / "sources").mkdir()
    names = ["check.c", "workload.c", "workload.h", "MainActivity.java", "ProbeReceiver.java",
             "AndroidManifest.xml", "build.py", "device_test.py", "passive.c", "payload.c", "ordinary.c"]
    for name in names:
        shutil.copyfile(HERE / name, OUT / "sources" / name)
    for name in ["expand_scan.c", "expand_scan.h"]:
        shutil.copyfile(REPO / "examples/app-self-check/expand_scan" / name, OUT / "sources" / name)
    report["sha256"] = {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
                        for name in names + ["test.apk", "libpayload.so", "libhold.so",
                                             "libpayload2.so", "libpayload3.so", "liblarge.so"]}
    report["sha256"]["kclf.kpm"] = hashlib.sha256((REPO / "kclf.kpm").read_bytes()).hexdigest()
    report["sha256"].update({name: hashlib.sha256((OUT / "sources" / name).read_bytes()).hexdigest()
                            for name in ["expand_scan.c", "expand_scan.h"]})
    adb("install", "--no-incremental", "--user", "0", HERE / "test.apk", timeout=60)
    installed = True
    (OUT / "package.txt").write_text(adb("shell", "dumpsys", "package", PACKAGE), encoding="utf-8")
    trials, count = (1, 3) if args.smoke else (3, 12)
    count = args.rounds or count
    for i in range(trials):
        before = start(f"no-kpm-{i}")
        for enabled in ([False, True] if i % 2 == 0 else [True, False]):
            sample(f"no-kpm-{i}", count, enabled)
    adb("shell", "mkdir", REMOTE)
    remote_created = True
    payload_names = ["libpayload.so", "libhold.so"]
    if args.extended:
        payload_names.extend(["libpayload2.so", "libpayload3.so", "liblarge.so"])
    for name in ["kclf.kpm"] + payload_names:
        adb("push", (REPO if name == "kclf.kpm" else HERE) / name, REMOTE + "/" + name)
    report["remote_kpm_sha256"] = adb("shell", "sha256sum", REMOTE + "/kclf.kpm").split()[0]
    assert report["remote_kpm_sha256"] == report["sha256"]["kclf.kpm"]
    attempted = True
    kpm("load", REMOTE + "/kclf.kpm")
    assert "kclf" in kpm("list").split()
    report["module_probe"] = ctl("probe")
    assert "ghost=on" in report["module_probe"], report["module_probe"]
    log("KPM loaded ghost=on SHA256=" + report["remote_kpm_sha256"])
    for i in range(trials):
        before = start(f"kpm-only-{i}")
        for enabled in ([True, False] if i % 2 == 0 else [False, True]):
            sample(f"kpm-only-{i}", count, enabled)
    for i in range(trials):
        label = f"passive-{i}"
        before = start(label)
        trial = {"label": label, "before": before}
        report["trials"].append(trial)
        trial["queue"], trial["load_status"] = load_resident(before["target_tid"], "libpayload.so")
        trial["image"] = truth(before, label)
        for enabled in ([False, True] if i % 2 == 0 else [True, False]):
            value = sample(label, count, enabled)
            if enabled:
                evaluate(value, trial["image"])
        assert ctl("images") == trial["image"]["management"]
        if not args.smoke and i == trials - 1:
            value = sample("passive-low-rate", 3, True, 2000)
            evaluate(value, trial["image"])
        trial["release"], trial["release_status"] = operation(
            f"release,{before['target_tid']},{trial['image']['id']},wake")
        trial["empty_probe"] = empty()
        sample(label + "-released", count, True)
        save()
    if not args.smoke:
        # Execute a two-second constructor concurrently with autonomous scans.
        # The timestamps are independent truth, never detector inputs.  A zero
        # candidate run needs a silent resident image: the scanner's expansion
        # suspends the pages it covers for the lifetime of its own VMA (the
        # documented "valid mapping wins" tradeoff), so a constructor executing
        # from them belongs to the positive baseline only.
        for i in range(0 if args.zero else 3):
            label = f"transient-{i}"
            before = start(label)
            trial = {"label": label, "before": before}
            report["trials"].append(trial)
            for name in ["entered", "constructed", "destroyed"]:
                root("rm -f " + shlex.quote(FILES + "/payload-" + name + ".json"))
            trial["queue"], trial["entered"] = operation(
                f"load,{before['target_tid']},{REMOTE}/libhold.so,manual,wake,unload", entered)
            value = sample(label, 6, True, 150)
            trial["sample_id"] = value["id"]
            trial["done"] = done()
            trial["destroyed"] = read_json(FILES + "/payload-destroyed.json")
            trial["empty_probe"] = empty()
            live = [r for r in value["rounds"] if trial["entered"]["monotonic_ns"] <= r["start_ns"] <
                    r["end_ns"] <= trial["destroyed"]["monotonic_ns"]]
            trial["fully_within_lifetime"] = len(live)
            trial["positive_within_lifetime"] = sum(bool(r["candidate_pages"]) for r in live)
            assert trial["destroyed"]["iterations"] > 0, trial
            if not args.high_churn:
                assert live and trial["positive_within_lifetime"] == len(live), trial
            sample(label + "-released", 3, True)
            save()
        before = start("lifecycle")
        lifecycle = {"before": before}
        report["lifecycle"] = lifecycle
        lifecycle["queue"], lifecycle["done"] = load_resident(before["target_tid"], "libpayload.so")
        lifecycle["image"] = truth(before, "lifecycle")
        for label in ["foreground", "background", "resumed"]:
            if label == "background":
                adb("shell", "input", "keyevent", "KEYCODE_HOME")
                time.sleep(0.5)
            if label == "resumed":
                adb("shell", "am", "start", "--user", "0", "-n", PACKAGE + "/.MainActivity")
                time.sleep(0.5)
            value = sample("lifecycle-" + label, 6, True)
            assert value["pid"] == before["pid"]
            evaluate(value, lifecycle["image"])
        adb("shell", "am", "force-stop", "--user", "0", PACKAGE)
        lifecycle["empty_probe"] = empty()
        lifecycle["restart"] = start("lifecycle-restart")
        sample("lifecycle-restart-check", 6, True)
    if args.extended:
        extended_tests()
    report["completed"] = True
except Exception as error:
    report["error"] = str(error).replace(KEY, "<redacted>")
    log("FAILED " + report["error"][:1800])
finally:
    cleanup = report["cleanup"]
    try:
        if installed:
            adb("shell", "am", "force-stop", "--user", "0", PACKAGE, allow=True)
        if attempted and "kclf" in kpm("list", allow=True).split():
            cleanup["empty_probe"] = empty()
            for _ in range(60):
                ctl("reap", allow=True)
                quiet = ctl("quiesce", allow=True)
                if "quiesce=idle" in quiet:
                    break
                time.sleep(0.2)
            cleanup["quiesce"] = quiet
            assert "quiesce=idle" in quiet, quiet
            kpm("unload", "kclf")
        cleanup["kpm_unloaded"] = "kclf" not in kpm("list").split()
        if installed:
            cleanup["app_uninstalled"] = "Success" in adb("uninstall", PACKAGE)
        cleanup["package_absent"] = not adb("shell", "pm", "list", "packages", "-u", PACKAGE)
        cleanup["same_boot"] = adb("shell", "cat", "/proc/sys/kernel/random/boot_id") == report.get("boot_before")
        cleanup["selinux_same"] = adb("shell", "getenforce") == report.get("device", {}).get("selinux")
        after = root("dmesg")
        (OUT / "dmesg-after.txt").write_text(after, encoding="utf-8")
        old = set((OUT / "dmesg-before.txt").read_text(encoding="utf-8").splitlines())
        delta = [line for line in after.splitlines() if line not in old]
        (OUT / "dmesg-new.txt").write_text("\n".join(delta) + "\n", encoding="utf-8")
        report["kernel_alerts"] = [line for line in delta if re.search(
            r"\b(?:BUG:|WARNING:|Oops:|Kernel panic|Unable to handle kernel|Internal error:)", line, re.I)]
        for name, command in [("thermal", "dumpsys thermalservice"), ("events", "logcat -b events -d -s am_crash am_anr")]:
            (OUT / (name + "-after.txt")).write_text(root(command), encoding="utf-8")
        (OUT / "app-logcat.txt").write_text(adb("logcat", "-d", "-s", "AndroidRuntime:E", "*:S"), encoding="utf-8")
        if remote_created and cleanup["kpm_unloaded"]:
            assert re.fullmatch(r"/data/local/tmp/kclf-expand-live-[0-9a-f]{12}", REMOTE)
            adb("shell", "rm", "-rf", REMOTE)
            cleanup["remote_removed"] = "absent" in adb("shell", "test ! -e " + shlex.quote(REMOTE) + " && echo absent")
    except Exception as error:
        cleanup["error"] = str(error).replace(KEY, "<redacted>")
    report["experiment_completed"] = report["completed"] and not report.get("kernel_alerts") and all(
        cleanup.get(key) for key in ["kpm_unloaded", "app_uninstalled", "package_absent",
                                    "same_boot", "selinux_same", "remote_removed"])
    log("RESULT " + str(OUT / "results.json"))
    log("EXPERIMENT_COMPLETED " + str(report["experiment_completed"]))
    save()
if not report["experiment_completed"]:
    raise SystemExit(1)

