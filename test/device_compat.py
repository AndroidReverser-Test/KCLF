#!/usr/bin/env python3
"""VMA or VMA-less lifecycle test in a test-owned native process.

Never replaces an existing module or changes device security settings.
KCLF_SUPERKEY is read from the environment and redacted from saved output.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--kpm", type=Path, required=True)
    parser.add_argument("--expect-btf", type=int, choices=(0, 1), required=True)
    parser.add_argument("--expect-hwcap", choices=("kernel", "auxv"))
    parser.add_argument("--expect-tmp-backing", type=int, choices=(0, 1))
    parser.add_argument("--bss-mib", type=int, choices=(0, 1, 8, 16), default=0)
    parser.add_argument("--backend", choices=("linker", "manual"), default="linker")
    parser.add_argument("--expect-prep", choices=("worker", "task"),
                        help="Check preparation mode and the single shared service thread")
    parser.add_argument("--mapping", choices=("vma", "ghost", "fallback"), default="vma",
                        help="Force VMA, require default VMA-less, or require default VMA fallback")
    parser.add_argument("--exit-resident", action="store_true",
                        help="Leave a manual image resident and check reclamation at process exit")
    parser.add_argument("--repeat", type=int, default=3, choices=range(1, 21))
    args = parser.parse_args()
    if args.exit_resident and (args.backend != "manual" or args.mapping != "ghost"):
        parser.error("--exit-resident requires --backend manual --mapping ghost")
    key = os.environ["KCLF_SUPERKEY"]
    if not re.fullmatch(r"[A-Za-z0-9_@.+-]+", key):
        raise SystemExit("Unsupported key syntax")
    run = "compat-" + uuid.uuid4().hex[:12]
    out = ROOT / "build" / run
    out.mkdir(parents=True)
    remote = "/data/local/tmp/kclf-" + run
    transcript, checks = [], []
    pid, loaded, passed, boot, before, enforcing = None, False, False, None, None, None

    def adb(*parts, allow=False):
        result = subprocess.run(["adb", "-s", args.serial, *map(str, parts)],
                                capture_output=True, text=True, errors="replace", timeout=30)
        value = (result.stdout + result.stderr).strip().replace(key, "<redacted>")
        if result.returncode and not allow:
            raise RuntimeError(f"adb failed ({result.returncode}): {value}")
        return value

    def root(command):
        return adb("shell", f"/data/local/tmp/kpatch {key} su -c " + shlex.quote(command))

    def kpm(*parts, allow=False):
        value = adb("shell", "/data/local/tmp/kpatch", key, "kpm", *parts, allow=allow)
        line = " ".join(parts) + " => " + value
        transcript.append(line)
        print(line, flush=True)
        return value

    def ctl(command, allow=False):
        return kpm("ctl0", "kclf", command, allow=allow)

    def check(ok, label):
        if not ok:
            raise AssertionError(label)
        checks.append(label)
        print("PASS: " + label, flush=True)

    def complete(state):
        for _ in range(150):
            status = ctl("status")
            if re.search(r"state=(done|failed|cancelled)", status) and not re.search(r"pending=| map=", status):
                check("state=" + state in status, "request completed as " + state)
                return status
            time.sleep(.1)
        raise AssertionError("request did not finish in 15 seconds")

    for name in ("host", "payload"):
        extra = ["-shared", "-fPIC"] if name == "payload" else ["-ldl"]
        output = out / ("libcompat.so" if name == "payload" else "compat-host")
        subprocess.run([args.clang, "--target=aarch64-linux-android29", "-O2", "-Wall", "-Wextra",
                        "-Werror", f"-DKCLF_COMPAT_BSS_BYTES={args.bss_mib * 1024 * 1024}",
                        str(ROOT / "test/compat" / (name + ".c")), *extra,
                        "-o", str(output)], check=True)
    try:
        check("kclf" not in kpm("list").split(), "no pre-existing KCLF instance")
        boot = adb("shell", "cat", "/proc/sys/kernel/random/boot_id")
        enforcing = adb("shell", "getenforce")
        before = root("dmesg")
        (out / "dmesg-before.txt").write_text(before, encoding="utf-8")
        adb("shell", "mkdir", "-p", remote)
        for path in (args.kpm, out / "libcompat.so", out / "compat-host"):
            adb("push", path, remote + "/" + ("kclf.kpm" if path == args.kpm else path.name))
        adb("shell", "chmod", "755", remote + "/compat-host")
        kpm("load", remote + "/kclf.kpm", "invalid-config", allow=True)
        check("kclf" not in kpm("list").split(), "unknown initialization option rejected")
        init_args = ["vma-only"] if args.mapping == "vma" else []
        kpm("load", remote + "/kclf.kpm", *init_args)
        loaded = "kclf" in kpm("list").split()
        check(loaded, "module loaded")
        probe = ctl("probe")
        check(("ghost=on" if args.mapping == "ghost" else "ghost=off") in probe,
              "requested memory backend selected")
        check(f"btf={args.expect_btf}" in probe, "expected BTF configuration")
        if args.expect_hwcap:
            expected = "source=kernel" if args.expect_hwcap == "kernel" else "hwcap=auxv-fallback"
            check(expected in probe, "expected HWCAP configuration")
        if args.expect_tmp_backing is not None:
            expected = "tmp_load=shmem" if args.expect_tmp_backing else "tmp_load=unavailable"
            check(expected in probe, "expected file backing configuration")
        if args.expect_prep:
            threads = [name.strip().strip("[]") for name in root("ps -A -o NAME").splitlines()]
            check(threads.count("kclf-worker") == 1 and
                  "kclf-reclaim" not in threads and "kclf-prep" not in threads,
                  "one shared worker and no dedicated reaper")
        marker = remote + "/events.txt"
        command = (f"nohup env KCLF_COMPAT_MARKER={marker} {remote}/compat-host "
                   f">{remote}/host.log 2>&1 </dev/null & echo $!")
        pid = int(adb("shell", command).splitlines()[-1])
        for _ in range(50):
            if f"ready={pid}" in adb("shell", "cat", remote + "/host.log", allow=True):
                break
            time.sleep(.1)
        else:
            raise AssertionError("test host did not become ready")
        # Retain ELF headers in manual tests; exercise allocation and lifetime.
        options = args.backend + ",wake,unload" + (",keepelf" if args.backend == "manual" else "")
        ctl(f"load,{pid},{remote}/absent.so,{options}", allow=True)
        complete("failed")
        ctl("reap")
        for iteration in range(args.repeat):
            queued = ctl(f"load,{pid},{remote}/libcompat.so,{options}")
            if args.expect_prep:
                check("prep=" + args.expect_prep in queued, "expected preparation mode")
            result = complete("done")
            check("unload=ok" in result, "payload unload completed")
            events = adb("shell", "cat", marker).splitlines()
            check(events == ["loaded", "unloaded"] * (iteration + 1), "constructor/destructor count")
            check("libcompat.so" not in adb("shell", "cat", f"/proc/{pid}/maps"), "payload unloaded from maps")
            check("no manual images" in ctl("images"), "image registry drained")
            ctl("reap")
            if args.mapping == "ghost":
                check("ghost_bytes=0 ghost_busy=0" in ctl("probe"), "all backing and reservations reclaimed")
        check(adb("shell", "readlink", f"/proc/{pid}/exe") == remote + "/compat-host", "test host survived")
        if args.exit_resident:
            ctl(f"load,{pid},{remote}/libcompat.so,manual,wake,keepelf")
            complete("done")
            check("ghost=yes" in ctl("images"), "resident image owns VMA-less backing")
            check(adb("shell", "cat", marker).splitlines() ==
                  ["loaded", "unloaded"] * args.repeat + ["loaded"], "resident constructor completed")
            check(re.search(r"ghost_bytes=[1-9]\d* ghost_busy=1", ctl("probe")),
                  "resident backing remains owned before process exit")
            check("quiesce=busy" in ctl("quiesce", allow=True),
                  "quiesce retains the worker while resident backing is owned")
        passed = True
    finally:
        try:
            if pid:
                (out / "host.txt").write_text(adb("shell", "cat", remote + "/host.log", allow=True), encoding="utf-8")
                if adb("shell", "readlink", f"/proc/{pid}/exe", allow=True) == remote + "/compat-host":
                    adb("shell", "kill", str(pid), allow=True)
            if loaded:
                if args.mapping == "ghost":
                    for _ in range(100):
                        ctl("reap", allow=True)
                        if "ghost_bytes=0 ghost_busy=0" in ctl("probe", allow=True) and \
                                "no manual images" in ctl("images", allow=True):
                            break
                        time.sleep(.05)
                    else:
                        raise AssertionError("backing or registry survived test host exit")
                    check(True, "process-exit reclamation completed")
                for _ in range(100):
                    ctl("reap", allow=True)
                    quiet = ctl("quiesce", allow=True)
                    if "quiesce=idle" in quiet:
                        break
                    time.sleep(.05)
                check("quiesce=idle" in quiet, "module quiesced")
                kpm("unload", "kclf")
                check("kclf" not in kpm("list").split(), "test module unloaded")
            if boot:
                after = root("dmesg")
                (out / "dmesg-after.txt").write_text(after, encoding="utf-8")
                old = set(before.splitlines())
                new_errors = [s for s in after.splitlines() if s not in old and
                              re.search(r"BUG:|WARNING:|Oops:|Kernel panic", s)]
                check(not new_errors, "no new kernel warning")
                check(adb("shell", "cat", "/proc/sys/kernel/random/boot_id") == boot, "boot ID unchanged")
                check(adb("shell", "getenforce") == enforcing, "SELinux unchanged")
        except Exception:
            passed = False
            raise
        finally:
            (out / "transcript.txt").write_text("\n".join(transcript), encoding="utf-8")
            (out / "results.json").write_text(json.dumps({
                "passed": passed, "checks": checks, "expect_btf": args.expect_btf,
                "expect_hwcap": args.expect_hwcap,
                "expect_tmp_backing": args.expect_tmp_backing, "bss_mib": args.bss_mib,
                "repeat": args.repeat, "backend": args.backend,
                "expect_prep": args.expect_prep,
                "mapping": args.mapping, "exit_resident": args.exit_resident,
                "kernel": adb("shell", "uname", "-r", allow=True),
                "kpm_sha256": hashlib.sha256(args.kpm.read_bytes()).hexdigest(),
            }, indent=2), encoding="utf-8")
            print("Evidence:", out, flush=True)


if __name__ == "__main__":
    main()
