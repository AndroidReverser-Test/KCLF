#!/usr/bin/env python3
"""One Linux/WSL entry point for local tests; never connects to a device."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile


def main():
    module = Path(__file__).resolve().parents[1]
    environment = os.environ.copy()
    # UBSan normally recovers after reporting UB; tests must fail instead.
    environment["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    scripts = (
        "test_helpers.py", "test_maps.py", "test_manual_elf.py", "test_manual_symbols.py", "test_provider.py",
        "test_provider_file.py", "test_provider_table.py", "test_symbols.py", "test_compat.py",
        "test_file_backing.py", "test_stage_plan.py", "test_code_lifetime.py", "test_mapping_rollback.py",
        "test_completion.py", "test_runtime.py", "test_worker.py", "test_memory_alloc.py", "test_hwcap.py",
        "test_manual_mapping.py", "tls/prepare.py",
    )
    for name in scripts:
        print(f"\n=== {name} ===", flush=True)
        subprocess.run([sys.executable, str(module / "test" / name)], check=True, env=environment)
    compiled = (
        ("test_btf", []),
        ("test_ghost", []),
        ("test_codegen", ["-DKCLF_CODEGEN_HOST", str(module / "kclf_codegen.c")]),
        ("tls/elf", ["-DKCLF_ELF_HOST", "-I" + str(module), str(module / "kclf_elf.c")]),
        ("tls/layout", []),
        ("test_app_self_check", ["-ldl"]),
    )
    with tempfile.TemporaryDirectory(prefix="kclf-host-") as directory:
        for name, extra in compiled:
            exe = Path(directory) / Path(name).name
            cpp = name == "test_app_self_check"
            print(f"\n=== {name} ===", flush=True)
            subprocess.run(["g++" if cpp else "gcc", "-std=c++17" if cpp else "-std=gnu11",
                            "-Wall", "-Wextra", "-Werror", "-g", "-O2",
                            "-fno-strict-aliasing", "-fsanitize=address,undefined",
                            "-fno-omit-frame-pointer",
                            str(module / "test" / (name + (".cpp" if cpp else ".c"))),
                            *extra, "-o", str(exe)], check=True)
            arguments = (["4096"], ["16384"], ["65536"]) if name == "test_codegen" else ([],)
            for test_args in arguments:
                subprocess.run([str(exe), *test_args], cwd=directory, check=True, env=environment)
    print(f"\nAll {len(scripts) + len(compiled)} host suites passed "
          "(not a kernel/device certification).", flush=True)


if __name__ == "__main__":
    main()
