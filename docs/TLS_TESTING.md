# ELF TLS regression

[Documentation](README.md) · [Build and use](USAGE.md)

Run commands from the repository root. Fixture sources live in [test/tls](../test/tls).

These sources exercise the manual backend's module-local ELF TLS path: native
registration in bionic's dynamic TLS table, the compatibility EL0 runtime
(`kclf_tls.S` / `kclf_tls.h`) and the `R_AARCH64_TLSDESC` relocation path.

- `elf.c` + `kclf_elf.c` (`-DKCLF_ELF_HOST`): PT_TLS validation, local TLS symbols,
  signed addends, 16-byte descriptor targets, external-symbol/missing-runtime
  rejection and APS2-packed TLSDESC.
- `runtime.c` + `registers.S` + `kclf_tls.S`: the legacy position-independent runtime
  copied by the kernel module. Covers old/new threads, file template and zero-filled
  .tbss, 64 KiB alignment, all-GPR/SIMD/FPCR/FPSR/NZCV preservation, key-creation
  failure, thread destructor, signal re-entry and setspecific/mmap/signal-mask
  failure. Failure cases deliberately abort isolated child processes. The native
  path does not use these routines; `prepare.py` keeps the legacy preparation and
  rollback paths under simulated faults.
- `prepare.py`: ASan/UBSan fault tests against the production preparation and
  rollback functions: relocated templates, 4K/16K/64K metadata, mapping/copy/protection
  errors, retry ownership, failed key initialization, abandoned execution and IFUNC rejection.
- `layout.c`: old/new private ABI discovery, relocated globals and rejection of
  missing, contradictory or truncated instruction evidence.
- `native.c` + `registers.S` + `kclf_tls.S`: the copied native initializer, both
  segment sizes, empty/reallocated tables, lock/signal balance, allocation failure,
  publication retention and eight-thread aligned sub-block resolution.
  `prepare.py` also checks adapter lifetime after registration failure and image reuse.
  A failed native preparation with any retained mapping must not enter the legacy
  preparer and overwrite its ownership; all four mapping handles are fault-tested.
- `host.c` + `payload.c`: end-to-end load target and TLS module. Build the
  module with `-fno-emulated-tls` on Android; otherwise clang emits compiler-rt
  emutls and the ELF TLS path is not used.
- `inspect.c` + `inspect-host.c`: the same TLS module loaded once by bionic and once
  by KCLF. The report shows the allocator VMA name, the libc dynamic-TLS iterator
  entry, and the pthread-key capacity; both loads must agree.

## Automated regression

Run `make test` on Linux/WSL for all 23 host suites (GCC, G++ and Python 3 required). Build Android fixtures with:

```powershell
python test/tls/build.py --clang D:/androidSDK/ndk/27.0.12077973/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe
.\test\app\build.ps1 -SdkRoot D:\androidSDK -NdkRoot D:\androidSDK\ndk\27.0.12077973
adb install -r -t build/kclf-apptest/app.apk
$env:KCLF_SUPERKEY = Read-Host 'KernelPatch superkey'
python test/tls/device-test.py --serial '<SERIAL>' --repeat 3
```

The installed app must be signed with the same debug key as an earlier installation
when updating. The runner starts/stops this test app and its own native hosts, checks
pointer initializers, thread isolation, image reuse, NODELETE rejection, that the
module appears in libc's dynamic TLS table with no pthread key, that a process with
all pthread keys already allocated still loads TLS, rollback and safe KPM unload.
It refuses a pre-existing KCLF instance. Evidence is saved under `build/kclf-tls-*/`
without the superkey. Pass `--kpm` and `--expect-poll` for an independently built
`KCLF_TEST_NO_BTF`/`KCLF_TEST_NO_NOFAULT` fallback module.
Use `--root-context <context>` if the controller's root shell needs an explicit
SELinux context; this does not change the loaded app's credentials or policy.

Runtime timings are local samples including test call overhead; they are sensitive to
device load/frequency and are not a cross-device performance promise. Plain native TLS
uses bionic's stock TLSDESC resolver and allocator. Old bionic limits alignment to one
page and cannot encode first-byte skew: `tls=native-aligned` keeps one code page with
the NODELETE image and resolves an aligned sub-block inside a padded libc-owned TLS
allocation. The warm adapter saves the TLSDESC registers and calls the stock resolver;
first access blocks signals and copies the relocated template. libc still owns the
DTV and frees each thread's allocation. The state page is released after initialization.
Unknown linker layouts use the existing pthread-key compatibility path.
The legacy fallback resolver keeps
its 800-byte frame, calls pthread_getspecific on the warm path, and makes syscalls
only on first access and thread teardown. SVE/SME callers, raw-clone threads and TLS
use from other pthread-key destructors are outside the legacy contract.

## Manual commands

The Android builds below use the NDK clang; run them from the `kpms/kclf`
directory (adjust the SDK/NDK paths).

```sh
CLANG=$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang
$CLANG --target=aarch64-linux-android26 -fPIE -pie -O2 -I. \
  test/tls/runtime.c test/tls/registers.S kclf_tls.S -o tls-runtime
$CLANG --target=aarch64-linux-android26 -O2 -DKCLF_ELF_HOST -I. \
  test/tls/elf.c kclf_elf.c -o tls-elf
$CLANG --target=aarch64-linux-android29 -shared -fPIC -O2 -fno-emulated-tls \
  test/tls/payload.c -o libtls-payload.so
$CLANG --target=aarch64-linux-android26 -O2 test/tls/host.c -o tls-host
```

Run the two self-contained tests on the device first:

```sh
adb push tls-elf tls-runtime /data/local/tmp/
adb shell chmod 755 /data/local/tmp/tls-elf /data/local/tmp/tls-runtime
adb shell /data/local/tmp/tls-elf
adb shell /data/local/tmp/tls-runtime
```

For the load test, load the KPM, start the host with a writable result directory,
and load the module twice (the second load exercises image reuse without a second
TLS key creation):

```sh
adb push tls-host libtls-payload.so /data/local/tmp/
adb shell 'chmod 755 /data/local/tmp/tls-host; \
  mkdir -p /data/local/tmp/tls-result; chmod 777 /data/local/tmp/tls-result; \
  nohup env KCLF_TLS_DIR=/data/local/tmp/tls-result /data/local/tmp/tls-host &'
TID=$(adb shell pidof tls-host)
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf "load,$TID,/data/local/tmp/libtls-payload.so,wake"
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf "load,$TID,/data/local/tmp/libtls-payload.so,wake"
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf status
adb shell "cat /data/local/tmp/tls-result/result-$TID"
```

Expected result file: `TLS failed=0 threads=8 tid=$TID`. The image must report
`nodelete=tls`, and `unload`/`release` must be rejected until the target exits.
