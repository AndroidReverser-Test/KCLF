# 编译与使用 / Build and use

[文档目录 / Documentation](README.md) · [中文](#中文) · [English](#english)

以下命令均从本仓库根目录执行，按本机环境替换工具路径。
Run commands from the repository root and adjust tool paths for your environment.

## 中文

### 编译

模块需要 GNU Make、AArch64 GCC/binutils，以及一份 KernelPatch 源码。
在本仓库根目录运行（Linux/WSL 示例，路径按实际环境替换）：

```sh
make KP_DIR=/path/to/KernelPatch TARGET_COMPILE=/path/to/bin/aarch64-none-elf-
```

产物为 `kclf.kpm`；`make clean` 清理模块产物。位于 KernelPatch 的
`kpms/kclf` 时可省略 `KP_DIR`（默认 `../..`）。本仓库不内置 KernelPatch 头文件。
`make test` 在 Linux/WSL 运行主机测试，需要 Python 3、主机 GCC/G++ 和
`aarch64-linux-gnu-gcc`（自动生成 ELF 夹具，无需预编译测试二进制）。

测试 App 需要 Windows PowerShell、JDK（`java/javac/keytool` 在 PATH 中）、
Android SDK platform 35 或更新、build-tools 和 NDK：

```powershell
.\test\app\build.ps1 -SdkRoot D:\androidSDK -NdkRoot D:\androidSDK\ndk\27.0.12077973
```

生成 `build/kclf-apptest/app.apk`，包名 `com.kclf.apptest`，包含普通、FP 状态破坏、
延时构造和 ELF TLS 四种测试模块。可用 `-OutDir` 指定输出目录；调试签名密钥会在输出目录复用。

ELF TLS / TLSDESC 回归的构建和设备步骤见
[TLS 回归 / TLS regression](TLS_TESTING.md)；端到端模块必须用
`-fno-emulated-tls` 编译，否则 Android clang 会使用 compiler-rt emutls。

### 使用

设备需已安装可用的 KernelPatch，且能用 superkey 调用 `kpatch`。
仅支持 64 位 ARM64 目标；代码适配范围为 Linux 5.x/6.x，实际可用性取决于运行时 ABI、
符号和设备配置，不能据此认为全部内核或 16K/64K 页设备已通过测试。

```sh
adb install -r -t build/kclf-apptest/app.apk
adb shell am start -W -n com.kclf.apptest/.MainActivity
adb shell pidof com.kclf.apptest
adb shell logcat -d -s KCLFAPP:I
adb push kclf.kpm /data/local/tmp/kclf.kpm
```

以下命令在主机 shell 执行：先将 `KEY` 设为你的 superkey（不要提交到仓库），
`TID` 设为目标线程 ID（主线程即 PID），`LIBDIR` 设为上述日志中的 `libdir`。

```sh
adb shell /data/local/tmp/kpatch "$KEY" kpm load /data/local/tmp/kclf.kpm
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf probe
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf "load,$TID,$LIBDIR/libkclfapp_payload.so,wake"
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf status
adb shell run-as com.kclf.apptest cat /data/user/0/com.kclf.apptest/files/hit_$TID
```

此例加载到主线程，因此 marker 文件后缀也是 PID。重复查看 `status`，
直到出现 `state=done`、`via=manual`、`refs=1` 且没有 `pending=` / `map=`。
此例让 SO 保持驻留；需要卸载时按下文 `images` / `release` 流程释放。
命令返回 `queued` 只表示已排队。追加 `,linker` 可选择 bionic 后端。

#### SO 路径要求

`,$LIBDIR/libkclfapp_payload.so` 中的逗号是命令参数分隔符，后面才是 SO 路径。
`LIBDIR` 是**设备上的目录**，由主机 shell 展开；本示例应填写测试 App 日志中的
`libdir`，例如 `/data/app/~~.../com.kclf.apptest-.../lib/arm64`，并确认其中已有
由测试 APK 安装的 `libkclfapp_payload.so`。加载其他 SO 时替换为实际完整路径。

- 展开后的路径必须是设备端绝对路径，最多 255 字节，不能包含逗号、空格、制表符、
  换行等分隔符；给命令加引号也不能让这些字符成为路径的一部分。
- SO 必须是框架支持的 64 位小端 AArch64 ELF 共享库（`ET_DYN`）。
- 准备阶段使用**目标进程的凭据**打开文件；目标需能读取 SO、访问各级目录，
  并满足 SELinux 策略。控制端取得 root 不等于目标 App 获得文件访问权限。
- `manual` 不强制使用 App 的 native library 目录，也可使用目标有权读取的
  `/data/user/0/<包名>/files/<模块>.so`；依赖仍需预先加载，映射权限仍受设备策略限制。
  `linker` 还要求路径属于目标 linker namespace 允许的范围，并允许文件的可执行映射；
  本示例使用安装后的 native library 目录。
- 默认使用 **VMA-less 映射**：目标的页表里为镜像各段、临时区、跳板页和
  TLS 页安装页表项，但**不创建 VMA**，所以 `/proc/<pid>/maps` 中不包含框架内存对应的 VMA。
  `probe` 显示 `ghost=on` 即已启用；`images` 显示 `backing=none shared=no ghost=yes`。
  内核不满足前提（BTF 布局、`pgtable_entry`、可验证的 `apply_to_page_range`、
  `copy_from_user_nofault`）时 `ghost=off`，框架回落到下面的文件布局。
  VMA-less 区间**不会**被目标 `fork()` 继承，子进程要执行模块需重新加载。
  详见 [VMA-less 映射](VMA_LESS_MAPPING.md)。
- 回落布局：默认 `manual` 会自动为 `/data/local/tmp/` 下可读的 SO 合成目标凭据下的匿名文件，
  PT_LOAD、TLS 代码与跳板统一使用这个文件，无需手动复制到 App 目录或修改标签。
  文件名为随机 `memfd:<9..19 个小写 ASCII 字母>`，各段以 `MAP_SHARED` 和最终权限
  （`r--s`/`r-xs`/`rw-s`）映射。`probe` 显示 `tmp_load=shmem`、`sme=shared` 时可用，
  `images` 显示 `backing=memfd shared=yes`；共享映射失败时默认回退私有布局并显示
  `shared=no`。源文件仍需可读，映射仍经 SELinux 检查。缺少接口/兼容 ABI 时保持原文件
  加载并显示 `tmp_load=unavailable`，原路径可能仍报 -13；显式 `linker` 不使用此机制。
  [自动加载与兼容性验证](TMP_SO_LOADING.md) 说明了具体边界。

`manual: PT_LOAD[...] mmap prot=5 rc=-13` 表示文件的 RX 映射被拒绝，应检查目标的
文件访问权限、`tmp_load` 能力和 SELinux execute 策略；单独 `chmod 777` 或控制端提权不能解决标签限制。
若文件路径已允许执行，但出现 `mapping permission snapshot rc=-2/-13`，检查
`probe` 的 `vma_backend` / `vma_find`；non-dumpable 目标可能拒绝 worker 的 procfs 读取。
具体复现和修复见 [HybridCLR 加载失败分析](HYBRIDCLR_LOADING_FIX.md)。

常用控制字符串（作为 `kpm ctl0 kclf` 的最后一个参数）：

| 命令 | 含义 |
| --- | --- |
| `load,<tid>,<绝对路径>[,manual\|linker][,wake][,unload][,keepelf][,borrowstack][,force]` | 默认 manual 与独立临时栈；设备端路径最多 255 字节，不支持逗号或空白分隔符 |
| `status` / `probe` / `sym` | 请求状态 / 兼容性 / 内核符号诊断 |
| `images[,cursor]` | 枚举 manual 驻留镜像；有 `next=N` 时继续 `images,N` |
| `release,<tid>,<image-id>[,wake][,force]` | 释放一个 manual 引用；最后一次执行析构并解除映射 |
| `cancel,<slot>` / `reap` | 取消尚未执行的排队请求 / 回收完成槽及死亡目标记录 |
| `quiesce` | 禁止新加载并检查能否卸载；重新加载 KPM 才恢复接收 |

`cancel` 在 worker 正在准备时返回忙，可稍后重试；接受取消后仍须等待 `reap` 排空资源。

`wake` 可唤醒可中断睡眠；省略时等待线程自然返回用户态。
`unload` 用于一次性加载：manual 新镜像在构造函数返回后执行析构并解除映射；
linker 在加载后调用 `dlclose` 释放本次引用，实际卸载取决于 linker 的引用计数等规则。
省略 `unload` 则保持驻留。它控制的是已加载 SO 的生命周期。

**`unload` 的副作用：框架不会自动等待 SO 创建的后台线程退出，也不会注销其异步回调、
定时器或入口回调。** 构造函数返回时这些任务可能仍在执行；解除映射后继续使用其中的代码、
数据或函数指针，可能导致崩溃、死锁或 App 卡住。仅在所有工作已同步完成、没有后续使用者时
使用 `unload`。需要后台任务或持续回调的 SO 应保持驻留，先通过模块自身的机制停止任务、
注销回调并确认不再执行，再释放。已有 manual 驻留镜像应通过 `release` 释放引用；
重复 `load,...,unload` 不会替代这一步。

`keepelf` 只用于 manual，保留内存 ELF 头。
`borrowstack` 让模块在被打断线程自己的栈上运行（1.6.1 及更早的默认行为）；它
会把模块栈帧留在目标线程栈里，并且不再做 EL0 栈擦除，仅在确需兼容旧行为时使用。
`force` 仅跳过安全点启发式。**恢复路径会改写 x16/IP0，必须选择 x16 不再使用的协作边界**；
系统调用白名单无法证明这一点，也无法证明目标未持有锁。
manual 要求全部依赖已加载且在模块存活期间保持加载。模块本地 ELF TLS 在
支持的 bionic 上注册到 libc 动态 TLS 表（每线程块、DTV 和解析都由 libc 负责），
找不到对应内部入口时才回退到每线程匿名块加私有 pthread key；两种路径首次加载后
镜像都为 `nodelete=tls`。不注册 bionic soinfo，也不支持完整 C++/JNI loader 集成。
详见[实现与限制](IMPLEMENTATION.md)。

`nodelete=emutls` / `nodelete=tls` / `nodelete=elf` 镜像在目标 mm 存活期间不能 release；必须先让
目标进程退出，再 `reap` 并确认 `quiesce=idle`。完全不在 dynsym 中的 emutls
无法自动识别，模块使用方仍需自行保证生命周期安全。

卸载前先 `quiesce`；驻留模式需要通过 `images` / `release` 排空所有引用，
并先停止模块线程和异步回调。再执行：

```sh
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf reap
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf quiesce
# 必须确认 quiesce=idle 后再执行：
adb shell /data/local/tmp/kpatch "$KEY" kpm unload kclf
```

自动 App 回归（会安装并重启本仓库测试 App、加载和排空 KPM）：

```powershell
.\test\app\device-test.ps1 -SuperKey (Read-Host 'KernelPatch superkey') -Serial '<SERIAL>' -Backend manual -Repeat 10
# -Backend linker 测试另一后端；-Apk / -Kpm 可指定产物
```

追加 `-NonDumpable` 让测试 App 调用 `PR_SET_DUMPABLE=0`，覆盖 procfs 不可读时的
加锁 VMA 回退；可选 `-RootContext <context>` 仅指定控制端 `kpatch su -Z` 的上下文，
用于读取测试日志，不改变测试 App 或 worker 的凭据。示例：

```powershell
.\test\app\device-test.ps1 -SuperKey $env:KCLF_SUPERKEY -Serial '<SERIAL>' -Backend manual -Repeat 3 -NonDumpable -RootContext u:r:magisk:s0
```

增加 `-TmpSource` 可将测试 SO 放在 `/data/local/tmp/`，覆盖自动后备文件、源文件删除后的
重复加载和引用释放。该选项仅用于 `manual`，可与 `-NonDumpable` 组合。

## English

### Build

The module requires GNU Make, AArch64 GCC/binutils and a KernelPatch
source tree. Run from this repository root (Linux/WSL; replace the paths):

```sh
make KP_DIR=/path/to/KernelPatch TARGET_COMPILE=/path/to/bin/aarch64-none-elf-
```

Output: `kclf.kpm`. Run `make clean` to remove module outputs.
`KP_DIR` defaults to `../..`, suitable for a checkout at KernelPatch's
`kpms/kclf`. KernelPatch headers are external dependencies.
`make test` runs the host suites on Linux/WSL with Python 3, host GCC and
`aarch64-linux-gnu-gcc`; it builds its ELF fixture from source.

The test app requires Windows PowerShell, a JDK with `java/javac/keytool` on PATH,
Android SDK platform 35 or newer, build-tools and an NDK:

```powershell
.\test\app\build.ps1 -SdkRoot D:\androidSDK -NdkRoot D:\androidSDK\ndk\27.0.12077973
```

Output: `build/kclf-apptest/app.apk`, package `com.kclf.apptest`.
It includes normal, FP-clobbering, delayed-constructor and ELF TLS modules.
`-OutDir` changes the output location; the debug signing key is reused there.

The ELF TLS / TLSDESC regression build and device steps are in
[TLS 回归 / TLS regression](TLS_TESTING.md). Build the end-to-end module with
`-fno-emulated-tls`; otherwise Android clang emits compiler-rt emutls.

### Use

The device must already run KernelPatch and allow superkey-authenticated
`kpatch` commands. Targets must be 64-bit ARM64. The implementation addresses
Linux 5.x/6.x ABIs; availability still depends on runtime ABI, symbols and device
configuration. This does not certify all kernels or 16K/64K devices.

```sh
adb install -r -t build/kclf-apptest/app.apk
adb shell am start -W -n com.kclf.apptest/.MainActivity
adb shell pidof com.kclf.apptest
adb shell logcat -d -s KCLFAPP:I
adb push kclf.kpm /data/local/tmp/kclf.kpm
```

For the host-shell commands below, set `KEY` to your superkey (never commit it),
`TID` to the target thread ID (PID for the main thread), and `LIBDIR` to the
`libdir` printed in the app log.

```sh
adb shell /data/local/tmp/kpatch "$KEY" kpm load /data/local/tmp/kclf.kpm
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf probe
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf "load,$TID,$LIBDIR/libkclfapp_payload.so,wake"
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf status
adb shell run-as com.kclf.apptest cat /data/user/0/com.kclf.apptest/files/hit_$TID
```

This example targets the main thread, so the marker suffix is also the PID.
Poll `status` until it reports `state=done`, `via=manual`, `refs=1`, with no
`pending=` or `map=`. This example keeps the SO resident; use the `images` /
`release` procedure below when it is ready to unload. A `queued` response only
acknowledges scheduling. Append `,linker` for bionic loading.

#### SO path requirements

In `,$LIBDIR/libkclfapp_payload.so`, the comma separates command arguments; the
SO path follows it. `LIBDIR` is a **directory on the device**, expanded by the
host shell. For this example, use the test app's logged `libdir`, such as
`/data/app/~~.../com.kclf.apptest-.../lib/arm64`, and verify that it contains
`libkclfapp_payload.so` installed by the test APK. Replace the full path when
loading another SO.

- The expanded path must be absolute on the device, at most 255 bytes, and
  contain no commas, spaces, tabs, newlines or other argument separators.
  Quoting the command does not make these characters valid within the path.
- The SO must be a supported 64-bit little-endian AArch64 ELF shared object
  (`ET_DYN`).
- Preparation opens the file using **the target process's credentials**. The
  target must be able to read the SO, traverse its parent directories and
  satisfy SELinux policy. Root access for the controller does not grant file
  access to the target app.
- `manual` also accepts a target-readable path such as
  `/data/user/0/<package>/files/<module>.so`; dependencies must already be loaded
  and mapping permissions remain subject to device policy. `linker` additionally
  requires an allowed path in the target linker namespace and permission for
  executable file mappings. This example uses the installed native library
  directory.
- Target memory is **VMA-less by default**: the target page tables receive
  entries for the image segments, the transient region, the trampoline and the
  TLS pages, and no VMA is created, so a VMA-based listing of
  `/proc/<pid>/maps` contains no framework ranges. `probe` reports `ghost=on`
  when the backend is active and `images` reports
  `backing=none shared=no ghost=yes`. Devices missing a prerequisite (BTF layouts,
  `pgtable_entry`, a verifiable `apply_to_page_range`, `copy_from_user_nofault`)
  report `ghost=off` and use the file layout below. VMA-less ranges are **not**
  inherited across `fork()`; load the module again in the child if it must run there.
  See [VMA-less mapping](VMA_LESS_MAPPING.md).
- Fallback layout: default `manual` loading synthesizes readable
  `/data/local/tmp/` modules into a
  target-credential anonymous file shared by PT_LOAD, TLS code and trampolines. The
  file is named `memfd:<9..19 lowercase ASCII letters>` and every segment is mapped `MAP_SHARED` with its
  final protection (`r--s`/`r-xs`/`rw-s`). No disk copy or relabeling is needed.
  Check `tmp_load=shmem` and `sme=shared` in `probe`, and `backing=memfd shared=yes`
  in `images`; a denied shared mapping falls back to the private layout
  (`shared=no`). Source read access and executable mappings still require target
  permissions. Missing APIs/incompatible ABI leave ordinary file loading available
  (`tmp_load=unavailable`); that path may still fail with -13. Explicit `linker`
  mode does not stage the file.
  See [automatic tmp-path loading and compatibility](TMP_SO_LOADING.md).

`PT_LOAD[...] mmap prot=5 rc=-13` means the RX file mapping was denied. Check
target file access and SELinux execute policy; `chmod 777` or controller root
does not fix a file-label restriction. For `mapping permission snapshot rc=-2/-13`
on a non-dumpable target, check `probe` fields `vma_backend` / `vma_find`.
See the [loading failure investigation](HYBRIDCLR_LOADING_FIX.md).

Common control strings, passed as the last argument to `kpm ctl0 kclf`:

| Command | Meaning |
| --- | --- |
| `load,<tid>,<absolute-path>[,manual\|linker][,wake][,unload][,keepelf][,borrowstack][,force]` | Defaults to manual and to the dedicated transient stack; device path is at most 255 bytes and cannot contain commas or whitespace separators |
| `status` / `probe` / `sym` | Requests / compatibility / kernel-symbol diagnostics |
| `images[,cursor]` | List resident manual images; follow `next=N` with `images,N` |
| `release,<tid>,<image-id>[,wake][,force]` | Release one manual reference; the last release runs finalizers and unmaps |
| `cancel,<slot>` / `reap` | Cancel queued work before execution / reclaim finished slots and dead-target records |
| `quiesce` | Disable new loads and check drain status; reload the KPM to accept loads again |

`cancel` may return busy while preparation is running; retry later and wait for `reap` to drain resources.

`wake` wakes interruptible waits; otherwise work waits for a natural return to EL0.
`unload` requests a one-shot load: a new manual image runs finalizers after its
constructors return and is then unmapped. The linker backend calls `dlclose` to
release this load's reference; actual unloading depends on linker reference
counts and other rules. Omitting `unload` keeps the SO resident. This option
controls the loaded SO's lifetime.

**Side effects of `unload`: the framework does not automatically wait for SO-created
threads to exit or unregister asynchronous callbacks, timers or other entry points.** These may
outlive the constructors. Accessing unmapped code, data or function pointers can
crash, deadlock or freeze the app. Use `unload` only when all work has completed
synchronously and no later users remain. Keep SOs with background work or persistent
callbacks resident; stop their work and unregister callbacks through the module's
own mechanism, then confirm execution has ended before releasing them. Use
`release` for existing resident manual references; repeating `load,...,unload`
does not release those references.

`keepelf` retains in-memory ELF headers for manual images.
`borrowstack` runs the module on the interrupted thread's own stack (the 1.6.1 and
earlier default). It leaves module frames in the target thread's stack and skips the
EL0 stack wipe; use it only for modules that need the historical behaviour.
`force` only skips safe-point heuristics. **The restore tail overwrites x16/IP0:
use a cooperative boundary where x16 is dead.** The syscall allowlist cannot prove
this or the absence of held locks. Manual loading requires every dependency to
already be loaded and remain resident. Module-local ELF TLS is registered in libc's
dynamic TLS table when the supported bionic entry points are present, so libc owns the
per-thread blocks, DTV and resolution; older systems fall back to per-thread anonymous
blocks behind a private pthread key. Either path marks the image `nodelete=tls`; the
image is not registered with bionic soinfo. Full C++/JNI loader integration is unsupported.
See [implementation and limits](IMPLEMENTATION.md).

Images marked `nodelete=emutls`, `nodelete=tls` or `nodelete=elf` cannot be released while their
target mm is alive. Let the target process exit, then `reap` and confirm
`quiesce=idle` before unloading the module. Emutls entries absent from dynsym
cannot be identified automatically; callers still own module lifetime safety.

Before unloading, issue `quiesce`. For resident manual images, drain every
reference using `images` / `release`, after stopping module threads and callbacks.
Then:

```sh
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf reap
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf quiesce
# Continue only after quiesce=idle:
adb shell /data/local/tmp/kpatch "$KEY" kpm unload kclf
```

Automated app regression installs/restarts this test app and loads/drains the KPM:

```powershell
.\test\app\device-test.ps1 -SuperKey (Read-Host 'KernelPatch superkey') -Serial '<SERIAL>' -Backend manual -Repeat 10
# Use -Backend linker for bionic; -Apk / -Kpm select custom outputs.
```
