# KCLF

Kernel Controlled Loading Framework — Android ARM64 / KernelPatch KPM

2026-12-05 已接续完成 VMA-less 内存重构：事务回滚、mm notifier 生命周期、
并发访问、MM 区间保护、页表回收及全局配额。实现与验证边界见
[内存优化报告](docs/MEMORY_OPTIMIZATION_2026-12-05.md)。
5.x/6.x 按能力和 ABI 选择后端；当前真机证据限于下述 6.1 设备。

KCLF 通过内核 `task_work` 借用目标线程，在 EL0 执行 SO 的构造与析构函数。
默认 `manual` 后端映射并重定位 ELF；可显式选择 `linker` 后端调用目标 bionic loader。
`manual` 可自动加载 `/data/local/tmp/` 下可读 SO，详见[后备文件与兼容性](docs/TMP_SO_LOADING.md)。

KCLF runs SO constructors and finalizers in a target ARM64 thread through kernel
`task_work`. It provides a manual ELF loader and an explicit bionic linker backend.
Target memory is mapped **VMA-less by default**: page-table entries exist for the
image, the transient region and the trampoline, but no VMA is created. A VMA-based
listing of `/proc/<pid>/maps` therefore contains only the target's own mappings.
Devices that cannot prove the page-table prerequisites fall back to the memfd/SME
or private file layout. Manual loading can stage readable `/data/local/tmp/`
modules automatically; see [backing files and compatibility](docs/TMP_SO_LOADING.md).

[下载 / Releases](https://github.com/AndroidReverser-Test/KCLF/releases/latest) ·
[文档 / Documentation](docs/README.md) · [使用 / Usage](docs/USAGE.md) ·
[VMA-less 映射 / VMA-less mapping](docs/VMA_LESS_MAPPING.md)

## 快速开始 / Quick start

在 Linux/WSL 中使用 GNU Make、AArch64 GCC/binutils 和 KernelPatch 源码构建：
Build on Linux/WSL with GNU Make, AArch64 GCC/binutils and KernelPatch sources:

```sh
make KP_DIR=/path/to/KernelPatch TARGET_COMPILE=aarch64-linux-gnu-
make test
adb push kclf.kpm /data/local/tmp/kclf.kpm
adb shell /data/local/tmp/kpatch "$KEY" kpm load /data/local/tmp/kclf.kpm
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf probe
```

`KEY` 是本地设置的 KernelPatch superkey；测试 App、加载命令和卸载步骤见[使用说明](docs/USAGE.md)。
Set `KEY` locally to your KernelPatch superkey. See [usage](docs/USAGE.md) for the test app, loading and unloading.

## 适用范围 / Scope

- 仅支持 ARM64 64 位目标和 Linux 5.x / 6.x；兼容性取决于运行时 ABI 和设备配置。
  ARM64 targets on Linux 5.x / 6.x only; runtime ABI and device configuration still apply.
- 1.7.0 实测为 Pixel 6 / Android 16 / Linux 6.1.134 / 4K / 39 位用户 VA /
  KernelPatch 0.12.0；5.15 的记录属于历史版本。其他内核、16K/64K 真机和
  legacy（bottom-up）mmap 布局未认证。
  Current device validation covers Pixel 6 / Android 16 / Linux 6.1.134 / 4K /
  39-bit user VA / KernelPatch 0.12.0; historical 5.15 results and host simulations
  do not certify other kernels, 16K/64K page sizes or the legacy bottom-up layout.
- VMA-less 映射在目标 `fork()` 后不继承；模块若要在子进程执行，需要在子进程
  重新加载。`quiesce=idle`（全部镜像已释放）仍是卸载前提。
  A VMA-less range is not inherited across `fork()`; load the module again in the
  child if it must run there. `quiesce=idle` (every image released) is still required
  before unloading.
- 需选择 x16 已无活跃值的协作边界，保持 manual 依赖驻留，并在 `quiesce=idle` 后卸载 KPM。
  Use a cooperative boundary where x16 is dead, keep manual dependencies loaded, and drain before KPM unload.

## 文档 / Documentation

| 内容 / Topic | 文档 / Guide |
| --- | --- |
| 构建、命令、测试 App / Build, commands, test app | [USAGE](docs/USAGE.md) |
| VMA-less 映射（默认后端）/ VMA-less mapping | [VMA_LESS_MAPPING](docs/VMA_LESS_MAPPING.md) |
| 架构、实现和限制 / Architecture and limits | [IMPLEMENTATION](docs/IMPLEMENTATION.md) |
| ELF TLS 回归 / ELF TLS regression | [TLS_TESTING](docs/TLS_TESTING.md) |
| 1.6.7 兼容性与验证 / Compatibility and validation | [COMPATIBILITY](docs/COMPATIBILITY_1.6.7.md) |
| 版本与历史报告 / Changes and historical reports | [CHANGELOG](docs/CHANGELOG.md) · [文档目录 / Index](docs/README.md) |

许可证 / License: [GPL-2.0](LICENSE)
