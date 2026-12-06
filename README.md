# KCLF

Kernel Controlled Loading Framework — Android ARM64 / KernelPatch KPM

1.7.1 继续完善 VMA-less 内存机制：修复 PROT_NONE 回收、批量页表遍历、
Android 5.15 brk ABI、旧 KernelPatch 的 BTI 入口兼容及 Android 13 native TLS。
实现、设备故障定位和验证范围见[接续审计报告](docs/MEMORY_CONTINUATION_1.7.1.md)。
5.x/6.x 按能力和 ABI 选择后端；本轮真机为 5.15，6.1 有历史实测和本轮 BTF 验证。
manual+ghost 的 MM guards 另外加固了选址可观测面：无效 `MAP_TYPE` 请求与
普通空洞一样返回 `EINVAL`；带有效 `MAP_TYPE` 的固定请求在
`get_unmapped_area()` 阶段不检查，先让 `do_mmap()` 完成类型/权限/文件校验，
只在 `mmap_region()` 创建 VMA 前拒绝已安装页；无效类型的固定请求仍按已安装页
检查，并按内核优先级返回与空洞一致的 `EEXIST`/`EINVAL`，避免 `mremap` 原地
扩展读取隐藏页。第三轮进一步在 `EEXIST` 前复现写封印 `EPERM`、
`may_expand_vm()` 的 `ENOMEM` 和无普通 VMA 的 memfd
`F_SEAL_FUTURE_WRITE` `EPERM`，普通 App 的写封印范围查询和 RLIMIT 探针
不再能区分 ghost；真机模式 1/2/5 均为 `no_signal_in_range`。第四轮把无普通
VMA 的文件固定请求整体交给内核判定：Binder 所有权、驱动检查等
`mmap_file()` 失败返回与空洞相同的 errno，内核接受时用 `do_munmap()` 回滚并
返回 `EEXIST`，普通 App 的 Binder fd 空洞扫描在静默驻留期间零候选。
第五轮把 manual+ghost 的预留窗口从固定的 `mmap_base` first-fit 改为
`[mmap_base, TASK_SIZE)` 内的随机起点，再找能容纳整个 reservation 的空洞；
公开的“linker 上方 64 页窗口”自检在真机 10 个新进程中零候选，普通 `mmap()`
地址语义和错误码不变。第六轮让内核真正创建的有效固定映射保留给调用方：
`mmap_region()` 不再提前返回 `EEXIST`，成功后只撤销该范围内的预留 PTE，
`munmap` 后由 `unmap_page_range()` after hook 恢复。普通 App 的主动范围搜索
在 198 个启用轮次中零候选、0 次冲突；没有 `unmap_page_range()` 的内核保持
第四轮文件回滚和同步 `EEXIST` 回退。第七轮把同一放行规则扩展到有效非固定
映射：不再为避开预留窗口而改 hint，内核真正创建 VMA 后才撤销重叠叶，
`munmap` 后恢复；普通 App 的 hint 空洞搜索在真机完整批次中零候选。没有
`unmap_page_range()` 的内核仍保留旧改址保护。第八轮让 `mremap` 的
`copy_vma()` 走同一最终准入：非固定 `DONTUNMAP` hint 落在预留内时保留内核创建
的调用方 VMA，`copy_vma()` 返回后先撤销该范围叶、再移动页表，不再用 `ENOMEM`
暴露 reservation；完整 PMD/PUD 目的的空表通过一次性 token 释放，避免内核表级
迁移对预留表项告警。普通 App 的 remap 范围搜索在完整批次 171 个启用轮次中
零候选、0 次范围拒绝。第九轮把同一准入扩展到原地 `mremap` 扩展：
`vma_expandable()` 的 `MAP_FIXED` 选址不再由框架拒绝，内核在
`__vma_adjust()` 真正覆盖范围后、返回 EL0 前撤销该范围的预留叶，`munmap`
后恢复；无效 `MAP_TYPE` 的错误码仍由内核给出，同样请求在空洞与 reservation
上一致。普通 App 的原地扩展扫描在完整批次 171 个启用轮次中零候选，基线构建
同一静默镜像 3/3 轮找回全部 8 页。第十轮去除最后两个 VMA 扩展定位信号：
`expand_downwards()`（栈向下扩展）与 `do_brk_flags()`（brk 移动）不再对与已
安装叶相交的范围返回 `ENOMEM`，而是让内核自己的检查决定，成功后在提交点之后、
缺页权限判定之前撤销内核实际覆盖范围的叶，`munmap` 后由既有 after hook 恢复。
普通 App 的 `MAP_GROWSDOWN` 增长扫描在完整批次 30 个 mode 4 步骤中零候选，
基线构建同一装置 3/3 驻留遍历各找回 8 页；已知地址增长标定与真实空洞一致。
见
[第一轮](docs/VMA_LESS_ADDRESS_FEATURE_REMOVAL.md)、
[第二轮](docs/VMA_LESS_FIXED_MMAP_ORDERING.md)、
[第三轮](docs/VMA_LESS_EARLY_MMAP_FAILURE_REMOVAL.md)、
[第四轮](docs/VMA_LESS_LATE_MMAP_FAILURE_REMOVAL.md)、
[第五轮](docs/VMA_LESS_RANDOMIZED_PLACEMENT.md)、
[第六轮](docs/VMA_LESS_VALID_MAPPING_YIELD.md)、
[第七轮](docs/VMA_LESS_NONFIXED_YIELD.md)、
[第八轮](docs/VMA_LESS_APP_SELF_CHECK_REMAP_YIELD.md)、
[第九轮](docs/VMA_LESS_APP_SELF_CHECK_EXPAND_YIELD.md)与
[第十轮](docs/VMA_LESS_STACK_GROWTH_YIELD.md)。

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
- 1.7.1 实测为 Xiaomi 13 / Android 13 / Linux 5.15.74 / 4K / 39 位用户 VA /
  KernelPatch 0.12.0。第七轮的非固定映射放行与第十轮的栈/brk 提交点准入在
  Pixel 6 / Android 16 / Linux 6.1.134 / 4K 上完成真机验证；其他内核、16K/64K
  真机和 legacy mmap 布局尚未验证。
  Current device validation covers Xiaomi 13 / Android 13 / Linux 5.15.74 and
  the round-seven and round-ten Pixel 6 / Android 16 / Linux 6.1.134 checks.
  Other kernels, 16K/64K devices and legacy layouts are not certified.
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
| 选址特征去除 / Address feature removal | [第一轮](docs/VMA_LESS_ADDRESS_FEATURE_REMOVAL.md) · [第二轮](docs/VMA_LESS_FIXED_MMAP_ORDERING.md) · [第三轮](docs/VMA_LESS_EARLY_MMAP_FAILURE_REMOVAL.md) · [第四轮](docs/VMA_LESS_LATE_MMAP_FAILURE_REMOVAL.md) · [第五轮](docs/VMA_LESS_RANDOMIZED_PLACEMENT.md) · [第六轮](docs/VMA_LESS_VALID_MAPPING_YIELD.md) · [第七轮](docs/VMA_LESS_NONFIXED_YIELD.md) · [第八轮](docs/VMA_LESS_APP_SELF_CHECK_REMAP_YIELD.md) · [第九轮](docs/VMA_LESS_APP_SELF_CHECK_EXPAND_YIELD.md) · [第十轮](docs/VMA_LESS_STACK_GROWTH_YIELD.md) |
| 架构、实现和限制 / Architecture and limits | [IMPLEMENTATION](docs/IMPLEMENTATION.md) |
| ELF TLS 回归 / ELF TLS regression | [TLS_TESTING](docs/TLS_TESTING.md) |
| 1.6.7 兼容性与验证 / Compatibility and validation | [COMPATIBILITY](docs/COMPATIBILITY_1.6.7.md) |
| 版本与历史报告 / Changes and historical reports | [CHANGELOG](docs/CHANGELOG.md) · [文档目录 / Index](docs/README.md) |

许可证 / License: [GPL-2.0](LICENSE)
