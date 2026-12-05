# 1.7.1 内存机制接续审计与验证

日期：2026-12-05。基线：`d872c1d5681e981a7f757955b4a5a06f67daf538`。
本轮继续现有 VMA-less 方案，修改限于嵌套仓库 `kpms/kclf`。
父仓库已有修改保留；未提交、未发布。

## 结论

原实现仍有影响可靠性的缺陷：PROT_NONE 页面无法可靠恢复/释放，Android 5.15 的
四参数 brk ABI 未覆盖，旧 KernelPatch hook 入口在 BTI CPU 上可触发内核异常，
native TLS 假设了单一 bionic 布局。对应实现和回归测试已补齐。

分配保留有上限的 reservation/chunk 模型、全局 backing 配额、pin 状态机和
mm notifier 生命周期。页表安装、保护、回收统一按 chunk 遍历；正常回收先清 PTE、
完成 TLB 失效，再归还 backing。异常所有权仍保留资源并报错，不强行释放可能被引用的页。

当前 5.15 真机通过最终构建的内存、manual、linker、TLS 回归。5.x/6.x 的已知
ABI 通过模型及真实 BTF 校验；**最终构建没有完成新一轮 6.x 真机复测**，不能据此
声称所有厂商内核、页大小或配置都已认证。此前 Pixel 6 / 6.1 的运行证据见
[1.7.0 报告](MEMORY_OPTIMIZATION_2026-12-05.md)，其二进制与本次不同。

## 框架与分配机制

- `kclf.c` 管理请求、准备 worker、task_work 和排空；worker 借用目标 mm。
- `kclf_manual.c` 分配 ELF 镜像并完成依赖、重定位、TLS 和镜像生命周期管理。
- `kclf_exec.c` 管理参数/栈、跳板、EL0 调用及完成清理。
- `kclf_ghost.c` 管理地址窗口、vmalloc backing、leaf 所有权、访问 pin 和回滚。
- `kclf_ghost_mm.h` 用 BTF 验证内核布局/原型，维护 mm notifier 和 MM guards。

默认最多 128 个 reservation，单窗口最多 192 MiB，每 chunk 最多 1 MiB、最多
192 块，全局 backing 最多 256 MiB。backing 在 mmap 写锁外分配；物理页不要求
连续。leaf 每页 24 字节，4K 页时约占 backing 的 0.59%，此外还有 chunk、notifier
和内核页表开销；256 MiB 是 backing 限额，并非所有内存的总额。
具体状态机与约束见 [VMA-less 实现](VMA_LESS_MAPPING.md)。

## 修复与依据

| 问题 | 修改 | 验证 |
| --- | --- | --- |
| KP `pgtable_entry()` 对 PROT_NONE 返回 NULL | 保护/清理改用内核 `apply_to_page_range` visitor，覆盖 VALID 位为零的 owned PTE | 修正 mock 后先复现旧版失败，再验证权限恢复、直接释放、最终 mm exit |
| 每页重复查表、保护中途失败 | 每 chunk 一次 visitor；完整预检后再更新权限；缓存 PTE 指针只在同一次 mmap 锁内使用 | 断言 chunk 调用次数、跨块修改及故障注入 |
| 清理只完成一部分时可能遗漏失效 | 记录实际清除范围，遍历失败仍刷新这部分 TLB；foreign PTE 不覆盖，backing 保留重试 | 部分 walk 失败、ESTALE、脏 TLB 和回滚测试 |
| Android 5.15 brk 接口多一个 userfaultfd list 参数 | BTF 精确识别 3/4/5 参数原型，按实际参数数安装 hook | 当前 5.15 BTF：argc=4；保存的 6.1 BTF：argc=5；非法原型拒绝 |
| 被旧 KP hook 改写的 `free_pgd_range` 入口不能直接 BLR | 新增 `kclf_entry.S`，`bti c; ret x5` 保持 LR/x18/被调用方保存寄存器，使用 KP 同类转接方式 | 恢复崩溃日志定位；反汇编；后续真机回收、进程退出和卸载 |
| Android 13 与新 bionic TLS 布局不同 | 从 linker 指令交叉验证 soinfo TLS 偏移、32/40 字节 segment 及 count/table/generation/rwlock 偏移；不猜默认值 | 两种布局、偏移变化、缺失/矛盾证据测试；真实 linker 指令验证 |
| TLS 表可能被并发 dlopen 重分配 | 在 bionic rwlock 下读表，持锁阶段阻塞信号；注册后重新读取表 | mock 强制重分配；锁/信号平衡；原生设备 TLS |
| calloc 后失败/注册中断的所有权不明确 | 所有预检在 calloc 前；calloc 后直接构造元数据并注册；进入 linker 前写入非零保留标记 | 分配失败无发布；注册无 ID/后验失败保留；完成路径保留模板 |
| native 准备失败后回收未完成，兼容路径可能覆盖句柄 | 检查普通/ghost 状态页及代码页的四类残留所有权；有残留则交给共同清理路径重试 | 四类句柄逐项保留断言；无残留时才允许 legacy 准备 |
| 旧 bionic 不保证大对齐及 first-byte skew | 注册带 padding 的 libc TLS 块，在块内选择对齐位置，首次访问复制重定位后的模板；代码驻留至 mm exit | 64 KiB 对齐、指针初值、BSS、八线程、pthread key 耗尽、重复加载 |
| stripped linker 签名可能跳过 BTI/PAC 入口 | 保留可选 landing 指令，收紧 register 符号名匹配 | landing 单测；对真实 Android 13 linker 绕过 symtab 进行扫描 |

以 4K 页、1 MiB chunk 为例，保护/回收从 256 次 KP walker 入口调用变为 1 次内核
visitor 入口调用，实际 PTE 处理仍是线性复杂度。这是结构上的开销减少，未将其描述成
固定的性能倍数；本次没有用不同手机或温控状态下的耗时作性能对比。

ARM64 的 present 语义包含 PROT_NONE，可核对
[Linux 5.15 pgtable.h](https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/include/asm/pgtable.h)。
TLS 布局及表锁依据 [Android 13 TLS 类型](https://raw.githubusercontent.com/aosp-mirror/platform_bionic/android-13.0.0_r1/libc/private/bionic_elf_tls.h)、
[新 bionic TLS 类型](https://raw.githubusercontent.com/aosp-mirror/platform_bionic/master/libc/private/bionic_elf_tls.h) 和
[Android 13 注册实现](https://raw.githubusercontent.com/aosp-mirror/platform_bionic/android-13.0.0_r1/linker/linker_tls.cpp)。
旧分配器的页级对齐限制见 [Android 13 BionicAllocator](https://raw.githubusercontent.com/aosp-mirror/platform_bionic/android-13.0.0_r1/libc/bionic/bionic_allocator.cpp)。

### 本轮真实重启的定位

最初一次内存设备测试曾使手机重启。恢复后，从设备保存的 `last_kmsg_1` 中找到
测试进程 `15581 tls-host`、uptime `33878.559` 的异常：`ESR 0x36000002 -- BTI`，
PC 为 `free_pgd_range+0x0`，LR 和 task_work 清理链位于 KCLF。
这与测试时序和回收入口一致，因而修复的是内核调用入口兼容问题，并非通过关闭
VMA-less 或跳过回收绕过失败。原始日志保留在本地证据目录，未提交到仓库。
设备另有 Wi-Fi 启动期历史 BTI 日志，未将它们计为本次模块故障。

修复后的最终设备套件均核对 boot ID、内核告警及安全卸载。TLS 独立故障测试会
故意使其自建子进程 SIGABRT；这与载荷进程或内核意外崩溃区分记录。

## TLS 生命周期与开销

普通 `tls=native` 注册后释放初始化代码页和状态页，使用系统 TLSDESC resolver。
`tls=native-aligned` 仍由 libc 持有 DTV 并在线程退出时回收每线程分配，但每线程
额外保留 `alignment + 16` 字节的对齐余量，每个镜像保留一页 resolver 代码到 mm exit。
其首次访问阻塞信号并复制模板，后续访问保存 TLSDESC 要求的寄存器、调用系统 resolver
再加上块内偏移。它是旧 bionic 大对齐的兼容成本，不应宣称与普通 dlopen 的内存足迹完全相同。

EL0 初始化总代码为 2176 字节，仍可放入一个 4K 页。元数据使用单个 calloc 块，
大小为固定 896 字节加每个重定位 24 字节（普通）或 40 字节（对齐适配）。
已注册模块保持 NODELETE；不在可能仍被 libc 或其他线程访问时强行卸载模板。

## 产物与验证

普通构建：`kclf.kpm`，版本 `1.7.1`。

```text
SHA-256 e7db009218d90b199bd76158ba5c4e66936c74f658ba4bae31b0a4f19dc0b1a9
```

隔离回退构建：`build/memory-5x6x-20261205/fallback-final/kclf.kpm`。
只额外定义 `KCLF_TEST_NO_BTF` / `KCLF_TEST_NO_NOFAULT`，不用于替代普通产物。

```text
SHA-256 db19e13c306ac292ce7074bd4cb5c1d2ab1ba75442dba2198f0ba5c6bc064667
```

| 验证 | 结果与范围 |
| --- | --- |
| 严格 AArch64 GCC 构建 | `-Werror`；检查未解析符号与入口反汇编，未增加 libc/outline-atomic 依赖 |
| 主机 | 23 个套件通过，ASan/UBSan；七组 MM ABI，4K/16K/64K、新旧 callback |
| 真实 BTF | 当前 5.15 和保存的 6.1 均通过 allocator 初始化与 ABI 检查 |
| 当前手机 | Xiaomi 13，Android 13，5.15.74-android13，4K，39 位用户 VA，KP 0.12.0 |
| 内存压力 | 10 次加载/卸载 × 4 线程 × 64 轮，hint/fixed/mremap/相邻 unmap；每次 ghost_bytes/busy 归零，最终构建该次进程的 VmPTE 始终 80 KiB |
| 普通构建 App | manual/tmp/non-dumpable 与 linker 完整生命周期，各 Repeat=3；排队、取消、寄存器、复用、回收和卸载 |
| 普通构建 TLS | Repeat=3，107 项设备断言；含 inspector 与 dlopen 对照、key 耗尽和 App/native host |
| 回退构建 TLS | Repeat=2，89 项设备断言；无 BTF/nofault、poll 完成 |
| 回退构建 App | 可读 proc maps、manual/tmp、poll 的完整生命周期，Repeat=3 |

最终运行目录和 SHA-256 见[机器可读证据索引](EVIDENCE_MEMORY_1.7.1.json)。
原始设备日志、符号与 BTF 文件仅保存在本地 `build/` 下。

## 已知边界

- 同时没有可验证 BTF 布局、且目标 non-dumpable 导致 `/proc/<tgid>/maps` 不可读时，
  本设备的额外组合测试在准备阶段返回 snapshot `-2`；已清理并安全卸载。没有猜测
  mm/VMA 偏移或修改目标 dumpable/SELinux 来使测试通过。普通 BTF 构建对相同目标通过。
- 未知内核 ABI 关闭 ghost，未知 bionic 私有布局使用既有 pthread-key TLS 兼容路径；
  能力条件不满足时安全拒绝，不保证每个 5.x/6.x 厂商版本均可启用 VMA-less。
- 未连接 6.x 设备复测最终构建；16K/64K 当前是模型覆盖，非真实硬件结果。
- VMA-less 页不自动继承 fork，不具备标准匿名 VMA 的 GUP、rmap、swap/COW 语义。
  全局配额限制的是不可参与常规用户页回收的 backing；模块异步调用结束仍需调用方协调。
- 旧 KP 的卸载同步仍要求先 `quiesce=idle`；模块未排空时不能强制卸载。

## 复现入口

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
python3 test/run_host_tests.py
# Android fixtures: provide the NDK clang path explicitly.
python test/tls/build.py --clang /path/to/ndk/clang
# KCLF_SUPERKEY is supplied locally, never embedded in evidence.
python test/tls/device-test.py --serial SERIAL --repeat 3
python test/device_memory.py --serial SERIAL --clang /path/to/ndk/clang --repeat 10 --threads 4 --rounds 64
```

App 命令参数及安全卸载步骤见 [TLS 测试](TLS_TESTING.md) 和 [使用说明](USAGE.md)。
