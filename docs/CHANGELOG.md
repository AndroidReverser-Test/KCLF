# 更新记录 / Changelog

[文档目录 / Documentation](README.md) · [发布产物 / Releases](https://github.com/AndroidReverser-Test/KCLF/releases)

## 未发布 / Unreleased

- 去除 manual+ghost 的栈增长与 brk 定位信号（第十轮）：`expand_downwards()`
  与 `do_brk_flags()` 不再对与已安装叶相交的范围返回 `ENOMEM`，改由内核自己的
  `stack_guard_gap`/`mmap_min_addr`/`may_expand_vm()`/记账判定；成功后在提交点
  之后、缺页权限判定之前撤销内核实际覆盖范围的预留叶，`munmap` 后由既有
  `unmap_page_range()` after hook 恢复。`MAP_GROWSDOWN` 锚点的“自己的 VMA 起点”
  不再能回答区间查询；已知地址增长标定与真实空洞一致（methods 0/2
  `expanded=1`，method 1 的 `process_vm_readv` 仍不扩展）。`yield=0`、非 `LIVE`
  reservation 窗口、其他 mm 与撤销失败保持 fail-closed。完整批次 30 个 mode 4
  步骤零候选、驻留遍历 3/3 零候选且 mode 1 仍 8/8、基线同一装置 3/3 找回 8 页；
  未新增 VMA/文件/fd/线程/syscall/hook 符号，加载日志新增只读字段 `growth=1`。见
  [栈增长与 brk 提交点准入](VMA_LESS_STACK_GROWTH_YIELD.md)。
- 去除 manual+ghost 的原地 mremap 扩展定位信号（第九轮）：`vma_expandable()`
  内部的 `get_unmapped_area(MAP_FIXED)` 不再对与已安装叶相交的请求返回 `EINVAL`，
  无效 `MAP_TYPE` 的固定请求与空洞一样由 `do_mmap()` 返回 `EINVAL`、NOREPLACE
  相交由内核返回 `EEXIST`。真正的提交点 `__vma_adjust()`（`vma_merge()` 与
  `mremap()` 的 `vma_adjust()` 都经过它）after hook 在返回 EL0 前撤销内核实际
  覆盖范围内的预留叶，`munmap` 后由既有 `unmap_page_range()` after hook 恢复；
  失败的 adjust 不触碰 reservation，撤销失败置 `ghost_broken`。没有可验证
  `__vma_adjust()` ABI 的内核（6.6+ 已移除该函数）保留同步拒绝。普通 App 的
  原地扩展扫描在完整批次 171 个启用轮次中零候选，基线构建同一静默镜像 3/3 轮
  找回全部 8 页；未新增 VMA/文件/fd/线程/syscall。见
  [原地扩展准入](VMA_LESS_APP_SELF_CHECK_EXPAND_YIELD.md)。
- 去除 manual+ghost 的非固定 remap 定位信号（第八轮）：`copy_vma()` 不再对
  与已安装叶相交的目的区间返回 NULL，而是和 mmap 一样先让内核创建目的 VMA，
  在 `copy_vma()` 返回后、`move_page_tables()` 之前撤销该范围的预留叶，
  `munmap` 后由既有 `unmap_page_range()` after hook 恢复。完整 PMD/PUD 目的
  的已清空叶表通过 per-reservation 一次性 token 经 `free_pgd_range()` 释放，
  避免内核表级迁移对预留表项 `WARN_ON_ONCE`；非本框架的非空 PTE 会拒绝准入。
  没有 yield 能力的内核保留整窗拒绝。普通 App 的
  `MAYMOVE|DONTUNMAP` 范围搜索在完整批次 171 个启用轮次中零候选、0 次范围
  拒绝；未新增 VMA/文件/fd/线程/syscall/hook 符号。见
  [非固定 remap 目的准入](VMA_LESS_APP_SELF_CHECK_REMAP_YIELD.md)。
- 去除 manual+ghost 的非固定 hint 绕行（第七轮）：有可验证
  `unmap_page_range()` 时，有效 `MAP_TYPE` 的非固定请求不再在
  `get_unmapped_area()` 后被搬到预留窗口之后；内核选中的地址原样交给
  `mmap_region()`，只有内核真正创建 VMA 后才撤销该范围内框架拥有的 PTE，
  `munmap` 后由 `unmap_page_range()` after hook 恢复。内核拒绝时预留不变并返回
  自己的错误码；普通 App 的 hint 空洞搜索在静默驻留批次中零候选。没有
  `unmap_page_range()` 的内核保留整窗改址、defer/回滚和同步 `EEXIST` 回退。
  未新增 VMA/文件/fd/线程/syscall/hook 符号。见
  [非固定映射放行与 hint 绕行去除](VMA_LESS_NONFIXED_YIELD.md)。
- 放行有效映射并撤销 manual+ghost 的预留叶（第六轮）：冲突的固定请求在
  `mmap_region()` 入口交给内核；内核真正创建 VMA 后保留调用方映射，撤销该范围内
  框架拥有的 PTE，`munmap` 后由 `unmap_page_range()` after hook 恢复。内核拒绝
  时返回自己的错误码，预留不变；暂停叶不再由 ghost 别名服务，syscall 访问回落到
  正常用户内存路径。没有 `unmap_page_range()` 的内核保持第四轮文件回滚和同步
  `EEXIST` 回退。普通 App 的范围查询不再得到 `EEXIST`，完整批次零候选；原生夹具
  8/8 轮通过，3×4×64 分配器回归无告警。未新增 VMA/文件/fd/线程/syscall/hook
  符号。见[有效映射放行与预留撤销](VMA_LESS_VALID_MAPPING_YIELD.md)。
- 随机化 manual+ghost 的镜像选址（第五轮）：每个 VMA-less reservation 从
  `[mmap_base, TASK_SIZE)` 中随机取页作为起点，向上 first-fit 能容纳整个
  reservation 的空洞；4 次随机尝试，失败时回落旧地址。范围停在 `mmap_base`
  以上，因为 top-down 分配器的上界就是它，随机化不改变普通 `mmap()` 的地址语义，
  也不会把窗口放进内核选址区间后产生 `-ENOMEM` 新特征。窗口上方 64 MiB 内存在
  VMA 时跳过，避免栈扩展被 `ghost_stack_before()` 拒绝；该 guard 只是偏好，
  退化布局仍按旧地址加载。未新增 VMA/文件/fd/线程/syscall。真机 10 个新进程的
  公开 64 页窗口自检零候选，地址 10/10 不同；分配器回归、32 GiB 分配和栈递归
  均通过。见[随机化镜像选址](VMA_LESS_RANDOMIZED_PLACEMENT.md)。
- 去除 manual+ghost 的 `mmap_file()` 晚期失败特征（第四轮）：无普通 VMA 的
  文件固定请求不再由 guard 预测结果，而是在最终准入处交给内核；defer 的
  `vm_flags` 带 `VM_MIXEDMAP`，避免普通 VMA 上的 special PTE 触发
  `Bad page map` 并阻止与邻居合并。内核的拒绝（Binder 所有权、驱动检查、
  写封印、`F_SEAL_FUTURE_WRITE`、RLIMIT/分配失败）原样返回，与空洞一致；
  内核接受时用 `do_munmap()` 回滚并仍返回 `EEXIST`，被清理的 ghost 叶由
  `unmap_page_range()` after hook 和准入 after hook 恢复。普通 App 的
  跨进程 Binder fd 空洞扫描在完整真机批次中零候选，`kernel_alerts=[]`。
  匿名请求保持同步拒绝并复现 `may_expand_vm()`；未新增
  VMA/fd/线程/syscall。见[晚期失败去除](VMA_LESS_LATE_MMAP_FAILURE_REMOVAL.md)。
- 去除 manual+ghost 的 `mmap_region()` 早期失败特征（第三轮）：guard 在返回
  `EEXIST` 前按内核顺序复现写封印 `EPERM`、`may_expand_vm()` 的 `ENOMEM`
  （含 `count_vma_pages_range()` 回退）和无普通 VMA 的 memfd
  `F_SEAL_FUTURE_WRITE` `EPERM`。普通 App 的写封印 memfd 单次范围查询和
  RLIMIT 探针在 ghost 页上与空洞返回相同错误，真机模式 1/2/5 均为
  `no_signal_in_range`。已知地址匿名固定映射的 `EEXIST` 仍是固有残余；未新增
  VMA/fd/线程/syscall。见[早期失败去除](VMA_LESS_EARLY_MMAP_FAILURE_REMOVAL.md)。
- 去除 manual+ghost 的选址特征（第一轮）：无效 `MAP_TYPE` 的非固定请求不再
  触发 ghost 冲突，由 `do_mmap()` 返回普通空洞的 `EINVAL`；
  `MAP_FIXED`/`MAP_FIXED_NOREPLACE` 只与已安装 PTE 的 extent 冲突，随机 pad
  和段间空洞按普通空洞处理。已安装 leaf、非固定分配、stack/brk 和 `copy_vma`
  的保护不变，未新增 VMA/文件/fd/线程/syscall。真机 App 自检在镜像驻留时
  不再产生候选。见[选址特征去除](VMA_LESS_ADDRESS_FEATURE_REMOVAL.md)。
- 进一步把固定请求的判定整体移到 `mmap_region()`：`get_unmapped_area()` 不再
  检查带有效 `MAP_TYPE` 的固定请求，先让 `do_mmap()` 完成 `NOREPLACE`、类型、
  文件权限和文件操作检查。只写 fd、共享写只读 fd、`MAP_SHARED_VALIDATE` 等
  在空洞上会失败的请求，在 ghost 已安装页上得到完全相同的错误码；只有
  `MAP_PRIVATE|MAP_ANONYMOUS` 一类会在空洞上成功的固定请求仍返回 `EEXIST`。
  非固定 hint、stack/brk、`copy_vma` 和窗口保护不变，未新增内核对象。
- 修复 `vma_expandable()`/`check_brk_limits()` 的无效 `MAP_TYPE` 固定请求绕过：
  `mremap` 原地扩展曾能把放在 pad 页上的普通 VMA 扩到已安装 leaf 上并读取隐藏
  镜像（真机读到 ELF 头）。冲突时按 `do_mmap()` 的错误优先级返回与空洞一致的
  `EEXIST`（`NOREPLACE` 且与 VMA 相交）或 `EINVAL`，内部校验 fail-closed，
  不再泄漏镜像内容。
  见[固定 mmap 选址顺序去除](VMA_LESS_FIXED_MMAP_ORDERING.md)。

## 1.7.1（2026-12-05 接续优化）

- 页表权限修改和回收统一使用每 chunk 一次的内核 visitor，修复 KP 地址翻译器
  无法找到 PROT_NONE PTE 的问题。先验证完整区间再改权限，部分失败也刷新已清除范围。
- BTF 验证支持 Android 5.15 四参数 `do_brk_flags`；保留三/五参数布局和未知 ABI 拒绝。
- 修复旧 KP hook 覆盖 `free_pgd_range` 入口后触发的 ARM64 BTI 异常，使用保持 LR 的汇编转接。
- native TLS 从 linker 指令验证 32/40 字节 TlsSegment 和全局偏移，移除猜测偏移。
  表读取持 bionic rwlock 并阻塞信号，注册前发布保留标记，避免失败时释放已注册模板。
- native 准备失败但清理未完成时，保留四类状态/代码映射句柄交给共同清理重试，
  阻止 legacy 回退覆盖尚在使用的所有权。
- 旧 bionic 的大对齐/first-byte skew 采用 libc 所有的带 padding TLS 块，保留专用对齐
  resolver 到进程退出；不额外占 pthread key，继续由 libc 回收线程块。
- 增加旧/新 native TLS、失败所有权和布局负例测试；23 个主机套件，七组 MM ABI
  profile，真实 5.15/6.1 BTF，以及当前 5.15 的内存、manual/linker、TLS 和回退实测。

详见[接续审计与证据](MEMORY_CONTINUATION_1.7.1.md)。6.x 的最终构建尚未进行新一轮真机复测。

## 1.7.0（2026-12-05 内存优化）

- 保留 VMA-less 默认方案，重构为独立 reservation、分块 backing、leaf 元数据和
  FREE/LIVE/MUTATING/RETIRING 状态机。每 chunk 一次页表安装，二分查找访问，
  全局 backing 默认限额 256 MiB，probe 输出 ghost_bytes/ghost_busy。
- 回滚只撤销本次安装；清除 owned PTE 并完成用户 TLB 失效后才 vfree。
  使用内核 gather/free/finish 回收空表，保护相邻 VMA/ghost 的共享中间页表。
- 通过 mmu_notifier 保留 mm_count，以短暂 mm_users 支持操作；任务退出/exec
  只移交句柄，reaper 等共享 mm 最后退出后回收。修复 pin 计数丢失和槽位提前复用。
- 地址搜索检查所有 VMA/PTE，不再把 mmap_base 当作内核预留。
  guards 覆盖架构/文件选址、fixed/noreplace、stack/brk、mmap_region/copy_vma
  及页表释放，补上 LTO 分发函数覆盖不足的问题。
- 校验 5.x/6.x 的 BTF 原型和布局，支持新旧 callback、TLB gather、brk、选址 ABI；
  验证 MAIR 和 PFN，处理 PROT_NONE、越界与 hole，拒绝不支持的 LPA2/PA 格式。
- quiesce 等待 prep/reclaim 线程自行退出且 PID 脱离，避免旧 KP 的 RCU 卸载入口
  调用 kthread_stop 触发告警。PTE 所有权异常保留资源并报错，shutdown 不无限等待。
- 新增完整 production allocator 的 ASan/UBSan 故障测试、六组内核 ABI profile、
  4K/16K/64K 页模型及设备并发 mmap/mremap 回归。能力缺失继续使用既有 VMA 后端。

详见[内存优化报告](MEMORY_OPTIMIZATION_2026-12-05.md)和
[VMA-less 实现](VMA_LESS_MAPPING.md)。当前 6.1 真机验证不能替代其他 5.x/6.x 设备认证。

## 1.6.7

- 新建 shmem 文件统一命名为 `memfd:` 后接随机 9–19 个小写 ASCII 字母
  （`a-z`）；共享分段和私有回退使用同一个生成函数，已有镜像复用名称。
  Name new shmem backing files with `memfd:` plus 9–19 random lowercase ASCII letters.
- 修复 Linux 6.3 起 GUP 标志重排导致的私有 COW 写入失败。优先从 BTF 的
  enum/enum64 读取 `FOLL_WRITE` / `FOLL_FORCE`，缺少枚举时使用 5.x–6.2 / 6.3+
  基线；拒绝不完整、冲突或非法值。`probe` 显示所选标志和来源。
  Select GUP flags from BTF or the running kernel version instead of hard-coding 0x11.
- 补充 5.8 以前 `use_mm` / `unuse_mm` 成对符号回退；修正
  `kthread_should_stop` 返回类型为 `bool`。兼容范围仍仅限 Linux 5.x / 6.x。
  Resolve the pre-5.8 mm accessor pair and use the exact worker-stop return type.
- 补充命名边界、厂商 BTF 回移、目标/worker 写入和旧接口回归；App 自检示例
  同时识别新名称与历史十六进制名称。设备脚本使用区分大小写的匹配。
  Extend host/device checks and preserve historical self-check archive support.

兼容性分析、验证范围和产物记录见 [1.6.7 兼容性报告](COMPATIBILITY_1.6.7.md)。

## 1.6.6

- 模块本地 ELF TLS 优先注册到 bionic 动态 TLS 表：不再创建 pthread key、TLS 专用
  匿名状态/模板映射或自定义 TLSDESC resolver。libc 分配每线程块并写入 DTV，线程退出
  由 `__free_dynamic_tls` 回收，普通 App 看到的 TLS 足迹与 `dlopen` 加载一致。
  Register module-local ELF TLS in bionic's dynamic TLS table: no pthread key,
  TLS-specific anonymous state/template mapping or custom TLSDESC resolver. libc
  allocates per-thread blocks and DTV entries, and reclaims them at thread exit, so
  the observable TLS footprint matches a dlopen()ed library.
- 初始化代码和状态只在请求窗口内映射，完成后解除；descriptor 参数使用目标堆上的
  单个分配块，布局与 linker 的 `TlsDynamicResolverArg` 一致。
  Keep initializer/state pages only for the request window; allocate descriptor
  arguments in one target-heap block with the linker's layout.
- 仅在找不到或无法校验 bionic 内部入口时回退到旧 EL0 运行时；`images` 输出区分
  `tls=native` 与 `tls=pthread-key`。设备回归增加原生与 `dlopen` 基线足迹对照，
  以及耗尽全部 pthread key 后仍可加载 TLS 的检查。
  Fall back to the legacy EL0 runtime only when the bionic entry points cannot be
  discovered/validated; `images` reports `tls=native` or `tls=pthread-key`. Device
  regression compares the native footprint with a dlopen() baseline and loads TLS
  with every pthread key already allocated.

## 1.6.5

- 修复 TLS 私有代码页按整页读取短汇编代码块的越界读取；代码复制携带实际长度。
  Bound private TLS code copies by the assembly blob size, including 16K/64K pages.
- 准备线程移到模块初始化时创建，提交/取消用 `mmput_async`，兼容旧宿主 RCU 控制回调。
  Create the worker during initialization and release preparation mm references asynchronously.
- 保留 munmap 失败和代码槽锁竞争时的资源所有权；共享布局失败回退前重新解析源 ELF。
  Preserve ownership across failed cleanup and rebuild ELF geometry before private fallback.
- 检查完整文件写入区间、代码槽溢出/重叠；补全 task_work_add BTF 参数和返回类型校验，
  拒绝存在但无法解析的函数原型。增加故障回归，统一入口运行 21 组主机测试。
  Validate file/slot ranges and BTF prototypes; expand the unified host runner to 21 suites.

本轮实机与能力边界见 [1.6.5 审计](AUDIT_1.6.5.md)；下面的 tmp 文件加载及共享映射
实现一并纳入当前版本。

- `manual` + `/data/local/tmp` 镜像改为**系统映射包络（SME）**：每次加载生成
  随机 `memfd:<128-bit hex>` 合成文件，每个 PT_LOAD 独立页对齐区间，所有段用
  `MAP_SHARED` 与最终权限（`r--s`/`r-xs`/`rw-s`）映射；不再是私有 `r-xp`。
  Stage every tmp module in a randomly named anonymous file and map each PT_LOAD
  `MAP_SHARED` with its final protection (SME), so `/proc/<pid>/maps` no longer
  carries the module basename or a private executable module page.
- ELF 头在写入镜像文件时清零（`keepelf` 例外）；可写 `.bss` 尾部写零页，
  只读尾部保持空洞；TLS runtime 与每请求跳板占用文件末尾随机槽位。
  Scrub the ELF headers in the file, materialize writable tails, and give the TLS
  runtime and each trampoline a page slot in the same file.
- 共享映射不可用时按构建策略处理：默认兼容回退私有 memfd 布局并显示
  `shared=no`，`-DKCLF_SME_FALLBACK=0` 为拒绝加载的严格模式。
  Fall back to the private layout by default, or reject with the strict build option.
- `probe` 增加 `sme=shared policy=...`；`images` 输出 `backing=memfd|file` 与
  `shared=yes|no`。新增 `test_stage_plan.py`，扩展 file-backing/TLS 主机回归与
  `device-test.ps1 -TmpSource` 的证据检查。
  Report the envelope in `probe`/`images`; add staging-plan host coverage and
  device evidence checks.
- 详细设计、实现记录与残余风险见
  [映射布局设计](MAPPING_LAYOUT_DESIGN.md)。
- `manual` 自动加载 `/data/local/tmp/` 下可读 SO：使用目标凭据创建 tmpfs 快照，
  镜像、TLS 和跳板共享后备文件；覆盖源文件删除后的重入、release 与退出回收。
  Automatically stage readable tmp-path modules in a retained target-credential tmpfs file.
- 可选接口采用精确符号与 BTF 原型校验，已知 5.x–6.16 ABI 可无 BTF 使用；
  缺少接口或遇到未知 ABI 时保持普通路径可用。详见 [兼容性与验证](TMP_SO_LOADING.md)。
- 修复部分 Android 5.15 内核缺少 `find_vma` 时 non-dumpable 目标无法准备的问题；
  通过明确的三参数 `find_vma_prev` ABI 保留 BTF 校验和加锁 VMA 回退。
  Retain the locked VMA fallback through `find_vma_prev` when `find_vma` is absent.
- `probe` 显示实际 VMA accessor，PT_LOAD 映射失败显示段号、权限和访问策略提示；
  增加 non-dumpable App 与 accessor 缺失回归。
  Report the selected accessor and mapping errors; add non-dumpable regression.

复现、路径权限与验证结果见 [HybridCLR 加载失败分析](HYBRIDCLR_LOADING_FIX.md)。

## 1.6.4

- 修复 worker 引用释放、槽位回收、取消与回滚之间的所有权竞争。
  Fix worker reference release and ownership across slot reuse, cancellation and rollback.
- 修复无 BTF 的借用 mm、目标凭据/remote-mm 能力回退及 provider 文件引用泄漏。
  Correct borrowed-mm access, worker capability fallback and provider file cleanup.
- 四槽轮询，按 mm 串行处理 manual 事务；增加故障、取消和跨后端排队回归。
  Add round-robin service, per-mm manual serialization and fault/cancellation regression.
- 文档统一归入 `docs/`，README 保留快速开始和入口。
  Consolidate documentation under `docs/` and simplify the README.

验证范围与剩余限制见 [1.6.4 审计 / Audit](AUDIT_1.6.4.md)。

## 1.6.3

Provider ELF 元数据优先从文件读取；BTF direct walker 保留路径、偏移和权限，
无法重开的文件使用 resident-only 回退。新增文件 view 回归。
Read provider metadata from files, retain direct-walker metadata and use resident-only fallback.
See [兼容性报告 / Compatibility](COMPATIBILITY_1.6.3.md).

## 1.6.2

准备阶段移至借用目标 mm 和凭据的 worker；默认使用独立临时栈，`borrowstack` 为显式选项。
Move preparation to a worker with the target mm/credentials and default to a dedicated transient stack.

## 1.6.1

可执行 PT_LOAD、跳板和 TLS 代码页使用模块文件的私有映射，直接采用最终权限。
Use private module-file mappings with final permissions for executable segments, trampolines and TLS code.

## 1.6.0

加入模块本地 PT_TLS/TLSDESC、NODELETE 生命周期、TLS 夹具和回退回归。
Add module-local ELF TLS, NODELETE lifetime rules and TLS/fallback regression.
See [兼容性报告 / Compatibility](COMPATIBILITY_1.6.0.md).

## 1.5.7

支持完整长符号名匹配，识别本地 emutls 并保留其生命周期。
Support full long-symbol matching and local emutls lifetime handling.
See [兼容性报告 / Compatibility](COMPATIBILITY_1.5.7.md).

## 1.5.6 / 1.5.5

内核 ABI、BTF 结构解析与兼容性验证记录。
Kernel ABI, BTF layout parsing and compatibility validation:
[1.5.6](COMPATIBILITY_1.5.6.md) · [1.5.5](COMPATIBILITY_1.5.5.md).
