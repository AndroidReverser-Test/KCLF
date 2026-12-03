# KCLF 1.6.7：命名修改与 Linux 5.x / 6.x 兼容性

日期：2026-12-03。代码基线：`6552cd6`。证据索引见
[EVIDENCE_1.6.7.json](EVIDENCE_1.6.7.json)。

## 结论

新建后备文件的名称严格为 `memfd:[a-z]{9,19}`。`/proc/<pid>/maps` 通常显示
`/memfd:<名称> (deleted)`；前面的 `/` 和后面的 ` (deleted)` 是内核路径呈现，
不属于传给 `shmem_file_setup` 的名称。共享分段和私有回退使用同一个生成函数。
已驻留镜像再次增加引用时沿用原文件；创建新文件才重新随机生成。

框架具备跨内核适配机制，但不能承诺任意 Linux 5.x / 6.x 均能运行。
本轮修复了 6.3 起 GUP 标志重排的实际兼容缺陷，并补充旧 mm 接口回退。
范围仍为 ARM64、`5.0 <= kernel < 7.0`；不增加 4.x 或 7.x 支持。
当前产物在 Pixel 6 / Android 16 / Linux 6.1.134 / 4 KiB 上通过回归。
5.x、6.3+ 和 16/64 KiB 没有本轮真机认证；历史版本的设备结果不能替代本产物测试。

## 实现链路

1. `kclf.c` 管理控制命令、稳定 PID 引用、请求槽和生命周期。准备 worker 借用目标
   mm 和凭据进行可睡眠操作；能力不全时使用目标线程的 task_work 准备路径。
2. `kclf_manual.c` / `kclf_elf.c` 快照并解析 ELF64，安排 PT_LOAD、依赖、重定位、
   IFUNC 和初始化表。tmp 路径通过 `kclf_file.c` 合成 shmem 后备文件，每个段独立
   文件区间并采用最终权限；普通文件使用私有映射。文件引用由镜像和 VMA 管理。
3. `kclf_exec.c` / `kclf_codegen.c` 建立临时数据、栈和文件后备跳板，保存寄存器，
   在目标线程 task_work 的用户态返回边界调整 PC/SP。构造、析构及动态解析在 EL0 执行。
4. 完成 token 由 syscall 观察或可睡眠 poll task_work 读取，随后应用 RELRO、解除
   临时映射并提交镜像状态。取消、回滚、进程退出和 unload 均受引用与所有权检查约束。

## 本轮修改

### 名称

`stage_name` 从 KernelPatch 的 `get_random_u64()` 取长度和字母。后缀只使用 `a-z`，
长度含两端 9 和 19；缓冲区 26 字节容纳 6 字节前缀、最多 19 字母及 NUL。
不再将时间或栈地址混入名称。名称是显示元数据，不作为唯一 ID 或安全凭证；
随机质量取决于宿主的随机源，不能保证永不重名。

主机测试覆盖所有长度、26 个字母输入、零和最大随机值以及边界 canary；设备脚本
用 PowerShell `-cmatch` 区分大小写。App 自检示例新增小写格式支持，同时保留
历史 32 位十六进制格式与 `is_hex_memfd` 原有语义，以便回放历史证据。

### GUP 标志

旧代码对强制 COW 写入固定传入 `0x11`。上游 6.2 的 `FOLL_FORCE=0x10`，
6.3 移除 FOLL_TOUCH 后重排为 `FOLL_FORCE=0x08`，此时 `0x10` 表示 NOWAIT。
因此旧值在较新内核不能请求预期的强制写入，影响私有跳板、TLS 代码和只读段处理。
依据：[Linux 6.2 mm.h](https://raw.githubusercontent.com/torvalds/linux/v6.2/include/linux/mm.h)、
[Linux 6.3 mm_types.h](https://raw.githubusercontent.com/torvalds/linux/v6.3/include/linux/mm_types.h)。

现在从 BTF enum/enum64 读取 `FOLL_WRITE` 和 `FOLL_FORCE`，优先于内核版本号，
以处理厂商回移。只发现一项、值不为独立单比特、重复定义冲突或超出参数宽度时
拒绝初始化。没有枚举证据时才按 5.x–6.2 / 6.3+ 上游基线选择。普通和强制写入
均传递运行时标志，目标线程与 worker 两条内存访问路径共用此选择。

`probe` 增加 `gup_write`、`gup_force`（十六进制）和 `gup_abi=btf|version`。
本机输出为 `gup_write=1 gup_force=10 gup_abi=version`：其 6.1 头文件仍用宏，
不能把 `btf=1` 误解为 BTF 必然含有 GUP 枚举。

### worker 接口

同时缺少 `kthread_use_mm` 和 `kthread_unuse_mm` 时，尝试旧的 `use_mm` /
`unuse_mm` 接口，不混用新旧组合；任何必要能力缺失仍退回目标线程准备。
两套接口均为单个 `struct mm_struct *` 参数。
同时将 `kthread_should_stop` 函数指针的返回类型由 `int` 修正为 `bool`。
依据：[Linux 5.4 mmu_context.h](https://raw.githubusercontent.com/torvalds/linux/v5.4/include/linux/mmu_context.h)、
[Linux 5.8 kthread.h](https://raw.githubusercontent.com/torvalds/linux/v5.8/include/linux/kthread.h)。

## 仍然存在的兼容条件

| 边界 | 当前处理与限制 |
| --- | --- |
| 内核结构与 VMA | 有 BTF 时验证 mm、VMA、mmap 锁及寄存器布局；否则使用 accessor/procfs/wrapper 回退。不直接依赖 rb-tree 或 maple-tree 内部结构。non-dumpable / procfs 限制仍可能使回退不可用。 |
| task_work ABI | 根据明确符号和 BTF 区分 notify/cancel ABI，未知情况拒绝；旧 bool notify 不支持 wake。 |
| GUP / TIF 厂商回移 | GUP 枚举可由 BTF 覆盖；无枚举的厂商改号仍需实际源码核验。TIF 宏不在 BTF 中，仍有版本基线约束。 |
| 必需符号与宿主 | KPM 依赖 KernelPatch 的加载、syscall hook、栈布局等能力；缺失必需符号（包括 RCU accessor 对）会拒绝初始化。LTO/CFI 或配置差异可能影响符号可用性。 |
| shmem 与 SELinux | 创建和映射使用目标凭据。普通映射、共享映射及私有回退受设备策略限制；6.17+ 的 tmp 后备仍按既有策略要求可验证 BTF 原型。 |
| 页大小 | 动态识别 4/16/64 KiB；主机测试覆盖布局，只有 4 KiB 真机结果。 |
| 用户态与线程边界 | bionic 私有 TLS 入口、依赖驻留、ELF 类型仍有各自限制。SVE/SME、被跟踪目标拒绝；调用方仍需提供 x16 无活跃值的协作边界。 |

因此，版本号落在 5.x / 6.x 是必要条件之一，不能替代 `probe` 与目标设备回归。
本次未改变 SELinux、目标凭据或支持范围来绕过失败。

## 验证

标准 KPM SHA-256：`d67936aa5851f0793f44b0f8746c1ee0d35b218947718fd5a953d816bc303cd2`。

| 检查 | 结果与本地证据 |
| --- | --- |
| ARM64 全量构建 | `make clean` 后使用 AArch64 GCC、`-Werror` 成功构建，日志 `build/compat-1.6.7-20261203/build-final.log`。 |
| 主机回归 | 21 组 ASan/UBSan 测试全部通过，含 5.0–6.18 模拟标签、6.2/6.3 分界、BTF 回移与冲突、普通/强制写入、旧接口和名称边界。日志 `host-tests-final.log`。 |
| 当前设备 BTF | 保存本机 BTF 后运行真实兼容函数的主机夹具通过，日志 `btf-compat.log`。 |
| manual + tmp | Repeat=3，214 项通过；`build/kclf-app-51eed296d223`。运行中名称 `memfd:wfahuhexktatqt`，另用区分大小写的 Python 正则核验。 |
| manual + 普通文件 + non-dumpable | Repeat=3，190 项通过；`build/kclf-app-d72f514771ef`，覆盖私有 COW 代码写入与加锁 VMA 回退。 |
| linker | Repeat=3，175 项通过；`build/kclf-app-1d487ed84a8b`。 |
| 无 BTF / 无 nofault | 单独构建 `KCLF_TEST_NO_BTF` + `KCLF_TEST_NO_NOFAULT`，manual/tmp、Repeat=3、ExpectPoll，230 项通过；`build/kclf-app-3a62877c3b9d`。名称 `memfd:sfelabqnulctqhulgty`。这是在同一 6.1 设备模拟能力缺失，不代表另一内核的实机测试。 |
| TLS | 重新构建 NDK 夹具，标准模块 Repeat=2，77 项通过；`build/kclf-tls-68d53d5d3114`，含 native/app、线程隔离、复用、NODELETE 和 key 耗尽。 |
| 名称扫描回放 | 新 maps 运行中识别 1 组、清理后 0 组；`self-check-replay.log`。回放不含同时间 loader 快照，不作为完整进程内检测认证。 |

表中短日志路径均在 `build/compat-1.6.7-20261203/` 下。所有设备轮次均在
`quiesce=idle` 后卸载本轮 KCLF，保留原有其他模块。boot ID、SELinux Enforcing
不变，没有新增保留的内核 BUG/WARNING/Oops/panic；App 套件也检查了目标崩溃及
相关 SELinux denial。测试 App 已停止，APK 保留。原始设备日志、密钥和签名材料不提交。
