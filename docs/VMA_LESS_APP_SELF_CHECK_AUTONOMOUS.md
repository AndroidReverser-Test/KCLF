# 不依赖载荷地址的 VMA-less 自检：实现分析与真机结果

2026-12-05。基线为 KCLF 1.7.1，子仓库提交 `30ed81746ae2d65c5693ab42a19f090dd281e8f6`，KPM SHA-256：

```text
fe5795d5045cabd47eb1706fc183365f70e001450453c7fe85b68dc6e1b59810
```

**当前设备上可以完成不依赖载荷地址的普通 App 自检，而且日常检查可以缩减为一次失败的 mmap 系统调用。** 新信号是：对带 `F_SEAL_WRITE` 的私有 memfd 发起共享可写固定映射，正常地址范围返回 `EPERM`，与当前 ghost guard 相交的范围返回 `EEXIST`。核对该设备对应提交的内核源码并通过自有页校准后，可以一次查询合法用户地址范围；需要定位时再二分。

> **第三轮注记（2026-12-05）：** 本文描述的 `EEXIST`/`EPERM` 差异已被
> [早期失败去除](VMA_LESS_EARLY_MMAP_FAILURE_REMOVAL.md)关闭。guard 现在在
> 冲突范围上先复现写封印 `EPERM`、`may_expand_vm()` 的 `ENOMEM` 和无普通 VMA
> 的 memfd `F_SEAL_FUTURE_WRITE` `EPERM`；真机模式 1/2/5 在 ghost 驻留时均为
> `no_signal_in_range`，356 个 maps 空洞全部 `EPERM`。已知地址匿名固定映射的
> `EEXIST` 仍是固有残余。本文保留原检测方法、内核顺序分析和历史测量。

两轮实机测试共完成 **20 次加载、306 轮阳性、318 轮阴性对照、80 轮普通映射冲突对照**。检测器没有接收载荷地址。优化后的单次范围查询，阴性 P95 **0.227 ms**，阳性 P95 **0.308 ms**；阳性后的全范围二分定位 P95 **10.68 ms**。KPM 源码和二进制均未修改。[结构化证据、输入校验和与统计](EVIDENCE_APP_SELF_CHECK_AUTONOMOUS.json)

**这是一条依赖内核执行顺序的检测路径，不能直接投放到未知 Android 内核。** 已知旧版 Linux 的失败固定映射也可能先拆除原 VMA。真实业务零影响、所有厂商内核通用、任意短时注入必然捕获，均不是本次测试的结论。

## 框架实际实现决定了什么能检测

控制请求经 KernelPatch 进入 KCLF。准备 worker 借用目标 mm，手工解析 ELF、解析依赖和重定位；目标线程的 task_work 修改返回 EL0 的寄存器现场，跳板执行初始化或析构，再恢复原线程。构造函数仍在用户态执行。默认 manual 模式不要求新建一个可疑用户线程，也不要求走 bionic 的常规 dlopen 登记。[执行模型](IMPLEMENTATION.md)

`map_ghost_image()` 为镜像保留一个用户地址窗口，按 `PT_LOAD` 安装 PTE，内容经内核别名写入，页面直接取得最终 R/RW/RX 权限。窗口起点从目标 `mmap_base` 向上搜索，避开普通 VMA、其他 reservation 和已有 PTE。前导 pad、段间空洞通常没有 PTE；ELF 头默认擦除。临时参数、栈、跳板、框架 TLS 空间也可使用 ghost。[镜像安装](../kclf_manual.c#L1633) · [地址选择](../kclf_ghost.c#L278) · [页权限](../kclf_ghost.c#L259)

因此，仅查 maps、ELF 魔数、匿名 RX、W+X、soinfo、线程名称或加载器列表，均无法覆盖静默驻留的 manual+ghost 镜像。`dladdr` 失败也不能单独判异常，因为正常 JIT、匿名执行页和其他运行时可能没有共享库登记。

为了避免普通分配覆盖这些页，框架在 mmap、扩展、迁移和页表回收路径上保护 reservation。固定有效请求由 `ghost_mmap_before()` 在 `mmap_region()` 入口拒绝；非固定分配通常保护整个窗口。这个保护行为是本次检测对象。[guard 与所有权](../kclf_ghost_mm.h#L95)

| 已去除或保留的特征 | 对当前自检的意义 |
| --- | --- |
| 无效 `MAP_TYPE` 的选址差异 | 已处理，不能沿用旧错误码扫描。 |
| O_WRONLY 私有映射、O_RDONLY 共享写等早期拒绝 | 固定 guard 后移后，普通空洞和 ghost 都先收到内核错误，旧探针失效。 |
| 未安装 pad/段间页曾被整窗拒绝 | 通常已改为按 installed span 判断；元数据 overflow 时仍保守保护整窗。 |
| 无效类型的内部固定选址旁路 | 保留内部校验，使 mremap 原地扩展不能跨入已安装页。不能拿这条旧旁路做当前检测。 |
| maps 无条目、mincore 的 ENOMEM | 仍存在，但普通空洞同样如此；缺少独立证据。 |
| 真正创建映射的 NOREPLACE 探测 | 仍可能区分地址占用，但普通 VMA 也返回 EEXIST，成功则暂时占址。 |
| 当前 mmap_region 的 ghost guard | 仍存在；其入口之后、真正修改 VMA 之前的失败条件，需要单独核对。 |

[指定文档的修改与实测矩阵](VMA_LESS_FIXED_MMAP_ORDERING.md) 对列出的旧探针仍成立。但“只有在普通空洞会成功的请求才留下信号”并不完整：本次写封印探针在普通空洞一定失败，却仍能区分当前 ghost。

## 新信号及准确性的依据

检测线程独占一个 `memfd_create(MFD_CLOEXEC | MFD_ALLOW_SEALING)` 返回的 O_RDWR fd，文件长度为一页。增加并核实以下 seals：

```text
F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL
```

关键是 **F_SEAL_WRITE**。不能换成只读 fd、MAP_PRIVATE、PROT_NONE，或仅用 F_SEAL_FUTURE_WRITE 并假定执行顺序不变。新共享可写映射应被写封印拒绝。[封印语义](https://man7.org/linux/man-pages/man2/F_GET_SEALS.2const.html)

已取得设备提交 `66e758f7d0c0` 对应的 `mm/mmap.c`、`mm/memfd.c` 和 `include/linux/fs.h` 原文，并保存 SHA-256。该源码的关键顺序为：

```text
do_mmap：地址、类型、fd 权限、限额等检查
  → mmap_region 入口的 KCLF guard：相交则 EEXIST
  → mapping_map_writable：写封印导致 EPERM
  → __mmap_region
      → do_mas_munmap / VMA 创建
```

`F_SEAL_WRITE` 使 memfd 的可写映射计数进入拒绝状态。正常路径在 `mmap_region` 的封印检查就返回，尚未进入解除映射的内部函数。ghost 路径则在更早的 KCLF 入口 guard 返回。源码对应位置为 `mmap.c:2985–3012`、`fs.h:530–545`、`memfd.c:210–220`。[设备提交的 mmap](https://android.googlesource.com/kernel/common/+/66e758f7d0c0/mm/mmap.c) · [计数操作](https://android.googlesource.com/kernel/common/+/66e758f7d0c0/include/linux/fs.h) · [设置写封印](https://android.googlesource.com/kernel/common/+/66e758f7d0c0/mm/memfd.c)

请求统一使用 `PROT_READ | PROT_WRITE`、有效的 `MAP_SHARED`、偏移 0，实测结果如下：

| 范围实际状态 | 加 MAP_FIXED_NOREPLACE | 加 MAP_FIXED，仅限安全顺序已核验的内核 |
| --- | --- | --- |
| 普通空洞 | EPERM | EPERM |
| 普通 RW、RX、RO、PROT_NONE VMA | EEXIST | EPERM，原 VMA 保持 |
| 普通 VMA 与空洞的混合范围 | EEXIST | EPERM，原 VMA 保持 |
| 当前 ghost guard 保护范围 | EEXIST | EEXIST |

这解释了为何单独 NOREPLACE 只能筛候选。普通线程在读取 maps 之后建立一个合法 VMA，就能让 NOREPLACE 得到 EEXIST；即便随即释放，前后 maps 仍可能都是空洞。换用经过上述安全前提验证的固定请求后，普通 VMA 在调用时存在与否都会得到 EPERM，合法的 mmap/munmap 交错不再构成同样的 EEXIST 原因。

一次 syscall 内执行地址判定与 guard 时持有 mmap 锁；准确性来自这条受核验的返回路径，而不是几次非原子快照“看起来一致”。之前的 maps/mincore/pipe 组合已被正常临时 RX 执行复现 18/18 次，不能继续用它承担高特异性确认。[旧组合的反例](VMA_LESS_APP_SELF_CHECK_PIPE_LIVE.md)

返回 EEXIST 的严谨表述是“该范围触发了当前已知的隐藏映射保护行为”。它不等于判定页中代码恶意，也不区分镜像、临时区、跳板和 TLS；span overflow 或回收中的保护元数据也需考虑。后续不同 KPM、厂商 hook、进程自定义 syscall 策略可能改变返回来源，必须重新建立解释。

## 无地址输入的搜索方案

本次实现并测试了四种模式，以区分“存在性检查”和“定位”：

| 模式 | 地址范围来源 | 检查方式 | 覆盖边界 |
| --- | --- | --- | --- |
| 1：maps 空洞 | 本进程完整 maps 的数值区间 | 整洞 NOREPLACE；冲突时用安全固定请求确认和二分 | 全部已枚举内部空洞；未查询低端和高端尾部 |
| 2：maps 外包范围 | 第一条 maps 起点至最后一条终点 | 安全固定范围查询，阳性时二分 | 包含普通 VMA 与内部空洞，仍不含两端尾部 |
| 3：设备 profile 范围 | 已核验的合法用户 VA 边界 | 范围查询，阳性时二分并复核单页 | 本设备 `[0x10000, 0x8000000000)` |
| 5：日常存在性检查 | 与模式 3 相同 | **一次安全固定范围查询，不二分** | 同上；仅回答该时刻范围内是否有 guard 信号 |

模式 1 不筛 inode、文件名或权限，不设“只取最高 8 个空洞”的固定上限。逆序扫描只是缩短当前分配布局的发现时间。读取不完整、超过预算或异常 errno 均为未完成，不能记为阴性。第一轮证明无地址发现成立，但正常情况下要查约 370 个空洞，成本偏高。

第二轮使用该设备的 39 位用户 VA profile。`0x8000000000` 是内核用户地址上限，不是某次注入地址；它在测试前由内核资料和管理端能力输出交叉核对。检测 App 内是固定的、限定设备版本的 profile，不读取 root 接口，不接收管理端地址。普通 App 在其他设备上必须取得经审核的自身 ABI/profile；不能把当前数值硬编码到所有机型，也不能把最高 maps 终点当成完整地址空间上限。

模式 5 不解析 maps、不复制未知内存、不等待 payload 执行、不占用候选区间，且与 ASLR 和载荷 ELF 头是否保留无关。调用失败发生在 VMA 修改之前；查询长度巨大不会在该路径逐页遍历或分配同等内存。

发现异常后需要定位时，将同一范围按页对齐二分：查询左半，若 EPERM 再查询右半；只沿 EEXIST 分支继续，最后复核单页。全部过程中仍然没有载荷提供的地址。若载荷消失导致两个分支均不再有信号，记录“曾出现范围信号，定位时已变化”；不能删除原始阳性，也不能伪造稳定地址。本实现检测到一个受保护页即停止，不声称清点了全部镜像。

## 生产使用的安全条件

**任意地址上的 MAP_FIXED 必须由已核验的内核顺序保证安全，单次测试成功不是跨内核证明。** 上游最初的 Linux v6.1 在 `mmap.c:2546` 先调用 `do_mas_munmap()`，到 `:2615` 才检查 `mapping_map_writable()`。相同请求在那里即使最终 EPERM，也可能已删除普通映射。后续厂商回移和封印逻辑调整还可能让请求在 guard 之前失败，消除检测信号。[旧版源代码](https://raw.githubusercontent.com/torvalds/linux/v6.1/mm/mmap.c)

上线条件至少包括以下几项：

1. 针对明确的设备构建、内核提交、ABI 和页大小审核完整调用路径，确认写封印失败早于任何解除映射。`uname` 中的“6.1”不够；本夹具的完整 release 字符串门控也只是实验限制，不是生产认证机制。此次没有对运行内核整镜像做逐指令比对。
2. 在发布前的专用进程中验证自有 RW、RX、RO、PROT_NONE、文件映射和混合区间；检查返回值、VMA 权限、canary 和进程运行状态。未知内核不要先在真实业务页上试错。
3. 已批准的构建在进程初始化后，由后台线程核实 memfd 类型、O_RDWR、长度及不可撤销的 F_SEAL_WRITE；私有持有 fd，关闭生命周期明确。fd 创建失败、seals 不符、能力不支持时关闭该路径并报告未知。
4. 日常采用模式 5；同一进程只有一个检测 worker。阳性需要定位时单独安排后台预算。夹具按最多 8 次调用或约 1 ms 活跃片段后让出 1 ms，整个定位轮次最多 512 次调用、250 ms；这是调用之间的预算，不能中断一次已阻塞的 syscall。
5. 不在 UI、渲染、音频或 Binder 关键回调里同步等待检测。可复用业务已有的后台时机，在初始化稳定后、恢复前台后的空闲窗口和必要的风险检查时触发。不要为了频繁轮询新增持续唤醒。
6. 保存进程实例、profile、范围、单调时钟、errno、耗时、覆盖情况和原始证据。对调用超时、异常错误、文件权限问题和未完成搜索，统一保留未知原因；不能把未知转换为“安全”或“作弊”。

生产状态应至少分为：`NO_SIGNAL_IN_RANGE`（仅本次查询未触发）、`GUARD_SIGNAL`（已知返回路径的异常）、`INCOMPLETE_OR_CHANGED`、`UNSUPPORTED`。是否阻止业务需要额外业务策略；本探针本身不应执行杀进程、强制退出或阻塞正常请求。

本轮夹具为了逐批验证安全性，每个测量批次都重新创建 fd 并运行完整 canary 校准。生产设计可以在经过审核的构建上初始化一次、保留 fd，把日常存在性检查摊薄到一次调用。下表快速查询的耗时**不含批次前的初始化、校准、JNI/JSON 与 adb 控制开销**。上线前还需针对实际发布 App 验证常驻 fd 生命周期和这一初始化策略，不能直接把整个实验 Receiver 当成 SDK。

未知内核上可保留 NOREPLACE、已有 PC 样本和 maps/mincore/pipe 作为诊断信息，但前者仍受普通 VMA 冲突影响，后者有已复现的竞争反例。当前证据不能给出同时满足“所有内核通用、未知地址全覆盖、无业务副作用、高特异性”的替代方案。

## 真机测试及结果

设备为 Pixel 6，Android 16 / API 36，ARM64、4 KiB，Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`，SELinux Enforcing。App 为 `org.codex.vmaautocheck`，不可调试、无申请权限，普通应用 UID、`untrusted_app`、Seccomp 2、CapEff 为零。实验广播入口要求调用方拥有 DUMP 权限，供 adb 调度；这没有向 App 授予该权限。

root 只用于安装、注入、查询管理状态和收集实验记录。检测器 JNI 接口只有 count、pause、mode，既不接受地址也不读取 payload 标记文件。载荷标记只含 PID、TID 和单调时间，不含 PC、数据指针、函数地址或 ELF base。[检测代码](../build/app-self-check-autonomous-20261205/measure.c) · [Java 接口](../build/app-self-check-autonomous-20261205/CheckReceiver.java) · [无地址输出载荷](../build/app-self-check-autonomous-20261205/payload.c)

驻留试验中，先完成 App 自检采样，再读取管理端的镜像窗口。控制端结合窗口大小和磁盘 ELF 的 PT_LOAD，按实际 `map_ghost_image()` 的随机 pad/对齐公式独立推算 installed spans，核对已定位地址；这些数据从未传给 App。另检查目标 maps 与 spans 没有交集。

短时构造函数等待约 2 秒，控制端根据生命周期时间安排并验证采样时窗。运行中的镜像注册项为 busy，不对外提供镜像 base；这一组没有声称独立核对到了载荷 PT_LOAD，检出的可能是框架临时页、跳板或镜像页。它证明注入执行期间有无地址可检出的 guard 信号。

| 场景 | 第一轮：空洞和 maps 范围 | 第二轮：完整 profile 范围 |
| --- | ---: | ---: |
| 驻留注入：3 次静态 + 3 次双线程 mmap/mprotect/munmap 压力 | 72/72 阳性 | 180/180 单查询阳性，30/30 定位阳性 |
| 3 次约 2 秒短时注入并自动释放 | 9/9 阳性 | 9/9 定位阳性 |
| 带驻留镜像退出前 | 3/3 阳性 | 3/3 单查询阳性 |
| 无 KPM、KPM 无载荷、各次加载前/释放后及重启阴性对照 | 149/149 未触发 | 169/169 未触发 |
| 合法普通 VMA 的 EEXIST 冲突，固定封印复核 | 40/40 正确排除 | 40/40 正确排除 |
| 完整自有页校准批次 | 49/49 通过 | 50/50 通过 |

两组各执行 10 次加载。99 个批次校准验证了 canary 字节、普通权限、PROT_NONE 的不可读性、空洞的 ENOMEM/EFAULT、整段失败请求和校准后映射保留。另有全程双线程普通映射压力对照，所有记录中的 churn_failures 为零。这里的 80 次普通冲突是受控反例排除，不是随机映射竞争发生率的统计测量。统计以所有独立 sample 文件为准，包括两组退出试验之前各两轮未嵌入总结果对象的阴性样本。

| 测量路径 | 样本数 | 中位数 | P95（最近秩） | 最大值 |
| --- | ---: | ---: | ---: | ---: |
| 完整 profile 单查询，阴性 | 102 | 52.49 µs | 227.38 µs | 956.14 µs |
| 完整 profile 单查询，阳性 | 183 | 88.14 µs | 308.02 µs | 1.036 ms |
| 完整 profile 阳性后二分到页，含让出时间 | 39 | 7.90 ms | 10.68 ms | 13.11 ms |
| maps 空洞查询，阴性 | 91 | 84.84 ms | 125.41 ms | 132.95 ms |
| maps 空洞阳性并定位 | 45 | 19.71 ms | 41.03 ms | 48.10 ms |

单查询模式每轮恰好一次探测 syscall，阳性 CPU 时间中位数 45.09 µs；全 profile 定位中位数 49 次查询、CPU 时间 0.764 ms。第二轮完整校准批次本身中位数 12.98 ms、P95 28.20 ms，应与稳定运行阶段分开预算。表中是同一实验设备的有限样本，温度、调度、maps 数量和 mmap 锁竞争会影响分布。

第二轮无检测 UI 定时器对照的最大间隔为 17.94 ms，各批次最大间隔为 17.96 ms；第一轮为 18.38 ms。UI 定时器和映射压力线程持续运行。该结果支持“夹具保持响应”，没有测量实际业务首帧、帧时间 P99、ANR、音频回调、能耗和耗时业务操作，不能据此宣称生产业务零影响。

所有释放后 ghost backing 均清零；进程退出也触发正确回收。两轮均先 reap，再等待 `quiesce=idle`，然后卸载 KPM 和测试 App，删除本轮设备临时目录。boot ID、SELinux 状态不变，没有新增 BUG/WARNING/Oops/panic 类内核告警。

## 结果的可靠性和覆盖边界

- 306/306 是**已知注入驻留时窗内**的条件检出结果，318 个阴性样本也是相关的受控观测；不能写成全网“准确率 100%”或零误报概率。
- 模式 5 是单个时刻的范围查询。两次检查之间完成注入和释放的载荷可能完全错过。定时检查、随机间隔和业务触发只能改善采样机会，不能保证捕获任意短载荷。本次 2 秒试验由控制端安排采样，未测随机到达的捕获概率。
- 必须在各个需要保护的业务进程里检查；主进程结论不代表其他 mm。模式 1/2 的 maps 范围不能冒充全地址空间覆盖。模式 3/5 的完整范围仅适用于本次 39 位 profile。
- 该信号针对当前固定映射 guard。无此 guard 的其他 PTE 注入、不同框架、VMA 回落布局、普通 linker 加载和内核主动伪造返回值均不在同一保证内。
- root 内核和进程内恶意代码可改变观察结果或检测器本身。单个普通 App 不具备高于内核的可信根；这里提供的是当前实现上的具体可验证检测能力。
- 一次 mmap 仍会取得 mmap 写锁。后台优先级、低频和预算减少影响，但不能给出每个 syscall 的硬实时上限。产品验收应分别设定启动开销、稳态 CPU、锁等待、帧时间/ANR 和能耗阈值。

对于这台设备和当前 KPM，推荐以**核验内核顺序后的完整范围单查询**作为日常检测，阳性后按需二分并保存证据；把原先的未知 PC/管道组合降为补充诊断。跨机型发布应先建立支持 profile，其他设备明确返回不支持或未知，继续正常业务。

## 本地复核材料

原始记录：

- [第一轮结果](../build/app-self-check-autonomous-20261205/autonomous-2eac8b5678b4/results.json)：maps 无地址发现和普通冲突排除。
- [第二轮结果](../build/app-self-check-autonomous-20261205/autonomous-4b93a1949475/results.json)：完整合法范围的单查询及定位。
- [独立首次安全校准](../build/app-self-check-autonomous-20261205/calibration.json)。
- [构建脚本](../build/app-self-check-autonomous-20261205/build.py)、[首轮控制器](../build/app-self-check-autonomous-20261205/device_test.py)、[profile 控制器](../build/app-self-check-autonomous-20261205/profile_test.py)、[统计脚本](../build/app-self-check-autonomous-20261205/summarize.py)。

两轮目录各保留当时的 `measure-tested.c`、`controller-tested.py` 和 `test-tested.apk`，输入 hash 可与证据索引核对。`build/` 为本地实验材料，不提交签名文件、设备日志和密钥。控制器从 `KCLF_SUPERKEY` 环境变量读取密钥；报告不保存密钥。

先核验目标设备符合本报告 profile 和测试前置条件，再构建并运行相应控制器。它们拒绝覆盖已有同名 App/模块，使用独立临时路径，并在 finally 中处理回收。源码只提供实验用 release 门控，不能作为无需内核审核的通用生产组件。
