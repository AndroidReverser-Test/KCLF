# 第八轮后的普通 App 自检：只读扫描、准确性与覆盖边界

> 后续更新：同日继续分析发现并验证了原地 `mremap(flags=0)` 扩展的残余区间信号，
> 已实现无需地址输入的快速发现，详见[原地扩展扫描报告](VMA_LESS_APP_SELF_CHECK_EXPAND_SCAN.md)。
> 本文“未知地址需要逐页付出成本”的结论仅限所审查的只读接口，不能再当作当前框架
> 所有检测路径的结论。零长度 mincore 也已验证能在本机独立求 VA 上界。
> 以下历史数据和合法竞争反例保留，不据此宣称新版主动扫描已达到零影响或无条件全面覆盖。

2026-12-06。分析对象是子仓库提交 `0c542e6` 的 KCLF 1.7.1，
`manual + ghost + yield=1 + defer=1`。本次复测的 KPM SHA-256 为
`9a7a5b159e85487c2a5ffd45563b0ad32499bc0f0bab45b0b16bb170252057b5`，与
[第八轮说明](VMA_LESS_APP_SELF_CHECK_REMAP_YIELD.md)一致。

**普通 App 仍能只读观测当前框架的隐藏页，但目前没有经验证的方案能同时保证
未知地址全面覆盖、快速发现、高判定准确性和零业务影响。** 第八轮去除了已经验证过的
最后一种范围定位信号。剩余的“能复制一个字节、却查不到 VMA”适合有预算的异常采样；
未知地址发现需要逐页付出成本，跨接口复核又存在正常映射的并发反例。
这里的结论针对已审查的实现和接口，不是对所有未来内核接口或侧信道的不可检测性证明。

本次增加了[可构建的普通 App 实验夹具](../test/app_readonly_audit/README.md)，
没有修改框架实现。完整记录在
[本次原始结果](../build/readonly-audit-49c8e142daff/results.json)，
可归档统计见[证据摘要](EVIDENCE_APP_SELF_CHECK_AFTER_REMAP_YIELD_20261206.json)。
实验明确分开地址发现、已知地址确认、扫描成本和合法竞争反例，不能互相代替。

**实现决定了检测对象。** 管理命令经 `kclf.c` 排队；准备 worker 借用目标 mm，
manual loader 在内核中读取有界 ELF 快照、解析 `PT_LOAD`、解析依赖和重定位。
目标线程返回用户态时，`task_work` 重定向其 PC/SP，由 EL0 跳板执行构造函数，
随后恢复现场。静默模块可以只保留自己的镜像，没有新用户线程、持续 fd、文件标记或宿主回调。
[加载与生命周期](IMPLEMENTATION.md)给出了完整状态机。

对应的内存实现是：

| 实现位置 | 对检测的实际含义 |
| --- | --- |
| [`map_ghost_image()`](../kclf_manual.c#L1633) | 按段安装页、写入内容，普通 loader 枚举不负责登记这个镜像 |
| [`ghost_reserved_slot()`](../kclf_ghost.c#L378) | 从 `[mmap_base, TASK_SIZE)` 中随机起点找整个 reservation；不能继续依赖 linker 上方固定小窗口 |
| [`kclf_ghost_install()`](../kclf_ghost.c#L493) | 内核 `vzalloc` backing 对应用户 PTE，没有 VMA；段间和 pad 可以完全没有 PTE |
| [`ghost_pte_value()`](../kclf_ghost.c#L285) | 安装 AF/USER/NG/SPECIAL 等属性和段权限；当前非零保护必须含 R，RX 页也可读；PROT_NONE 页不能用可读性发现 |
| [`kclf_exec_prepare()` 内的 ghost 路径](../kclf_exec.c#L1315) | 参数、临时栈、跳板也可没有 VMA，不只 SO 正文；短生命周期更容易漏采样 |
| [`scrub_headers()`](../kclf_manual.c#L2094) | 默认擦除 ELF 头；搜索 ELF magic 不能作为必要条件 |
| [`ghost_mmap_after()`](../kclf_ghost_mm.h#L519)、[`ghost_copy_after()`](../kclf_ghost_mm.h#L712) | 内核接受合法映射后撤销重叠 ghost PTE，调用方拥有正常 VMA |
| [`ghost_unmap_after()`](../kclf_ghost_mm.h#L599) | 在合适的解除映射路径恢复叶；这种暂时撤销会让读探针漏采到隐藏页 |

它并非简单从 `/proc/maps` 输出中删行：VMA 本来就不存在。CPU 或内核的普通用户内存
复制可命中现存 PTE，而要求先查 VMA 的接口会把同地址当作空洞。这个结构性差异仍在。
显式 `linker` 后端及没有 ghost 能力时的可见映射回退应另走普通模块来源检查。

**已有定位信号的适用版本必须严格区分。** 旧报告保留了阳性数据，但报告顶部的
后续更新和实际产物哈希优先于旧的正文结论。

| 历史方法 | 当前完整能力路径的状态 | 是否作为线上通用发现方法 |
| --- | --- | --- |
| 无效 MAP_TYPE、只写 fd、写封印、RLIMIT、Binder 失败顺序 | 前几轮已使对应错误码与普通空洞一致 | 否 |
| linker 上方 64 页等固定小窗口 | 第五轮随机化放置，不能保证覆盖 | 否 |
| 有效 `MAP_FIXED_NOREPLACE` 冲突与二分 | 第六轮接受调用方 VMA并暂撤销隐藏叶 | 否 |
| 非固定 `mmap` hint 改址 | 第七轮保持内核选择的地址 | 否 |
| 非固定 `MAYMOVE|DONTUNMAP` 的 `ENOMEM` 与二分 | 第八轮在 `copy_vma` 成功后撤销叶，旧定位信号消失 | 否 |
| 私有源固定 remap/原地扩展、brk/栈扩展拒绝、安装/释放瞬时错误 | 文档仍列出残余；路径条件、并发与副作用不同 | 尚无满足本要求的已验证范围扫描器 |

第八轮归档的 171 个完成轮次零候选、146,624 次范围查询零拒绝，是
**旧扫描器失效的证据**，不是“没有隐藏页”的证据；其中 57 个驻留轮次已独立确认
reservation 在窗口内。此次没有重复这些有映射副作用的完整实验。
缺少 yield 或 `do_munmap` 的设备仍可能保留旧信号，这不能推广到当前设备。

有效映射查询还会产生实际代价：暂停的页如果正在执行或被其他线程访问，可能缺页。
长时间保留调用方映射会延长该窗口。仅因为用了 NOREPLACE 或 PROT_NONE，就声称
不会干扰 ghost 的执行是不成立的；扫描也会竞争 mmap 锁并暂占正常分配器可用地址。
`VmPTE` 的瞬时变化、错误码和耗时还可能受正常分配、页表回收及调度影响，不能单独定性。

**只读可用性检查与 VMA 检查应交叉使用。** 在普通 App 自己的进程内创建专用
`O_NONBLOCK | O_CLOEXEC` pipe，保持两端有效，在后台线程调用
`write(pipe_write_end, candidate, 1)`，再读取并丢弃该字节。这里写入的是私有管道，
待查内存只有读操作；字节不上传、不落盘。没有候选地址时，对选定空洞逐页使用同样的操作。

当前管道路径通过用户内存复制读取输入，因此可以观察已安装的 ghost PTE；
故障通过内核复制的错误路径返回，不需要修改进程级 SIGSEGV handler。
要处理 EINTR、短写、EAGAIN 和 fd 失效；EFAULT 后也应排空可能存在的零长度管道缓冲。
`write(/dev/null, p, 1)` 不构成这个检查，成功返回不保证读取过输入。
[Android common 的 pipe 实现](https://android.googlesource.com/kernel/common/+/refs/heads/android14-6.1-sp/fs/pipe.c)

候选复核的最小证据顺序为：完整 maps → 单页 mincore → 单字节管道复制 →
单页 mincore → 新的完整 maps；另一空闲时段再复核同进程实例的同一页。
每页 mincore 只请求实际页大小的一个页面，errno 必须在失败后立即记录。
mincore 的 ENOMEM 在这里表示该次查询没有对应 VMA，不能当作进程内存不足。
其实现先 `find_vma()`，地址不在 VMA 中就返回 ENOMEM。
[Android common 6.1 mincore](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-08_r7/mm/mincore.c)

| 页面在整个观测窗口稳定时 | maps | 单页 mincore | pipe 复制 1 字节 | 可以解释的结果 |
| --- | --- | --- | --- | --- |
| 普通可读 VMA | 有覆盖 | 成功，驻留位无关 | 通常成功 | 正常映射 |
| 普通 PROT_NONE VMA | 有覆盖 | 成功 | EFAULT | 正常保护页 |
| 真空洞或未安装 pad | 无覆盖 | ENOMEM | EFAULT | 该点未观察到可读页 |
| 当前已安装且可读的 ghost 页 | 无覆盖 | ENOMEM | 成功 | 跨接口不一致候选 |
| ghost 暂撤销、尚未安装、已释放或不可读 | 无覆盖或被调用方 VMA 覆盖 | 依当前 VMA 而定 | 可能失败 | 无法据此排除隐藏 backing |

**本机的普通 App 没有可用于批量发现的 pagemap 权限。** 22 次请求中，打开
`/proc/self/pagemap` 和 `/proc/self/mem` 均得到 EACCES。记录中后续 `pagemap_rc=-9`
表示 fd 没有打开，`pagemap=0` 只是初始化值，绝不能作为“读到零 PTE”的证据。
普通代码页的 `process_vm_readv(self)` 成功，48 次已知 ghost 页查询全部得到 EFAULT。
后者的远端读取使用需要 VMA 的 pin/GUP 路径，因此不能替代硬件可读性探针。
[Android common 6.1 process_vm_access](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2024-12_r14/mm/process_vm_access.c)

即使某设备允许打开 pagemap，也要核对语义：这里检查的 6.1 实现调用
`walk_page_range()`，而该 walker 对 VMA 外区间直接报告 hole，不调用真实 PTE 遍历。
PFN 权限是否开放和“是否遍历 VMA 外页表”是两件事。本次普通 App 未取得 pagemap 数据，
这一条是源码分析，不能表述成设备实测。
[pagemap 读取实现](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2024-12_r8/fs/proc/task_mmu.c) ·
[6.1 pagewalk 实现](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-08_r7/mm/pagewalk.c)

**可以设计不依赖模块名称、ELF 特征或给定地址的遍历器，但它的覆盖需要如实记账。**
生产设计应具备以下顺序，而不是复用已经失效的 hint/remap 查询核心：

1. 在每个受保护的业务进程内初始化。取得真实 page size；校准自有普通可读页、
   PROT_NONE 页和短暂释放后的空洞，检查完整 maps、mincore 与 pipe 的组合。
   针对厂商内核、页大小、MTE 和策略差异做能力门控，失败返回 `unsupported`。
   原生指针输入需按平台规则处理标签；不能统一用任意掩码截断后认作有效 VA。
2. 取得经过验证的用户 VA 上界，解析**所有** VMA，包括匿名、inode=0、JIT、
   保护页和特殊映射。形成相邻 VMA 间隙及首尾间隙。不能把最高一个 VMA 的终点
   当作 TASK_SIZE，也不能把 64 位指针宽度当作用户 VA 位宽。
   pagemap EOF 只能在允许读取且内核语义已验证时辅助校准；本机此路径不可用。
   本机 root 控制面知道 `user_limit=0x8000000000`，这是实验环境信息，未提供给
   无地址成本探针。正式 App 可使用经验证的平台配置；配置缺失就不能声明全空间覆盖。
3. 把空洞拆成固定大小的任务块，保存块号、页游标、进程实例标识、扫描代次和时间戳。
   按无重复轮转或置换顺序公平遍历，块内逐页；每页至少实际查询一次。
   预算用完保存游标，不能每次从最高空洞重新开始。候选复核队列有独立限额，
   不能耗尽全部扫描预算。容量不足和丢弃任务必须计数。
4. 对快照中的空洞，先做当页 mincore；若已经成为正常 VMA，跳过复制、刷新对应
   任务。仍为 ENOMEM 时再复制一个字节。只对成功复制的少量候选做前述完整复核。
   用缓存 maps 减少常规批次开销，不能为了省时间省掉候选的新快照和时间戳。
5. 已执行地址、App 自有函数指针、插件登记等只作为优先队列，不能替代公平遍历。
   静默模块可以没有可达引用，默认 ELF 头已擦除。`dl_iterate_phdr`、线程与 fd
   枚举是补充证据，不能通过白名单集合的“干净”来排除 ghost。
6. 刷新 maps 后重建受影响的块，保留已经查询的地址与时间，不把过时的空洞结论
   当作永久结果。跳过的 VMA如果后来释放，需要在后续代次重新进入空洞任务。
   全部任务处理完只意味着一个时间区间内完成遍历，不意味着同一瞬间的全地址快照。

至少输出 `checked_pages`、`unknown_pages`、`excluded_bytes`、`pending_bytes`、
`cycle_id`、`cursor`、`first_checked_at`、`last_checked_at`、
`oldest_observation_age`、`bounds_verified`。累计查询次数不能替代去重覆盖率；
重复检查 4,096 页十次不等于扫描了 40,960 个不同页面。
状态应分为“已查询范围未见异常”“跨接口不一致候选”“受竞争影响”“预算未完成”
及“不支持/边界未知”。存在未扫范围时，不返回一个全局 `clean=true`。

**全面遍历与小业务开销之间存在可测量的成本。** 对没有地址提示的稀疏隐藏页，
本次审查到的只读接口没有“这个大空洞内是否存在任意可读页”的可靠汇总结果。
长长度 pipe write 在前面的真空洞处就会失败；顺序 `writev` 也不返回每个 iovec
独立的可读性位图。失败不能排除后方隐藏页，因此不能像旧冲突查询一样二分。
[writev 的顺序及返回语义](https://man7.org/linux/man-pages/man2/writev.2.html)

在只依赖这些逐点观测的模型中，若一个页面从未查询，“该页为空”与“该页安装了
一张静默可读 PTE”可以给出同样的已观测记录。要遍历 N 个候选页就需要 O(N)
页级检查，且仍需页面在查询时驻留。抽样能降低成本，但必须接受漏检。
均匀独立抽取 m 次、N 页中有稳定的 k 个可读隐藏页时，命中概率为
`1 - (1 - k/N)^m`；这只描述给定模型，不是对未知载荷、相关采样或短驻留的保证。
N=134,217,728、k=8、m=100,000 时约为 0.594%，不能以较低密度抽样声称高召回。
逐块扫完不会遗漏块内单页，固定大步长只读每块第一页则会。

本次成本实验在普通 UID 的后台线程中，自行选择一个低地址大空洞，每批扫描
4,096 页，每 64 页让出约 1 ms，分别测量 pipe-only 与 mincore→pipe。
11 批来自无 KPM、KPM-only、加载前和静默驻留阶段；每种方式 45,056 次页检查，
全部 EFAULT，未出现未知错误。它们是重复的有限范围成本样本，**没有完成自主全空间扫描**。
大量空洞在不同页表层级上可能有不同成本；不能将这些时间当作所有地址的严格下界或上界。

| 指标 | 本轮结果 |
| --- | --- |
| pipe-only 的线程 CPU/页，中位数 | 7.619 µs |
| mincore→pipe 的线程 CPU/页，中位数 | 10.350 µs |
| mincore→pipe 各批均值范围 | 5.717–17.228 µs/页 |
| 一次完整 maps 读取，中位数 / 最大值 | 7.529 / 9.989 ms |
| 64 页 mincore→pipe 切片的最大墙钟时间 | 11.406 ms |
| 按 512 GiB、4 KiB、10.350 µs/页线性估算 | 约 23.2 分钟线程 CPU |
| 上述估算按单核 1% / 0.5% CPU 配额摊销 | 约 38.6 / 77.2 小时墙钟 |

最后两行是估算，包含全部 2^27 页；实际跳过 VMA 会略减工作量，maps、复核、
重扫、暂停和调度又会增加时间。48 位用户 VA 在同样页大小下有 512 倍页面。
只扫已知 KCLF 高地址放置子区间可以缩短周期，但那是有版本和布局假设的优化，
不能包装成通用全地址覆盖。缩小范围和优先队列都必须在覆盖字段中可见。

**高准确性的主要障碍是跨接口的时间差。** 本次夹具在没有 KPM 的进程内进行了
三轮合法映射交错，又在只有 KPM、`ghost_bytes=0` 时做了三轮：

```text
maps: 空洞 → mincore: ENOMEM
  → 在这个自有测试空洞合法建立 RW VMA → pipe: 成功
  → munmap 自己创建的 VMA
  → mincore: ENOMEM → maps: 同一空洞
```

6/6 轮都满足候选判据，同一进程内同一地址重复也成立。这里的映射操作属于
**阴性对照的受控负载**，不属于只读探测器；它证明组合规则存在反例，没有测量
自然业务中反例发生的频率。历史[合法 RX 执行反例](VMA_LESS_APP_SELF_CHECK_PIPE_LIVE.md)
还表明，加上新鲜执行 PC 并不能自动消除这个问题。

两份 maps 相等、相邻边界相同、再多查几次 mincore，都没有给这组系统调用加上
一个共同的 mmap 读锁。单份 maps 也有并发读取限制。
[Linux proc 的并发语义](https://docs.kernel.org/filesystems/proc.html)
只有已覆盖相关映射来源的生命周期同步，才可以排除相应的创建/卸载竞争；
App 自有插件锁不控制 ART、第三方 SDK、驱动或直接系统调用。不要假定连续样本独立，
进而把误报概率简单乘成 `p^n`。

可采用保守的多窗口复核、竞争期间降级和独立完整性证据提高实用准确性，但产物
应报告“重复跨接口不一致”，不直接归因 KCLF、不证明执行、不自动封禁或结束进程。
读到的字节内容和 AArch64 可解码性也不是可靠的恶意判据；合法映射包含代码和数据。
没有命中时尤其不能排除短驻留、PROT_NONE、暂停叶、未查询页或检测路径被修改。

**“只读”仍然需要业务预算。** 正式实现应为单个后台工作线程，前台交互、首屏、
相机/音频、热限制或 CPU 压力期间主动暂停，业务线程只读带时效的缓存，不等待检测。
用线程 CPU 时钟和墙钟同时限流；可从约 0.25–0.5 ms CPU 的小切片开始实测调参，
并以每分钟总 CPU 配额控制长期成本。这是起始预算建议，不是已验证的上线阈值。
不能把“64 页”当作固定的毫秒上限，本轮已经出现 11.406 ms 的墙钟切片。

还必须处理以下限制，它们直接影响“不能影响正常业务”的要求：

- 进程中所有线程共享 mm；扫描线程的缺页、mmap 锁、缓存和调度开销仍会影响业务。
  fork 子进程不继承当前 ghost，独立 `:probe` 进程也有不同 mm，因此不能把对
  自己进程的扫描搬到另一个进程后声称覆盖了原业务进程。
- 快照空洞可能已被正常映射复用，复制时可能触发普通缺页、文件读取或厂商映射行为。
  应识别 `VM_GROWSDOWN` 区域并保守排除可扩展范围；对栈下地址的访问在相关内核上
  可能扩栈。仅用 `[stack]` 名称和固定几页间隔不能覆盖所有增长型 VMA。
  [ARM64 缺页与扩栈路径](https://android.googlesource.com/kernel/common/+/22051d9c4a57d3b4a8b5a7407efc80c71c7bfb16/arch/arm64/mm/fault.c)
- 排除的增长范围、未知边界和能力不支持区间都要计入覆盖缺口。若把这些区间全部
  强行访问，便不能继续承诺没有页面状态变化。本框架的 64 MiB 放置保护还有回退，
  不能用这个实现偏好证明被跳过范围永远没有 ghost。
- O_NONBLOCK 防止管道容量等待，不保证输入内存的缺页绝不等待。在允许相关
  userfaultfd 模式的平台，竞争复用成的缺页映射还可能等待处理者。
  单次系统调用开始后，用户态软预算不能保证立刻中止它。
  [userfaultfd 的缺页处理语义](https://man7.org/linux/man-pages/man2/userfaultfd.2.html)
- 不使用进程级 SIGSEGV 接管、对未知地址写入、未知代码试执行、MAP_FIXED 占位、
  大范围 mprotect、停止其他线程或修改进程资源上限作为默认扫描手段。

这使得“无功能性修改、可限流、可暂停、已测性能退化在预算内”成为可验收目标；
“任何正常业务下完全零影响”没有现成保证。最终要在真正发布包中用开关 A/B 比较
首帧、帧超时 P95/P99、ANR、CPU、内存、能耗和动态库/JIT 活动，按厂商内核及
4K/16K/64K 分层；不能用这个简单测试 Activity 的存活替代性能验收。
[Android Macrobenchmark 指标](https://developer.android.com/topic/performance/benchmarking/macrobenchmark-metrics)

**本次真机证据的范围。** Pixel 6 / Android 16 API 36 / ARM64 / 4 KiB /
Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`，SELinux Enforcing。
测试 APK 不可调试、未申请权限，检测运行在普通 UID、`untrusted_app`、`CapEff=0`、
`Seccomp=2`、`TracerPid=0`。root 只负责测试模块管理和独立取证。

| 验证项 | 结果与解释 |
| --- | --- |
| 当前 KPM 能力 | `hooks=df defer=1 repair=1 yield=1` |
| 静默载荷 | 3 个新进程各真实加载一次；无地址公布、线程、宿主回调或标记文件 |
| 已知地址确认 | 控制端仅在 mode 1 传入 reservation；每次两轮，8 个安装页，共 48/48 次命中；布局与 ELF 页集合及 backing 字节数相符 |
| reservation 的未安装位置 | 108 次页观测均 pipe EFAULT、mincore ENOMEM |
| 释放后 | 78 次同范围页观测均 pipe EFAULT、mincore ENOMEM |
| 普通代码对照 | 11/11 次 maps 有覆盖、mincore 成功、pipe 和 process_vm_readv 成功 |
| 正常映射交错 | 无 KPM 与 KPM-only 各 3 次，6/6 次产生同样候选；未测自然误报率 |
| 无地址成本样本 | 每种方法 11×4,096 次；只覆盖内部选择的有限低地址窗口 |
| 全空间自主发现、短驻留召回、真实业务 A/B | **本轮未验证**，不应推导成成功 |
| 清理 | backing 为零、quiesce=idle，KPM/APK/本轮远端目录已移除；boot ID 与 SELinux 不变，无新增匹配的内核告警 |

本轮未运行框架主机回归，因为框架源码和 KPM 没有变更。新增夹具使用 NDK 的
`-Wall -Wextra -Werror` 构建，真机完整批次通过，独立摘要器再次核对了页级结果、
控制组和清理。检测核心源码及 APK、载荷和 KPM 哈希均随证据保存。

**如果全面、及时、强判定都是硬性验收条件，应提高观测权限。** 由可信的 OEM/系统
组件在适当的 mm、页表锁和生命周期保护下，检查用户地址空间内“有效叶但无覆盖 VMA”，
才能避免 App 通过多个接口分时猜测。该能力需要专门实现，单纯给 App root 或读取
同一套 VMA 驱动的 pagemap 并不自动解决问题。若威胁模型允许内核本身任意伪造结果，
同内核的检测也不再是独立信任来源，需要更强的隔离或外部可信测量。
普通 App 的可落地选择是有明确覆盖与置信边界的低开销异常巡检，而非一个能承诺
全部要求的二值“是否注入”接口。
