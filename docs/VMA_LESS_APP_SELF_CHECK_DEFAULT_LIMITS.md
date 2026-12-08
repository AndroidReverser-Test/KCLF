# 保持 App 默认栈限额的 VMA-less 自检

2026-12-07。Pixel 6 上的普通测试 App 保留默认栈限额，在未收到载荷地址的情况下，
从初始 VMA 空洞中找回了静默驻留样本的 **8/8 页**。八页都落在旧方案会跳过的
**9.85 GiB** 栈增长相邻区间。释放后再遍历，候选为 **0**。驻留时遍历约
495.69 GiB 虚拟地址空洞，耗时 195.94 秒。以单核 0.5% 的预算折算约 9.31 小时。
带 KPM 的批次完成了测量与清理，因一条内核告警未通过整批验收。最终版 APK 在无
KPM 时另行完成了阴性全扫。现有证据支持对持续可读异常页做后台诊断，未达到快速、
全面且对任意业务零影响的要求。[两批实测证据](EVIDENCE_APP_SELF_CHECK_DEFAULT_LIMITS_20261207.json)

被测内核为 Android 16 的 `6.1.134-android14-11-g66e758f7d0c0-ab13748739`，
4 KiB 页，SELinux Enforcing。被测 KPM 与[第十轮栈增长报告](VMA_LESS_STACK_GROWTH_YIELD.md)
一致，SHA-256 为 `4d548fd70036c5cd91ed21cf3459045189a4afd4f715667240b3659a3fd35468`。
该构建的隐藏页没有对应 VMA，已有的栈增长和 brk 拒绝信号已消失。检测通过页面实际
可读性与 VMA 视图的不一致来发现异常，不依赖 SO 名称、ELF 头、固定地址或框架回调。
[上一次实机结果](VMA_LESS_APP_SELF_CHECK_AFTER_STACK_GROWTH_YIELD.md)

本机父 App 的栈软上限是 8 MiB（8,388,608 字节），硬上限为无限。软上限参与
内核自动扩栈检查，硬上限规定普通进程可把软上限调到多高。旧实验将父 App 的硬上限
从无限降到 8 MiB，用来测量一个边界已知的对照条件。该数值描述增长限额，实际栈
占用按需产生。本报告两批 App 均使用默认设置。[Linux 资源限额说明](https://man7.org/linux/man-pages/man2/getrlimit.2.html)

## 在同一 mm 中隔离栈限额

普通 fork 会产生独立 mm。传统 pthread 则既共享 mm，也共享线程组的资源限额。
`clone(CLONE_VM | SIGCHLD)` 可以共享页表与 VMA，同时创建独立线程组，内核在
`copy_signal` 中给它复制独立的资源限额。App 启动检测子进程时为它分配带保护页的
固定工作栈。子进程在自身调用 `prlimit64`，把自己的 `RLIMIT_STACK` 软硬限额设为零，
并回读确认后才检测。内核缺页栈增长检查使用当前发起访问的任务的软限额，因此该
任务不能扩张共享 mm 里的增长 VMA。父 App 可以继续按自身原有规则扩栈。
[clone(2)](https://man7.org/linux/man-pages/man2/clone.2.html) ·
[Linux 6.1 的 copy_signal](https://github.com/torvalds/linux/blob/v6.1/kernel/fork.c#L1578-L1611) ·
[Android common 6.1 的 acct_stack_growth](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-08_r7/mm/mmap.c)

检测子进程执行 Linux ARM64 系统调用，不调用 Java、JNI 或 libc。它关闭自己的继承
文件描述符，使用自己的管道，父 App 的检测线程只在 clone 前后暂时保存、屏蔽和
恢复自身信号掩码。子进程设置父线程死亡时退出，父进程在回收子进程后释放工作栈。
两者仍共享内存，高开销操作与结果保存留在父 App 的后台线程。该生命周期在本机
有实验覆盖，Android 进程管理、应用后台冻结、其他 SELinux/seccomp 策略的行为
需要各自验证。

无 KPM 和仅加载 KPM 时，各做一次增长校准。在测试 App 选定的空洞上方创建一张
`PROT_NONE | MAP_GROWSDOWN` 对照 VMA，分别从子进程和父 App 向其下一页发起相同
的可读性查询。两者都得到 `EFAULT`。子进程访问后 VMA 起点仍为原值，父 App
访问后起点向下扩一页。两轮的父 App 软硬限额相同。该校准只对测试映射做，
正式遍历按初始 maps 中的空洞查询，不在未知空洞建立临时 VMA。

## 覆盖与结果解释

父进程在检测开始前读取完整 maps，校准当次用户 VA 上界，并生成所有空洞的区间。
子进程在同一 mm 中逐页检查。单页 mincore 发现普通 VMA 时计入动态可见页。
该次查询报告缺少 VMA 时执行经过校准的点读。成功读取的页再以 mincore、点读和私有管道
复制复核两轮。父进程另用新的 maps 检查候选地址，扫描模式的输入只有预算与控制
指令。载荷映射范围和已知地址确认只供测试控制端核对结果。

`planned_bytes + visible_bytes == user_limit`，`growth_excluded_bytes=0`。
`visited == probed + now_mapped` 表明处理过的初始空洞中，后来变成普通 VMA的页
独立记账。遍历完成指初始规划范围处理完毕。初始快照中的普通 VMA若随后拆除，
该地址进入下一代次计划。同一个瞬间的完整页表快照仍需要同步的页表观察者。

重复不一致候选只表明存在跨接口异常。正常业务在 mincore 与读取之间建立再销毁
同一 VMA，可以复制出这一组合，早期测试复现过，当前夹具也保留该对照。
无法读取的页、暂时撤销的页，以及在扫描到之前已经释放的短驻留映射均可能
漏检。检测结论只对本进程、本次观察时间内的可读页有效。多进程 App 的每个业务
进程都需要独立的校准和游标。若内核能伪造查询结果，App 内观察缺少独立信任来源。

## 批量候选与效率上界

| 接口 | 能否替代逐页发现 |
| --- | --- |
| maps、smaps、PROCMAP_QUERY | 查询对象是 VMA。支持 PROCMAP_QUERY 的内核可更高效地枚举 VMA，对缺少 VMA 的页仍缺少观测 |
| pagemap、PAGEMAP_SCAN | 本机普通 App 打开 pagemap 返回 EACCES。独立查阅的 Linux 6.10 PAGEMAP_SCAN 空洞回调会跳过没有 VMA 的区间 |
| process_vm_readv | 依赖内核固定 VMA 中的页，当前映射的已知隐藏页实测 EFAULT |
| 管道 writev | 依序传输，缺页时不会返回各后续页是否可读的独立结果。可用于点复核 |
| ARM SVE 非故障读取 | 本机 HWCAP 没有 SVE，未获得可用于批量发现的设备结果 |

[Linux proc 的 VMA 查询](https://docs.kernel.org/filesystems/proc.html#proc-pid-maps) ·
[Android 6.1 页表遍历](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-08_r7/mm/pagewalk.c) ·
[Linux 6.10 的 PAGEMAP_SCAN 空洞回调](https://github.com/torvalds/linux/blob/v6.10/fs/proc/task_mmu.c#L2190-L2200) ·
[Android 6.1 process_vm_readv](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2024-12_r14/mm/process_vm_access.c) ·
[writev(2)](https://man7.org/linux/man-pages/man2/writev.2.html)

在当前已校准的观测路径下，未检查过的某个空洞页可以为空，也可以带有一张静默
可读 PTE。两种情况下，已经检查的地址和 VMA记录可以相同，完整发现因此需要处理
每个候选页。抽样或只搜高地址可以降低成本，同时也会留下未观测地址。稀疏短驻留
对象的召回还取决于驻留时间是否覆盖该页被扫描的时刻。

零栈限额只约束扩张提交。部分 Linux 内核会在判断资源限额前先取得 mmap 写锁并
准备栈增长元数据。新的普通 VMA还可能在 mincore 与点读之间出现，触发普通缺页。
即使不扩栈，整段扫描也会消耗线程 CPU、与业务争用 mmap 锁并引入额外调度。
0.5% 是实验的平均单核预算，不能当作单次系统调用的延迟上界。
[Android 6.1 的栈缺页锁路径](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-08_r7/mm/memory.c)

## 两次设备实验

测试 App 不可调试，未申请 Android 权限。两批所有样本均记录普通 App UID、
`untrusted_app`、有效 capabilities 为零、seccomp 过滤开启、无 tracer。管理端
负责布置已知样本和收取测量文件。自主扫描入口只接收模式与预算。

| 设备状态与 APK | 扫过的初始空洞页 | 中途变为普通 VMA 的页 | 重复确认候选 | 检测子进程 CPU | 实际耗时 |
| --- | ---: | ---: | ---: | ---: | ---: |
| KPM 加载，样本驻留，实验 APK | 129,941,234 | 97 | 8，全部与真值吻合 | 167.56 s | 195.94 s |
| 同一进程释放样本后，实验 APK | 129,941,138 | 24 | 0 | 175.20 s | 203.46 s |
| 无 KPM，最终版 APK | 129,847,362 | 102 | 0 | 149.63 s | 172.07 s |

三轮的地址上界均为 512 GiB，页大小为 4 KiB。初始空洞和可见 VMA 的字节总和等于
地址上界，增长排除、未知错误、不稳定候选、候选溢出均为 0。表中容量和页数表示
遍历的虚拟地址范围。每个空洞页只做小范围点读，可疑页再复核。

**自主发现与已知地址对照。** 驻留全扫的第一个含候选的轮询样本在第 8.54 秒报告
8 页，前一次轮询在第 1.87 秒报告 0 页。这是一次地址布局和轮询频率下的报告时间。
完整扫描及回收之后，控制端才第一次把地址传给该进程的已知地址确认模式。三组
驻留样本各做两次地址确认，共 48 次阳性页观察。独立无地址驻留全扫的样本数是
一个镜像。按相同 PID 的 smaps 另行记录的两个增长相邻区间共 10,579,013,632 字节，
包含八个命中。另有 6 次人为安排的合法映射交错复现了跨接口不一致的组成信号。
这些数字不足以估计其他 App 的召回率或误报率。
[原始采样](../build/full-scan-d932539b5220/results.json) ·
[带验收状态的测量摘要](../build/full-scan-d932539b5220/observations.json) ·
[同进程区间对照](../build/full-scan-d932539b5220/growth-scope-comparison.json)

**业务预算。** 单核 0.5% 配置下分别观察了约 30 秒，两次实测为 0.505% 与 0.503%。
无 KPM 和样本驻留时，扫描开启窗口分别记录 2,381 和 2,379 帧，各自的关闭对照
各记录 792 帧，按设备帧截止时间统计均为 0 帧超时。两次开启窗口只处理了 12,544
和 8,704 页，驻留窗口内也没有命中。9.31 小时来自驻留全扫的子进程 CPU 时间除以
0.005，只作量级估计。父 App 读 maps、回收子进程的成本未计入子进程 CPU。无 KPM
低预算窗口中，一段探测的墙钟耗时达到 93.91 ms，包含被调度出去的时间。该值不能
换算为主线程阻塞时间。真实业务的尾延迟、功耗、后台冻结和多进程负载仍缺少数据。
[预算与帧统计](../build/full-scan-d932539b5220/observations.json)

**整批验收。** 带 KPM 的批次在第一组样本释放和第二组样本加载之间记录到
一次 `dec_rlimit_ucounts` 内核 WARNING。日志标明当时执行 `wait4` 的任务
为 `sh`，PID 15906。现有记录无法进一步判定根因。`completed=true` 表示
测量流程走完，`experiment_completed=false` 保留整批验收失败。三个样本均已
释放，卸载前记录无剩余 backing、无忙任务，KPM、测试包、设备端临时目录均已清理。
[告警原文](../build/full-scan-d932539b5220/dmesg-new.txt) · [原始验收记录](../build/full-scan-d932539b5220/results.json)

**最终版的单独验证。** 驻留阳性使用 APK `ebf24813…`。最终 APK `d45304bc…`
新增逐进程的栈增长校准要求，并加固子进程初始化与错误处理。设备在无 KPM 状态下
验证了新进程未校准时拒绝扫描、校准后启动、取消并回收、重新启动完整遍历、App
重启后重新要求校准。该轮完整阴性全扫覆盖 531,854,794,752 字节，检测期间父进程
软上限 8 MiB、硬上限无限，轮次内核日志没有新增告警。两份 APK、对应源码和
哈希均已归档。两版逐页判定逻辑相同。带 KPM 的 8/8 阳性结果属于实验 APK，最终
APK 的实机验证范围为无 KPM 对照。
[最终版原始记录](../build/app-only-e07e25930630/results.json) · [证据索引](EVIDENCE_APP_SELF_CHECK_DEFAULT_LIMITS_20261207.json)

两批在各自结束时核对的 boot ID 一致，SELinux 均为 Enforcing。当天 21:03
（北京时间）再次核对时设备处于另一次启动，系统报告 `shutdown,userrequested`。
复核时 KPM、测试包和原临时目录均不存在，SELinux 为 Enforcing。
[后续设备复核](../build/app-only-e07e25930630/final-device-check.json)

## 业务如何使用结果

| 现场结果 | 普通 App 可以记录的结论 |
| --- | --- |
| 校准成功，同一地址跨时间复核仍可读，VMA 视图持续缺失 | 记录进程、时间、页数和复核结果，提交为疑似异常。单独这一信号不足以识别 KCLF 或作封禁依据 |
| 本轮初始空洞全部处理，候选为 0 | 记录该次覆盖率和起止时间。短驻留、不可读页和两次观察之间的映射变化仍属未知 |
| 校准受限、扫描被取消、计数出现未知错误或候选溢出 | 报告未完成或能力受限，保留已经观察到的事实，允许业务继续 |

限额和点读返回顺序需要在目标系统上校准。CPU 节流只控制平均使用量。子进程
与 App 共享 mmap 锁，也会参与子进程管理和 SIGCHLD 通知。当前夹具在前台合成
负载下验证了正常回收。校准子进程超时仍在运行的分支可能延后释放工作栈，
且用于校准的增长 VMA 可能留到进程退出。16 KiB 页、其他内核与真实业务的异常
生命周期尚未得到本轮真机覆盖。

若产品要求在短时限内识别包括短驻留在内的所有映射，可信系统组件需要直接核对
页表与 VMA，并能持续观测映射的建立与撤销。单次系统快照同样可能错过两个时点
之间的变化。若威胁模型包括内核被控制，提供证据的观察者还需要独立的信任边界。
