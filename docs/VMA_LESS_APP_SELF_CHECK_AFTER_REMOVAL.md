# 加固后，普通 Android App 如何自检 VMA-less 映射

2026-12-05。分析对象是当前工作树的 KCLF 1.7.1、`manual` 后端、`ghost=on`。本地 KPM 的 SHA-256 为 `91bf93a2c9058cf4bc7bde9a0087fec4c4bdb1e9753d6b67941e286bf9c7849e`，和加固文档中的设备产物一致。

**当前加固产物在本机真实加载测试中，30 次加载全部检出，整轮稳定性验收保留一条内核 WARNING。** 普通 App 用只写文件描述符自行搜索空洞，在两个采样窗口复核同一页。60 次驻留期间采样均得到预期的不可见地址冲突，旧无效类型探针均返回 EINVAL。并发短时组出现 `dec_rlimit_ucounts` 告警，调用栈位于控制 shell 回收子进程的路径，根因仍待确定。跨设备误报率、随机短时注入的捕获概率和真实业务帧耗时仍需测量。[完整测试汇总](../build/app-self-check-fd-live-20261205/summary.json)

> **第二轮注记（2026-12-05）**：本文描述的探针依赖“ghost 在 `get_unmapped_area()`
> 阶段先返回 `EEXIST`”。当前 KPM 已把固定请求的判定移到 `mmap_region()`，
> 只写 fd 的探针在普通空洞和已安装 ghost 页上都得到 `EACCES`；同一夹具在真实
> `manual,wake` 驻留窗口内复测 3 次均为 0 候选、8 次整空洞查询、无二分。
> 当前行为、探针矩阵和证据见
> [固定 mmap 选址顺序去除](VMA_LESS_FIXED_MMAP_ORDERING.md)。下文保留为第一轮
> 检测方法与历史结果。

## 当前版本留下什么信号

手工加载器自己处理 ELF 的可加载段和重定位，借用进程已有线程执行初始化。启用 ghost 时，镜像的已安装页有用户页表项，但没有对应 VMA，镜像也没有 bionic 的常规共享库登记。临时参数区和跳板同样可以使用 ghost。枚举 `maps` 或 `dl_iterate_phdr()` 只能看到各自登记的内容，单靠线程数也无法发现这次加载。显式 `linker` 后端的 SO 由 bionic 映射，适用另一套库来源检查。[镜像映射](../kclf_manual.c#L1633) · [后端选择](../kclf_exec.c#L1382) · [执行与清理](IMPLEMENTATION.md)

本轮移除了无效 `MAP_TYPE` 的错误码差异，并让固定映射只与已安装的页区间冲突。正常镜像的前导填充、段间未安装页都可以表现为空洞。非固定地址提示仍可被内核挪动，提示未被采纳的原因很多。加固版的归档中，管理端确认镜像驻留时，旧 App 探针的两次扫描各做了八次查询，均未取得候选。先前的 25/25 来自不同 KPM 产物。[移除说明](VMA_LESS_ADDRESS_FEATURE_REMOVAL.md) · [加固版原始记录](../build/app-self-check-live-20261205/live-f3b3d9a5178a/results.json) · [早期测试](VMA_LESS_APP_SELF_CHECK.md)

## 用无权映射的 fd 查询本进程

App 在自己的缓存目录创建普通临时文件，持有一个 `O_WRONLY | O_CLOEXEC` 的专用 fd，打开后即可 unlink。采样线程独占其生命周期，用 `fstat` 确认普通文件，用 `fcntl(F_GETFL) & O_ACCMODE` 确认只写。对页对齐、非空、已检查溢出的本进程用户地址区间，只调用以下文件映射请求。

```c
void *result = mmap((void *)begin, length, PROT_NONE,
                    MAP_PRIVATE | MAP_FIXED_NOREPLACE, write_only_fd, 0);
```

Linux 的私有文件映射即使用 `PROT_NONE` 也需要可读 fd。Android common 6.1 先执行选址和 `NOREPLACE` 冲突检查，之后才检查 fd 的读权限。普通空洞走到权限检查时返回 `EACCES`，普通 VMA 重叠时先返回 `EEXIST`。当前 KCLF 将 `MAP_PRIVATE` 视为有效类型，选址时检查整个请求范围是否与受保护页区间相交。由此推得，加固版上只要区间中有一个已安装页，探针也有机会先得到 `EEXIST`。该请求不读取目标字节，且文件访问模式使它无法建立正常映射。[Android common 6.1 的 do_mmap](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-08_r7/mm/mmap.c) · [mmap(2)](https://man7.org/linux/man-pages/man2/mmap.2.html) · [当前冲突判断](../kclf_ghost_mm.h#L121)

| 同一页的状态 | 文件探针 | 单页 mincore | 完整 maps |
| --- | --- | --- | --- |
| 普通空洞、未安装的填充页 | EACCES | ENOMEM | 无覆盖 |
| 稳定的普通 VMA，含 PROT_NONE | EEXIST | 成功，驻留位取值无关 | 有覆盖 |
| 当前 ghost 的已安装页，本机真实加载已验证 | EEXIST | ENOMEM | 无覆盖 |

按 `sysconf(_SC_PAGESIZE)` 获得页大小。只在 `MAP_FAILED` 后立即读取 `errno`。必须保持文件映射语义和 `NOREPLACE` 语义，避免使用 `MAP_ANONYMOUS`、可读 fd 或普通 `MAP_FIXED` 替代。每个进程在支持清单内的系统上先做稳定空洞和自有普通 VMA 两个对照。新建对照空洞也可能被并发分配占用，本轮夹具记录每次对照结果、允许最多五次短暂退避重试，并在首次成功后缓存校准状态。每次采样仍检查新 fd 的访问模式及文件类型。对照持续不符、系统策略不支持或出现其他错误时，本次为未知。如果意外成功，只回收本次调用实际返回的映射，停用本进程探针。[真实加载测试中的检测实现](../build/app-self-check-fd-live-20261205/measure.c) · [mincore(2)](https://man7.org/linux/man-pages/man2/mincore.2.html)

## 从初筛到可上报的结果

1. 每个受保护的业务进程读取自己的完整 `/proc/self/maps`，记录全部地址区间，包括 inode 为零的匿名、JIT、栈和 `PROT_NONE` 映射。仓库早期示例会跳过 inode 为零的行，直接从其回调计算空洞会漏掉普通 VMA。解析失败、截断或地址失序时放弃本批。[旧示例过滤条件](../examples/app-self-check/self_check.hpp#L268)
2. 以相邻 VMA 的间隙作为查询区间。已有可信性能采样发现未知原生 PC 时，可以优先查该页。没有候选 PC 时，每个空闲窗口先查少量完整空洞，本机以高地址八个为起点，再轮换其余区间。一次查询覆盖整个空洞，只有得到 `EEXIST` 才按页数二分。限制每批调用数与墙钟预算，未查范围留到下一批。首个 VMA 以下、末个 VMA 以上等未查范围要保留在覆盖记录里。
3. 把候选定位到单页后，依次要求**该页**得到 `EEXIST`、单页 `mincore` 得到 `ENOMEM`、同一页再次得到 `EEXIST`。用新读的完整 `maps` 确认该页依然在原空洞内且相邻边界稳定。普通并发映射、已消失的冲突和边界改变均单独处理。普通 App 的这些查询之间没有原子快照。[单页复核实现](../build/app-self-check-fd-controls-20261205/measure.c#L201) · [Linux 对 maps 并发读取的说明](https://docs.kernel.org/filesystems/proc.html)
4. 在另一个独立空闲窗口重新取 `maps` 并复核**同进程、同一页**。两次均满足才报告“持续不可见地址冲突”。保留“已查范围未见异常”“瞬时候选”“未知”。只有另有同期可信的实际执行 PC 落在该页时，才追加执行证据。单个返回地址、回调指针或取指失败的崩溃 PC 都不能单独证明执行过隐藏代码。

这种判定允许漏掉短于复核周期的驻留，也会漏掉尚未覆盖的地址。普通 App 的证据不足以归因到具体加载器。极端的 span 溢出回退还可能按整个预留窗口报告冲突。能控制内核的一方也能改变 App 看到的结果。[保护范围和适用边界](VMA_LESS_ADDRESS_FEATURE_REMOVAL.md)

## 先前的普通映射对照

Pixel 6、Android 16/API 36、ARM64、Linux 6.1.134、4 KiB 页、SELinux Enforcing。此前的独立对照 APK 未申请权限、不可调试，采样来自 `untrusted_app` 的后台优先级线程。这组试验使用正常映射对照，测试后已卸载该 APK 并核对包名消失。

| 实验 | 实际结果 |
| --- | --- |
| 三个新进程，普通空洞初筛 | 93 批、744 次查询，全部返回 EACCES |
| 另外三个新进程，并发分配和释放普通 VMA，只统计初筛 | 744 次查询有 26 次 EEXIST |
| 六个新进程，独立运行并发分配与完整判定 | 288 批、2,304 次初筛，有 49 次 EEXIST。48 次复核为可见 VMA，1 次冲突已消失，0 次进入持续异常，0 次未决 |
| 地址可控的普通映射 | 128 页区间内 7 次二分找到那一页，随后由 mincore 和 maps 识别为普通 VMA。释放它后，同页的 mincore 返回 ENOMEM，maps 无覆盖，再次文件探针返回 EACCES |
| 加固版归档的单页回放 | 使用同哈希产物的驻留 maps，并且只将历史构造函数所在页标成一个受保护区间。主机直接编译当前选址判定源码，搜索仅取得八个空洞边界。旧请求零冲突，新请求命中一个空洞，24 次二分定位到标记页。这一项是模型回放，未在带真实驻留镜像的设备进程中发起新文件探针 |

并发试验中的 49 次区间冲突均在第一轮单页复核时得到解释。独立 App 和同一批优先空洞上的重复采样不能换算成线上误报率。历史设备记录另有普通有效匿名 `NOREPLACE` 请求在已知 ghost 代码页得到 `EEXIST` 的证据。[本轮基线及耗时](../build/app-self-check-fd-controls-20261205/observations.txt) · [并发复核记录](../build/app-self-check-fd-controls-20261205/followup.txt) · [回放结果](../build/app-self-check-fd-controls-20261205/replay-result.json) · [归档已知页对照](VMA_LESS_ADDRESS_FEATURE_REMOVAL.md#设备验证)

## 真实加载的完整测试

2026-12-05 在同一台 Pixel 6 上通过用户提供的 `kpatch` 管理当前加固版 KPM，将测试 SO 加载到独立 APK `org.codex.vmafdlive` 的空闲线程。App 保持普通 UID、`untrusted_app`、Seccomp 2、不可调试且未申请权限。每次加载使用一个新 App 进程。检测端的输入只有采样次数、间隔和自己的只写 fd，检测端自行读取 maps、寻找地址。控制端独立读取构造及析构标记、镜像清单、目标 maps 和驻留时间，核对结果。[控制脚本](../build/app-self-check-fd-live-20261205/device_test.py) · [JNI 检测实现](../build/app-self-check-fd-live-20261205/measure.c)

每次加载前和释放后各采样两次，驻留时也采样两次。阳性首次采样扫描最高的八个内部空洞，最多 64 次文件冲突查询。第二次在约 300 ms 后直接复核首次找到的同一页，并重新读取完整 maps，检查空洞边界。驻留组的候选页全部落在依据 ELF 段表和构造函数地址独立计算的已安装 PT_LOAD 段内。短时组的候选页全部落在状态输出的临时区内，且均避开未安装的 guard 页。60 次阳性采样均完整落在对应载荷的驻留时间内。短时载荷实际持续 2.001–2.004 秒。[结果汇总及产物哈希](../build/app-self-check-fd-live-20261205/summary.json) · [临时区安装范围](../kclf_exec.c#L1352)

| 正式组 | 加载次数 | 两次同页确认 | 驻留期间阳性采样 | 内核告警 |
| --- | ---: | ---: | ---: | --- |
| 普通驻留 | 10 | 10/10 | 20/20 | 无新增匹配项 |
| 驻留，并发 mmap/munmap | 10 | 10/10 | 20/20 | 无新增匹配项 |
| 构造函数约两秒后自动卸载 | 5 | 5/5 | 10/10 | 无新增匹配项 |
| 约两秒后自动卸载，并发 mmap/munmap | 5 | 5/5 | 10/10 | 1 条 dec_rlimit_ucounts WARNING |

四组加载前、释放后的 120 次采样中，115 次未见异常，5 次记录了普通映射竞争，零次报告隐藏页，零次未决错误。5 次竞争结果全部来自并发驻留组，保持为“受映射竞争影响”的状态。各组加载 KPM 前的另外 8 次采样均未见异常。新探针确认的 60 个阳性样本上，旧探针均返回 EINVAL。各并发进程完成 478–721 次正常分配释放循环，分配释放错误数为零。[普通驻留](../build/app-self-check-fd-live-20261205/live-6f09a4949548/results.json) · [并发驻留](../build/app-self-check-fd-live-20261205/live-9e7f2b8e18ec/results.json) · [短时加载](../build/app-self-check-fd-live-20261205/live-bf89455137da/results.json) · [短时并发](../build/app-self-check-fd-live-20261205/live-04c538208979/results.json)

| 正式组 | 首次发现 P95 | 同页复核 P95 | 两次确认总耗时范围，含 300 ms 等待 |
| --- | ---: | ---: | ---: |
| 普通驻留 | 14.46 ms | 24.55 ms | 321.66–335.52 ms |
| 并发驻留 | 12.79 ms | 39.40 ms | 327.48–353.20 ms |
| 约两秒后自动卸载 | 8.15 ms | 22.91 ms | 319.82–329.08 ms |
| 约两秒后自动卸载，并发分配 | 22.74 ms | 41.30 ms | 325.77–355.57 ms |

计时包含每次完整 maps 的读取和单页复核。P95 用最近秩法，5 或 10 个样本的 P95 在本表中等于最大值。首次发现实际使用 26–27 次文件冲突查询，第二次使用 2 次，额外的 mincore、maps 读取和旧探针对照另计。两次确认总时间从首次采样开始算，加载触发至采样开始的等待另计。短时组首次采样开始于构造进入后约 245–476 ms，采样时机由测试控制器安排。30/30 表示这些已知驻留窗口内的结果。

采样期间所有 App 的主线程 16 ms 定时任务继续执行，各采样窗口内最大回调间隔的总最大值为 17.66 ms。加载前、释放后窗口的相同统计为 18.26 ms。这是简单测试 App 的主线程存活及调度观测，真实业务帧耗时仍需要对应业务包的 A/B 数据。

短时并发组的真实内核告警发生于 boot 单调时间 2786.559731 秒，进程为 `sh`，PID 17484。调用栈包含 `wait4`、`release_task` 和 `dec_rlimit_ucounts`。第 2 轮载荷已于 2785.729943 秒析构，2786.040810 秒的管理查询已确认镜像清空、ghost_bytes 和 ghost_busy 均为零，第 3 轮载荷于 2787.687386 秒进入构造。该时间线支持进一步调查 root 控制进程回收路径，根因仍未确定。仓库已有同位置的历史告警记录。本组保留 `passed=false`，整体无告警稳定性条件未满足。[本轮告警及调用栈](../build/app-self-check-fd-live-20261205/live-04c538208979/dmesg-new.txt#L350) · [本轮管理查询](../build/app-self-check-fd-live-20261205/live-04c538208979/controller.log) · [历史说明](TMP_SO_LOADING.md)

准备阶段另保留了 1 次成功试跑、初版夹具的 10 次成功驻留测试，以及一次加载前校准失败。校准失败后增加了最多五次重试，本版 30 个正式进程中有一个用第二次校准成功，其记录显示第一次对照页确实被普通 VMA 覆盖。另有一组短时加载的 5 次功能测试成功，但控制脚本把 `binder_debug:` 中的 `bug:` 误判为告警，修正为词边界匹配后重跑该组。上述记录全部保留在汇总索引中，正式表格采用修正后同一 APK 的四组结果，并包含真实 WARNING 所在的短时并发组。

每次载荷释放后都确认镜像清空且 `ghost_bytes=0 ghost_busy=0`。所有组收尾均等到 `quiesce=idle` 后卸载 KPM，并卸载测试 APK、删除本次唯一设备临时目录。设备 boot ID 全程相同，测试后复查模块列表和测试包均为空。完整实验未达到“无内核告警”的验收条件。

## 业务开销和发布条件

每个计时进程采样 31 批，每份 `maps` 约 2,270 行。下表给出各进程后 30 批初筛的墙钟 P95 范围。首行单独计量系统调用，次行包含读取和解析 `maps`。阳性复核时的额外读取和两次采样间的等待应另行计时。

| 每批操作 | 普通运行，3 个进程 | 并发分配，3 个进程 |
| --- | ---: | ---: |
| 仅查询八个已有空洞 | 46–48 µs | 55–65 µs |
| 读取完整 maps 并查询八个空洞 | 15.07–15.94 ms | 16.21–16.83 ms |

首屏完成后，把采样合并到单个低优先级任务，优先复用已有完整快照，仅对候选另取新快照。滑动、动画和集中加载 SO 期间延后。即使失败的映射调用也可能短暂竞争 `mmap_lock`。业务路径只读带时间戳和覆盖范围的缓存，不等待检测，异常和未知均保持原业务流程。实验中的高频循环仅用于收集对照数据。[Android common 的 mmap 锁路径](https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-08_r7/mm/util.c)

发布验收用每进程会话统计持续异常率、未知率，以驻留时间和确知地址独立标注阳性，分别统计条件召回、短时窗口漏检和检出延迟。至少区分厂商内核、页大小及 WebView/JIT 等负载。用业务发布包做检测开关 A/B，比较首帧、滚动帧超时 P95/P99、动态库加载延迟和 ANR。普通 App 当前能提供有时间和覆盖范围的异常证据，零业务影响仍需由对应业务的 A/B 数据判定。[Android Macrobenchmark 指标](https://developer.android.com/topic/performance/benchmarking/macrobenchmark-metrics)
