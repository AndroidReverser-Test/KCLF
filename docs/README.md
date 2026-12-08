# KCLF 文档 / Documentation

[项目首页 / Project](../README.md) · [下载 / Releases](https://github.com/AndroidReverser-Test/KCLF/releases)

当前源码版本为 1.7.1。从使用说明开始，再按需要查看实现或测试细节。
Current source version: 1.7.1. Start with usage, then consult implementation and test details.

| 文档 / Document | 内容 / Contents |
| --- | --- |
| [默认栈限额下的普通 App 自检](VMA_LESS_APP_SELF_CHECK_DEFAULT_LIMITS.md) | 共享同一 mm 的独立检测进程、增长区实机覆盖、完整遍历与性能边界 |
| [默认栈限额自检证据](EVIDENCE_APP_SELF_CHECK_DEFAULT_LIMITS_20261207.json) | 驻留 8/8、释放后零候选、带 KPM 批次的内核告警与验收失败、最终 APK 的独立阴性对照 |
| [第十轮后普通 App 自检](VMA_LESS_APP_SELF_CHECK_AFTER_STACK_GROWTH_YIELD.md) | 当前 KPM 的只读逐页发现、read8 校准、完整规划范围遍历、增长盲区、正常竞争反例与业务预算 |
| [第十轮后自检证据](EVIDENCE_APP_SELF_CHECK_AFTER_STACK_GROWTH_YIELD_20261206.json) | 默认增长限制与有限硬上限两种目标配置、原始结果、覆盖恒等式、性能、清理及哈希 |
| [栈增长与 brk 提交点准入](VMA_LESS_STACK_GROWTH_YIELD.md) | manual+ghost：`expand_downwards()`/`do_brk_flags()` 不再拒绝预留冲突，内核提交后撤销覆盖范围的叶；增长扫描零候选、基线 8/8 页、已知地址标定与恢复验证 / Stack growth and brk commit-point admission, withdrawal after commit, zero-candidate sweep and baseline control |
| [栈增长准入证据](EVIDENCE_VMA_LESS_STACK_GROWTH_YIELD_20261206.json) | 产物、主机套件、零候选完整批次、正向基线、分配器回归与清理的哈希和结论 / Artifact, host, zero-candidate, baseline and allocator evidence |
| [原地 mremap 扩展准入与 vma_expandable 拒绝去除](VMA_LESS_APP_SELF_CHECK_EXPAND_YIELD.md) | manual+ghost：无效 `MAP_TYPE` 选址交给内核，`__vma_adjust()` 提交后返回 EL0 前撤销叶；原地扩展扫描零候选、基线 8/8 页 / In-place expansion admission, commit-point leaf withdrawal and zero-candidate scan |
| [原地扩展准入证据](EVIDENCE_VMA_LESS_EXPAND_YIELD_20261206.json) | 产物、主机套件、零候选完整批次、正向基线与分配器回归的哈希与结论 / Artifact, host, zero-candidate and baseline evidence |
| [原地 mremap 扩展无地址扫描](VMA_LESS_APP_SELF_CHECK_EXPAND_SCAN.md) | 第八轮后报告：约 495 GiB 规划空洞、静默/短驻留/多镜像、大镜像续扫、业务对照及边界；其定位信号已由第九轮去除 / Round-eight locator; removed by round nine |
| [原地扩展扫描证据](EVIDENCE_APP_SELF_CHECK_EXPAND_SCAN_20261206.json) | 3 批正式记录、17 次加载、331 步、控制器中断与修正、覆盖恒等式及清理 |
| [第八轮后的只读自检分析](VMA_LESS_APP_SELF_CHECK_AFTER_REMAP_YIELD.md) | 只读确认、逐页扫描成本及普通映射反例；后续已由原地扩展报告补充快速主动发现 |
| [第八轮后只读自检证据](EVIDENCE_APP_SELF_CHECK_AFTER_REMAP_YIELD_20261206.json) | 3 次真实加载、48 次已知隐藏页确认、6 次合法竞争反例、成本测量和清理 |
| [非固定 remap 目的准入与 copy_vma 拒绝去除](VMA_LESS_APP_SELF_CHECK_REMAP_YIELD.md) | manual+ghost：`copy_vma()` 与 mmap 同规则，内核创建目的 VMA 后先撤销叶再移动页表；完整 PMD/PUD 空表释放；普通 App 的 remap 搜索零候选 / copy_vma admission parity, pre-move leaf withdrawal, empty-table release and zero-candidate remap scan |
| [非固定 remap 目的准入证据](EVIDENCE_VMA_LESS_REMAP_YIELD_20261206.json) | 产物、主机、分配器回归、零候选完整批次与清理的哈希和统计 / Artifact, host, allocator and zero-candidate evidence |
| [第七轮后的无地址 remap 扫描](VMA_LESS_APP_SELF_CHECK_REMAP_SCAN.md) | 第七轮报告：非固定 DONTUNMAP 范围查询与二分；该信号已由第八轮去除 / Round-seven autonomous remap search; removed by round eight |
| [无地址 remap 扫描证据](EVIDENCE_APP_SELF_CHECK_REMAP_SCAN_20261206.json) | 源码、当前产物、普通 App 权限、覆盖、性能、对照和清理结果 / Source hashes, current-artifact device runs and limits |
| [第七轮后的普通 App 自检](VMA_LESS_APP_SELF_CHECK_AFTER_NONFIXED_YIELD.md) | 当前源码与真机复验：入口完整性、已知页复核、合法映射误报反例，以及静默驻留和业务性能边界 / Entry integrity, known-page checks, race controls and coverage limits |
| [第七轮后自检证据](EVIDENCE_APP_SELF_CHECK_AFTER_NONFIXED_YIELD_20261206.json) | 当前产物 4 次真实加载、42 次已知页命中、3 次合法映射交错，以及清理和原始记录校验和 / Current-artifact device checks, race controls and evidence hashes |
| [非固定映射放行与 hint 绕行去除](VMA_LESS_NONFIXED_YIELD.md) | manual+ghost：有效非固定请求不再改 hint，内核真正创建 VMA 后暂停/撤销预留叶；普通 App 的 hint 搜索零候选 / Non-fixed valid mappings keep the kernel-selected address; leaves withdrawn after a real VMA, hint search finds nothing |
| [非固定映射证据](EVIDENCE_VMA_LESS_NONFIXED_YIELD_20261206.json) | 产物、主机套件、分配器回归和 hint 搜索零候选的哈希与结论 / Artifact, host, allocator and zero-candidate evidence |
| [通用隐藏内存搜索](VMA_LESS_GENERIC_HIDDEN_MEMORY_SEARCH_20261206.md) | 报告时普通 App 用非固定 hint 改址定位隐藏页的方法、成本与边界（第七轮已移除该信号）/ Remaining hint locator at report time; removed by round seven |
| [通用隐藏内存搜索证据](EVIDENCE_GENERIC_HIDDEN_MEMORY_SEARCH_20261206.json) | 两次正式搜索、静默/短驻留、阴性对照、布局真值和源文件哈希 / Formal search runs, controls, ground truth and hashes |
| [有效映射放行与预留撤销](VMA_LESS_VALID_MAPPING_YIELD.md) | manual+ghost：内核真正创建 VMA 后保留调用方映射并暂停预留叶，解除后恢复；主动范围搜索零候选 / Valid mapping wins, reservation leaves suspended and restored, zero range-search candidates |
| [有效映射证据](EVIDENCE_VMA_LESS_VALID_MAPPING_YIELD_20261206.json) | 产物、主机套件、原生夹具、App 范围搜索和分配器回归的哈希与结论 / Artifact, host, native, App and allocator evidence |
| [随机选址后的主动范围搜索](VMA_LESS_APP_SELF_CHECK_ACTIVE_RANGE.md) | 普通 App 用有效匿名 NOREPLACE 范围查询与二分定位隐藏页，14 次真实加载、396 轮扫描，以及一次高地址分配竞争 |
| [主动范围搜索证据](EVIDENCE_APP_SELF_CHECK_ACTIVE_RANGE_20261206.json) | 两组正式测试、App 权限、扫描成本、业务负载、清理结果和原始文件校验和 |
| [1.7.1 接续内存审计](MEMORY_CONTINUATION_1.7.1.md) | PROT_NONE、Android 5.15/BTI、native TLS 修复、最终产物和验证边界 |
| [1.7.1 证据索引](EVIDENCE_MEMORY_1.7.1.json) | 最终产物、源码和本地验证日志的 SHA-256 |
| [2026-12-05 内存优化](MEMORY_OPTIMIZATION_2026-12-05.md) | G01–G10 修复、并发故障定位、当前产物及兼容性验证边界 |
| [编译与使用 / Build and use](USAGE.md) | 工具链、测试 App、控制命令、路径要求、清理与卸载 / Toolchains, app, commands, paths and cleanup |
| [VMA-less 映射 / VMA-less mapping](VMA_LESS_MAPPING.md) | 默认后端：分块分配、MM guards、notifier、配额与回收 / Default backend: allocation, MM guards, lifetime and reclamation |
| [VMA-less 选址特征去除 / Address feature removal](VMA_LESS_ADDRESS_FEATURE_REMOVAL.md) | manual+ghost 的无效类型与未安装页冲突加固、残余边界和真机证据 / Invalid-type and untouched-page conflict hardening, residual limits and device evidence |
| [固定 mmap 选址顺序去除 / Fixed mmap guard ordering](VMA_LESS_FIXED_MMAP_ORDERING.md) | 固定请求后移到 `mmap_region`：只写 fd/共享写等早期失败与空洞一致、行为矩阵和真机证据 / Deferred fixed-request guard, probe matrix and device evidence |
| [第二轮的普通 App 自检 / App self-check after fixed mmap reordering](VMA_LESS_APP_SELF_CHECK_FIXED_ORDER.md) | 有来源的执行地址、正常卸载对照、单页与完整复核耗时 / Candidate PCs, ordinary unload controls and measured cost |
| [真实 KPM 加载自检测试](VMA_LESS_APP_SELF_CHECK_PIPE_LIVE.md) | 10 次加载、118 次逐页阳性、释放与退出回收，以及合法 RX 页竞争误报 |
| [第二轮产物的无地址自检](VMA_LESS_APP_SELF_CHECK_AUTONOMOUS.md) | 写封印范围查询及 20 次加载的历史数据，第三轮已消除所用信号 |
| [无地址自检证据](EVIDENCE_APP_SELF_CHECK_AUTONOMOUS.json) | 两轮原始记录和 99 批样本校验和、分模式统计、源码依据及清理结果 |
| [mmap_region 早期失败去除](VMA_LESS_EARLY_MMAP_FAILURE_REMOVAL.md) | 写封印/RLIMIT/future-write 与空洞同错、真机 App 零候选、残余边界 / Early-failure errno parity and device evidence |
| [早期失败去除证据](EVIDENCE_VMA_LESS_EARLY_FAILURE_REMOVAL_20261205.json) | 产物、源码、原生/App 采样和分配器回归的 SHA-256 与结论 / Artifact, source and device evidence hashes |
| [第三轮后的普通 App 自检](VMA_LESS_APP_SELF_CHECK_AFTER_EARLY_FAILURE_REMOVAL.md) | 当前驻留证据、回调与代码页的判定边界、普通 APK 插件生命周期对照及后台开销 |
| [带业务负载的真实 KPM 自检测试](VMA_LESS_APP_SELF_CHECK_PRODUCTION_LIVE.md) | 10 次加载、自主回调检查、静默驻留覆盖缺口、前后台和退出回收、13,111 帧开关对照 |
| [无载荷配合的空洞扫描](VMA_LESS_APP_SELF_CHECK_GENERIC_SCAN.md) | 跨进程 Binder fd 失败探针、静默镜像自主发现、7 次加载、198 次扫描、准确率反例及业务成本 |
| [通用扫描证据索引](EVIDENCE_APP_SELF_CHECK_GENERIC_SCAN.json) | 正式批次、普通映射竞争反例、不可用探针和源码/原始记录校验和 |
| [mmap_file 晚期失败去除](VMA_LESS_LATE_MMAP_FAILURE_REMOVAL.md) | 文件请求交给内核决定、Binder/驱动失败与空洞同错、成功回滚与叶修复 / Kernel-decided file mmap failures, rollback and leaf repair |
| [晚期失败去除证据](EVIDENCE_VMA_LESS_LATE_FAILURE_REMOVAL_20261206.json) | 产物、源码、通用扫描和分配器回归的 SHA-256 与结论 / Artifact, source, generic-scan and allocator evidence |
| [随机化镜像选址](VMA_LESS_RANDOMIZED_PLACEMENT.md) | manual+ghost 的 `[mmap_base, TASK_SIZE)` 随机起点、整镜像空洞、growth guard、残余与真机证据 / Randomized reservation origin, whole-image fit, growth guard and device evidence |
| [随机化选址证据](EVIDENCE_VMA_LESS_RANDOMIZED_PLACEMENT_20261206.json) | 产物、主机套件、自检/分配器/大分配/栈扩展的哈希与结论 / Artifact, host and device evidence hashes |
| [实现说明 / Implementation](IMPLEMENTATION.md) | 执行模型、状态机、ELF/TLS、内核适配及能力边界 / Execution, states, ELF/TLS, kernel compatibility and limits |
| [映射布局设计 / Mapping layout](MAPPING_LAYOUT_DESIGN.md) | 旧默认：manual + tmp/shmem 的系统映射包络（现为回落路径）/ Former default system mapping envelope, now the fallback layout |
| [TLS 测试 / TLS testing](TLS_TESTING.md) | 主机与设备回归步骤 / Host and device regression instructions |
| [HybridCLR 加载失败修复 / Loading fix](HYBRIDCLR_LOADING_FIX.md) | Android 5.15 non-dumpable VMA 回退与 SO 路径权限 / VMA fallback and module access |
| [tmp 路径自动加载 / Automatic tmp loading](TMP_SO_LOADING.md) | tmpfs 后备文件、接口兼容性、设备验证 / Retained backing, ABI checks and device evidence |
| [1.6.7 兼容性 / Compatibility](COMPATIBILITY_1.6.7.md) | 小写 memfd 名称、Linux 5.x/6.x ABI 修复和实测范围 / Naming, ABI fixes and validation |
| [1.6.7 证据索引 / Evidence](EVIDENCE_1.6.7.json) | 本轮产物、源码和本地测试日志的 SHA-256 / Current artifact, source and local test-log hashes |
| [1.6.5 审计 / Audit](AUDIT_1.6.5.md) | 修复、规范检查、RCU 兼容与实测范围 / Fixes, code quality, RCU compatibility and validation scope |
| [1.6.5 证据索引 / Evidence](EVIDENCE_1.6.5.json) | 产物和本地测试日志的 SHA-256 / Artifact and local test-log hashes |
| [App 自检示例 / App self-check example](APP_SELF_CHECK.md) | 进程内映射观测及局限 / Process-local mapping observation and limits |
| [更新记录 / Changelog](CHANGELOG.md) | 简要版本变化 / Concise release history |

## 历史报告 / Historical reports

历史报告保留当时的代码、环境和实验结论，不代表当前版本在其他设备上已通过认证。
Historical reports describe their original code and environment; they do not certify the current release on other devices.

| 版本或主题 / Version or topic | 记录 / Record |
| --- | --- |
| 1.6.4 | [审计 / Audit](AUDIT_1.6.4.md) · [证据索引 / Evidence](EVIDENCE_1.6.4.json) |
| 1.6.3 | [兼容性 / Compatibility](COMPATIBILITY_1.6.3.md) |
| 1.6.0 | [兼容性 / Compatibility](COMPATIBILITY_1.6.0.md) · [证据索引 / Evidence](EVIDENCE_1.6.0.json) |
| 1.5.7 | [兼容性 / Compatibility](COMPATIBILITY_1.5.7.md) |
| 1.5.6 | [兼容性 / Compatibility](COMPATIBILITY_1.5.6.md) |
| 1.5.5 | [兼容性 / Compatibility](COMPATIBILITY_1.5.5.md) |
| 目标进程崩溃分析 / Target crash investigation | [历史实验 / Investigation](CRASH_ANALYSIS_MANJUU_PROMILIA.md) |

文档中的 `build/` 路径是仓库根目录下的本地测试证据，不提交原始设备日志、签名材料或 superkey。
源码与测试在仓库根目录和 `test/`；编译产物通过 Releases 分发。
Paths under `build/` refer to local evidence relative to the repository root. Raw device logs,
signing material and superkeys are excluded. Sources and tests remain in the root and `test/`;
compiled modules are distributed through Releases.
