# 第九轮后的增长区间检测实验

普通 App APK `org.codex.vmagrowthaudit`，不可调试、无申请权限。针对
`f0695141…`、`yield=1 adjust=1` 的 KCLF 1.7.1，测试临时 `MAP_GROWSDOWN`
VMA 的向下扩展是否提供未知地址定位信号。没有修改 KPM 或框架源码。

已完成无地址遍历及阴性对照，但这不是可以直接上线的无干扰 SDK：扫描会创建
临时 VMA，带并发业务的测试已经观测到合法固定地址分配的 `EEXIST` 冲突。
结论和实际测量见[分析报告](../../docs/VMA_LESS_APP_SELF_CHECK_AFTER_EXPAND_YIELD.md)。

| 模式 | 地址输入 | 用途 |
| --- | --- | --- |
| 0 | 不使用 | 有限空洞内的逐页只读成本样本 |
| 1 | 外部提供 | 实验用已知地址页确认，不算自主发现 |
| 2 | 不使用 | 合法 VMA 交错产生同样候选的反例 |
| 3 | 可选 | 普通空洞/已知 reservation 的增长差异校准 |
| 4 | **忽略外部地址** | 从 maps/smaps 和零长度 mincore 自行规划空洞、分片遍历、二分、页复核 |
| 5 | 不使用 | 同一业务负载的关闭扫描对照 |

`growth_scan.h` 是实验核心，`growth_probe.h` 是单区间校准。一次遍历的
原始安全空洞快照在后续调用中保持，保存游标与待处理区间。每步都清理自己创建的
VMA；清理归属不明确时停止并报告失败，控制器结束专用进程，绝不按整个未知空洞
盲目 munmap。批量临时 VMA 使用不同名称避免合并，预读锚点在创建任何增长 VMA
之前完成，探针按高地址到低地址建立。brk 标记附近改用逐页只读检查，避免
procfs 的 `[heap]` 标签遮住所有权名称。

当前参数是测试参数：64 个探针一批、每区间至多 8 MiB（受实际 RLIMIT_STACK
限制）、每次 JNI 调用至多 16,384 个任务、3 秒软墙钟预算。理论上同时临时占用
512 MiB 虚拟地址；PROT_NONE 不等于没有映射锁和分配器影响。
最多每步返回 1,024 个候选，容量/队列超限计入 omitted；不返回全局 clean。

准备 Android SDK 36、NDK 27、JDK 21、Python 和 adb。在终端环境设置
`KCLF_SUPERKEY` 和 `ANDROID_SERIAL`，可用 `ANDROID_SDK_ROOT` / `JAVA_HOME`
调整工具位置。密钥不写入源码或结果。

```powershell
python kpms/kclf/test/app_growth_audit/build.py
python kpms/kclf/test/app_growth_audit/device_test.py
python kpms/kclf/test/app_growth_audit/summarize.py kpms/kclf/build/<run>/results.json
```

第十轮增加了 `--zero`（验证已去除增长定位信号的构建）和 `--kpm <PATH>`
（用同一夹具对照基线 KPM）。`--zero` 时驻留静默镜像的完整遍历必须零候选，
同时 mode 1 的已知地址确认仍须找回全部 8 页、mode 3 的已知地址增长标定必须
与实际空洞一致：`MAP_GROWSDOWN` 锚点扩展到被探测地址成功、method 0 的一字节
复制返回成功、method 1 的 `process_vm_readv` 仍不扩展。控制器在模式 3 的
每次采样上直接断言这组期望，摘要器用 `--zero` 校验同一组条件。

```powershell
python kpms/kclf/test/app_growth_audit/device_test.py --zero
python kpms/kclf/test/app_growth_audit/summarize.py --zero kpms/kclf/build/<run>/results.json
# 基线阳性对照：同一 APK、载荷和控制器，只换 KPM
python kpms/kclf/test/app_growth_audit/device_test.py --kpm kpms/kclf/build/stack-baseline-20261206/kclf-stack-baseline.kpm
```

控制器拒绝覆盖已有同名包和接管已加载的 KCLF，只向本次测试进程加载静默载荷。
mode 4 的广播仅提供模式和预算，检测器不接收管理地址；控制器在扫描完成后才将
结果与独立的管理范围及 mode 1 实测页集合比较。它同时运行动画、Java 分配、
正常 mmap/munmap、合法 dlopen/dlclose、原生计算和高地址 NOREPLACE 分配线程。
测试 receiver 使用 `android.permission.DUMP` 限制调用，不应保留在生产 App。

完整归档：

- `build/growth-audit-f264f0a451e6/`：基础负载，3 个驻留遍历及 3 个阴性遍历。
- `build/growth-audit-dabf6f54eedd/`：动画和并发负载，同样 3+3 个遍历及相邻关闭扫描窗口。
- `build/growth-audit-0f328df1db84/`：已知地址/普通空洞增长校准，无自主发现声明。

每个 run 的 `sources/` 保存当次真实源码；当前源码增加了负载、摘要器和说明，
不能用当前目录反推早期 APK 的内容。摘要器会验证权限、范围完成度、候选集合、
KPM 哈希和清理。当前报告未认证其他内核、16K/64K 真机、多镜像、大映像、短驻留、
真实业务首帧或生产误报率。
