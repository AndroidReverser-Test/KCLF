# 第十轮后的普通 App 逐页只读扫描实验

分析对象是 `4d548fd7…` 的 KCLF 1.7.1，`ghost=on yield=1 adjust=1 growth=1`。
这是可复现的诊断夹具，**不是已满足高召回、零误报、零业务影响的生产 SDK**。
完整分析见[第十轮后报告](../../docs/VMA_LESS_APP_SELF_CHECK_AFTER_STACK_GROWTH_YIELD.md)。

`org.codex.vmafullscan` 不可调试、无申请权限，扫描在自身普通 UID/SELinux 域内运行。
ADB/root 只安装、加载 KPM、注入测试载荷、取回结果及清理。mode 4/5/8 不使用地址输入。
测试 receiver 由 `android.permission.DUMP` 限制；生产组件应移除测试入口。

| 模式 | 地址来源 | 用途 |
| --- | --- | --- |
| 0 | 自行选择有限空洞 | 原始 pipe 与 mincore→pipe 成本对照，不是全空间扫描 |
| 1 | 控制端实验地址 | 逐页 maps/mincore/pipe/read8/GUP 确认，不算自主发现 |
| 2 | 自有对照区域 | 正常 mmap/munmap 交错产生同样候选的反例 |
| 3 | 自有页及自行选择的空洞 | read8 能力校准、管道/read8/带 mincore 路径成本对比 |
| 4 | 无地址输入 | 开始新遍历；`pages` 在此表示单核 CPU 千分比，5=0.5%，1000=实验全速 |
| 5 | 无 | 查询持久游标和候选，同时采集 1.5 秒业务帧窗口 |
| 6 | 无 | 取消并回收扫描线程；下一次 mode 4 开始新代次 |
| 7 | 无 | 1.5 秒关闭扫描业务对照 |
| 8 | 无 | 输出本代次由 App 自己建立的规划范围，用于覆盖审计 |
| 9 | 自行选择测试空洞 | 校准共享 mm 子进程的栈限额和增长行为 |
| 10–13 | 无地址输入 | 启动、查询、回收、输出共享 mm 子进程的扫描范围，模式 10 的 `pages` 同样表示 CPU 千分比 |

`scan_core.h` 使用 `rt_sigprocmask(how=-1, nset=page+8, oset=NULL, sigsetsize=8)`
作为经过校准的 ARM64 点读探针。Linux 的该实现先复制 8 字节、再因非法 how 返回
EINVAL，不写信号掩码。每页先 mincore，避免主动读取当时已有的普通 VMA。
只对 EINVAL 页做新 smaps、mincore、read8、管道复制、mincore、新 smaps 的两次复核。
两次复核成功只叫重复不一致候选，不自动归因注入，不触发结束进程或封禁。

边界来自 App 内零长度 mincore 的已校准返回顺序。无法验证该顺序时报告不支持。
所有 VMA 及首尾空洞都纳入规划。模式 4–8 中，`VmFlags: gd/gu` 和 **硬** RLIMIT_STACK 决定潜在
增长排除区：硬上限无限时排除整个相邻空洞，有限时排除最大合法增长区。
maps/smaps 截断、排序异常、容量超限不会被当作完整扫描。

以页为步长从高到低遍历，每个调用期间持续保存游标；不依赖 SO 名称、ELF magic、
回调、固定地址或 root 给出的基址。输出规划字节、可见 VMA、增长排除、逐页进度、
新出现 VMA、动态排除、未知错误、候选丢弃和时间范围。`done=1` 只表示规划任务完成，
`global_clean` 始终为 false。停止后重新开始不续接旧代次；生产暂停/恢复、前后台和
热状态调度尚未实现。App 重启必须丢弃旧进程身份与游标。

构建环境为 Android SDK 36、NDK 27、JDK 21、Python 和 adb，可设置
`ANDROID_SDK_ROOT` / `JAVA_HOME`。先在终端环境提供 `KCLF_SUPERKEY`；源码不保存密钥。

```powershell
python kpms/kclf/test/app_full_scan/build.py
python kpms/kclf/test/app_full_scan/device_test.py --serial <serial> --full
python kpms/kclf/test/app_full_scan/summarize.py kpms/kclf/build/<run>/results.json
```

普通环境的 `--full` 仍可能把真实载荷排除在增长区域；它保留这个漏检事实，
不能把规划范围内的零候选当成阴性证明。控制器同时核对全部真值页、范围内真值页、
实际命中，摘要区分这三者。

下面是**独立的实验目标配置**：目标 App 在创建工作线程和注入之前，将栈硬上限
固定到原有软上限；本机两者成为 8 MiB。扫描代码本身不修改 rlimit，仍自行读取并
规划。这只用于验证有限增长条件下的自主发现能力，不能用其成功率替代默认 App
环境的结果，也不建议为上线检测任意降低业务栈硬上限。

```powershell
python kpms/kclf/test/app_full_scan/device_test.py --serial <serial> --full --finite-stack-lab
```

使用默认 App 栈限额的完整实验如下。检测工作由共享 mm、拥有独立资源限额的子进程完成。
每个测试进程先校准子进程访问潜在栈增长区的行为，再扫描所有初始 VMA 空洞。
[默认栈限额下的分析与实机结果](../../docs/VMA_LESS_APP_SELF_CHECK_DEFAULT_LIMITS.md)

```powershell
python kpms/kclf/test/app_full_scan/device_test.py --serial <serial> --full --shared-mm
```

共享 mm 的驻留实测找到 8/8 页，释放后候选为 0。该批出现一条内核 WARNING，
整批验收失败。`summarize.py --observations <results.json>` 可导出已完成的测量，
将失败写入 `observations.json` 并返回非零退出码。最终版 APK 的无 KPM 全扫、
校准和回收另行通过。两份 APK 的验证范围和哈希见[实测证据](../../docs/EVIDENCE_APP_SELF_CHECK_DEFAULT_LIMITS_20261207.json)。

控制器同时运行 UI 动画、Java 分配、普通 mmap/munmap、合法 dlopen/dlclose、原生计算、
固定地址正常分配和一个未命名增长 VMA。无 KPM、KPM-only、静默驻留、释放后的
结果分开记录。每轮都释放镜像、核对 `ghost_bytes=0 ghost_busy=0`、quiesce 并卸载
KPM/APK，删除唯一远端目录，核对 boot ID、SELinux 和 dmesg 增量。

生产限制包括：接口间没有共享 mmap 锁；新 VMA 可以在快照后出现；内存读取可能
触发缺页；初始化、smaps 与候选复核存在超过短切片预算的成本；低占用需要很长
完整覆盖周期；短驻留、PROT_NONE、暂停叶及排除区域会漏检。16K/64K、MTE 和其他
内核/Android 版本未通过本轮真机认证。已有 root 内核对抗时，App 也无法保证自身
查询路径可信。
