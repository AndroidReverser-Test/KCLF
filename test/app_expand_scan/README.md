# 原地扩展扫描的普通 APK 实验

对照夹具验证[检测核心](../../examples/app-self-check/expand_scan/README.md)在普通
Android App 内自主发现隐藏页。APK 包名 `org.codex.vmaexpandlive`，不可调试，
未申请权限。广播接收器要求调用者持有 DUMP，仅供实验控制。检测只接收
`count / pause_ms / enabled / max_queries`，不接收地址、文件布局或模块信息。

构建使用 Python 3、JDK 21、Android SDK 36、NDK `27.0.12077973`、ADB。
`build.py` 默认 SDK `D:/androidSDK`、JDK `D:/java21`，可用 `ANDROID_SDK_ROOT` 和
`JAVA_HOME` 调整。C 编译启用 `-Wall -Wextra -Werror`；本目录签名材料和构建产物不入库。

```powershell
python build.py
# 在当前终端设置 KCLF_SUPERKEY 后执行，勿将 superkey 写入源码或证据。
python device_test.py --serial <serial> --extended
python summarize.py <expand-live-run-directory>
```

模式：

| 参数 | 场景 |
| --- | --- |
| 默认 | 无 KPM、KPM-only、静默驻留各 3 个新进程；开关对照每窗 12 轮；释放、2 秒执行、前后台和重启 |
| `--smoke` | 基础组各 1 进程、每窗 3 轮，跳过短驻留和前后台 |
| `--extended` | 3 镜像并存、260 页大镜像、256 候选容量续扫、128 查询跨请求续扫；可与 smoke 合用 |
| `--rounds 1..20` | 覆盖基础组每窗轮数，不改变 extended 或短驻留轮数 |
| `--high-churn` | 增加合法固定地址分配线程，在带边界页的 128 MiB 空洞中反复 NOREPLACE 一个内部页；EEXIST 计为碰撞 |
| `--growth-control` | 创建并保留额外未命名的 MAP_GROWSDOWN VMA，核对 smaps 增长标志；不向扫描器提供该地址 |
| `--zero` | 当前构建：原地扩展已改为内核提交后撤销叶，同一查询在空洞和 reservation 上都返回锚点；静默驻留镜像的完整轮次必须零候选。与 `--extended` 互斥，并跳过“短驻留持续执行”正向场景 |

`--zero` 只用于第九轮“已去除信号”的构建；对基线构建使用不带 `--zero` 的同一
控制器可复现 8/8 页的正向结果。零模式不运行短驻留持续执行场景：有效调用方映射
会撤销它覆盖的 ghost 页，正在从这些页取指的线程会缺页，这是与固定 mmap 相同的
既定代价，不属于检测信号。

压力模式为了诊断保留不完整扫描、未知和候选，不作“全命中/零候选”断言。
`experiment_completed=true` 表示流程及清理完成，**不等于压力模式检测质量通过**；
必须阅读 summary 的正负组、unknown、覆盖、普通业务错误及碰撞字段。
扩展组仍独立核对完成代次的去重地址和 ELF 安装页布局。

root 只用于安装/启动本夹具、加载/释放本轮 KPM 与测试载荷、读取结果及独立真值。
控制器拒绝预先存在的同名 APK 或 KCLF，不接管用户现存模块。运行目录包含源文件副本、
哈希、各窗结果、maps、状态、内核日志差异及清理记录。静默载荷没有标记或地址公布；
短驻留载荷的时间标记只由控制端读取，作为存活区间真值。

控制器只对准备阶段 `rc=-11` 作有限重试，且要求镜像管理状态及 backing/busy 恢复
到操作前的值。`ghost_busy` 表示仍有 ghost reservation，并不是正在运行的请求数；
有驻留镜像时不能要求它为零。状态等待匹配当前 request ID。
无论成功或失败，都先停止本 APK，等待 backing 为零及 quiesce idle，再卸载 KPM、APK
并删除本轮唯一远端目录；异常清理会留在结果内。

2026-12-06 的结果和部分完成批次的说明见
[完整报告](../../docs/VMA_LESS_APP_SELF_CHECK_EXPAND_SCAN.md)与
[证据索引](../../docs/EVIDENCE_APP_SELF_CHECK_EXPAND_SCAN_20261206.json)。
该夹具是轻量 UI/分配/插件负载，不替代真实业务、OEM 内核、能耗或长时间 ANR 验收。
