# 第八轮后的只读自检实验

这是普通 App 权限下的测量夹具，输出性能、已知地址复核和正常映射竞争证据。
它不是生产扫描 SDK，也没有实现完整地址空间的公平遍历和生命周期调度。
分析及建议设计见[第八轮后自检报告](../../docs/VMA_LESS_APP_SELF_CHECK_AFTER_REMAP_YIELD.md)。

`org.codex.vmareadonlyaudit` 不可调试、未申请权限。导出 receiver 只为本地测试使用，
由 `android.permission.DUMP` 限制；生产组件应移除测试输入和导出入口。

| 模式 | 地址来源 | 用途 |
| --- | --- | --- |
| 0 | 自行解析 maps，选择第一个足够大的低地址空洞；忽略 address 输入 | 每批 4,096 页、两种只读路径的成本对照；明确输出 `whole_scan_complete=false` |
| 1 | 控制端提供实验 reservation 地址 | 对其中每页比较 maps、mincore、pipe、pagemap、self mem、process_vm_readv；验证确认能力 |
| 2 | 在自己分配的三页区域内释放中页并合法重建/撤销 | 三轮受控的普通映射交错，证明跨接口候选存在正常反例 |

扫描字节只在同进程私有管道中传递并丢弃。mode 2 的 mmap/munmap 属于对照负载，
不是只读探测器。mode 1 不得算作自主发现。pagemap 打开失败时，零初始化的 entry
不是页表观测；必须先检查 `pagemap_open_errno` 与 `pagemap_rc`。

构建使用 Android SDK 36、NDK 27、JDK 21、Python 和 adb，可用
`ANDROID_SDK_ROOT` / `JAVA_HOME` 调整位置。先在终端环境提供 `KCLF_SUPERKEY`，
可用 `ANDROID_SERIAL` 选择设备。密钥不写入源码、结果或示例。

```powershell
python build.py
python device_test.py
python summarize.py ../../build/<readonly-audit-运行标识>/results.json
```

控制器拒绝覆盖已有同名包和接管已加载的 KCLF。只注入本次创建的测试 App，
3 个新进程分别加载无回调、无地址公布的静默载荷。完成后释放镜像、核对 backing、
quiesce 并卸载 KPM/测试 APK，移除唯一远端目录，核对 boot ID、SELinux 和 dmesg 增量。
`experiment_completed=true` 表示夹具预期行为与清理通过，包含正常映射反例复现成功。

首个完整运行：`../../build/readonly-audit-49c8e142daff/`。
本机 pagemap 与 self mem 打开均 EACCES，因此 App 未推导出 VA 上界。
缺少边界时成本模式仍可测一个从 maps 得到的内部空洞，不能据此宣称全空间覆盖。
单批切片和让出设置是实验参数，真实业务开销、16K/64K 设备、短驻留和完整发现均未认证。
