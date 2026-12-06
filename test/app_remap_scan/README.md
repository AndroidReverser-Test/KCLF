# 无地址 remap 扫描的普通 App 夹具

检测器是不可调试、无申请权限的 `org.codex.vmaremaplive`。输入只有采样次数、间隔、启用开关和查询预算；不会接收地址、镜像名字或 ELF 布局。生产接入调用扫描核心，不复制 adb 用的导出接收器。

`passive.c` 的构造函数只写自己的数据，随后静默驻留，不公布地址、不替换业务入口、不创建线程或标记文件。`payload.c` 用于短驻留持续执行测试，只记录时间、进程/线程号和工作计数，不记录任何内存地址。管理端的 `images` 和 ELF 布局仅在主机离线评价扫描输出，不回传给 APK。

构建环境为 Android SDK 36、NDK 27、JDK 21、Python 和 adb，可通过 `ANDROID_SDK_ROOT`、`JAVA_HOME` 配置。密钥只放在 `KCLF_SUPERKEY` 环境变量，不能写入源码或命令示例。

```powershell
python build.py
python device_test.py --serial <serial> --zero --smoke
python device_test.py --serial <serial> --zero
python device_test.py --serial <serial> --smoke
python device_test.py --serial <serial> --extended
python device_test.py --serial <serial> --high-churn --smoke
python summarize.py <remap-live-运行目录>
```

`--zero` 用于当前构建：`copy_vma()` 已改为与 mmap 相同的准入，同一非固定 `DONTUNMAP` 查询在空洞和 reservation 上都返回 hint，静默驻留镜像的完整轮次必须零候选；不带 `--zero` 的旧正向基线仍保留给第七轮产物。零模式不运行“短驻留持续执行”场景：有效调用方映射会撤销它覆盖的 ghost 页，正在从这些页取指的线程会缺页，这是与固定 mmap 相同的既定代价，不属于检测信号。

控制器拒绝接管已有 KCLF 和同名测试包，只操作本次测试进程。完整批次覆盖无 KPM、KPM-only、静默镜像、短驻留持续执行、前后台与进程退出；扩展批次覆盖同时多镜像、260 页大镜像、预算和容量续扫。合法高地址分配竞争另行运行，用来观测候选误报和临时占址干扰。

每轮检查普通 UID、`untrusted_app`、`CapEff=0`、`Seccomp=2`、不可调试与无 tracer，记录 CPU、墙钟、单次查询耗时、帧统计和业务/插件/分配错误。完成时检查 backing 回收、`quiesce=idle`、模块和 APK 卸载、远端目录删除、boot ID 与 SELinux 不变。`results.json` 的 `experiment_completed` 才表示实验及清理通过。

扫描范围和不保证项见 [扫描器说明](../../examples/app-self-check/remap_scan/README.md)。多个同进程轮次不是独立加载事件，零误报样本也不能当作上线误报率证明。
