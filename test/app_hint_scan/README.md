# 普通 App 的 hint 搜索测试夹具

该目录保存 2026-12-06 真机测试的 APK 源码、构建器、控制器和统计脚本。原始运行的文件快照在 `build/app-self-check-hint-20261206/hint-live-*/sources/`；本目录额外把设备选择改成显式 `--serial`，构建器允许通过 `JAVA_HOME` 选择 JDK。被测 native 和 Java 源码保持一致。

完整结论和证据见[报告](../../docs/VMA_LESS_GENERIC_HIDDEN_MEMORY_SEARCH_20261206.md)。扫描核心来自 [hint_scan](../../examples/app-self-check/hint_scan/README.md)，并未内嵌目标地址或模块识别字节。控制器有 root，APK 自身是普通权限。

在 Windows 上使用 Android SDK（build-tools 36.0.0、android-36、NDK 27.0.12077973）、JDK 21、Python 和 PATH 中的 adb。设置 `ANDROID_SDK_ROOT`、`JAVA_HOME` 和仅用于测试设备的 `KCLF_SUPERKEY`；源码不保存密钥。确保仓库根目录已有需要测试的 `kclf.kpm`，控制器会记录并核对其哈希。

```powershell
python build.py
python device_test.py --serial <测试设备序列号> --zero
python device_test.py --serial <测试设备序列号> --extended
python device_test.py --serial <测试设备序列号> --high-churn
python summarize.py <生成的 hint-live-* 目录>
```

`--zero` 用于验证第七轮移除的非固定 hint 绕行特征：静默驻留期间要求每个启用轮次零候选、完整遍历且预留区在扫描窗口内。`--extended` 保留旧阳性基线（多映像、大映像、预算续扫），在当前框架上会出现零候选，因此不能与 `--zero` 同时使用，也不应再作为当前版本的通过条件。

构建使用临时本地签名。控制器会拒绝接管已加载的 KCLF 或同名测试包，然后安装专用 APK、执行无 KPM 基线、加载 KPM、在测试进程加载静默载荷、执行开关对照与清理。只对 prepare 阶段的 EAGAIN 做最多 3 次尝试，重试前核对管理状态恢复；其他失败保留证据后清理。`--smoke` 仅做最小预检，`--extended` 增加同时多映像、260 页大映像和跨 JNI 请求预算续扫；`--high-churn` 增加合法高地址分配竞争。

专用接收器的导出和 DUMP 发送权限是 adb 控制夹具用途，不是建议的业务 App 接入方式。线上应由 App 内部生命周期调用扫描核心，不复制测试控制入口。实验中 400 ms 的轮间隔和 300 ms 的步预算也不是线上默认设置。

仅在报告所列设备上完成了正式测试。本目录的 `--serial` 和 `JAVA_HOME` 可配置化属于控制脚本整理，不代表已完成新设备验证。测试可能触发当前框架的临时准备失败，清理状态须以生成的 `results.json` 为准。
