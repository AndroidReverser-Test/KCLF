# 普通 Android App 如何自检 KCLF 加载

普通 App 可以用两份进程内信息检查当前驻留的代码。读取 `/proc/self/maps` 能看到哪些地址可执行，调用 bionic 的 `dl_iterate_phdr()` 能知道哪些地址属于加载器登记的库。两者按**地址区间**比对，再核对 App 自己发布的库清单。自检只需要普通应用权限，每个业务进程检查自己。[NDK 参考实现](../examples/app-self-check/self_check.hpp) · [bionic 的枚举实现](https://android.googlesource.com/platform/bionic/+/refs/heads/main/linker/linker.cpp#443) · [Linux maps 字段](https://docs.kernel.org/filesystems/proc.html#process-specific-subdirectories)

## 源码决定了哪些信号有用

本文以 2026-12-03 的子仓库提交 `6552cd6`、源码版本 **1.6.6** 为准。当前框架针对 ARM64 进程。Android 主进程、独立服务和 App 可控的其他 64 位进程应各自采样。主进程的阴性不能代表其他进程。普通 App 的观测路径无需 root。设备管理端的模块清单只用于实验标注。[版本与默认后端](../kclf_internal.h) · [目标线程与请求管理](../kclf.c)

从 App 内能看到两个阶段。准备期间，手工后端映射 ELF 段、解析依赖并处理重定位。随后框架借用目标进程的已有线程，在用户态调用构造函数。显式选择系统加载器时，由 bionic 完成库加载。请求结束后回收临时页，手工镜像按引用决定是否继续驻留。一次低频采样最有机会捕获的是驻留代码及其来源，完成瞬间和构造函数执行时间都不固定。[后端选择和请求清理](../kclf_exec.c#L1310) · [手工加载与引用](../kclf_manual.c#L1929)

| 观察对象 | 当前实现 | App 可以得出的结论 |
| --- | --- | --- |
| 默认 `manual`，普通 SO 文件 | KCLF 自己按 ELF 的 `PT_LOAD` 映射文件并重定位，构造函数在目标线程执行。镜像没有 bionic 的 `soinfo` 登记。可执行页使用文件后备和段的最终权限。 | 仍然驻留时，镜像的文件可执行段落在 bionic 已登记代码区间之外。即使同一文件已经由业务正常加载，也要检查另一段地址。其他手工加载器同样可产生此现象。 |
| `manual`，临时目录 SO 且启用 shmem 后备 | 共享路径把各段放在同一匿名文件的不同偏移。归档样本显示 `/memfd:<32 个小写十六进制字符> (deleted)`、非零 inode、`r--s`、`r-xs`、`rw-s`。默认兼容构建在共享映射失败后可回退为私有 memfd。 | 整段未登记的 `r-xs` 加上同一设备号和 inode 的只读、可写共享段，且三者的文件字节范围两两分离，符合该实现的一种驻留布局。合法软件可以产生相同布局。仅有两类段、权限变化、私有回退或名称呈现不同，仍继续核对通用的可执行区间。[后备文件](../kclf_file.c) · [映射与回退](../kclf_manual.c) |
| 显式 `linker` | KCLF 调用目标进程中的 bionic loader。成功驻留的库正常登记，maps 与 bionic 的地址可以完全一致。 | 可以查出发布清单或当前功能不允许的库。若来源、内容、加载阶段均合法，驻留状态无法说明是谁发起加载。再次打开已经加载的库甚至可能只增加引用。 |
| `manual`，模块含 ELF TLS | 1.6.6 优先在 bionic 的动态 TLS 表登记模板，由 libc 按需分配线程数据。成功完成后清理 TLS 初始化页。兼容路径仍可使用 pthread key。两条路径的 ELF TLS 镜像均要求驻留到进程退出。 | TLS 表登记不产生可枚举的 `soinfo`。继续按镜像执行段核对。额外匿名页、key 数量或某个 TLS 分配器名称均无法覆盖当前实现。[TLS 选择与清理](../kclf_manual.c) · [bionic 的库及 TLS 枚举](https://android.googlesource.com/platform/bionic/+/refs/heads/main/linker/linker.cpp#443) |
| 加载期间及释放以后 | 内核通过 `task_work` 借用已有线程。请求完成后回收临时代码页、参数区和工作栈，最后释放的可卸载镜像也会解除映射。 | 执行窗口内，两种后端都可能多出一页未登记的文件可执行映射。清理后可能没有可归属的驻留记录。预先记录的 bionic 计数至多说明期间发生过加载或卸载事件。[执行和清理](../kclf_exec.c) |

默认 `manual` 还会擦除映射内的 ELF 头（tmp 路径在写入合成文件时擦除），程序头在满足范围条件时也会被擦除。因此，读可疑地址寻找 ELF magic 会得出否定的结论，也给业务引入访问失效地址的风险。查 `TracerPid`、找新线程、统计 VMA 数量、寻找匿名 RX 或 RWX 都不适合作为这版框架的判据。命中特定后备文件反映的是观测时的映射状态，构造函数是否已经执行需要额外证据。[线程借用与清理](../kclf_exec.c) · [文件映射、擦头及镜像释放](../kclf_manual.c) · [历史真机后备文件记录](TMP_SO_LOADING.md)

## 一次采样怎么做

1. **收集 bionic 登记的代码区间。** 在 `dl_iterate_phdr` 回调中，只复制模块名和带 `PF_X` 的 `PT_LOAD` 范围。范围为 `[align_down(dlpi_addr + p_vaddr), align_up(dlpi_addr + p_vaddr + p_memsz))`，检查整数溢出，用 `sysconf(_SC_PAGESIZE)` 获取实际页大小。退出回调后再排序和读 maps。bionic 在回调期间持加载器锁，磁盘、JNI、日志和业务回调都移到锁外。[bionic 的锁范围](https://android.googlesource.com/platform/bionic/+/refs/heads/main/linker/dlfcn.cpp#200) · [Android 页大小指南](https://developer.android.com/guide/practices/page-sizes)
2. **流式解析本进程的 maps。** 保留实际权限、设备号、inode、文件偏移和完整路径，同时处理共享和私有可执行区间，包括只执行的映射。逐段比对虚拟地址并拆分边界。同一 inode 已有合法库映射时，另一个地址范围仍可未登记。保留同一遍读取中的文件数据段，用于关联共享镜像。
3. **核对未登记映射的来源。** 先查上表所述共享布局。普通文件或私有回退则按业务允许的来源比对。可重新打开的文件先用 `fstat` 核对设备号和 inode，再按需读文件程序头，检查代码段的文件偏移和同一加载基址下的其他段。无法验证来源时保留为待核实。地址已登记时也要核对模块身份。
4. **复核观测的一致性。** Android 11 起，参考实现按回调结构大小读取加载、卸载计数。扫描前后计数变化就返回 `incomplete`。旧系统缺少计数时，`loader_events_checked` 为假。即使计数一致，手工映射和 JIT 仍可并发变化。对准备上报的候选，在下一个空闲窗口独立复采，同一进程实例内比对设备号、inode、执行地址、文件偏移和区间长度。采样失败保留“未知”，单次命中保留为瞬时观测。[bionic 计数字段及版本](https://android.googlesource.com/platform/bionic/+/refs/heads/main/libc/include/link.h)

例如，可信文件中某一 `PT_LOAD` 的文件数据映射应同时满足两个条件。候选地址用同一个加载基址换算后落入该段，且候选页在 maps 中的偏移等于段首文件页偏移加上段内页差。从未压缩 APK 条目直接加载时，再加该条目的数据起点。将同一基址的其他段一起核对，可以区分「合法库之外又映射了 APK 的一页」与「另有一组符合 ELF 段布局的映射」。前者也可能是业务主动建立的普通映射。在共享合成 memfd 中，段的文件偏移已经重排，按该文件自身的区间关系判断。[分段映射实现](../kclf_manual.c) · [APK 直接加载](https://android.googlesource.com/platform/bionic/+/refs/heads/main/android-changes-for-ndk-developers.md#opening-shared-libraries-directly-from-an-apk)

### 业务允许哪些库

从发行构建生成基准，按版本、ABI、进程及所启用的功能列出自有库与 SDK。安装时用 `ApplicationInfo.sourceDir`、`splitSourceDirs` 和 `nativeLibraryDir` 解析当前安装位置。直接从 APK 加载时，maps 可能只有 `base.apk` 或 split 路径，可从 `dlpi_name` 取 ZIP 内的 SO 名。需要核验文件偏移时，加上该 ZIP 条目的数据起始偏移。首次运行时看到的库列表不宜作为信任基准。[Android APK 直接加载](https://android.googlesource.com/platform/bionic/+/refs/heads/main/android-changes-for-ndk-developers.md#opening-shared-libraries-directly-from-an-apk) · [ApplicationInfo](https://developer.android.com/reference/android/content/pm/ApplicationInfo)

持有相同库名或位于 `/data/app/` 只说明名称或位置。对异常候选，可在后台计算实际文件的摘要，与签名发行清单核对。Build ID 可作版本索引。系统、APEX、供应商组件和可更新的 WebView 有各自的版本来源。ART 的 OAT/ODEX、JIT 代码缓存、合法壳或业务自定义加载器也可能有 bionic 清单之外的代码。为实际使用的组件记下可解释的来源和映射类型，避免把整个目录、所有 memfd 或所有匿名代码一概放行或报警。已登记对象的实际映射文件仍需与清单身份相符。

还有一种容易误报的情况。部分 bionic 版本会按 ELF 的对齐和填充设置扩展段映射，使合法 VMA 比程序头给出的范围更长。若候选紧邻已登记段，先核对同一文件、连续偏移和该构建的填充布局。仅凭多出一页不足以认定手工加载。[bionic 的段扩展实现](https://android.googlesource.com/platform/bionic/+/refs/heads/main/linker/linker_phdr.cpp#805)

### 可以独立复核的其他证据

| 方法 | 适用时机与做法 | 证据的含义 |
| --- | --- | --- |
| 库身份与文件内容 | 对未登记和已登记的异常候选，分别核对进程、ABI、安装来源、APK 条目或提取文件、预期的可执行偏移。仅对能从可信安装位置打开的普通文件，在同一文件描述符上核对 `fstat` 身份并计算发行清单中的 SHA-256。文件身份变化时废弃结果。 | 身份不符能定位具体的未授权库或版本。磁盘摘要验证后备文件内容，内存中的写时复制页需要另行取证。打不开、已删除或无来源清单应记为未知。 |
| 业务加载记录 | 已有的插件、动态功能和自有加载入口记录功能启用、允许的库及依赖、成功或失败。在下一个空闲窗口与 bionic 清单比对。 | 能在 `linker` 路径发现「已登记但当前进程或阶段不应出现」的库。第三方 SDK、间接依赖、WebView 和系统更新需要单独解释。缺少业务日志本身不足以告警。 |
| 同一进程的时间差 | 保留完整样本中候选的身份和相对偏移。进程存活期间可再比对地址。API 30 起可记录 `dlpi_adds/subs` 增量，关联业务加载时间。进程重启后重新建立运行时状态。 | 新出现、持续驻留、消失是三种不同观测。手工映射可跳过这些计数，重复打开已有库也可能只增加引用。计数相同仍需按计划检查 maps。 |
| 已有代码指针或已采集的调用栈 | 对 App 自己维护、生命周期明确的原生回调地址，核对它属于哪个获准模块的可执行区间。已有崩溃或性能样本可在同时间的模块清单上做同样核对。有需要时对少量地址调用 `dladdr`。 | 真正采到的 PC 落在可疑区间，比仅观察到映射多一条执行证据。回调指针只证明它当时指向哪里。`dladdr` 与 `dl_iterate_phdr` 都读取加载器信息，不能算两份独立证据。运行时生成的合法代码需要有自己的归属。 |
| 自有关键库完整性 | 仅当业务本来就持有库的生命周期时，抽查少量已知可读、固定且无重定位的代码区域，或核对业务拥有的只读回调表目标。目标地址按模块和相对偏移核对。只执行页、会热修复或会卸载的区域跳过。 | 可发现模块造成的持久修改。普通构造函数可以不修改任何自有代码。重定位、IFUNC、热修复和受控插件均可能产生合法差异。 |
| 已有样本中的瞬时映射 | 若恰好采到同一后备文件多出一页可执行区间，核对它是否位于登记代码段之外。普通文件路径可能多出偏移 0 的 `r-xp` 页，共享合成路径可能在同一 inode 下多出一个 `r-xs`。 | 可辅助解释两种后端的执行窗口。单页别名和临时工作区都有合法来源。无需为捕捉窗口提高业务线程的采样频率。[临时代码页](../kclf_exec.c#L244) |

**TLS 只宜用于受控诊断。** API 31 起，`__libc_iterate_dynamic_tls` 能报告指定线程已经分配的动态 TLS 块及其 DSO ID。可以在受控线程上把 ID 与同一时刻 `dl_iterate_phdr` 的 `dlpi_tls_modid` 交叉核对。未访问的库可能还没有块，普通库卸载后旧块也可能暂存。下面的真机对照同时观察到了这两种情况。接口对并发修改有约束，跨线程检查还涉及目标线程暂停。线上检查无需遍历其他线程、探测私有 DTV 结构、注册进程全局监听器或耗尽 pthread key。仓库 TLS 夹具记录了块长度，未按正式回调签名核对模块 ID，不能用该断言鉴别所有者。[NDK 接口契约](https://android.googlesource.com/platform/bionic/+/refs/heads/main/libc/include/sys/thread_properties.h) · [bionic 实现](https://android.googlesource.com/platform/bionic/+/main/libc/bionic/sys_thread_properties.cpp) · [仓库夹具](../test/tls/inspect.c)

**几种低价值信号。** `TracerPid`、线程名、固定 SO 名、`JNI_OnLoad` 或对 Java `System.loadLibrary` 的单点监控都缺乏覆盖面。框架借用已有线程，手工路径可直接执行 ELF 构造函数。内核保留后备文件引用，无需向 App 安装用户态 FD。VMA 总数、RSS、`Private_Dirty`、匿名 RX、RWX、`(deleted)`、root 状态和设备上的 KPM 清单均不能证明此进程发生过框架加载。全量 `smaps`、扫描全部内存、信号打断或暂停业务线程成本高，线上流程可只使用前述元数据。[线程执行](../kclf_exec.c) · [后备文件引用](../kclf_file.c)

## 接入与业务隔离

将 `self_check.hpp` 加入 App 的 C++17 NDK 目标并链接 `dl`。接业务清单时用 **`scan_file_mappings(visitor, context)`**。回调可把每行交给 `SharedImages::observe`，同时对 `m.perms[2] == 'x'` 的区间核对来源。一遍扫描即可完成两项工作。只对可执行区间解释 `loader_name`，空指针表示该地址范围未被枚举的可执行段覆盖。文件路径、权限字符串和模块名仅在本次回调期间有效。回调只复制少量必要元数据，样本完整且分组未溢出后再发布结果。旧的双参数 `scan` 保留私有可执行页语义，`is_kclf_staging_name` 只识别历史命名。[NDK 头文件](../examples/app-self-check/self_check.hpp)

这个入口跳过 inode 为零的行，能覆盖当前框架文件后备的执行页。`scan_shared_images` 只检查一种共享布局。两个入口都需要业务方另行提供发行清单、来源判断和跨次复核。把未登记区间当作待分类的数据，可以保留对合法 ART/JIT、动态功能和加固组件的兼容性。[扫描器的范围与过滤条件](../examples/app-self-check/self_check.hpp)

单独启用当前版本的共享布局规则，可直接使用以下入口。

```cpp
#include "self_check.hpp"

enum class StagingObservation { unknown, absent_in_sample, layout_seen };

StagingObservation sample_staging() {
    namespace sc = kclf_self_check;
    sc::SharedImages images{};
    const auto sample = sc::scan_shared_images(images);
    if (sample.status != sc::Status::complete) return StagingObservation::unknown;
    for (size_t i = 0; i < images.count; ++i) {
        if (images.groups[i].matches()) return StagingObservation::layout_seen;
    }
    return StagingObservation::absent_in_sample;
}
```

- **调度。** 各进程首屏完成且主要 SO 加载结束后，使用后台串行任务采一次。回到前台或功能模块切换完成可按业务需要触发，合并并限频。比如先按每进程每分钟至多一次常规检查试运行，仅对异常另排一次复核。业务请求直接使用上次已完成的结果，UI、渲染、支付回调和启动路径都无需等待。
- **预算。** 仅读取加载器元数据与 maps 文本。登记的 `S` 个执行段排序耗时为 `O(S log S)`，随后按地址线性归并。只有名称和权限匹配的行才会查找共享组，最多 64 组。ARM64 扫描工作区为 221,232 字节，分组对象为 4,624 字节。每批最多 2,048 个执行段、32,768 行、4 MiB 文本。读取失败、截断或超限即丢弃本批，留待下次触发。磁盘摘要仅针对少量异常候选另行计算。
- **处置。** 对外区分“本次未见异常”“发现候选”“无法判定”。采样失败、超限或竞争时保留上次完整结果的时间戳，本次记为未知。来源尚未建档的候选保留待复核。两次一致且业务清单仍无法解释时，再异步记录、去重。业务线程只读缓存，不等待结果，也不因命中而中断。灰度时按系统、机型、进程及 SDK 组合观察告警率、扫描耗时和业务帧耗时尾部。内核能控制进程所见的观测结果，普通 App 缺少独立的可信证明。

例如，两次完整采样都发现同一未登记执行段，同时它符合共享布局，可报告“持续存在、与 KCLF 共享布局相符”。若可信发行清单还能明确排除该文件或实测摘要与发行记录冲突，可另报告“未授权代码”或“文件内容不符”。“尚未建档”和“已被发行策略明确排除”应保留不同的原因。以上证据均无法单独确定加载发起者。

要验证「不影响业务」，在真实发布构建以关闭检查为对照，按同一机型、系统和功能阶段比较启用后的首帧、帧耗时 P95/P99、动态库加载延迟和 ANR。采样开销和业务影响应分别测量。后台线程也会短时占用加载器锁，在 SDK 集中加载、持续渲染、内存压力等窗口可以推迟或跳过。业务线程只读取已发布结果及时间戳，超限或证据不足时按原业务流程继续。常规遥测只保存区间相对偏移、来源类别和判定原因。

## 2026-12-03 的 Pixel 6 复测

设备为 Android 16 / API 36、内核 6.1.134、ARM64、4 KiB 页、SELinux Enforcing。当时管理端 `kpm list` 有一个条目，未列出 `kclf`。使用新编译的独立 APK，无申请权限、不可调试。采样在 `untrusted_app` 进程的低优先级线程内执行。三个新进程各用 `CLOCK_MONOTONIC` 测一次首次扫描，再连续测 30 次。下表均为 `scan_shared_images` 的壁钟毫秒数，不包含后续摘要核验。P95 取每组 30 次中的第 29 个顺序统计量。

| 新进程 | maps 行数（末次） | 登记执行段 | 首次 | 后续 P50 | 后续 P95 | 后续最大 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2,275 | 350 | 17.27 | 14.60 | 17.46 | 22.16 |
| 2 | 2,269 | 350 | 19.57 | 9.34 | 17.97 | 19.48 |
| 3 | 2,278 | 350 | 16.28 | 11.50 | 21.18 | 26.06 |

| 对照 | 观察结果 |
| --- | --- |
| 普通 App 基线 | 93/93 次采样完整，共享布局命中 0 次。另在三个新进程核对未登记的文件执行段，均为 ART 的 `memfd:jit-cache` 与 `memfd:jit-zygote-cache`，两者均呈 `r-xs`。可执行、共享、未登记这三个条件合在一起也会误报。 |
| 同一 APK 的另一个地址 | 原有库的执行段始终有 bionic 登记。给自己的 APK 额外映射一页时，三组均观测到额外候选数从 0 到 1，解除映射后回到 0。该页没有执行。 |
| 合法空白 memfd | 同一文件的 RX 与 R 共用文件页时，共享规则命中 0 组。R、RX、RW 各占不同文件页时命中 1 组，解除后回到 0。全程没有执行页内字节。这是对「匹配即归因」的直接反例。 |
| 正常 `dlopen` 及重复引用 | 三个新进程通过 bionic 打开 APK 内同一个测试 SO。首次登记时加载计数从 363 到 364，第二次打开及关闭一个引用时清单和计数均相同。关闭最后一个引用后，库消失，卸载计数从 0 到 1。三次在扫描窗口内安排正常加载，扫描器均返回 `incomplete`。 |
| 正常动态 TLS | 上述三个新进程中，库首次登记后测试线程还没有其 TLS 块。首次访问后，块的模块 ID 与 `dlpi_tls_modid` 一致，起点与 `dlpi_tls_data` 一致。最后一次正常 `dlclose` 后立即采样，库已从登记表消失，三个线程样本仍各有一个该 ID 的块。每次跨视图采样前后的加载器计数均稳定。 |
| 仓库阳性快照回放 | 使用本提交的 C++ 主机回归，选取含该随机名且同时有运行中、清理后 maps 的六对历史归档。每对分别识别到 1 组和 0 组。归档不含同时刻的加载器快照，本次实机对照使用普通 App 自有映射与正常加载。这些数字不能估计 1.6.6 各后端的现场识别率。[回放测试](../test/test_app_self_check.cpp) |

本次临时 APK 已卸载。设备上的单应用基线能验证观测能力和扫描耗时。实际业务的帧延迟、全机型误报率、16 KiB 真机表现，以及 1.6.6 加载时的 App 内完整双视图仍缺少本轮实测。

## 2026-11-29 的共享布局回归

2026-11-29，在连接的 Pixel 6 上使用独立的无界面、无申请权限、不可调试测试 APK。设备为 Android 16 / API 36，ARM64，4 KiB 页，SELinux Enforcing。观测在 `untrusted_app` 进程的低优先级后台线程内运行，以 `CLOCK_MONOTONIC` 计时。每个新进程测一次首次采样，再连续测 30 次。下表为 `scan_shared_images` 完整调用的毫秒数，P95 是每组后续 30 次的第 29 个顺序统计量。

| 进程 | maps 行数 | 登记执行段 | 首次 | 后续 P50 | 后续 P95 | 后续最大 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2,288 | 350 | 23.40 | 11.31 | 13.25 | 23.07 |
| 2 | 2,279 | 350 | 30.93 | 13.92 | 17.31 | 21.07 |
| 3 | 2,280 | 350 | 20.35 | 7.62 | 22.29 | 53.50 |

- **干净基线。** 93 次扫描全部完整，命中共享布局 0 次。三个进程的通用核对各看到了两个未登记可执行区间。把“任何未登记”直接设为告警，在这三个进程里都会误报。
- **同文件、不同地址。** 三个进程都正确识别由 bionic 从 APK 加载的测试库。将自身 APK 一页额外映射为私有可执行，仅观察元数据。三个进程均在相同设备号和 inode 的另一个地址发现该页，解除映射后该候选消失。
- **普通 App 的共享映射对照。** 另一个新进程用自己的空白 memfd 构造元数据对照，页内没有可执行指令被调用。对同一 inode，RX 与 R 使用相同文件页时未命中，R、RX、RW 各自使用不同文件页时命中一组，解除映射后回到零。这给出了合法代码也能构造相同证据的实测例子。
- **KCLF 归档对照。** 用相同解析与分组代码回放四对已有真机 `maps-running.txt` / `maps-after.txt`。每份运行期间的文件各找到一组匹配布局，四份清理后的文件均为零。归档只有 maps，无法从这些文件核实同一时刻的 bionic 登记情况。双视图的现场对照来自上面的独立测试 App。[一份运行快照](../build/kclf-app-e0165c5ae02f/maps-running.txt) · [对应清理快照](../build/kclf-app-e0165c5ae02f/maps-after.txt)
- **覆盖范围。** 主机回归覆盖同 inode 的不同地址、局部覆盖、不同设备号、相同文件页别名、旧命名、ART JIT 命名、私有回退和分组超限，并用程序头验证 4 / 16 KiB 页取整。当前 NDK 示例在 ARM64 / API 21 目标使用 r27 编译链接，另用 r25b 检查 ARM64、用 r27 检查 ARM32 编译。真机运行使用 ARM64 / API 36。测试 APK 已卸载。正式业务的帧耗时、其他机型、16 KiB 真机和实际 SDK 组合仍需分别测量。[回归用例](../test/test_app_self_check.cpp)

在 Linux 的 `kpms/kclf` 目录可独立运行 App 侧回归。若本地保留了归档，可对测试程序传入成对的 `maps-running.txt`、`maps-after.txt` 路径回放。

```sh
c++ -std=c++17 -O2 -Wall -Wextra -Werror test/test_app_self_check.cpp -ldl -o /tmp/kclf-app-self-check
/tmp/kclf-app-self-check
```

## 历史私有映射规则的对照数据

以下为仓库原有的仅私有执行页扫描记录。设备为 Pixel 6、Android 16（API 36）、Linux 6.1.134、ARM64、4 KiB 页、SELinux Enforcing。测试使用独立的 `debuggable=false`、未申请权限的 APK，检查代码在其 `untrusted_app` 进程的后台线程中执行。计时使用 `CLOCK_MONOTONIC`，包括加载器枚举、maps 读取解析和轻量计数回调。每组使用新进程，第一次单列，随后连续 60 次。“仅读 maps”为另外 21 次读完文本后丢弃的中位数。单位为毫秒。

| 新进程 | maps 行数¹ | 登记执行段¹ | 第一次 | 后续 P50 | 后续 P95 | 后续最大 | 仅读 maps P50 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2,278 | 350 | 18.65 | 9.89 | 11.92 | 12.28 | 6.34 |
| 2 | 2,278 | 350 | 15.98 | 7.99 | 9.97 | 15.75 | 4.35 |
| 3 | 2,280 | 350 | 18.01 | 10.99 | 14.95 | 25.01 | 7.94 |

¹ 行数和执行段数取每组最后一次。三组基线采样共 183 次，均完整返回，自身 APK 内的正常库均得到登记覆盖，shmem 命名规则命中 0 次。业务线程帧耗时、机型总体误报率和 16 KiB 真机表现仍需要在接入的 App 中测量。

| 对照 | 结果 |
| --- | --- |
| 同文件、不同地址 | 测试 App 将自身 APK 的一页额外映射为私有可执行，仅观察元数据。三组均识别出其设备号和 inode 与正常库相同，额外区间未登记。自行解除该映射后候选消失。 |
| 正常加载与采样竞争 | 通过 `System.loadLibrary` 加载的可选库在三组中均显示已登记。另在扫描期间触发一次正常库加载，三组混合快照均返回 `incomplete`。 |
| 归档阳性回放 | 仓库的 shmem 真机记录有同一 inode 的 RX、R、RW 三段。回放原始文本后，私有可执行及精确命名规则仅命中 RX 段。另核对普通路径历史样本，manual 和 linker 执行窗口各有两个同名 RX 区间，清理后的两份快照中该样本库均已消失。[shmem 原始记录](../build/tmp-auto-20261127/game-mappings.txt) · [manual 执行窗口](../build/kclf-app-a79ecc1d2d45/maps-running.txt) · [linker 执行窗口](../build/kclf-app-32af4ef6936e/maps-running.txt) |

历史阳性只回放了 maps。此次连接设备上的双视图对照使用测试 App 自己的映射和正常加载，临时测试 APK 已卸载。16 KiB 的区间取整和拆分使用了合成程序头样例。已完全卸载的短时模块、以及通过系统加载器加载且身份与业务预期一致的模块，都超出了此方案可可靠归因的范围。
