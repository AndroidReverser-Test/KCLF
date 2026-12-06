# 普通 Android App 的原地扩展扫描原型

这是针对当前 KCLF `manual + ghost` 实现的无地址发现器。检测在目标 App 自身进程、
普通 UID 内运行，不需要 root、载荷回调、ELF 特征、镜像地址或 KPM 管理接口。
完整原理、真机数据和限制见[分析报告](../../../docs/VMA_LESS_APP_SELF_CHECK_EXPAND_SCAN.md)。

实现仅支持 Android ARM64。使用运行时页大小，真机验证仅覆盖 4 KiB 页、Pixel 6、
Android 16、Linux 6.1.134，以及报告中指明的 KPM。它是可复现实验原型，
不是跨内核认证的生产检测 SDK，也不返回全局 `clean=true`。

```c
#include "expand_scan.h"

int error;
struct expand_scan *scan = expand_scan_open(&error);
if (scan) {
    /* 在一个后台线程上串行调用。墙钟预算是软上限。 */
    struct expand_limits limits = {
        .max_queries = 128,
        .wall_budget_ns = 10000000,
    };
    struct expand_result result;
    expand_scan_step(scan, &limits, &result);
    /* 消费本次 addresses[0..candidates)，保存 pid + sweep_id 与时间戳。
     * 预算或 256 个候选容量耗尽后，下次对同一 scan 调用即可续扫。
     * scope_complete 只表示所规划范围已处理，排除范围仍未检查。
     */
    expand_scan_close(scan); /* 实际集成应在停止续扫、所有调用结束后才关闭。 */
}
```

`expand_scan_open()` 检查私有普通 RW 页、PROT_NONE 页、空洞、正常扩展和普通 VMA
冲突。`open/step/close` 必须由调用方串行化；不要与同一扫描器的关闭并发。
上下文保留到巡检结束，不能每次 step 后重建而丢掉续扫状态。示例中的单次调用仅说明 API。
NDK 构建和普通 APK 对照夹具在 [`test/app_expand_scan`](../../../test/app_expand_scan/README.md)。

核心先通过零长度 `mincore` 验证 VA 上界，用 `smaps` 规划全部可见 VMA 之间的空洞，
识别 `VmFlags: gd`，排除低地址及每个可增长 VMA 下方 64 MiB。每块最大 1 GiB；
块首必须先呈现为不可读空洞，才建立一个私有 memfd 的 PROT_NONE 单页锚点，
调用 `mremap(anchor, page, length, 0)` 尝试原地增长，随即释放自己建立的 VMA。
拒绝区间经同长度普通分配对照、可见 VMA 排除后继续二分，叶页用
`mincore → pipe copy → mincore` 和新鲜 maps 复核。

结果字段的含义：

| 字段 | 含义 |
| --- | --- |
| `candidates/addresses` | 本次调用复核保留的跨接口不一致页，不等同恶意模块或执行证据 |
| `sweep_id/resumed/next_address` | 同一进程内续扫身份和下一工作地址；候选可能在前一步已经返回 |
| `sweep_finished` | 当前任务队列已走完，可能仍存在错误和排除区间 |
| `scope_complete` | 规划任务走完，且该代没有 unknown 或 omitted；不是全 VA 完整性保证 |
| `planned_bytes/processed_bytes` | 初始快照规划的空洞字节数及已处理字节数；处理也包括排除后来出现的可见 VMA |
| `omitted_bytes/sweep_unknown` | 查询失败造成的范围缺口及累计未知错误，不能解释成阴性 |
| `visible_bytes/excluded_low_bytes/excluded_growth_bytes` | 快照中的可见 VMA、低地址空洞和增长保护空洞，三者与 planned 相加等于 VA 上界 |
| `growth_ranges` | 合并后的增长排除区间；其中可能也有本就被排除的可见 VMA，勿重复累计 |
| `snapshot_ns/start_ns/end_ns` | 规划快照开始时间、本次扫描起止时间；整个巡检不是同时刻快照 |
| `queries/control_queries` | 逻辑查询数及分配对照次数，不是 syscall 总数 |
| `mapped_ns/max_mapped_ns` | 锚点 mmap 返回后至 munmap 返回的计时，未包含 mmap 返回前的持有时间 |

`smaps` 规划快照最多缓存 2 秒；出现普通冲突、变化或未知后要求下次重新获取。
候选复核不依赖缓存。长时间暂停的续扫继续基于旧快照，调用方必须显示时效，
必要时结束该代、关闭并重开，不能将旧数据当作当前完整覆盖。
当前核心只有查询数和墙钟软预算；线程 CPU 仅作计量。生产接入还需要每分钟 CPU
配额、温控和交互暂停等调度策略。初始化、smaps、单次 syscall 和候选复核均可能超预算。

使用前必须理解以下限制：

- 这依赖当前 KCLF 对原地 VMA 扩展的残余拒绝信号，普通页校准不能证明未知对抗内核仍有该信号。
- 读取块首和 NOREPLACE 建立锚点不是一个原子操作；安装竞争、不可读隐藏页仍可能被短暂撤销。
- 最大 1 GiB 的临时 VMA 会改变地址分配、VmSize 和 mmap 锁竞争。不能保证任何业务下零影响。
- 多次 maps/mincore/pipe 检查没有共用同一个内核锁；合法映射交错可以产生同样叶页证据。
- 新建或改变增长映射、资源上限、任意 MAP_FIXED/跨区 munmap、userfaultfd/驱动映射等
  不受本原型控制。出现此类需求时需要业务同步或禁用主动扫描；读探针也不是绝对无副作用。
- 不可读页、暂停叶、排除区间、短于巡检间隔的驻留和检测路径被篡改均可能漏检。

建议将输出作为有时效、有范围的异常证据，由业务读取缓存。不要阻塞主线程，
不要凭一次候选退出进程、封禁账户，或把无候选解释成“整个 App 没有注入”。
