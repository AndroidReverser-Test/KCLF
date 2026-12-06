# 普通 App 的无地址 remap 范围搜索

扫描器不接收 SO 地址、模块名、ELF 特征、函数指针、载荷回调或特权 fd。它使用自身完整 maps 建立空洞集合，以 1 GiB 为上限查询并二分可疑范围，再复核候选页。

核心查询是原始 syscall：

```c
syscall(SYS_mremap, private_arena, length, length,
        MREMAP_MAYMOVE | MREMAP_DONTUNMAP, hint);
```

这里没有 `MREMAP_FIXED`。源是扫描器独占、未填充的 `PROT_NONE | MAP_NORESERVE` 匿名区；业务映射不作为源。所核对的 Android common 6.1 会把第五参数当作非固定选址 hint，随后调用 `copy_vma()`。当前 KCLF 的该入口与固定 mmap 的准入一致：内核选中的目的地保留，`copy_vma()` 返回后先撤销该范围内的 ghost leaf，再由 `move_page_tables()` 移动页表；因此同一查询在空洞和 reservation 上都返回 hint，不再出现 `ENOMEM`。整窗拒绝只保留在缺少 `unmap_page_range()` 的回退能力上。

初始化必须验证：空洞 hint 原址成功、已映射 hint 改址且原数据不变、上界拒绝、普通可读页/保护页/空洞的 mincore 和管道行为。libc 的变参 mremap 不一定传递这个组合的第五参数，因此使用原始 syscall。该 hint 用法需要运行时校准，不能仅按 Android 版本启用。

范围查询成功后只解除内核实际返回的映射。`ENOMEM` 后还需同长度、无 hint 的 remap 对照成功，才继续二分；这只是筛选，不能作为最终阳性。页级确认使用两份完整 maps、单页 mincore 与私有非阻塞管道的单字节复制，结果仍称为候选。普通映射竞争、资源错误和生命周期变化必须单独解释。

API 要求单线程串行调用 `remap_scan_open`、`remap_scan_step`、`remap_scan_close`。每步接受查询次数和软墙钟预算；容量或预算让出后可续扫，合并同一 `sweep_id` 的候选。`complete` 只表示这一轮所规划空洞的处理完成，不表示整个进程无隐藏页。必须记录 `omitted_bytes`、`unknown`、扫描上界和栈排除区。

当前排除完整普通 VMA、mmap 最低地址以下以及主栈下方 64 MiB。源区保留 1 GiB 虚拟地址，按需查询另临时占用最多 1 GiB，不填充对应数据页。初始化失败返回不支持/未知；不退回固定覆盖、栈增长或直接解引用陌生地址。

这是第七轮报告时 KCLF 内核保护行为上的自主定位方法；第八轮让 `copy_vma()` 走与 mmap 相同的准入后，该信号在当前构建上消失，同一批次应得到零候选（`--zero`）。它不是所有隐藏内存实现的通用证明。成功请求仍有 mmap 锁和临时占址成本，可能与合法固定地址分配、并发加载竞争；非阻塞管道和软预算也不能限制单个 syscall 的最长耗时。不要在 UI/渲染线程运行。设备夹具中的高频和预算设置是实验参数。

实现为 [remap_scan.c](remap_scan.c)，接口为 [remap_scan.h](remap_scan.h)。普通权限 APK、静默载荷、负载和独立真值对照位于 [test/app_remap_scan](../../../test/app_remap_scan/README.md)。
