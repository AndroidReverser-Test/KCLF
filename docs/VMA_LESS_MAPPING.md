# VMA-less 内存后端

> 第七轮（2026-12-06）在 yield 模式下让有效非固定映射也由内核创建并在成功后
> 撤销重叠预留叶，去掉 hint 绕行特征；详见
> [非固定映射放行与 hint 绕行去除](VMA_LESS_NONFIXED_YIELD.md)。
>
> 第六轮（2026-12-06）更新了最终准入：有效固定映射由内核创建后保留，框架仅
> 暂停/恢复重叠的预留叶；详见[有效映射放行与预留撤销](VMA_LESS_VALID_MAPPING_YIELD.md)。

本文描述 2026-12-05 优化后的实现。修复依据、产物及测试范围见
[1.7.1 接续审计](MEMORY_CONTINUATION_1.7.1.md)及
[1.7.0 内存优化报告](MEMORY_OPTIMIZATION_2026-12-05.md)；旧实现的缺陷保留在
[2026-12-04 审计](VMA_LESS_MEMORY_AUDIT_2026-12-04.md)中。

## 地址与所有权

`kclf_ghost.c` 管理用户地址窗口、内核别名和物理页；`kclf_ghost_mm.h`
实现 notifier、内核 ABI 检查和 MM 操作保护。用户页表包含映射，但没有相应 VMA。
manual 镜像、临时参数/栈、跳板及框架 TLS 映射使用此后端；linker 仍由 bionic
映射 SO，框架的临时区和跳板可使用 ghost。

```text
目标 mm 的用户 VA ── PTE ── 物理页 ── 内核 vzalloc 别名
         │                              │
         └── reservation/leaf metadata ──┘
```

`mmap_base` 只是随机选址区间的下界，不是排他预留。每个 reservation 从
`[mmap_base, TASK_SIZE)` 内随机取页作为起点，向上 first-fit 一个能容纳整个
reservation 的空洞：持 mmap 写锁时同时检查完整 VMA 区间（包括尚未驻留的 VMA）、
ghost 注册表和已有 PTE；窗口上方 64 MiB 内有 VMA 时跳过（降低大跨度栈扩展
暂停模块页的概率；第十轮起这只是选址偏好，不再是阻止扩展的正确性条件）。
单次随机尝试最多 512 步，确定性回落每次最多 4096 步，PTE 读取共享 262144 页
预算；找不到窗口返回错误，不把未证明安全的空洞当作成功。随机化只改变起始地址，
不改变区间本身：top-down 分配器的 `high_limit` 仍是 `mmap_base`，普通 `mmap()`
的地址语义不变。见[随机化镜像选址](VMA_LESS_RANDOMIZED_PLACEMENT.md)。

MM guards 覆盖 mmap hint、固定映射、stack/brk 扩展和共享页表释放。带有效
`MAP_TYPE` 的固定映射在 `get_unmapped_area()` 阶段完全不检查，先让
`do_mmap()` 完成自己的 `NOREPLACE`、`MAP_TYPE`、文件权限和文件操作校验
（与普通空洞相同）。`mmap_region()` 入口不再预测内核结果：请求与已安装叶
冲突时交给内核创建 VMA。内核拒绝时返回它自己的错误码并保持预留不变；内核
真正创建映射时，调用方保留该 VMA，`unmap_page_range()` before hook 先撤销该
范围内框架拥有的 PTE，after hook 在调用方解除映射后恢复。第七轮把同样规则
扩展到有效 `MAP_TYPE` 的非固定请求：有 `unmap_page_range()` 时不在选址阶段
改 hint，内核选中的地址直接进入最终准入，普通 hint 不再暴露预留窗口；没有
该 hook 的内核仍保留整窗改址回退。有效匿名和文件映射（固定与非固定）因此
都与普通空洞得到相同结果，见[有效映射放行与撤销](VMA_LESS_VALID_MAPPING_YIELD.md)
和[非固定映射放行](VMA_LESS_NONFIXED_YIELD.md)。
没有可验证 `unmap_page_range()` 的内核保持旧的 deferred-file 回滚模式：
`VM_MIXEDMAP` 保护失败清理，内核接受时用 `do_munmap()` 回滚并返回 `EEXIST`；
两种回滚能力都没有时仍同步返回 `EEXIST`。
无效 `MAP_TYPE` 的非固定请求交给 `do_mmap()` 返回与普通空洞相同的 `EINVAL`；
无效 `MAP_TYPE` 的固定请求在选址阶段按已安装 span 检查，并按内核优先级返回
与空洞一致的 `EEXIST`（`MAP_FIXED_NOREPLACE` 且与 VMA 相交）或 `EINVAL`，让
`vma_expandable()`/`check_brk_limits()` 等内部调用 fail-closed（否则 `mremap`
原地扩展可以把普通 VMA 扩到隐藏页上并读取其内容）。未安装的 pad/段间空洞按
普通空洞处理。没有 yield 能力时非固定分配仍保护整个预留窗口，`copy_vma` 迁移
也按整窗 fail-closed。有 yield 能力时 `copy_vma` 与 mmap 最终准入一致：内核选中
的目的地保留，`copy_vma()` 返回后、`move_page_tables()` 之前撤销该范围内的
owner 叶；目的跨度覆盖完整 PMD/PUD 时，先释放已清空的叶表，避免内核表级迁移
对已存在的目的表项告警。调用方解除映射后仍由 `unmap_page_range()` after hook
恢复。共享页表释放仍按窗口排除保护。实现和残余边界见
[固定 mmap 选址顺序去除](VMA_LESS_FIXED_MMAP_ORDERING.md) 与
[非固定 remap 目的准入](VMA_LESS_APP_SELF_CHECK_REMAP_YIELD.md)。
第十轮把“内核提交后撤销”扩展到栈向下扩展（`expand_downwards()`，由缺页路径
经 `lock_mm_and_find_vma()`/`expand_stack_locked()` 在 mmap 写锁下调用）和
brk（`do_brk_flags()`）：内核自己的 `stack_guard_gap`、`mmap_min_addr`、
`may_expand_vm()`/记账检查决定是否扩展，成功后 after hook 在返回前撤销内核实际
覆盖范围的 owner 叶，调用方解除映射后由 `unmap_page_range()` after hook 恢复。
`MAP_GROWSDOWN` 锚点的“自己的 VMA 起点”不再回答区间查询；`yield=0`、非 `LIVE`
reservation 窗口、其他 mm 和撤销失败保持 fail-closed。见
[栈增长与 brk 提交点准入](VMA_LESS_STACK_GROWTH_YIELD.md)。
mremap 的原地扩展和迁移选址也经过这些内核选址接口。
除 `get_unmapped_area` / `__get_unmapped_area` 外，还检查并保护实际架构选址函数、
可用的 shmem/THP/hugetlb 回调，避免只 hook 一个可能被 LTO 内联的分发函数。
`mmap_region`（以及存在时的 `__mmap_region`）和 `copy_vma` 在实际创建/迁移 VMA
之前再检查一次范围；这与调度顺序和厂商路径有关，需单独核对。BTF 原型匹配
本身不证明没有额外路径。

## 分配与访问

| 限制 | 默认值 |
| --- | --- |
| 活跃 reservation | 128 |
| 单 reservation 地址跨度 | 192 MiB |
| 单 chunk 大小 / chunk 数量 | ≤1 MiB / ≤192 |
| 全部 backing 的配额 | 256 MiB，`KCLF_GHOST_TOTAL_BYTES` 可在编译时设置 |

全局配额统计 backing，不包含 leaf/chunk 元数据及内核页表页。backing 和元数据
在获取 mmap 写锁之前分配；每个 chunk 调用一次 `apply_to_page_range`。
例如 4K 页的 1 MiB chunk 使用一次页表遍历入口，而不是 256 次入口调用。
chunk 排序后使用二分查找；复制前验证整个跨度，越界或存在 hole 时不进行部分写入。
权限修改和回收也按 chunk 使用同一内核 visitor，能访问 VALID 位清零的 PROT_NONE
条目，不再逐页调用 KP 的地址翻译 walker。权限修改先完整检查，再写入；回收按实际
清除的最小/最大 VA 刷新 TLB，即使遍历部分失败，也不会跳过已改动部分的失效。
被调用方 VMA 暂停的叶（`leaf->pte == 0`）不再通过内核别名服务：syscall 用户
缓冲区访问回落到正常的 `copy_from_user`/GUP 路径，权限修改回落到 `mprotect`。
这样调用方在自己的映射上读到的是自己的页，而不是预留 backing；解除映射、恢复
叶之后别名访问才重新生效。

物理 PFN 来自 `vmalloc_to_pfn`。内核别名 PTE 只用于验证属性和首个 PFN，
MAIR 必须为普通 write-back 内存。页表 walker 支持的物理地址范围限定为 ≤48 位，
LPA2 等不支持的格式关闭后端。第一次安装会进行 alias → user 的 nofault 读回校验。

PTE 显式设置 USER、NG、AF、PXN、SPECIAL，以及由权限决定的 RDONLY/UXN。
不继承 DBM、CONT 或 GP；零权限使用 PROT_NONE 描述符，非法权限组合拒绝。
代码和数据由内核别名填充，执行前完成 D-cache clean / I-cache invalidation；
guard 页不安装。owner API 的别名写入不受用户 PTE 的只读权限限制。

## 同步与回收

注册表状态为 `FREE → MUTATING → LIVE → RETIRING → FREE`，操作失败保留所有权。
IRQ-safe 注册表锁内不分配、不睡眠、不调用 MM 函数。锁顺序为 mmap 锁在前、
注册表锁在后。访问 pin 的减计数是独立原子操作，不会因 trylock 竞争丢失。
MM guards 等待短暂锁竞争；可睡眠用户访问最多重试 8 次 EAGAIN，nofault 路径不睡眠。

`mmu_notifier_register` 持有 mm_count，保护 mm 对象本身；安装/保护/释放只短暂
增加非零 mm_users。长期持有 mm_users 会阻止最后一个用户退出，因此不能用作
驻留镜像的生命周期方案。

正常回收和安装回滚依次执行：

1. 在 mmap 写锁下重新走当前页表，比较预期的 owned PTE；不解引用过期的缓存表指针。
2. 清除自己拥有的 PTE，再完成用户 TLB 失效；≤32 页用按 VA 的广播，较大区间用全局刷新。
3. 通过 BTF 验证的 `tlb_gather_mmu/free_pgd_range/tlb_finish_mmu` 回收空表。
   floor/ceiling 同时考虑相邻 VMA 和其他 ghost，不能释放仍被它们使用的中间页表。
   旧 KP hook 会覆盖原函数的 PAC/BTI 入口；通过 `kclf_entry.S` 保留 LR 的 return-type
   转接进入 `free_pgd_range`，避免 BLR 在被改写入口触发 BTI。
4. 同步注销 notifier，释放 backing/元数据和 mm 引用，最后才将槽位置为 FREE。

一次失败安装只回滚本次新增 chunk，保留早先已成功安装的块，包括更高地址的块。
若发现 PTE 所有权异常则返回 ESTALE，保留 backing 和句柄；不能覆盖外来 PTE、
把仍可能可达的物理页归还，或假报已清理。异常需要排查；shutdown 不再无限重试。

`discard` 是非阻塞的所有权移交。被跟踪任务退出或 exec 不等于共享 mm 已退出；
reaper 等 notifier 确认最终 mm release 后才回收。ctl0 可以处于宿主 RCU 内，
因此 discard 不执行 vfree、注销 notifier 或睡眠。

`quiesce` 会先排空请求、镜像和 ghost，再要求 prep/reclaim 线程自行退出。
通过保留的 PID 引用确认线程已从内核 PID 表脱离后才报告 idle；一个“即将返回”标志
不足以证明模块代码已停止执行。控制器须持续轮询，得到 `quiesce=idle` 后才卸载 KPM。

## 能力检查与限制

5.x/6.x 采用 BTF 验证结构成员宽度、偏移、notifier ops、mmu_gather 大小和函数原型。
同时支持旧/新 pte callback、TLB gather、三/四/五参数 brk 和五/六参数选址接口；未知 ABI 不猜测。
能力不满足时初始化关闭 ghost，使用已有 VMA 后端。已启用 ghost 后的单次镜像失败
默认按 `KCLF_GHOST_FALLBACK=0` 拒绝；显式设置为 1 才尝试 VMA 镜像回退。

该机制不等价于标准匿名 mmap：

- fork 不复制没有 VMA 的页，子进程不能继续执行该映射中的代码。
- GUP、共享 futex、userfaultfd、madvise 等依赖 VMA 的接口不能自动获得标准 mmap 语义。
- backing 不参与用户 RSS/rmap、swap、COW 或常规内存回收；必须受配额限制。
- 框架不证明任意模块的异步函数指针、线程析构或回调已经停止；release 仍由调用方协调。
- KernelPatch 自身的 hook 解除和模块卸载同步仍是宿主依赖。旧宿主可能忽略 exit 错误，
  不允许用“exit 返回 EBUSY”替代 quiesce 协议。宿主 hook trampoline 的并发回收也不能
  仅由本分配器的页生命周期证明安全，需在所用 KernelPatch 版本上单独核验。

1.7.1 当前真机为 Xiaomi 13 / Android 13 / Linux 5.15.74 / 4K / 39 位用户 VA。
1.7.0 的 Pixel 6 / Android 16 / Linux 6.1.134 记录保留为历史证据。
5.4、5.10、5.15、Android 5.15 四参数 brk、6.1、6.6、6.12 共七组 ABI profile
和 4K/16K/64K 路径通过主机模拟；另以真实 5.15/6.1 BTF 验证初始化。
这不构成所有 5.x/6.x、所有页大小或厂商配置的设备认证。
