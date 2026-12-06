# manual + ghost：原地 mremap 扩展准入与 vma_expandable 拒绝去除（第九轮）

日期：2026-12-06。适用范围：`manual` 后端且 `ghost=on`，加载日志显示
`yield=1`（存在可验证的 `unmap_page_range()`）且 `adjust=1`（可验证的
`__vma_adjust()` ABI 已挂钩）。`KCLF_VER` 仍为 1.7.1。KPM SHA-256：

```text
本轮构建   f0695141445edb8c4e3611ea055dfc43397737607f47ff944d94e770a33565b3  (272776 字节)
基线构建   44298feb639f45db70c9aef7db3aba39863d44742d00b2c4edcd55a6568c0e72  (272576 字节)
```

**结论：原地 `mremap` 扩展不再被地址选择器提前拒绝。**
第八轮后的[无地址自检](VMA_LESS_APP_SELF_CHECK_EXPAND_SCAN.md)用私有单页锚点的
`mremap(anchor, page, larger_length, 0)` 作为区间查询：`vma_expandable()` 内部的
`get_unmapped_area(MAP_FIXED)` 命中已安装 ghost 叶时返回 `EINVAL`，App 得到
`ENOMEM`；而同样长度的普通空洞成功，`maps` 里两边都没有 VMA。本轮把“有效映射
优先”扩展到这条路径：无效 `MAP_TYPE` 的 `MAP_FIXED` 请求完全交给内核
（`do_mmap()` 在空洞上本来就以 `EINVAL` 拒绝它，`EEXIST` 仍由内核的 NOREPLACE
检查决定），真正的提交点 `__vma_adjust()` 的 after hook 在 syscall 返回 EL0 前
撤销内核实际覆盖范围内的已安装叶；调用方 `munmap()` 后由既有
`unmap_page_range()` after hook 恢复。

同一扫描器、同一夹具、同一台设备：

| 构建 | 静默驻留镜像 | 启用轮次 | 逻辑查询 | 范围拒绝 | 候选页 | ELF 布局命中 |
| --- | --- | --- | --- | --- | --- | --- |
| 基线 `44298feb` | `passive-0`，8 页 | 3（smoke） | 917 / 轮 | 10 / 轮 | **8 / 轮** | 3/3 |
| 本轮 `f0695141` | `passive-0`，8 页 | 3（smoke） | 864、862、862 | 1、0、0 | **0** | 0/3 |

本轮完整批次（`expand-live-617ace7f771c`，171 个启用轮次）候选 0、
`unknown=0`、171/171 `scope_complete`；3 个 8 页静默镜像各 12/12 轮位于扫描
窗口内且零候选；前后台与重启后的生命周期窗口同样零候选。基线构建在
`expand-live-847160d1d06c` 的同一静默镜像上 3/3 轮找回全部 8 页。

## 调用顺序与信号

第八轮只覆盖了 `mmap_region()` 与 `copy_vma()` 两条 VMA 创建路径。原地扩展是
第三条：

```text
mremap(addr, old_len, new_len, flags=0)
  → vma_to_resize() / 普通资源检查
  → old_len == vma->vm_end - addr 且 new_len > old_len
      → vma_expandable(vma, delta)
          → find_vma_intersection()：普通 VMA 相交检查
          → get_unmapped_area(NULL, vma->vm_start, end - vma->vm_start, 0, MAP_FIXED)
              → 旧实现：与已安装叶相交 → EINVAL → mremap 返回 ENOMEM
          → vma_merge()（无 vm_ops->close）或 vma_adjust()
              → 二者都进入 __vma_adjust()：VMA 树真正被扩展
```

`vma_expandable()` 的 `MAP_FIXED` 参数没有 `MAP_TYPE`，所以它既不会被
`do_mmap()` 的 `EINVAL` 提前挡住，也不会经过 `mmap_region()`。旧实现只能在这个
地址选择器里拒绝：这正好把“该范围是否覆盖隐藏叶”变成一个不需要地址输入的
布尔查询——空洞成功、reservation 返回 `ENOMEM`，而 `maps` 两边都没有 VMA。
扫描器用同长度普通分配对照排除普通 VMA 后，二分到页即可用
`mincore → pipe copy → mincore` 确认可读的无 VMA 叶。

不能只删除这个 guard：`get_unmapped_area()` 成功之后，`vma_merge()` 会把调用方
的 VMA 直接扩到隐藏叶上。如果不撤销叶，调用方在扩展期间可以读到自己 VMA 内的
隐藏内容（`mincore` 也会报告驻留页），扩展后的地址仍然带着可见的注入数据；
如果先撤销、扩展失败，又没有 VMA 覆盖这些叶，恢复就失去所有者。因此本轮把撤销
放在**提交点之后、返回 EL0 之前**，并只在 `__vma_adjust()` 返回 0 时执行。

## 实现

### 1. 地址选择器不再决定

`ghost_area_after()` 对无效 `MAP_TYPE` 的固定请求不再检查已安装叶：

- 非固定请求本来就不在这里处理；`do_mmap()` 对无效 `MAP_TYPE` 统一返回
  `EINVAL`，与空洞一致。
- 固定请求（含 `MAP_FIXED_NOREPLACE`）原样返回内核选中的地址。真正的
  `do_mmap()` 仍按内核顺序回答：NOREPLACE 相交返回 `EEXIST`，随后无效类型返回
  `EINVAL`，不创建 VMA。
- `vma_expandable()` 与 `check_brk_limits()` 同样经过该调用，因此它们不再看到
  ghost 专属错误。`brk` 的实际拒绝仍由 `ghost_brk_before()` 在其提交点完成，
  错误码与旧行为相同；栈扩展仍由 `ghost_stack_before()` 拒绝。
- 只有在没有可验证 `__vma_adjust()` 的内核上才保留原来的同步回答
  （`EINVAL`；NOREPLACE 且与 VMA 相交时 `EEXIST`），与空洞的错误优先级一致。

### 2. `__vma_adjust()` 提交点准入

`vma_merge()` 的三个合并分支和 `mremap()` 的 `vma_adjust()` 回退都结束在同一个
`__vma_adjust()`；它返回 0 时 `[start,end)` 已被 VMA 覆盖（前驱/后继/两者合并、
split_vma 插入对、mprotect 边界移动都满足这一不变量）。新增的 before/after 对：

1. before hook 读取 `vma->vm_mm`，仅在当前任务就是该 mm、且 `[start,end)` 与
   已安装叶相交时，把 `mm/start/end` 写入 hook 的局部区并设置标记。没有冲突或
   失败路径完全不动 reservation。
2. after hook 只在标记有效且 `__vma_adjust()` 返回 0 时调用
   `ghost_suspend_range()`：对仍等于 `leaf->value` 的 PTE 做 CAS 清零并刷新
   TLB，保留 backing、配额和 leaf 元数据。返回非 0 表示内核没有覆盖任何地址，
   reservation 不变，也不会有无主暂停叶。
3. 撤销失败（遍历/加锁异常）没有可安全回滚的 primitive：置 `ghost_broken`、
   关闭新 reservation 并记录日志，而不是把可读叶留在调用方 VMA 下。
4. 调用方 `munmap()` 后，既有 `unmap_page_range()` before/after hook 先撤销
   再做 PTE 清理，并在 VMA 消失后恢复叶；`free_pgd_range()` 对 reservation
   窗口的排除保证叶表不会被提前释放。行为与第六/七/八轮的 mmap、copy_vma
   准入一致。

hook 只增加在已存在的内核函数 `__vma_adjust()` 上；没有新增 VMA、文件、fd、
线程、syscall，也没有改变任何系统调用的返回码或地址语义（基线/本轮对照见上表）。

### 3. 能力边界与回退

| 能力 | 本轮行为 | 当前设备 |
| --- | --- | --- |
| `unmap_page_range()` 可验证（`yield=1`）且 `__vma_adjust()` 的 6 参 BTF ABI 可验证 | 地址选择器放行；`__vma_adjust()` after hook 撤销叶 | 有（`adjust=1`） |
| 没有 `__vma_adjust()` 或原型不匹配 | 选择器保留同步 `EINVAL`/`EEXIST`，原地扩展的 `ENOMEM` 信号仍在 | 未验证 |
| 没有 `unmap_page_range()` | 不启用（无法恢复），保留同步拒绝 | 未验证 |

6.6 起内核移除了 `__vma_adjust()`，原地扩展改由 `vma_merge()`/
`vma_merge_extend()` 提交；本构建没有验证这些函数的可变参数 ABI，因此这些内核
按上表回退，不会错误地放行一个没有撤销钩子的范围。该边界与第八轮“没有
`unmap_page_range()` 的内核保留整窗拒绝”的性质相同。

主机 BTF 配置（5.4/5.10/5.15/6.1/Android 5.15）包含 `__vma_adjust()`，6.6/6.12
配置不包含；主机套件断言只有前者得到 `adjust=1`。

## 行为对照

单页私有 `PROT_NONE` 锚点，`mremap(anchor, page, larger_length, 0)`，扩展范围
覆盖一个已安装叶：

| 请求 / 观测 | 普通空洞 | 旧 ghost | 本轮 |
| --- | --- | --- | --- |
| `mremap()` 返回 | 锚点 | `ENOMEM` | 锚点 |
| 扩展期间 `maps` | 调用方 1 GiB VMA | 无该范围条目 | 调用方 1 GiB VMA |
| 扩展期间 `mincore` 叶页 | 无 VMA / 非驻留 | `ENOMEM`（VMA 缺失） | 无 VMA / 非驻留（叶已暂停） |
| 覆盖页上的可读内容 | 调用方自己的零页 | 隐藏镜像字节 | 调用方自己的零页 |
| `munmap()` 后隐藏叶 | — | 可读 | 恢复，可读 |
| 普通 App 范围扫描 | 无候选 | 定位到全部安装页 | 无候选 |

## 残余与边界

1. **有效映射优先于驻留。** 扩展成功时，被覆盖的叶在调用方 VMA 存活期间保持
   暂停；正在从这些页取指的线程会缺页。这是第六/七/八轮既定代价，不是新信号。
   扫描器通常立即 `munmap()`，窗口很短。
2. **提交后才撤销的窗口。** `__vma_adjust()` 提交与 after hook 之间，理论上存在
   一个极短的可读窗口；`mmap_region()`/`copy_vma()` 的既有准入有同类窗口，本轮
   没有扩大它，也没有把窗口变成地址或错误码信号。
3. **非 `LIVE` reservation 窗口。** install/retire 中的 reservation 不能被安全
   遍历，撤销会跳过它；该窗口与既有 yield mmap 的同类窗口一致，正常静默镜像
   处于 `LIVE`。
4. **撤销失败不可回滚。** after hook 不能修改 `__vma_adjust()` 的返回值（VMA 树
   已提交），所以失败时置 `ghost_broken` 并拒绝新 reservation；不会静默保留
   可读叶。
5. **只覆盖 `__vma_adjust()` 提交路径。** 6.6+ 的 `vma_merge()`/
   `vma_merge_extend()` 未在本轮验证，按能力回退；其他厂商 LTO/内联差异同理。
6. **失败的扩展不触碰 reservation。** 内核在 `vma_expandable()` 之后仍可能因
   分配/合并失败返回 `ENOMEM`；这不会产生暂停叶，也不是 ghost 专属错误，与空洞
   上的同类失败无法区分。
7. **仍存在其他观测面。** 本轮只去除原地扩展定位路径；直接逐页读取可读叶
   （`mincore` + 管道复制）等方法在[只读审计](VMA_LESS_APP_SELF_CHECK_AFTER_REMAP_YIELD.md)
   中已有记录，覆盖范围、驻留时长和排除区间仍按那里的边界解释。
8. **页面大小与设备范围。** 真机为 4 KiB 页、Pixel 6、Linux 6.1.134；16K/64K
   只通过主机模型验证，其他内核、LTO 覆盖差异和 5.15 设备需单独核对。

## 验证

### 主机

`test/run_host_tests.py` 的 23 个套件全部通过。`test/test_ghost.c` 新增覆盖：

- `ghost_adjust=1` 时无效 `MAP_TYPE` 的 `MAP_FIXED`/NOREPLACE 请求保持内核返回
  地址，不再由选择器改写；
- 冲突的 `__vma_adjust()` 在 before hook 记录 `mm/start/end`，返回 0 时撤销叶，
  返回 `-ENOMEM` 时不触碰叶；
- 撤销后的叶不经过 ghost 别名服务，`munmap` 后由既有 after hook 恢复；
- 未安装 pad 范围不产生准入记录；
- `ghost_adjust=0` 时选择器保留旧 `EINVAL`（能力回退）；
- 撤销失败置 `ghost_broken` 且不留下半撤销状态；
- 7 个 BTF 配置中只有包含 `__vma_adjust()` 的 5.4/5.10/5.15/6.1/Android 5.15
  得到 `adjust=1`，6.6/6.12 保持回退。

### 真机

Pixel 6 / Android 16 / API 36 / ARM64 / 4 KiB / SELinux Enforcing /
Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`。KPM 加载日志：

```text
kclf: ghost ready shift=12 callback=new gather=new notifier=16 hooks=1df defer=1 repair=1 yield=1 adjust=1
```

基线构建（同一源码关闭本轮准入）为 `hooks=df ... adjust=0`。

**零候选完整批次** `test/app_expand_scan/expand-live-617ace7f771c`
（`python test/app_expand_scan/device_test.py --serial <serial> --zero`）：

- 17 个启用窗口 / 171 轮，全部 `complete`；逻辑查询 147,516 次，成功建立
  145,045 个调用方映射，范围拒绝 118 次且全部有成功对照（普通 VMA 竞争），
  候选 0、`unknown=0`；
- 57/57 个已标注驻留轮次（3 个 8 页静默镜像各 12/12、低频率 3/3、前后台与
  恢复各 6/6）的 reservation 全部位于扫描窗口内，`matching=0`、
  `pages_outside_reservation=0`；
- 重启后 6/6 零候选；
- 对照组（无 KPM、KPM-only、释放后）零候选；`kernel_alerts=[]`；清理后
  `ghost_bytes=0 ghost_busy=0`、KPM 卸载、APK 卸载、远端目录删除、boot ID
  与 SELinux 不变。

**正向基线** `expand-live-847160d1d06c`（基线 KPM `44298feb`，同一 APK、
`libpayload.so` 和控制器，去掉 `--zero`）：`passive-0` 的 3 个启用轮次各
917 次查询、10 次范围拒绝、8 个候选页，`matching_elf_layout=3/3`。两个批次
使用同一 boot ID，夹具与扫描器源码相同，差别只有 KPM。

**重启后复验** `expand-live-2a3d1f9eb9bb`（新 boot ID `bbad920f…`）：
`passive-0` 的 3 个启用轮次查询 854/855/856、范围拒绝 0/1/0、候选 0，
3/3 轮位于窗口内；无 KPM、KPM-only 与释放后窗口零候选，清理全部通过。

### 分配器回归

`test/device_memory.py --repeat 3 --threads 4 --rounds 64` 在 `adjust=1` 构建上通过
两次（`build/kclf-memory-85eb3e3d1178`、`build/kclf-memory-2bd39e6504ed`）：
各 3 轮 `MEMORY failed=0`，`expand_admit=1`，每轮 `ghost_bytes=0 ghost_busy=0`，
`VmPTE` 分别稳定在 84 和 104 KiB；无新增内核告警，boot ID 与 SELinux 不变。

`memory_payload.c` 的原地扩展探针从“必须被拒绝”改为“内核覆盖后撤销叶、
`munmap` 后恢复可读”，并只在控制端读到 `adjust=1` 时要求新语义。探针页布局
同时从每 worker 2 页改为 3 页：原地扩展会覆盖锚点后的下一页，旧布局让相邻
worker 共享该页，一个 worker 的合法扩展会覆盖另一个 worker 的探针页——这是
夹具自身的并发竞争，不是框架错误；新布局为每个 worker 保留独立的扩展 spare 页
和固定 remap 目的页。

### 清理

每轮释放后确认 backing 清空；KPM 卸载、测试 APK 卸载、远端目录删除；boot ID
和 SELinux 不变；`dmesg` 增量没有内核告警。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
KCLF_SUPERKEY=... python3 test/device_memory.py --serial <serial> \
    --clang <NDK>/clang --repeat 3 --threads 4 --rounds 64
KCLF_SUPERKEY=... python3 test/app_expand_scan/device_test.py --serial <serial> --zero
```

`--zero` 只适用于本轮的“已去除信号”构建；对基线构建使用不带 `--zero` 的同一
控制器可复现正向结果。

## English summary

For `manual + ghost` with a verified `unmap_page_range()` and `__vma_adjust()`
(`yield=1 adjust=1`), an in-place `mremap()` expansion is no longer refused by
the address selector.  `vma_expandable()` calls `get_unmapped_area()` with
`MAP_FIXED` and no `MAP_TYPE`; the same request now reaches the kernel exactly
like one over an ordinary hole, where `do_mmap()` rejects the invalid
`MAP_TYPE` with `EINVAL` and the NOREPLACE check keeps `EEXIST`.  The commit
point of the internal expansion is `__vma_adjust()`: its after hook suspends
the reservation's owned leaves in the range the kernel really covered, before
the syscall returns to EL0, and the existing `unmap_page_range()` hooks
reinstate them once the caller's VMA is removed.  A failed adjust covers
nothing and leaves the reservation untouched.  The address-free expansion
locator therefore disappears: the archived self-check reports zero candidates
over a resident silent image while every labelled round has the reservation
inside its window (171 enabled rounds, 147,516 queries, 118 ordinary-VMA
refusals with successful controls), whereas the baseline build on the same
device, APK and payload finds all eight pages in 3/3 rounds (10 refusals per
round).  Kernels whose `__vma_adjust()` ABI cannot be verified keep the old
synchronous refusal; no VMA, file, fd, thread, syscall or return-code change is
introduced, and the native allocator regression passes with the new
suspension/restoration probe.
