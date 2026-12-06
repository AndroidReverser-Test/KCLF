# manual + ghost：非固定 remap 目的准入与 copy_vma 拒绝去除（第八轮）

日期：2026-12-06。适用范围：`manual` 后端且 `ghost=on`，加载日志显示
`yield=1`（存在可验证的 `unmap_page_range()`）且 `defer=1`（`do_munmap()` 可用）。
工作树基于提交 `5976a07` 之后的本次修改，`KCLF_VER` 仍为 1.7.1。KPM SHA-256：

```text
9a7a5b159e85487c2a5ffd45563b0ad32499bc0f0bab45b0b16bb170252057b5
```

**结论：非固定 `DONTUNMAP` remap 不再被 `copy_vma()` 提前拒绝。** 第七轮后的
[无地址 remap 范围搜索](VMA_LESS_APP_SELF_CHECK_REMAP_SCAN.md) 使用
`MREMAP_MAYMOVE | MREMAP_DONTUNMAP` 加非固定 hint 查询 maps 空洞；当时只有 hint
落进隐藏 reservation 时 `ghost_copy_before()` 才让 `copy_vma()` 返回 NULL，
`move_vma()` 再把它变成 `ENOMEM`。本轮把“有效映射优先”扩展到 `copy_vma()`：
内核选中的目的地址原样保留，`copy_vma()` 返回后、`move_page_tables()` 之前撤销
该范围内框架拥有的 PTE；调用方 `munmap()` 后由既有 `unmap_page_range()` after
hook 恢复。同一个查询在空洞和 reservation 上都返回 hint，并保持普通 VMA 的
`maps` / `mincore` / 数据 / 错误码语义，因此该 `ENOMEM` 定位信号消失。同一
扫描器在当前构建的完整批次中 **0 候选**，而 57 个已标注驻留轮次的预留区全部
位于扫描窗口内；第七轮正向基线的 9,613 次 `ENOMEM` 范围拒绝本轮为 0。

## 调用顺序与信号

第六轮的固定映射和第七轮的非固定 mmap 都只覆盖了 `mmap_region()` 准入。
`mremap` 的非固定查询走另一条路径：

```text
mremap_to()
  → get_unmapped_area()：非固定 hint 由内核选址，地址原样返回
  → move_vma()
      → copy_vma()：创建/合并目的 VMA，失败返回 NULL
      → move_page_tables()：把源页表移动到目的地址
      → do_munmap()：普通 mremap 随后移除源 VMA（DONTUNMAP 保留源 VMA）
```

`copy_vma()` 失败是 `move_vma()` 唯一的 `-ENOMEM` 来源，早于任何页表移动。
旧 `ghost_copy_before()` 在目的区间与整个 reservation 相交时设置
`skip_origin`，因此“空洞 hint 成功、reservation hint 返回 `ENOMEM`”成为无需
地址输入的定位信号（[第七轮报告](VMA_LESS_APP_SELF_CHECK_REMAP_SCAN.md)）。

不能只删除该 guard：`copy_vma()` 成功之后内核一定会执行
`move_page_tables()`，如果目的范围内仍留有框架的 PTE，调用方 VMA 就会暴露隐藏
页；反过来，如果此时直接移动页表，目的 pmd/pud 表项已存在，内核的
`move_normal_pmd()`/`move_normal_pud()` 会先触发 `WARN_ON_ONCE` 再退化为页级
移动。本轮按固定 mmap 已有的顺序处理：**内核先创建 VMA，框架后撤销叶，再把
地址交给页表迁移**。

## 实现

### 1. `copy_vma()` 目的准入

`ghost_copy_before()` 在 yield 与 `do_munmap()` 都可用时只按**已安装叶**判断
冲突（`whole=0`），与固定/非固定 mmap 的最终准入一致；命中时把 `mm/start/len`
写入 hook 的局部区并设置标记，但不再设置 `skip_origin`。未安装的 pad/段间空洞与
普通空洞完全相同；之后对该地址的 `kclf_ghost_install()` 仍会因调用方 VMA 返回
`EEXIST`。没有 yield 或没有 `do_munmap()` 时保留原来的整窗拒绝，`copy_vma()`
返回 NULL，`move_vma()` 继续返回 `-ENOMEM`。要求 `do_munmap()` 是因为一次失败
的撤销必须能移除 `copy_vma()` 已经创建的目的 VMA；否则不能安全回滚。

如果目的区间与一个**不是 `LIVE`** 的 reservation（正在 install/retire）相交，
该 reservation 的 chunk 数组在 mmap 写锁之外被改动，撤销无法安全遍历，可能暴露
已安装叶或释放非空表；这个短暂窗口按回退路径返回 `ENOMEM`。撤销遍历本身还带
strict 标记：即使状态在准入检查之后才切换，重叠的非 `LIVE` reservation 也会让
撤销返回 `-EAGAIN` 并回滚，而不是被静默跳过。正常巡检的静默镜像处于 `LIVE`，
不受影响。

`ghost_copy_after()` 检查标记、`copy_vma()` 的真实返回值、页对齐和溢出，然后：

1. 调用 `ghost_suspend_admitted()`：只遍历与该请求相交的已安装 chunk，对仍等于
   `leaf->value` 的 PTE 做 CAS 清零，保留 backing、quota 和 leaf 元数据；
2. 如果范围内出现非空且不属于本 reservation 的 PTE，返回 `-EBUSY`，本次准入
   按 fail-closed 回滚；
3. 成功后调用 `ghost_drop_empty_tables()` 释放完整表跨度的空表（见下节）；
4. 失败时先尝试 `do_munmap()` 移除刚创建的目的 VMA，并把 `copy_vma()` 的返回值
   改成 0，使内核返回自己的 `-ENOMEM` 且不移动任何页表。撤销的瞬时失败（pin
   竞争、遍历错误）在回滚成功后**不**置 `ghost_broken`，下一次请求可以继续；
   只有 foreign PTE 或回滚本身不可用/失败才置 `ghost_broken`、停止新预留。

被撤销的叶在调用方 `munmap()` 时由 `unmap_page_range()` 的 before/after hook
恢复；`madvise`/truncate 这类保留 VMA 的 zap 不会恢复，地址继续归调用方。
`mremap` 的失败回滚路径会反向移动页表并 `do_munmap()` 目的区间，同样落在该
after hook 上。

### 2. 完整表跨度的空表释放

如果目的跨度完整覆盖一个 PMD（或 PUD）且与已安装 extent 相交，内核会尝试在该
级别移动页表；目的 pmd/pud 表项仍指向 reservation 的叶表，`move_normal_pmd()`
与 `move_normal_pud()` 会 `WARN_ON_ONCE`。本轮在撤销叶之后释放这些已经清空的
表：

- 目的区间是 maps 空洞，没有 VMA 覆盖；撤销后其中所有 PTE 都应为 0。这正是
  内核 `free_pgtables()` 在最后一个 VMA 离开后所做的同一假设。撤销遍历在它覆盖
  的每个已安装叶上拒绝非本框架的非空 PTE；空洞的其余地址没有 VMA，内核不会
  保留合法的用户 PTE，因此整张表为空。释放后调用方地址按普通缺页分配，
  `munmap()` 时 before hook 重新分配/遍历表，after hook 恢复叶。
- `ghost_free_table_range()` 复用 reservation 的 mmu_gather 缓冲，调用
  `tlb_gather_mmu()`，在拥有该 mm 的 reservation 上设置一次性的 `pass`
  token，再调用同一个 `free_pgd_range()` 入口。
- `ghost_free_before()` 命中 token 时用**原始 floor/ceiling**直接调用 origin。
  释放时 floor 与 ceiling 都等于目标跨度，因此 `free_pgd_range()` 只会释放该
  跨度自己的叶表；PUD 情形还会释放已经空的 PMD 表，但不会释放服务其他 ghost
  或 VMA 的上级表。释放后 `tlb_finish_mmu()` 完成失效和页表回收。
- 该 token 是 per-reservation 的一次性状态；mmap 写锁排除同一 mm 的并发释放，
  不同 mm 不共享 token。
- 只对页对齐、完整覆盖的表跨度释放；页面级迁移不需要释放，撤销后的目的槽本身
  就是 0。PUD 级释放后 `alloc_new_pud()` 不会重新建立已被清空的 PMD 表，
  `move_normal_pud()` 看到的目的项仍是 none。

### 3. 能力边界与回退

| 能力 | 本轮行为 | 当前设备 |
| --- | --- | --- |
| `unmap_page_range()` 可验证，`yield=1` 且 `do_munmap()` 可用 | `copy_vma` 目的交给内核；成功后撤销/恢复叶，完整表跨度释放空表 | 有 |
| 没有 `unmap_page_range()` 或没有 `do_munmap()` | 保留整窗拒绝；非固定 remap 的 `ENOMEM` 信号仍在 | 未验证 |

固定请求在选址阶段的既有行为不变：私有源的非固定/固定 remap 仍可能经过内部
选择器返回 `EINVAL`（该路径只针对**已知地址**，不是本轮无地址扫描的入口）；
共享源的固定 remap 会进入 `copy_vma` 最终准入，与固定 mmap 的“有效映射优先”
一致。`vma_expandable()`、`check_brk_limits()`、stack/brk 扩展和共享页表释放
的整窗 fail-closed 不变。

没有新增 VMA、文件、fd、线程、syscall 或 hook 符号；`copy_vma` 只是从 before-only
改为 before+after 两段，`hooks=df` 和
`defer=1 repair=1 yield=1` 的加载日志不变。

## 行为对照

单页非固定 `PROT_NONE` 源，`MAYMOVE|DONTUNMAP`，hint 指向已安装 ghost 叶：

| 请求 / 观测 | 普通空洞 | 旧 ghost | 本轮 yield |
| --- | --- | --- | --- |
| `mremap()` 返回 | hint | `ENOMEM` | hint |
| 映射期间 `maps` | 调用方 VMA | 无条目 | 调用方 VMA |
| 映射期间单页 `mincore()` | 0，非驻留 | `ENOMEM` | 0，非驻留 |
| 通过映射写入/读回 | 调用方自己的页 | — | 调用方自己的页 |
| `munmap` 后隐藏页 | — | 可读 | 叶已恢复，可读 |
| 普通 App 范围扫描 | 无候选 | 定位到隐藏页 | 无候选 |

大对齐目的（完整 PMD/PUD）在旧实现中先得到 `ENOMEM`；本轮成功，且空表释放后
不会让内核表级迁移对 reservation 表项告警。

## 残余与边界

1. **有效映射优先于驻留。** 目的 VMA 覆盖 reservation 时，范围内的叶在调用方
   VMA 存活期间保持暂停；正在从这些页取指的线程会缺页。这与第六轮固定 mmap
   的代价相同，不能用“隐藏 PTE 继续服务调用方 VMA”回避。非固定查询通常立即
   `munmap`，窗口很短；调用方长期保留时对应页保持暂停，需要重新加载或释放。
2. **空表释放依赖 VMA 不变量。** 目的范围无 VMA 且撤销成功才释放；若出现非
   本框架的非空 PTE，准入被拒绝并且不释放。释放后调用方地址按普通缺页分配，
   `munmap()` 时 before hook 重新分配/遍历表，after hook 恢复叶。
3. **非 `LIVE` reservation 窗口。** 目的与正在 install/retire 的 reservation 相交
   时，chunk 元数据不在 mmap 锁内稳定，无法安全撤销，因此该窗口返回 `ENOMEM`；
   这是安装/释放瞬时的安全回退，不改变静默驻留镜像的巡检结果。
4. **回退路径。** 没有 `unmap_page_range()` 的内核保留整窗拒绝，非固定 remap
   的 `ENOMEM` 信号仍存在；有 unmap hook 但没有 `do_munmap()` 的内核同样保留
   整窗拒绝，因为失败的撤销无法移除已创建的目的 VMA。这是能力边界，不是本机
   结果。
5. **VmPTE 短暂变化。** 完整表跨度释放会让该进程 `VmPTE` 在调用期间短暂下降，
   `munmap` 恢复叶时重新分配；这是页表所有权变化的算术结果，不是地址信号，
   但同进程另一线程能观察到这一瞬时值。
6. **对齐与合并。** 目的 VMA 可与相邻 VMA 合并；释放只覆盖已撤销的空表，
   `new_len > old_len` 的额外尾部按调用方 VMA 的普通缺页处理。页级迁移不会
   释放表。
7. **并发。** `copy_vma()`、表释放、撤销和恢复都在同一个 mmap 写锁内；不同
   进程的 `pass` token 和 tlb 缓冲互不共享。与合法固定地址分配、驱动映射的
   竞争仍可能让一次准入失败，错误码由内核给出；瞬时 pin/遍历失败在回滚成功后
   不会禁用后续预留。
8. **覆盖范围。** 本轮真机是 4 KiB 页的 Pixel 6 / Linux 6.1.134；16K/64K 只有
   主机模型验证。其他内核、LTO 覆盖差异、厂商路径和 5.15 设备需单独核对。

## 验证

### 主机

`make test` 的 23 个套件全部通过。`test/test_ghost.c` 新增/更新覆盖：

- yield 模式下 `copy_vma` 冲突被记录、不设置 `skip_origin`，`copy_vma()` 失败
  时 after hook 不改变任何叶；
- 内核创建目的 VMA 后 after hook 撤销叶，`munmap`/显式恢复后叶与 `leaf->pte`
  回归；
- 只覆盖未安装 pad 的目的区间不产生准入记录；
- 没有 yield 时同一目的仍按整窗拒绝；有 yield 但没有 `do_munmap()` 时同样保留
  整窗拒绝；
- 目的与一个 `MUTATING` reservation 相交时准入被拒绝，`ghost_suspend_admitted()`
  返回 `-EAGAIN`，空表释放不触碰该 reservation 的已安装叶；
- 完整 PMD 与完整 PUD 目的在撤销后释放空叶表/PMD 表，并通过 pass token 让
  `free_pgd_range()` 在 reservation 内只释放目标跨度；恢复后叶可重新读取；
- 4K/16K/64K 页、old/new callback 和 gather、七个 BTF MM profile、hook 安装
  失败回滚。

### 真机

Pixel 6 / Android 16 / API 36 / ARM64 / 4 KiB / SELinux Enforcing /
Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`。KPM 加载日志：

```text
kclf: ghost ready shift=12 callback=new gather=new notifier=16 hooks=df defer=1 repair=1 yield=1
```

分配器回归 `test/device_memory.py --repeat 3 --threads 4 --rounds 64`
（`build/kclf-memory-a03b71284e2f`）：3 轮 `MEMORY failed=0`，每轮
`ghost_bytes=0 ghost_busy=0`，释放后 `VmPTE=92 KiB` 且三轮不变；payload 新增
非固定 `DONTUNMAP` hint 与固定共享源目的两个探针，验证 hint 原址成功、调用方
数据、`munmap` 后叶恢复；无新增 `BUG/WARNING/Oops`，boot ID 和 SELinux 不变。

### 普通 App 零候选

使用归档的 `org.codex.vmaremaplive` 和真实 `manual,wake` 静默镜像，执行
`python test/app_remap_scan/device_test.py --serial <serial> --zero`。检测器只
接收次数、间隔和开关，不接收地址或镜像信息。

完整批次 `test/app_remap_scan/remap-live-b3f0e86c38a6`：171 个启用轮次全部
`complete`，候选 0、`unknown=0`、`omitted_bytes=0`；146,624 次范围查询全部成功
创建映射，`refused_ranges=0`（第七轮正向基线为 9,613 次），仅 366 次普通 VMA
竞争改址。57 个已标注驻留轮次（passive 36、低频 3、lifecycle 18）的预留区全部
位于扫描窗口内，`matching_elf_layout=0`、`pages_outside_reservation=0`；无 KPM、
KPM-only、释放后和重启对照均为零候选。`kernel_alerts=[]`，清理后
`ghost_bytes=0 ghost_busy=0`、KPM 卸载、APK 卸载、远端目录删除、boot ID 与
SELinux 不变。

零候选模式不运行“短驻留持续执行”场景：有效调用方映射会撤销它覆盖的 ghost 页，
正在从这些页取指的线程会缺页，这是与固定 mmap 相同的既定代价，不属于检测信号。

### 清理

每轮释放后确认 backing 清空；KPM 卸载、测试 APK 卸载、远端目录删除；boot ID
和 SELinux 不变；`dmesg` 增量没有内核告警。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
KCLF_SUPERKEY=... python3 test/device_memory.py --serial <serial> \
    --clang <NDK>/clang --repeat 3 --threads 4 --rounds 64
KCLF_SUPERKEY=... python3 test/app_remap_scan/device_test.py --serial <serial> --zero
```

`--zero` 只适用于本轮的“已去除信号”构建；归档的第七轮正向基线使用不带
`--zero` 的同一控制器。

## English summary

For `manual + ghost` with a verified `unmap_page_range()`, `copy_vma()` now applies
the same admission rule as mmap.  A non-fixed `MREMAP_MAYMOVE|MREMAP_DONTUNMAP`
destination that intersects installed leaves is handed to the kernel: the address
the kernel selected is returned unchanged, and the copy_vma after hook suspends
the reservation's own leaves in that range before `move_page_tables()` runs.
`munmap()` reinstates them through the existing `unmap_page_range()` hooks.  The
`ENOMEM` range refusal that the autonomous remap scanner used as its locator is
gone: the same scanner reports zero candidates over a resident silent image while
every labelled round has the reservation inside its window, and the old 9,613
refusals become 0.

A destination spanning complete PMD/PUD entries would make the kernel's
table-level move warn on the reservation's present leaf table.  After the owned
leaves are suspended, the now empty leaf table (and an empty PMD table for a PUD
span) is released through the same `free_pgd_range()` entry with floor and
ceiling equal to the targeted span; a per-reservation one-shot token lets
`ghost_free_before()` pass exactly that call to the origin without dropping a
higher-level table that still serves another ghost or VMA.  A non-owned,
non-empty PTE at a walked leaf aborts the admission instead of being released.
A reservation that is being installed or retired is refused for that short
window (the suspend cannot walk its chunk metadata safely), and the admission is
only enabled when both `unmap_page_range()` and `do_munmap()` are available, so
a failed suspend can always remove the VMA `copy_vma()` created.  Kernels
without those capabilities keep the old whole-window refusal and its residual
signal.  No VMA, file, fd, thread, syscall or hook symbol is added.  The
tradeoff is the same as for fixed mmap: a valid caller mapping wins over the
pages it covers, so a thread executing from them faults for the lifetime of
that mapping.
