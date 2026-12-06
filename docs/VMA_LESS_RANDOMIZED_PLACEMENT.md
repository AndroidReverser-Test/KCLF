# manual + ghost 的随机化镜像选址

> **第七轮注记（2026-12-06）**：本文行为表中的“非固定 hint 落在窗口内会改址”
> 已不适用于有 `unmap_page_range()` 的当前实现。有效非固定请求现在保留内核
> 选中的地址，只在 VMA 真正创建后撤销重叠叶；没有该 hook 的内核仍保留改址。
> 随机选址本身未变。见[非固定映射放行](VMA_LESS_NONFIXED_YIELD.md)。
>
> **第六轮注记（2026-12-06）**：本文行为表中的“已知 leaf 的
> `MAP_FIXED_NOREPLACE` 返回 `EEXIST`”已不适用于当前实现。后续有效映射放行会
> 保留内核真正创建的 VMA，并暂停/恢复对应预留叶；随机选址本身未变。当前行为
> 见[有效映射放行与预留撤销](VMA_LESS_VALID_MAPPING_YIELD.md)。

2026-12-06。适用于 `manual` 后端且 `ghost=on`；`linker` 后端的 SO 镜像和可见 VMA
的回落布局不使用本文的选址路径（前者由 bionic 映射，后者由内核 `vm_mmap()` 选择），
二者若使用 ghost 临时区/跳板，只共享同一个随机起点，镜像映射方式不变。工作树基于
`a1cba01` 之后的第五轮修改。本地 KPM
SHA-256 为 `f88067c9cca59078bc7a61007b768d15d2be33363bf559236a65eec9a34d8e4e`。

**VMA-less reservation 的搜索起点不再是固定的 `mmap_base`。** 每个 reservation
（manual 镜像、每请求临时区、跳板页、框架 TLS 代码/数据页）从
`[mmap_base, TASK_SIZE)` 中随机取一个页作为起点，再向上 first-fit 第一个能容纳
**整个** reservation 的空洞。旧地址可以被目标进程用自身 `maps` 复现：本机
Pixel 6 上镜像预留区固定落在运行时 linker 上方第一个真实空洞后第 15–21 页，
公开的 64 页窗口自检 6/6 命中；修改后 10 个新进程 0/10 命中，窗口内候选为 0。
本轮没有新增 VMA、文件、fd、线程、syscall 或内核对象，普通 `mmap()` 的地址语义、
guards、错误码、配额和生命周期均未改变。

## 旧选址为什么可复现

[第三/四轮自检](VMA_LESS_APP_SELF_CHECK_AFTER_LATE_FAILURE_REMOVAL.md)记录的
方法是：普通 App 用 `AT_BASE` 找到运行时 linker，向上跨过所有首尾相接的 VMA，
把第一个真实空洞的起点记为第 0 页，检查第 0 至 63 页。他们测得第四轮样本的
镜像预留区位于相对页号 `[15,40)`、`[16,40)`、`[18,46)`、`[19,46)`。

原因在旧实现本身：`ghost_reserved_slot()` 以 `mm->mmap_base` 为起点向上
first-fit，而 `mmap_base` 在 arm64 上等于 `PAGE_ALIGN(STACK_TOP - gap - rnd)`；
`mmap_rnd_bits` 只决定它离 `TASK_SIZE` 多远，linker/`[anon:.bss]` 块顶到
`mmap_base` 的距离却基本固定（本机 27–32 页）。于是“linker 上方第一个空洞”
到镜像预留区起点的偏移几乎不变，64 页窗口足以覆盖。改动前用
`build/exp_selfcheck.py` 复测：6 个新进程 6/6 命中，偏移 15–21 页；这与公开的
自检结果一致。

## 实现

### 1. 随机起点和整镜像 first-fit

`ghost_reserved_slot()`：

1. `base = align_up(mmap_base)`，`limit = kclf_user_limit`（即 `TASK_SIZE`）。
2. `positions = (limit - base) / page - npages + 1`；`positions` 包含所有
   合法起点，因此 `% positions` 不会采样到放不下整个 reservation 的位置。
3. 最多 `KCLF_GHOST_TRIES`（4）次：用 `get_random_u64()` 取一个页作为起点，
   调 `ghost_fit_from()`，每次最多走 `KCLF_GHOST_TRY_STEPS`（512）步。
4. 随机尝试都失败时，从 `base` 做一次带 growth guard 的确定性回落（4096 步），
   再失败则做一次不带 guard 的回落（4096 步），保持旧实现的可用性。

`ghost_fit_from()` 从起点向上找第一个窗口，跳过：

- 与 `[start, start+need)` 相交的 VMA（保持完整 reservation 落在同一个空洞）；
- 与任何 ghost 的整窗口相交的区间（`ghost_conflict(..., whole=1)`）；
- 已经安装 PTE 的页（共享 `KCLF_GHOST_SCAN_PAGES` = 262144 页的读取预算）；
- 上方 `KCLF_GHOST_GROW_GUARD` 内存在 VMA 的窗口（见下）。

每跳过一段至少前进一页或跨过一个 VMA，因此 4096 步足以覆盖 Linux 的默认 VMA
数量级；`need` 是整个 reservation 的大小，所以镜像、临时区都只会落在能完整
容纳它们的空洞里。[选址实现](../kclf_ghost.c#L327) ·
[随机起点](../kclf_ghost.c#L371) · [guard 常量](../kclf_ghost.c#L50)

### 2. 为什么随机范围停在 `mmap_base`

Android 64 位进程使用 top-down 布局，内核选址函数
`generic_get_unmapped_area_topdown()` 把 `info.high_limit = arch_get_mmap_base(addr,
mm->mmap_base)`，也就是 `mmap_base` 作为分配上界；非固定 `mmap()` 的内核搜索不会
返回 `mmap_base` 以上的地址（只有显式 hint 本身位于其上方且空闲时才可能直接返回
该 hint，这属于原有语义）。把窗口放在 `mmap_base` 以上，普通分配仍然完全走原来的
路径，随机化只改变框架自己的选择。

把窗口放到 `mmap_base` 以下会进入内核真正会选择的区间：内核会反复选中包含隐藏
窗口的那个空洞，MM guards 必须把这些请求改址到窗口之后。当窗口正好是该空洞的
顶端时，改址 hint 放不下，内核会返回 `-ENOMEM`，而同样的请求在没有 ghost 时
原本成功；这是新的、与具体地址无关的错误特征，正是前四轮在消除的那类信号。
legacy（bottom-up）布局的 `mmap_base` 以上区间本来就是旧 first-fit 使用的区间，
随机化不改变可用范围，只改变其中的偏移。

### 3. 可向下扩展映射的 guard

`expand_downwards()` 若覆盖 owned leaf，`ghost_stack_before()` 必须拒绝，否则
普通 VMA 会盖住隐藏页。因此窗口不能落在可向下扩展的 VMA 的成长范围内，否则
一次普通的递归会变成 `-ENOMEM`。实现取 `KCLF_GHOST_GROW_GUARD` = 64 MiB：默认
Android 栈 rlimit 是 8 MiB，64 MiB 是它的 8 倍，也是内核 128 MiB 最小
mmap/stack gap 的一半。`vm_flags` 布局是可选能力，所以 guard 对窗口上方的所有
VMA 保守生效，而不是只对 `VM_GROWSDOWN` 生效。

guard 是选址偏好而不是可用性规则：如果布局里唯一能放下的空洞就在 guard 内，
第 4 步的无 guard 回落会照旧放置，不把可用性变成失败。这种布局需要目标把
`mmap_base` 以上的地址几乎填满，属于主动构造，随机化本来也不承诺对抗它。

### 4. 没有新增特征

- 不新增 VMA：`/proc/<pid>/maps` 中没有框架条目；加载前后行集合相同。
- 不新增文件、fd、线程、syscall 或内核对象；backing 仍是 vmalloc 页。
- 普通非固定 `mmap()` 的地址集合不变：top-down 的 `high_limit` 仍是 `mmap_base`，
  预留区始终 `>= mmap_base`。
- fixed/hint/stack/brk/`copy_vma`/`free_pgd_range` 的 guards、
  [第四轮 defer 路径](VMA_LESS_LATE_MMAP_FAILURE_REMOVAL.md)和错误码不变。
- PTE 属性、MAIR、PFN 来源、配额、镜像布局、`fork` 不继承等定义不变。
- 临时区、跳板和 TLS 页也走同一 `kclf_ghost_reserve()`，因此同样随机；它们的大小、
  权限和生命周期没有变化。

## 行为对照

| 观测 | 旧固定选址 | 本轮 |
| --- | --- | --- |
| App 64 页窗口（linker 上方第一个空洞） | 6/6 命中，偏移 15–21 页 | 10 个新进程 0/10 命中，窗口内候选 0 |
| 同进程连续加载（每次加载后释放） | 固定 first-fit，地址相同 | 5/5 不同地址 |
| `maps` 行集合，加载前后 | 相同（无条目） | 相同（无条目） |
| 已知 leaf 的 `MAP_FIXED_NOREPLACE` | `EEXIST` | `EEXIST`（不变） |
| 非固定 hint 落在窗口内 | 改址到窗口之后 | 改址到窗口之后（窗口随机） |
| 1 MiB–32 GiB `mmap(NULL)` | 成功 | 6/6 尺寸成功 |
| 镜像驻留时 4 MiB 栈递归 ×60 | 成功 | 成功 |
| 临时区/跳板/TLS 位置 | 窗口起点附近 | 随机 |

## 残余可观测面

1. **全区间扫描仍然可能。** 随机化把公开自检的 64 页窗口成本提高到整个
   `[mmap_base, TASK_SIZE)`：本机该区间为 1–65 GiB（约 0.25M–16M 页）。有足够
   预算的逐页 fixed 探针仍能找到已安装 leaf；这是 VMA-less 的定义边界，不是本轮
   新增的。
2. **已知地址的 fixed 探针**仍返回 `EEXIST`，`mincore()` 仍返回 `ENOMEM`，
   hint 仍会被改址；与第一至四轮记录相同，本轮不改变。
3. **退化布局回落。** 4 次随机尝试和带 guard 回落都失败时，最后使用旧的无 guard
   first-fit，此时地址重新可预测。要触发它，目标必须把随机区间填到几乎没有可用
   空洞；主动对手本来就能通过控制布局把框架逼到指定空洞。
4. **短命临时区。** 请求期间存在的 transient/跳板页也随机，仍可能落入任意抽查
   窗口，概率约为窗口大小/区间大小；第四轮记录的短时组本来就是这种条件检出。

## 设备验证

Pixel 6 / Android 16 / API 36 / Linux 6.1.134 / 4 KiB 页 / SELinux Enforcing /
KernelPatch 0.12.0。KPM SHA-256：
`f88067c9cca59078bc7a61007b768d15d2be33363bf559236a65eec9a34d8e4e`。

### 主机

`make test` 的 23 个套件全部通过。`test/test_ghost.c` 新增
[randomized selection](../test/test_ghost.c#L538) 用例，在 4K/16K/64K 页、
新旧 callback 组合下覆盖：

- 空地址空间中 32 次 1 页 reservation 出现多个不同地址，且全部页对齐、位于
  `mmap_base` 与 `TASK_SIZE` 之间；
- 64 页 reservation 一次安装首尾两页；
- VMA 下方 8 页的空洞虽然放得下，但在 guard 内，所有 reservation 都落在 VMA 上方；
- 只有 guard 内空洞可用的退化布局仍按旧地址成功放置（可用性回落）。

`test/ghost_host.h` 用确定的 SplitMix64 代替内核 RNG，使地址选择在主机上可复现。

### 真机

- **普通 App 自检**：10 个新目标进程各加载一次 `libselfcheck.so`，载荷按公开方法
  找到 linker 上方第一个真实空洞并检查 64 页。10/10 完成，候选 0、unknown 0；
  镜像预留区 10/10 不同，偏移 0.7M–14.3M 页（约 2.8–57 GiB）。
- **同进程重复加载**：同一目标内连续 5 次加载/释放，得到 5 个不同地址；每次加载后
  `maps` 行集合与首次相同，窗口检查仍为 0 候选。
- **分配器回归**：`test/memory_payload.c` 在 3 个进程 × 4 线程 × 64 轮的
  hint 改址、fixed 冲突、mremap、邻居 unmap 和 rejected-request 探针下均为
  `MEMORY failed=0`；VmPTE 100–104 KiB。
- **大分配**：镜像驻留时 `mmap(NULL)` 1、64、256、1024、8192、32768 MiB 全部成功
  并可读写首尾页。
- **栈扩展**：镜像驻留时目标连续 60 轮做 1024 层 ×4 KiB 的递归（每轮 4 MiB），
  全部完成；如果窗口落在栈成长范围内，`ghost_stack_before()` 会让扩展失败。
- **干净卸载**：`ghost_bytes=0 ghost_busy=0`、`quiesce=idle` 后卸载；boot ID 不变，
  SELinux 仍为 Enforcing。dmesg 没有新增 `BUG:`/`WARNING:`/`Oops:`；唯一一条
  `dec_rlimit_ucounts` WARNING 是本次实验之前就存在的旧记录（与第四轮预检一致）。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
adb push kclf.kpm /data/local/tmp/kclf.kpm
adb shell /data/local/tmp/kpatch "$KEY" kpm load /data/local/tmp/kclf.kpm
adb shell /data/local/tmp/kpatch "$KEY" kpm ctl0 kclf probe     # ghost=on
python3 build/exp_selfcheck.py 10                                # 窗口 0 候选、地址互异
KCLF_SUPERKEY="$KEY" python3 test/device_memory.py --serial <SERIAL> \
    --clang <NDK>/toolchains/llvm/prebuilt/<host>/bin/clang --repeat 3 --rounds 64
```

`build/exp_selfcheck.py`、`build/libselfcheck.so`、`build/libhugealloc.so` 和
`build/stack-target` 是本轮使用的本地夹具，位于不随仓库提交的 `build/`；
`build/exp_memory.py` 是同一分配器回归的免重编译版本（复用设备上的
`tls-host` + `libmemory.so`）。大分配和栈扩展探针的源代码在
`build/hugealloc_payload.c`、`build/stack_target.c`。

## English summary

For `manual` + `ghost` only, the VMA-less allocator no longer starts its address
search at `mmap_base`.  It draws 4 random page-aligned origins from
`[mmap_base, TASK_SIZE)`, and takes the first window that contains the whole
reservation, is free of VMAs, other ghost windows and page-table entries, and is
more than 64 MiB below any mapping above it.  A deterministic guarded first fit
and, as a last availability fallback, the old unguarded first fit remain.

The randomized range deliberately stops at `mmap_base`: in the top-down layout
the kernel's allocator never searches above it (only an explicit hint that is
itself above and free can be returned there, which is the pre-existing hint
semantics), so ordinary `mmap()` results cannot change.  Placing windows below it
would make the guards relocate kernel-chosen requests, and a window at the top of
the chosen hole makes that relocation fail with `-ENOMEM` where the same request
used to succeed - a new address-independent signal.  The 64 MiB guard keeps the
stack's growth range away from the window; it is 8x the default Android stack
rlimit and half the kernel's minimum mmap/stack gap.  No VMA, file, fd, thread,
syscall or kernel object is added and no error semantics change.

On Pixel 6 / Linux 6.1.134 the published 64-page App self-check found the image
in 6/6 loads before the change and 0/10 loads after it; ten reservations used
ten distinct addresses, five reloads in one process used five distinct
addresses with an unchanged `maps` line set, the 4-thread/64-round allocator
regression, 1 MiB-32 GiB anonymous allocations and a 4 MiB x 60 stack recursion
all passed with the image resident, and no new kernel warning appeared.
