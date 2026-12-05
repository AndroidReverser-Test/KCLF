# manual + ghost：固定 mmap 的选址顺序特征去除

日期：2026-12-05（第二轮）。基线：`kpms/kclf` 工作树，`KCLF_VER` 仍为 1.7.1。
适用范围：`manual` 后端且 `ghost=on`；`linker` 后端和可见 VMA 回落布局不改变
映射方式。上一轮的无效类型/未安装页加固见
[VMA-less 选址特征去除](VMA_LESS_ADDRESS_FEATURE_REMOVAL.md)。

**后续检测复核（同日）：** 下文列出的旧探针失效结果仍成立，但“残余仅限普通空洞上会成功的请求”需要收窄。当前 Pixel 内核在 `mmap_region` 内、解除映射之前检查写封印；`F_SEAL_WRITE` memfd 的共享可写固定请求在正常范围返回 EPERM，在现有 ghost guard 处返回 EEXIST。该路径已完成不输入载荷地址的 App 真机验证；它有严格的内核顺序条件，不能在未知内核上直接使用 MAP_FIXED。[完整分析与 20 次新加载测试](VMA_LESS_APP_SELF_CHECK_AUTONOMOUS.md)

**第三轮注记（2026-12-05）：** 写封印 `EPERM`、`may_expand_vm()` 的
`ENOMEM` 和无普通 VMA 的 memfd `F_SEAL_FUTURE_WRITE` `EPERM` 已由 guard
在返回 `EEXIST` 前复现。真机模式 1/2/5 在 ghost 驻留时均为
`no_signal_in_range`，356 个空洞全部 `EPERM`。已知地址匿名固定映射的
`EEXIST` 仍是固有残余。见[早期失败去除](VMA_LESS_EARLY_MMAP_FAILURE_REMOVAL.md)。

## 结论

[加固版 App 自检](VMA_LESS_APP_SELF_CHECK_AFTER_REMOVAL.md) 用**只写文件描述符**
对每个空洞发起 `MAP_PRIVATE | MAP_FIXED_NOREPLACE` 请求：普通空洞在
`do_mmap()` 的文件读权限检查处得到 `EACCES`，而 ghost 已安装页在
`get_unmapped_area()` 阶段被 `ghost_area_after()` 先改成 `EEXIST`。这仍然是
“无需知道地址、只查空洞”的定位信号。

本轮把固定请求的 ghost 判定整体后移到 `mmap_region()` 入口：

1. `ghost_area_after()` 不再检查任何带有效 `MAP_TYPE` 的固定请求。请求先经过
   `do_mmap()` 自己的 `NOREPLACE` 冲突、`MAP_TYPE`、文件权限、文件操作和限额
   检查；这些检查本来就会在普通空洞上失败，现在 ghost 页得到相同的错误码。
2. 只有内核已接受请求、即将在 `mmap_region()` 中解除旧映射或创建 VMA 时，
   `ghost_mmap_before()` 才按已安装 PTE 的 extent 拒绝，返回 `EEXIST`。
3. 未安装的 pad/段间空洞继续按普通空洞处理；非固定 hint 重定位、stack/brk、
   `copy_vma`、页表释放和整个预留窗口的分配保护不变。
4. 不新增 VMA、文件、fd、线程、syscall、内核对象或 hook；不改变镜像布局、
   backing 生命周期和分配上限。

`/proc/self/maps` 仍无框架 VMA，`mincore()` 对未注册 VMA 仍返回 `ENOMEM`。
本文消除的是“一次会在内核早期失败的固定 mmap 就能区分空洞和预留”的选址特征；
仍然存在的边界见[残余可观测面](#残余可观测面)。

## 信号与内核顺序

Android common 6.1 和 5.15 的 `do_mmap()` 顺序一致：

```text
get_unmapped_area()                 ← 原实现在这里返回 ghost EEXIST
  → MAP_FIXED_NOREPLACE 冲突检查      (普通 VMA → EEXIST)
  → MAP_TYPE / 文件权限 / 文件操作检查 (空洞 → EINVAL/EACCES/EOPNOTSUPP/ENODEV)
  → mmap_region()                    ← 本轮在这里拒绝已安装 leaf
```

原实现的固定请求冲突发生在第一步，早于第二步。因此凡是第二步会失败、且不会
创建映射的请求，都会在 ghost 页上被改写成 `EEXIST`：

| 请求（单页、`MAP_FIXED_NOREPLACE`） | 普通空洞（原/现） | 已安装 leaf（原） | 已安装 leaf（现） |
| --- | --- | --- | --- |
| 无效 `MAP_TYPE` | `EINVAL` | `EINVAL`（上一轮已修） | `EINVAL` |
| 无效 `MAP_TYPE` + `MAP_FIXED_NOREPLACE`，区间同时覆盖普通 VMA | `EEXIST` | `EEXIST` | `EEXIST` |
| `O_WRONLY` fd + `MAP_PRIVATE`、`PROT_NONE` | `EACCES` | `EEXIST` | `EACCES` |
| `O_RDONLY` fd + `MAP_SHARED`、`PROT_READ\|PROT_WRITE` | `EACCES` | `EEXIST` | `EACCES` |
| `O_RDONLY` fd + `MAP_SHARED_VALIDATE`、`PROT_READ\|PROT_WRITE` | `EOPNOTSUPP` | `EEXIST` | `EOPNOTSUPP` |
| 只读文件系统上的 `PROT_EXEC`、无 `->mmap` 的文件、偏移溢出 | 各自错误 | `EEXIST` | 相同错误 |
| `MAP_PRIVATE\|MAP_ANONYMOUS` | 成功 | `EEXIST` | `EEXIST`（残余） |
| `MAP_PRIVATE\|MAP_ANONYMOUS` + 普通 `MAP_FIXED` | 成功 | `ENOMEM` | `EEXIST`（残余） |
| 预留窗口内未安装的 pad/段间页 | 成功 | 成功 | 成功 |
| 单页 `mincore()` | `ENOMEM` | `ENOMEM` | `ENOMEM` |

前四行是普通 App 无需地址即可发起的“无痕”探针，其中第一行在上一轮已处理，
其余三行由本轮关闭。它们现在与普通空洞完全一致。最后几行仍然要求请求本身在
空洞上会成功，属于 VMA-less 的固有边界。

固定请求还有一条不经过 `do_mmap()` 的旁路：`mremap` 的原地扩展用
`get_unmapped_area(NULL, vma->vm_start, end, 0, MAP_FIXED)`（没有 `MAP_TYPE`）
校验扩展范围。旧实现把它当作“无效类型，不会创建映射”而跳过，结果一个放在
预留窗口 pad 页上的普通匿名 VMA 可以被 `mremap` 扩到已安装 leaf 上，并通过
该 VMA 直接读到隐藏镜像（本轮实测读到 ELF 头 `7f454c4602010100`）。本轮对
这种 flag 形状的固定请求也按已安装 span 检查，并按 `do_mmap()` 自己的错误
优先级回答：`MAP_FIXED_NOREPLACE` 且区间同时覆盖普通 VMA 时 `EEXIST`，其余
`EINVAL`。两种结果都与同一个空洞一致，所以不构成新信号；内部校验则 fail-closed。
详见[内部选址调用](#11-内部选址调用的安全边界)。

## 实现

### 1. 选址阶段只处理非固定请求和无效类型

`ghost_area_after()`：

- 无效 `MAP_TYPE` 的非固定请求：直接返回，由 `do_mmap()` 返回 `EINVAL`。
- 无效 `MAP_TYPE` 的固定请求：仍按已安装 span 检查；冲突时按内核自己的优先级
  回答——带 `MAP_FIXED_NOREPLACE` 且区间同时与普通 VMA 相交时 `EEXIST`，
  否则 `EINVAL`。这与同一个空洞上的结果完全一致；`vma_expandable()`、
  `check_brk_limits()` 等内部调用使用同样的 flag 形状，冲突时必须 fail-closed
  （见下一节）。
- 非固定请求（有效类型）：仍按**整个预留窗口**检查并重定位 hint，避免内核把
  普通 VMA 放进 owner 页之间。
- 带有效 `MAP_TYPE` 的固定请求：在取到 `get_unmapped_area()` 返回值后原样
  返回，不再读取 `ghost_conflict()`，交给最终准入。

### 1.1 内部选址调用的安全边界

`vma_expandable()`（mremap 原地扩展）和 `check_brk_limits()` 都调用
`get_unmapped_area()`，参数为 `MAP_FIXED`、`MAP_TYPE` 为 0：

```text
get_unmapped_area(NULL, vma->vm_start, end - vma->vm_start, 0, MAP_FIXED)
```

上一轮的“无效 `MAP_TYPE` 直接跳过”以 `do_mmap()` 不创建映射为前提，但这两个
内部调用返回后并不进入 `mmap_region()`：`vma_expandable()` 成功后直接
`vma_merge()` 扩大已有 VMA。若已有 VMA 位于预留窗口的 pad 页，扩展范围就可以
覆盖已安装 leaf，而该 leaf 的 PTE 仍然存在，普通用户读会直接命中隐藏页，不会
经过任何 VMA 权限检查。

本轮 lab 在 Pixel 6 上确认了该问题：先在 `text - 2` 页放置一页匿名
`PROT_NONE` VMA（pad 页允许固定映射），再 `mremap` 扩展到覆盖 `text` 页，
调用成功，读取 `text` 得到 `7f454c4602010100`（镜像 ELF 头）。修复后同一个
lab 的 `mremap` 返回 `ENOMEM`，不再读取到镜像内容。

因此固定 + 无效类型的检查必须保留：冲突返回 `EINVAL` 使
`vma_expandable()` 返回 0，mremap 无法原地扩展（无 `MREMAP_MAYMOVE` 时返回
`ENOMEM`）；`check_brk_limits()` 失败则 brk 保持原值。错误码不能简单地一律
用 `EINVAL`：对用户 `mmap` 的 `MAP_ANONYMOUS|MAP_FIXED_NOREPLACE` 探针，
`do_mmap()` 会先执行 `NOREPLACE` 检查，若区间同时覆盖普通 VMA 则返回
`EEXIST`。因此 guard 用 `ghost_vma_overlap()` 复现该优先级：只有
`MAP_FIXED_NOREPLACE` 且确有 VMA 相交时才回答 `EEXIST`，其余情况仍是空洞的
`EINVAL`。两种结果都与无 ghost 的同区间请求一致，没有新增可观测差异。

### 2. 最终准入成为有效固定请求的唯一 guard

`ghost_mmap_before()` 挂在 `mmap_region()`（存在时也挂 `__mmap_region()`）入口，
在 `do_mmap()` 完成全部校验之后、`do_mas_munmap()`/VMA 分配之前运行：

- 只与已安装 PTE 的 span 冲突，`span_overflow` 时保守回退到整个窗口；
- 冲突时跳过原函数并返回 `EEXIST`，不解除旧映射、不创建 VMA、不替换隐藏页；
- 未安装的 pad/段间空洞不冲突，和普通空洞一样允许固定映射。

`do_mmap()` 在选址和 `mmap_region()` 之间一直持有 `mmap` 写锁，两个 hook 之间
不会出现新的 ghost reservation；`mmap_region()` 是 mmap 创建 VMA 的唯一入口
（`copy_vma` 仍由独立的整窗口 guard 保护）。因此把固定请求的唯一判定放在这里
不会放宽隐藏页保护。

### 3. guard 矩阵（本轮）

| 入口 | 冲突范围 | 作用 |
| --- | --- | --- |
| `get_unmapped_area`，固定 + 有效 `MAP_TYPE` | 不检查 | 让内核自己的类型/权限/文件检查先返回 |
| `get_unmapped_area`，固定 + 无效 `MAP_TYPE` | 已安装 span | 内部 `vma_expandable`/`check_brk_limits` fail-closed；按内核优先级返回 `EEXIST`/`EINVAL` |
| `get_unmapped_area`，非固定请求 | 整个窗口 | 不让内核把 VMA 插进 owner 页之间 |
| `mmap_region` / `__mmap_region` | 已安装 span | 有效固定请求的最终准入；返回 `EEXIST` |
| `expand_downwards` / `do_brk_flags` | 整个窗口 | 栈/brk 扩展，地址由内核选择 |
| `copy_vma`（mremap/migrate） | 整个窗口 | 目标地址可能由内核选择 |
| `free_pgd_range` | 窗口边界 | 页表回收 floor/ceiling |
| `ghost_reserved_slot` | 整个窗口 | 两个 reservation 不能重叠 |

## 残余可观测面

以下边界不是本轮新增的：

1. **会在空洞上成功的固定请求**：`MAP_PRIVATE|MAP_ANONYMOUS` 或可读 fd 的
   `MAP_FIXED_NOREPLACE` 在已安装 leaf 上仍失败（`EEXIST`）；普通 App 需要
   从自己的 maps 枚举空洞并逐个尝试，或者已经知道地址。要消除这个失败只能
   允许覆盖隐藏页或为它建立 VMA，都会破坏当前后端。
2. **普通 `MAP_FIXED` 的错误码**：从最终准入返回 `EEXIST`（原实现为
   `ENOMEM`）。两者都是空洞上不应出现的失败；保留 `EEXIST` 是为了让
   `MAP_FIXED_NOREPLACE` 的残余行为与文档、测试一致。
3. **非固定 hint 重定位**：hint 落在预留窗口内时返回值会被移到窗口之后。
   普通 App 持续比较 hint 与返回值可以发现窗口边界；只按 leaf 放行会让内核
   把普通 VMA 插入 owner 页之间，因此保留。
4. **stack/brk 与 `copy_vma`**：非固定扩展/迁移仍按整个窗口拒绝，错误为
   `ENOMEM`/失败。这些路径的地址由内核选择，不能安全地只按 leaf 放行。
5. **`mremap` 原地扩展**：已由 1.1 节的固定 + 无效类型检查覆盖，扩展在
   已安装 leaf 上失败（无 `MREMAP_MAYMOVE` 时 `ENOMEM`）。`MREMAP_FIXED`
   到已安装 leaf 时，内部选址可能先返回 `EINVAL`，而不是后续 `copy_vma` 的
   `ENOMEM`；两种都是失败，不构成新的判定通道。
6. **`mincore()`、`fork()`、bionic 登记**：VMA-less 本身的行为，不在本轮范围。
7. **内核顺序**：固定请求后移依赖 `do_mmap()` 在 `mmap_region()` 之前完成
   类型/权限检查。Pixel 6 / 6.1.134 已实测；5.15 的调用顺序相同，但本轮
   没有 5.15 真机复测。

## 验证

### 主机

`make test` 的 23 个套件全部通过。`test/test_ghost.c` 更新为：

- 有效固定请求在 `ghost_area_after()` 中不改写返回值、不调用 origin；
- 无效 `MAP_TYPE` 的固定请求在已安装 leaf 上返回 `EINVAL`；同一区间还有
  普通 VMA 且带 `MAP_FIXED_NOREPLACE` 时保持 `EEXIST`（与空洞的优先级一致），
  pad 页不改写；
- 最终准入对已安装 leaf 返回 `EEXIST`，对 pad/段间页放行；
- 非固定 hint 仍按整窗口重定位；
- `copy_vma`、brk、stack 的整窗口行为不变。

### 真机原生夹具

`test/memory_payload.c` 在目标进程内逐轮检查：

- 三种 `do_mmap()` 早期失败请求（只写 fd + 私有、只读 fd + 共享写、
  `MAP_SHARED_VALIDATE`）在 ghost 代码页和校准空洞上得到相同 errno；
- 有效匿名 `NOREPLACE` 在已安装页返回 `EEXIST`，pad 页仍成功；
- 有效匿名 `MAP_FIXED` 在已安装页返回 `EEXIST`；
- 无效 `MAP_TYPE` 返回 `EINVAL`；
- `probe_expand`：在 pad 页放置 VMA 后 `mremap` 原地扩展不能覆盖已安装 leaf，
  扩展必须失败；
- 并发 hint、mremap、邻居 munmap 和 VmPTE 回收继续正常。

Pixel 6 / Android 16 / Linux 6.1.134 / ARM64 / 4 KiB / SELinux Enforcing，
KernelPatch 0.12.0，KPM SHA-256：

```text
fe5795d5045cabd47eb1706fc183365f70e001450453c7fe85b68dc6e1b59810
```

`python test/device_memory.py --serial 25091FDF60063J --clang <NDK>/clang
--repeat 2 --threads 4 --rounds 16`：`passed=true`（`build/kclf-memory-10274fc6c6b0`），
每次释放后 `VmPTE=100 KiB`，`ghost_bytes=0 ghost_busy=0`，`quiesce=idle` 后卸载，
boot ID 和 SELinux 不变，无新增 `BUG`/`WARNING`/`Oops`。

### 真机探针矩阵

独立 lab payload 在加载了 manual 镜像的 shell 进程中，对校准空洞、ghost 代码页
和 ghost 数据页逐项发起固定请求，并在 pad 页上尝试 `mremap` 原地扩展
（`build/kclf-probe-130b3e885091`，两轮结果一致）：

```text
wo_private              hole=13  text=13  data=13
ro_shared_write         hole=13  text=13  data=13
ro_shared_write_validate hole=95 text=95  data=95
ro_shared               hole=0   text=17  data=17
ro_private              hole=0   text=17  data=17
anon_private            hole=0   text=17  data=17
anon_invalid_type       hole=22  text=22  data=22
type_priority noreplace (VMA+leaf) =17  (hole+VMA =17)
type_priority fixed     (VMA+leaf) =22  (hole+VMA =22)
expand (pad below leaf) ret=FAILED errno=12
```

前三种“无痕”探针在空洞和已安装页上完全一致；后三种会在空洞上成功，仍按残余
边界返回 `EEXIST`。`type_priority` 证明无效类型固定请求在“VMA+leaf”区间上的
`EEXIST`/`EINVAL` 与“VMA+空洞”区间一致。修复前同一 `expand` 探针返回 `ok`
并读到 `7f454c4602010100`（ELF 头，`build/kclf-probe-90bdc37bdc2e`）；修复后
扩展失败，`installed=70/70`，`unload=ok`，boot ID 不变，无内核告警。

### 真机 App 自检

使用归档的 `org.codex.vmafdlive` 夹具（只写 fd、`PROT_NONE`、
`MAP_PRIVATE|MAP_FIXED_NOREPLACE`、完整 maps 数字节、8 个高地址空洞、两次
300 ms 采样）对当前 KPM 连续复测 3 轮（`build/app-self-check-after-f3f9ff73`）：

- 每次驻留采样只完成 8 次整空洞查询，全部为 `EACCES`；没有 `EEXIST`、
  没有二分、没有候选页；
- 管理端同时确认 `image=live ... ghost=yes`、镜像窗口在目标 maps 中无 VMA；
- 释放后 `ghost_bytes=0 ghost_busy=0`，采样仍为 0；
- App 保持普通 UID、`untrusted_app`、Seccomp 2、不可调试；
- 所有轮次 `quiesce=idle` 后卸载 KPM，App 卸载，boot ID 不变，无新增内核告警。

这是对“当前探针在真实 manual+ghost 驻留窗口内不再产生候选”的端到端验证。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
python3 test/device_memory.py --serial <SERIAL> --clang <NDK>/clang \
    --repeat 2 --threads 4 --rounds 16
```

App 自检需要 `org.codex.vmafdlive` 夹具、`KCLF_SUPERKEY` 和一份
`manual,wake` 驻留载荷；本轮的设备记录保存在本地 `build/`，不随仓库提交。

## English summary

The previous hardening removed the invalid-`MAP_TYPE` signal but left a
stronger one: a write-only file descriptor with `PROT_NONE` and
`MAP_PRIVATE|MAP_FIXED_NOREPLACE` gets `EACCES` on an ordinary hole and
`EEXIST` on an installed ghost leaf, because the ghost conflict was evaluated
in `get_unmapped_area()` before `do_mmap()` checked file permissions. Ordinary
Apps can scan every maps hole and locate the reservation without an address.

This round moves the fixed-request guard to `mmap_region()`. Address selection
no longer observes reservations, so every request that `do_mmap()` rejects
before creating a VMA (invalid type, unreadable fd, shared writable mapping
with a read-only fd, `MAP_SHARED_VALIDATE` flag rejection, no file `->mmap`,
offset overflow, noexec) returns exactly the hole's errno. Only requests the
kernel accepted and is about to turn into a VMA reach the `mmap_region()` guard,
which still rejects installed leaves with `EEXIST`; uninstalled padding remains
hole-like. Non-fixed hint relocation, stack/brk, `copy_vma` and page-table
reclamation are unchanged, and no new VMA, file, fd, thread, syscall or kernel
object is introduced.

One internal selector needed explicit coverage:
`vma_expandable()`/`check_brk_limits()` call `get_unmapped_area()` with
`MAP_FIXED` and no `MAP_TYPE`. Skipping that shape let a one-page VMA placed on
a padding page be grown by `mremap` over the image and read the hidden ELF
header on the device. Fixed invalid-type requests are now checked against
installed leaves and return `EINVAL`, the same error `do_mmap()` produces for
the user request; `vma_expandable()` fails closed and no expansion occurs.

Verified on Pixel 6 / Android 16 / Linux 6.1.134: 23 host suites; native
allocator fixture with the three early-rejection forms calibrated against a
hole and the mremap expansion rejected; two-round probe matrix; and three real
App self-check trials that found zero candidates while a `ghost=yes` image was
resident, with clean unload, unchanged boot ID and no kernel warnings.
Residuals are limited to requests that would otherwise succeed (anonymous or
readable-fd fixed mappings on an installed leaf), non-fixed hint relocation,
stack/brk and `copy_vma`.
