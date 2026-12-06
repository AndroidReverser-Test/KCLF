# manual + ghost 的 VMA-less 选址特征去除

日期：2026-12-05。基线：`kpms/kclf` 工作树（`KCLF_VER` 仍为 1.7.1）。
适用范围：`manual` 后端且 `ghost=on`。`linker` 后端和可见 VMA 回落布局不改变
映射方式，只共用本节描述的 MM guards。

> **第七轮注记（2026-12-06）**：有 `unmap_page_range()` 时，有效非固定请求也
> 不再在选址阶段改址；本文“非固定 hint 落在窗口内会改址”的记录仅适用于无
> yield 能力的回退。见[非固定映射放行](VMA_LESS_NONFIXED_YIELD.md)。
>
> **第二轮注记（2026-12-05）**：本文记录第一轮“选址阶段只与已安装 span 冲突”
> 的实现。随后普通 App 用只写 fd 的固定请求证明 `get_unmapped_area()` 的检查
> 仍早于 `do_mmap()` 的文件权限检查，会在 ghost 页上得到 `EEXIST`。当前实现已把
> **有效 `MAP_TYPE` 的固定请求**判定整体移到 `mmap_region()` 入口；无效
> `MAP_TYPE` 的固定请求仍在选址阶段按已安装 span 检查，并按内核优先级返回与
> 空洞一致的 `EEXIST`/`EINVAL`（同时让 `vma_expandable()`/`check_brk_limits()`
> 等内部调用 fail-closed）。
> 本文的 guard 矩阵、固定请求时序和 `MAP_FIXED` 的 `ENOMEM` 结果均为第一轮
> 记录。当前行为、验证和残余边界见
> [固定 mmap 选址顺序去除](VMA_LESS_FIXED_MMAP_ORDERING.md)。

## 结论

本轮只修改 VMA-less 地址预留的可观测行为，没有改变执行模型、镜像布局、
backing 生命周期或分配上限。

1. `do_mmap()` 会拒绝的无效 `MAP_TYPE` 请求不再参与 ghost 冲突。普通空洞和
   ghost 页面对这类请求都返回 `EINVAL`；此前 ghost 页面会在选址阶段返回
   `EEXIST`，这正是普通 App 自检用来定位预留的信号。
2. `MAP_FIXED` / `MAP_FIXED_NOREPLACE` 只与**已经安装 PTE 的 leaf** 冲突。
   预留窗口内的随机前导 pad、段间空洞和从未安装 PTE 的页现在与普通空洞一致。
3. 已安装 leaf 的保护不变：有效固定请求仍返回 `EEXIST`/`ENOMEM`，不会替换
   隐藏页。非固定分配仍把整个预留窗口视为占用，避免内核把普通 VMA 插入
   owner 页之间；这也是页表回收安全所依赖的边界。
4. 不新增 VMA、文件、fd、线程、syscall 或内核对象；不改变普通空洞、普通
   VMA 和已安装 leaf 的正常结果。

`/proc/self/maps` 仍然没有框架 VMA，`mincore()` 对未注册 VMA 的地址仍返回
`ENOMEM`。本文消除的是“普通 App 无需知道地址就能通过一次失败 mmap 定位
预留”的选址特征；见[残余可观测面](#残余可观测面)。

## 基线特征

[VMA_LESS_APP_SELF_CHECK.md](VMA_LESS_APP_SELF_CHECK.md) 记录了 1.7.1 原始
实现的检测方法：

- 普通 App 从自己的完整 `maps` 枚举内部空洞；
- 对空洞调用 `mmap(addr, len, PROT_NONE,
  MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0)`；
- 普通空洞因缺少 `MAP_PRIVATE`/`MAP_SHARED` 返回 `EINVAL`；
- 落在 ghost 预留上的请求由 `ghost_area_after()` 在选址阶段改成 `EEXIST`，
  即使该页没有 PTE；
- 再用单页 `mincore()`（`ENOMEM`）和新的 `maps`（无覆盖）确认。

因此原实现的特征不是“有一个空洞”，而是**同一无效请求在空洞上返回
`EINVAL`、在预留的任意页上返回 `EEXIST`**。第二个特征来自
`ghost_conflict()` 使用整个 `g->vaddr + g->npages * page` 窗口。

## 实现

### 1. 无效 MAP_TYPE 交给 do_mmap

`kclf_ghost_mm.h` 增加 Linux uapi 的 `MAP_TYPE` 常量和一个只读判定：

```c
#define GHOST_MAP_TYPE_MASK 0xfUL
...
static int ghost_mmap_type_ok(u64 flags)
{
    u64 type = flags & GHOST_MAP_TYPE_MASK;
    return type == GHOST_MAP_SHARED || type == GHOST_MAP_PRIVATE ||
           type == GHOST_MAP_SHARED_VALIDATE;
}
```

`ghost_area_after()` 在取到 `get_unmapped_area()` 的返回值后先检查类型。
类型无效时直接保留原值，不再查询/改写冲突：

```c
if (!ghost_mmap_type_ok(flags)) return;
```

这样做安全的前提是：无效 `MAP_TYPE` 的请求不会被 `do_mmap()` 接受，因而
不会创建 VMA，也不会替换任何 PTE。该前提在 Android common 6.1 的
`do_mmap()` 中成立：选址和 `MAP_FIXED_NOREPLACE` 检查之后才判定映射类型；
普通空洞的 `EINVAL` 就是同一个路径。真机结果见下文。

### 2. 固定映射只保护已安装 leaf

`ghost_conflict()` 增加 `whole` 参数：

- `whole=1`：沿用整个 `npages` 预留窗口。用于新的 reservation 选址、
  `expand_downwards`、`do_brk_flags`、`copy_vma`。
- `whole=0`：只检查已安装的 extent。用于 `MAP_FIXED` /
  `MAP_FIXED_NOREPLACE` 的 `get_unmapped_area` 后检查，以及
  `mmap_region`/`__mmap_region` 的最终准入。

已安装 extent 不直接遍历 `g->chunk`。`struct kclf_ghost` 内嵌一个固定大小
的 span 数组：

```c
#define KCLF_GHOST_SPANS 64 /* KE_PHNUM: at most one span per PT_LOAD */
struct kclf_ghost_span { u64 start, end; };
```

`ghost_install()` 在所有 PTE 安装和校验成功之后、仍持有目标 mmap 写锁时追加
一个 span。所有 guard 都在同一个 mmap 锁下读取该数组，因此不需要额外锁，
也不会像 `g->chunk` 那样在 `ghost_grow()`/`ghost_drop_chunks()` 期间被重分配
或释放。超过 64 次安装或无法发布 span 时置 `span_overflow`，该 reservation
回退到整个窗口检查；这是保守的回退，不是新路径。

### 3. guard 矩阵

| 入口 | 冲突范围 | 原因 |
| --- | --- | --- |
| `get_unmapped_area`，固定请求 | 已安装 span | 让未安装 pad/空洞像普通空洞；已安装页仍拒绝替换 |
| `get_unmapped_area`，非固定请求 | 整个窗口 | 不允许内核把普通 VMA 插进 owner 页之间 |
| `mmap_region` / `__mmap_region` | 已安装 span | 最终准入；固定请求已在选址阶段判定，非固定已整体避开 |
| `expand_downwards` / `do_brk_flags` | 整个窗口 | 栈/brk 扩展不是可精确指定地址的固定映射 |
| `copy_vma`（mremap/migrate） | 整个窗口 | 目标地址可能由内核选择，保持窗口完整 |
| `ghost_reserved_slot` | 整个窗口 | 两个 reservation 不能重叠 |

无效 `MAP_TYPE` 在 `ghost_area_after()` 入口直接返回，不会命中上述任何
冲突分支。`ghost_mmap_before()` 无法从 `vm_flags` 区分“无效类型”和普通
私有映射，因此依赖 `do_mmap()` 在该 hook 之前完成类型判定；当前
6.1.134 真机已验证该顺序。1.7.1 的 5.15 记录不覆盖本轮 guard 行为，
5.15 和其他厂商内核需要单独复测；若类型检查在更晚路径，固定页可能先被
`mmap_region` 准入检查以 `ENOMEM` 拒绝。

## 行为对照

单页请求，页在 manual 镜像的随机 pad 或段间空洞内（没有 PTE）；已安装
leaf 指镜像、临时区或跳板的实际页：

| 请求 | 普通空洞 | 已安装 leaf（原实现） | 已安装 leaf（本轮） |
| --- | --- | --- | --- |
| 无效 `MAP_TYPE` + `MAP_FIXED_NOREPLACE` | `EINVAL` | `EEXIST` | `EINVAL` |
| `MAP_PRIVATE\|MAP_ANONYMOUS` + `MAP_FIXED_NOREPLACE` | 成功 | `EEXIST` | `EEXIST` |
| 同上的 pad/空洞页 | 成功 | `EEXIST`（整窗口） | 成功 |
| `MAP_PRIVATE\|MAP_ANONYMOUS` + `MAP_FIXED`（leaf） | 成功 | `ENOMEM` | `ENOMEM` |
| 非固定 hint 落在窗口内 | 通常成功于 hint | 改址到窗口后 | 改址到窗口后 |
| `mincore()`（leaf 或空洞） | `ENOMEM` | `ENOMEM` | `ENOMEM` |

前四行由主机 allocator 回归和真机 fixture 覆盖；最后两行是仍然存在的
边界，见下一节。

## 设备验证

设备：Pixel 6 / Android 16 / Linux 6.1.134 / ARM64 / 4 KiB / SELinux
Enforcing。KernelPatch 0.12.0。KPM SHA-256：

```text
91bf93a2c9058cf4bc7bde9a0087fec4c4bdb1e9753d6b67941e286bf9c7849e
```

### 主机

`make test` 的 23 个套件全部通过。`test/test_ghost.c` 新增：

- 固定请求只与已安装 span 冲突；pad/空洞页返回原地址；
- 非固定 hint 仍移动到整个窗口之后；
- 无效 `MAP_TYPE` 的固定请求不改写返回值，且不调用 origin；
- `whole=1` 与 `whole=0` 的冲突范围差异；
- 第 65 次安装触发 span overflow 后，该 reservation 回退到整窗口检查。

### 真机 fixture

`test/memory_payload.c` 在目标进程内用自身代码页做三组探针。下面是一次使用
同一 `probe_uninstalled` 逻辑的打印版探针输出：

```text
text=79794c6000 pad=79794c4000 dist=2
rc=0 fixed_rc=0 guard_rc=17 type_rc=22 find_err=0 sink=10
```

- `rc=0`：pad 页上的有效 `MAP_FIXED_NOREPLACE` 成功；
- `fixed_rc=0`：同一页的有效 `MAP_FIXED` 成功；
- `guard_rc=17`：已安装 text 页仍是 `EEXIST`；
- `type_rc=22`：text 页上的无效 `MAP_TYPE` 现在是 `EINVAL`；
- `sink=10`：映射/解除映射后代码与数据仍可执行，目标进程存活。

`python test/device_memory.py --serial 25091FDF60063J --clang <NDK>/clang
--repeat 2 --threads 4 --rounds 16` 通过，结果
`kclf-memory-8ea787f39514`：`MEMORY failed=0`，两轮 VmPTE 均为 96 KiB，
`quiesce=idle` 后卸载，boot ID 不变，无新增 `BUG`/`WARNING`/`Oops`。

### App 自检

使用原始 `org.codex.vmagaplive` fixture（[检测实现](../build/app-self-check-live-20261205/measure.c)）
和真实 manual 载荷，在镜像驻留期间采样两次。管理端记录：

```text
image=1 state=live refs=1 base=7283abf000 size=77824
hdr=scrubbed backing=none shared=no ghost=yes
calibration=1
during: state=0 error=0 calls=8
during: state=0 error=0 calls=8
after:  state=0 error=0
```

驻留窗口内的两次扫描都只完成了 8 次整空洞查询，全部得到 `EINVAL`；
没有二分、没有 `EEXIST`、没有候选页。释放后仍为 0。设备 boot ID 不变，
KPM 在 `quiesce=idle` 后卸载，测试 APK 已卸载。证据：
`build/app-self-check-live-20261205/live-f3b3d9a5178a/`。

## 残余可观测面

这些不是本轮新增的，而是 VMA-less 本身的边界：

1. **已知地址的有效固定探针**：对已安装 leaf 使用带 `MAP_PRIVATE`/
   `MAP_SHARED` 的 `MAP_FIXED_NOREPLACE` 仍得到 `EEXIST`；配合 `mincore`
   的 `ENOMEM` 和 `maps` 空洞仍能确认该页。普通 App 必须先知道或推导出
   这个地址；本轮去掉了“无需地址、只查空洞”的路径。要消除已安装页的
   `EEXIST` 只能允许覆盖隐藏页，或为它建立 VMA，两者都会破坏当前后端。
2. **非固定 hint 和窗口级迁移/扩展**：hint 落在预留窗口内时仍会被移动到
   窗口之后；非固定的 `mremap`、stack/brk 扩展仍按整个窗口拒绝。`mmap`
   的 hint 本来就是建议值，普通 App 不能仅凭返回值不同证明是 ghost；但
   持续比较 hint 与返回值可以发现窗口。这些路径不能安全地只按 leaf
   放行，否则普通 VMA 会插入 owner 页之间。
3. **`mincore()`**：ghost 页没有 VMA，因此对已知地址返回 `ENOMEM`，与
   普通空洞相同；它不能单独定位预留。
4. **fork/身份**：VMA-less 区间不随 `fork()` 继承；manual 镜像不在 bionic
   `soinfo`/`dl_iterate_phdr()` 中。两者是 manual 后端的定义，不在本轮范围。
5. **安装次数回退**：单个 reservation 超过 64 次安装时使用整窗口检查。
   manual ELF 的 `KE_PHNUM` 上限是 64，正常镜像最多每个 PT_LOAD 一个
   span，不会触发；其他调用路径需要更多安装时才回退。
6. **内核顺序**：无效类型 pass-through 依赖 `do_mmap()` 在
   `mmap_region` 之前拒绝该请求。当前只在 Pixel 6 / 6.1.134 上验证；
   1.7.1 的 5.15 记录不覆盖本轮 guard 行为，未知厂商内核需要重新确认，
   不能把本轮设备结果当作所有 5.x/6.x 的认证。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
python3 test/device_memory.py --serial <SERIAL> --clang <NDK>/clang \
    --repeat 2 --threads 4 --rounds 16
```

App 自检需要 `org.codex.vmagaplive` fixture、`KCLF_SUPERKEY` 和一份
`manual,wake` 驻留载荷；步骤与 1.7.1 的证据脚本相同。设备日志、
BTF、APK 和原始采样保存在本地 `build/`，不随仓库提交。

## English summary

The manual+ghost VMA-less backend previously made an invalid
`MAP_ANONYMOUS|MAP_FIXED_NOREPLACE` request return `EEXIST` over every page of
a reservation, including padding and holes that never received a PTE. That is
the address-selection signal used by ordinary-App self-checks. The guards now:

- leave an invalid `MAP_TYPE` to `do_mmap()` and therefore return `EINVAL`,
  exactly like an ordinary hole;
- compare fixed requests only with installed leaf spans, so untouched
  padding/segment holes behave like ordinary holes;
- keep whole-reservation admission for non-fixed allocation, stack/brk and
  `copy_vma`, and keep rejecting replacement of installed leaves.

No VMA, file, fd, thread, syscall or kernel object is added. Remaining
signals require a known address (valid fixed probe on an installed leaf,
`mincore`, non-fixed hint relocation) and are inherent to VMA-less mappings.
Validated on Pixel 6 / Android 16 / Linux 6.1.134 with host suites, the native
allocator fixture and the original App self-check fixture.
