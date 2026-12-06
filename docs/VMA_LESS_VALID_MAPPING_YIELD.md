# manual + ghost：有效映射放行与预留撤销（第六轮）

> 第七轮（2026-12-06）把同一原则扩展到有效 `MAP_TYPE` 的非固定请求：有
> `unmap_page_range()` 时不再改 hint，内核真正创建 VMA 后才撤销重叠叶；见
> [非固定映射放行与 hint 绕行去除](VMA_LESS_NONFIXED_YIELD.md)。本文其余内容
> 仍是第六轮当时的固定映射行为和证据。

日期：2026-12-06。适用范围：`manual` 后端且 `ghost=on`；`linker` 的 SO 镜像和
可见 VMA 回落布局不改变映射方式。工作树基于提交 `5de8e0c` 之后的本轮修改，
`KCLF_VER` 仍为 1.7.1。KPM SHA-256：

```text
20072ed560c3f75eb33814932416ba18e446cfe3e0f692e72e7f832c8ce7028d
```

**结论：有效固定映射不再被 ghost 冲突提前拒绝。** 与已安装叶冲突的
`mmap_region()` 请求先交给内核；内核真正创建 VMA 后，范围保留在调用方手中，
框架只撤销该范围内自己的 PTE，并在调用方解除映射后恢复。内核拒绝时返回它
自己的错误码，预留不变。普通 App 的整段 `MAP_FIXED_NOREPLACE` 查询在 ghost
和空洞上现在都成功，因此[主动范围搜索](VMA_LESS_APP_SELF_CHECK_ACTIVE_RANGE.md)
所用的 `EEXIST` 定位信号消失；`mincore`、`maps` 和 `pipe` 页面复核也不再能
仅凭映射结果区分两者。

上一轮的文件请求 defer/回滚见
[晚期失败去除](VMA_LESS_LATE_MMAP_FAILURE_REMOVAL.md)；本轮把同一原则扩展到
匿名请求和“内核接受”的路径。

## 信号来源

第五轮记录的范围查询是：

```c
mmap((void *)begin, length, PROT_NONE,
     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE,
     -1, 0);
```

在旧实现中，`ghost_mmap_before()` 于 `mmap_region()` 入口发现请求范围与已安装
叶相交，就直接返回 `EEXIST`，不创建 VMA。真空洞则成功。普通 App 因此可以用
大区间查询加二分定位隐藏页，成本约为 `O(G + K log P)`；第五轮正式实验每轮
只需 118–124 次查询就能找到全部 8 页。[旧实现入口](../kclf_ghost_mm.h#L371) ·
[范围搜索与结果](VMA_LESS_APP_SELF_CHECK_ACTIVE_RANGE.md)

## 实现

### 1. 最终准入交给内核

`ghost_mmap_before()` 挂在 `mmap_region()`（存在时也挂 `__mmap_region()`）。
`do_mmap()` 已完成 `NOREPLACE`、`MAP_TYPE`、文件权限和文件操作检查；请求与
已安装叶相交时：

- `yield` 能力可用：保存 `mm/start/len`，不设置 `skip_origin`，让内核继续。
  `MAP_FIXED_NOREPLACE` 与普通 VMA 的冲突仍由 `do_mmap()` 在更早阶段返回
  `EEXIST`，不会进入这里。
- `yield` 不可用但 `do_munmap` 可用：保持上一轮的文件请求 defer/回滚模式，
  并用 `VM_MIXEDMAP` 保护失败清理。
- 两者都不可用：保持同步 `EEXIST`，并按 `may_expand_vm()` 复现 `ENOMEM`。

因此匿名请求不再被特殊拒绝；内核的 `may_expand_vm()`、内存记账、VMA 分配和
驱动检查自己产生错误码。

### 2. 成功路径：保留 VMA，暂停预留叶

`ghost_mmap_after()` 看到内核返回有效地址后：

1. 校验返回地址页对齐、非 0、`ret + len` 不溢出。
2. 调用 `ghost_suspend_range(mm, ret, ret + len, flush=1)`。
3. 它只遍历与请求范围相交的已安装 chunk，对每个仍等于 `leaf->value` 的 PTE
   做 CAS 清零；foreign PTE（驱动在 `call_mmap()` 中安装的项）不被覆盖，只把
   叶标记为未安装；保留 backing、quota 和 leaf 元数据。
4. 返回值不变。调用方得到自己的 VMA，`/proc/self/maps` 显示普通映射，
   `mincore()` 对该页报非驻留。
5. 清除的 PTE 在范围内的最小/最大 VA 上做 TLB 失效；大于 32 页时使用全局
   失效。临时映射的整个生命周期仍受 mmap 写锁保护。

框架不建立长期 VMA，也不把隐藏 PTE 留在调用方 VMA 下面。若撤销本身失败，
模块设置 `ghost_broken`；有 `do_munmap` 时回滚该 VMA 并返回 `EEXIST`，没有时
记录错误并停止新预留。

### 3. 失败路径与 unmap_page_range 前后钩子

内核拒绝请求时不会执行成功路径。`ghost_mmap_after()` 对错误码做
`ghost_restore_range()`，恢复可能被内核失败清理清掉的叶；预留内容不变。

内核的失败清理、`munmap`、`mremap` 和 `madvise` 都经过 `unmap_page_range()`：

- **before**：如果范围与已安装 span 相交，先暂停框架拥有的叶。这样
  `zap_pte_range()` 的 `vm_normal_page()` 不会在普通 VMA 上看到 `PTE_SPECIAL`，
  不需要 `VM_MIXEDMAP`，也不产生 `Bad page map`。
- **after**：如果范围内仍有 VMA（`madvise`、`truncate` 等只清 PTE 的路径），
  保持叶暂停，地址仍归调用方；如果 VMA 已被移除（`munmap`、失败清理），恢复
  叶并刷新 TLB。

before 钩子不做显式 TLB 刷新，依赖同一个 gather 在 `tlb_finish_mmu()` 失效整个
范围；after 恢复时调用 `ghost_restore_range()` 自己的刷新，覆盖 gather 之后
写入的 PTE。页表释放窗口由 `free_pgd_range` 的 floor/ceiling 保护。

### 4. 访问器回落

被调用方 VMA 暂停的叶不再通过内核别名服务。`ghost_find_pin()` 在
`ghost_live_range()` 失败时返回“未处理”，于是：

- `kclf_urd()`/`kclf_urds()`/`kclf_uwr()` 回落到正常的
  `copy_from_user_nofault()`/GUP 路径；
- `kclf_protect_range()` 回落到 `mprotect()`；
- `kclf_ghost_read()/write()` 的 owner API 对暂停叶返回 `-EFAULT`。

因此调用方在自己的映射上读到的是自己的页，而不是预留 backing；解除映射、
叶恢复后别名路径才重新生效。`leaf->pte` 在 syscall 访问器和 mmap 路径之间用
原子读写发布。

### 5. 能力与回退

| 能力 | 作用 | 当前设备 |
| --- | --- | --- |
| `unmap_page_range` + 可验证 BTF | before 暂停 / after 恢复，启用 `yield=1` | 有（`repair=1 yield=1`） |
| `do_munmap` + 可验证 BTF | 撤销失败时的 fail-closed 回滚；旧 defer 模式 | 有（`defer=1`） |
| 两者都缺失 | 同步 `EEXIST` | 回退 |

加载日志新增 `yield=1`；`hooks=df` 仍表示 `mmap_region` before/after 和
`unmap_page_range` before/after，没有新增 hook 符号。

## 行为对照

单页固定请求，已安装 ghost 叶；`MAP_FIXED_NOREPLACE`：

| 请求 / 观测 | 普通空洞 | 旧 ghost | 本轮 yield | 无 unmap 钩子回退 |
| --- | --- | --- | --- | --- |
| 有效匿名固定映射 | 成功 | `EEXIST` | 成功，保留 VMA | `EEXIST` |
| 有效文件固定映射 | 成功 | `EEXIST` | 成功，保留 VMA | `EEXIST`（回滚） |
| Binder/驱动/写封印失败 | 内核错误码 | 内核错误码（仅文件） | 内核错误码 | 内核错误码 |
| `RLIMIT_AS/DATA` 耗尽 | `ENOMEM` | `ENOMEM` | `ENOMEM`（内核） | `ENOMEM`（guard） |
| 无效 `MAP_TYPE` 固定请求 | `EINVAL` | `EINVAL` | `EINVAL` | `EINVAL` |
| 映射期间单页 `mincore()` | 0，非驻留 | 无 VMA/`ENOMEM` | 0，非驻留 | 无 VMA |
| 映射期间 `maps` | 普通 VMA | 无条目 | 普通 VMA | 无条目 |
| 映射期间从该页 `write(2)` | 调用方自己的页 | — | 调用方自己的页 | — |
| `munmap` 后从该页 `write(2)` | `EFAULT` | 成功（隐藏页） | 成功（叶已恢复） | 成功 |
| `munmap` 后 `maps` | 空洞 | 空洞 | 空洞 | 空洞 |

前两行是本轮要消除的差异；其余行保持内核或空洞语义。

## 残余与边界

1. **有效映射优先于驻留。** 调用方映射覆盖预留时，范围内的叶被暂停；正在从
   这些页取指的线程会缺页。这是“真正创建有效映射后放行”的必然代价，不能用
   隐藏 PTE 继续服务调用方 VMA 来回避。调用方长期保留该映射时，模块对应页
   保持暂停，需要重新加载或释放。
2. **`MAP_FIXED` 覆盖普通 VMA + ghost。** 请求同样交给内核；内核会像普通 VMA
   一样先解除旧 VMA，再执行驱动检查。若驱动随后失败，旧 VMA 已经消失，这与
   没有 ghost 时相同。
3. **内部选址接口不变。** `vma_expandable()`/`check_brk_limits()` 的无效类型
   固定请求、stack/brk 扩展、`copy_vma` 迁移和 `free_pgd_range` 窗口保护仍
   按整个预留窗口 fail-closed；`mremap` 目的地落在预留窗口内仍可能失败。
4. **没有 `unmap_page_range` 的内核。** 保持第四轮的文件 defer/回滚，匿名请求
   仍同步 `EEXIST`；这是能力边界，不是本轮设备结果。
5. **撤销失败。** 极小概率的 walk 失败会设置 `ghost_broken`；有 `do_munmap` 时
   回滚并返回 `EEXIST`。foreign PTE 不会被覆盖；叶被标记为暂停。
6. **访问器语义。** 暂停期间 owner API 失败，syscall 路径回落；这不新增
   syscall，但改变了框架自己读用户缓冲区的路径。syscall 访问器和并发 suspend
   之间没有 mmap 锁级串行化：极窄窗口内一次访问可能仍从别名读到一个字节。
   这与旧实现“已知地址可读隐藏页”的能力相同，不会恢复地址发现信号。
7. **overhead。** 有预留的进程中每次 unmap 都会经过 before/after 快路径；
   只有范围命中 chunk 才遍历页表。syscall 访问器对命中范围逐页检查叶状态。
8. **其他内核/页大小/厂商路径。** 未验证的 `mmap_region`/`unmap_page_range`
   hook 覆盖或 BTF 差异会回退；不能把本机结果当作认证。

未新增 VMA、文件、fd、线程、syscall 或内核对象；没有新增 hook 符号。

## 验证

### 主机

`make test` 的 23 个套件全部通过，`test/test_ghost.c` 覆盖：

- yield 模式：匿名/文件请求 defer；成功保留 VMA 并暂停叶；
  `mincore`/`maps` 语义；`unmap_page_range` before/after 恢复；
  `madvise` 保留 VMA 时不恢复；
- 旧 `do_munmap` 回滚模式与同步 `EEXIST` 回退；
- 暂停叶的 `kclf_ghost_access`/`protect_range` 回落；
- 4K/16K/64K 页、新/旧 callback 和 gather，以及七个 BTF MM profile。

### 真机环境

Pixel 6 / Android 16 / API 36 / Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739` /
ARM64 / 4 KiB / SELinux Enforcing。KPM 加载日志：

```text
kclf: ghost ready shift=12 callback=new gather=new notifier=16 hooks=df defer=1 repair=1 yield=1
```

### 原生有效映射夹具

`build/ghost-yield-20261206/yield_probe.c` 位于 loader 的 `.bss` 隔离页，构造
函数执行 8 轮：

- `MAP_FIXED_NOREPLACE` 成功并返回请求地址；映射在 `maps` 中；
- 映射期间单页 `mincore()` 成功且非驻留；
- 通过 VMA 写入 `0x77`，`write(2)` 读回 `0x77`（不是预留的 `0x5a`）；
- `munmap` 后从同一地址 `write(2)` 成功，直接读取恢复为 `0x5a`；
- 3 页范围查询成功；`MAP_FIXED` 成功；无效 `MAP_TYPE` 返回 `EINVAL` 且叶
  保持可读。

结果：`YIELD failed=0 rounds=8`，所有检查均为 `ok`。

### 普通 App 主动范围搜索

使用归档 `org.codex.vmarangelive` 夹具和真实 `manual,wake` 静默镜像；检测器
只接收次数、间隔和开关，不接收管理端地址。完整批次包含 3 次静默加载 ×
12 轮开关顺序、低频 3 轮、3 次短命加载、前台/后台/返回前台和重启；另有无
KPM、仅 KPM 对照。

正式结果 **198 个启用轮次 `candidate_rounds=0`、`unknown=0`、
`complete=1`；57 个已标注驻留轮次的检测窗口全部包含整个预留区**。11,484 次
范围查询全部成功创建映射、0 次冲突；`maps` 无预留条目，`kernel_alerts=[]`。
详细数字见[证据索引](EVIDENCE_VMA_LESS_VALID_MAPPING_YIELD_20261206.json)。

### 分配器回归

`python3 test/device_memory.py --serial <SERIAL> --clang <NDK>/clang
--repeat 3 --threads 4 --rounds 64`：3 轮 `MEMORY failed=0`，每轮
`ghost_bytes=0 ghost_busy=0`，VmPTE 96 KiB；普通 hint 改址、固定冲突、
`mremap`、邻近 unmap、无效类型和有效文件/匿名固定映射均通过；dmesg 无新增
`BUG/WARNING/Oops`；`quiesce=idle` 后卸载，boot ID 和 SELinux 不变。

### 清理

每轮释放后确认 backing 清空；KPM 卸载、测试 APK 卸载、远端目录删除；最终
独立查询确认模块清单和包名查询为空，boot ID 保持一致，SELinux 仍为
Enforcing。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
python3 test/device_memory.py --serial <SERIAL> --clang <NDK>/clang \
    --repeat 3 --threads 4 --rounds 64
```

原生有效映射夹具使用 NDK 构建 `yield_probe.c`，按
`load,<tid>,<path>,manual,wake` 注入；App 自检使用归档的
`org.codex.vmarangelive` 和 `KCLF_SUPERKEY`，运行 `device_yield_check.py`
（零候选断言）或归档的 `device_test.py`（旧阳性基线）。最新结果目录见本地
`build/app-self-check-range-20261206/` 和 `build/ghost-yield-20261206/`。

## English summary

For `manual + ghost`, a fixed mapping request that conflicts with installed
leaves is no longer refused before the kernel validates it.  `mmap_region()`
runs; a rejected request returns the kernel's own errno and leaves the
reservation untouched.  If the kernel really creates the caller's VMA, the
admission after-hook suspends the reservation's PTEs in that range: the PTE is
cleared only when it is still the owned value, backing/metadata stay alive, and
foreign PTEs installed by a file handler are never overwritten.  The caller
therefore owns the address exactly as on an ordinary hole: `maps` shows its
VMA, `mincore` reports non-resident, and the syscall user-buffer path reads the
caller's page rather than the ghost alias.

`unmap_page_range()` runs a before hook that suspends owned leaves before the
kernel's PTE zap (so a plain VMA never sees `PTE_SPECIAL`, and the old
`VM_MIXEDMAP` workaround is unnecessary in this mode) and an after hook that
restores the leaves once the caller's VMA is gone.  A zap that keeps the VMA
(`madvise`, truncate) does not restore them.  Kernels without a verifiable
`unmap_page_range()` keep the previous deferred-file rollback and synchronous
`EEXIST` fallbacks.

On Pixel 6 / Linux 6.1.134 the native fixture reports 8/8 rounds with a
successful fixed mapping, non-resident `mincore`, caller-owned data through
`write(2)`, restored hidden leaves after `munmap`, and `YIELD failed=0`; the
App's active-range search finds zero candidates over the resident image while
the reservation is inside every checked window; the 3×4×64 allocator
regression passes with no new kernel warning; unload, boot ID and SELinux are
clean.  No VMA, file, fd, thread, syscall or hook symbol is added.  The
tradeoff is explicit: a valid caller mapping wins over the hidden pages it
covers, so a thread executing from those pages faults until the mapping ends.
