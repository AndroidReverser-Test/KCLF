# manual + ghost：`mmap_file` 晚期失败的特征去除（第四轮）

> **第六轮注记（2026-12-06）**：本文的“内核接受后回滚并仍返回 `EEXIST`”是
> 旧产物行为。后续实现已改为保留内核真正创建的有效映射，仅撤销/恢复对应
> 预留叶；没有 `unmap_page_range()` 的内核才保留本文的 defer/回滚回退。当前
> 行为见[有效映射放行与预留撤销](VMA_LESS_VALID_MAPPING_YIELD.md)。

日期：2026-12-06。基线：`kpms/kclf` 工作树，`KCLF_VER` 仍为 1.7.1。适用范围：
`manual` 后端且 `ghost=on`；`linker` 后端和可见 VMA 回落布局不改变映射方式。
上一轮的早期失败去除见
[mmap_region 早期失败去除](VMA_LESS_EARLY_MMAP_FAILURE_REMOVAL.md)，本页处理
[无载荷配合的空洞扫描](VMA_LESS_APP_SELF_CHECK_GENERIC_SCAN.md)发现的剩余差异。

**结论：普通 App 用另一个线程组创建的 Binder fd 对 maps 空洞做固定请求时，
已安装 ghost 页与真空洞返回相同的 `EINVAL`。静默驻留期间，该扫描器不再产生
候选页。** 已安装页的有效映射仍返回 `EEXIST`，这是“请求会在空洞上成功”的
固有残余，不是本轮引入的。

本轮 KPM SHA-256：

```text
16e58c3d942781352a4249ea0afe497114ccf5abaf04a7a98c7af7e7fb8c9dd0
```

[证据索引](EVIDENCE_VMA_LESS_LATE_FAILURE_REMOVAL_20261206.json)

## 信号来源

第三轮把写封印、RLIMIT 和 `F_SEAL_FUTURE_WRITE` 的早期失败在 guard 内复现后，
[通用扫描](VMA_LESS_APP_SELF_CHECK_GENERIC_SCAN.md)仍能用一种更晚的失败定位
预留：Binder fd 来自另一个线程组，`binder_mmap()` 在所有映射分配之前以
`EINVAL` 拒绝；该请求在空洞上失败于 `mmap_region()` 内部，而 ghost 页在
`mmap_region()` 入口就被 guard 改成 `EEXIST`。

这不是 Binder 独有：任何在 `mmap_file()`/`call_mmap()` 中失败的文件处理器
（驱动所有权/大小/格式检查等）都能形成同一差异。逐个复现这些处理器既不完整
也会依赖驱动内部实现，因此本轮改变判定方式，而不是继续增加特例。

## 实现

### 1. 文件请求在最终准入处交给内核

`ghost_mmap_before()` 挂在 `mmap_region()`（存在时也挂 `__mmap_region()`）
入口。`do_mmap()` 已完成 `MAP_TYPE`、文件权限、`NOREPLACE` 和文件操作检查；
冲突范围若满足以下条件，guard 不再跳过原函数：

- 请求带文件（`file != NULL`）；
- 请求区间不与任何普通 VMA 相交（是 maps 空洞）；
- `do_munmap` 符号和 BTF 原型可用（`defer=1`）。

guard 在本次 hook 帧的 `local` 区保存 `mm/start/len`，并设置
`vm_flags |= VM_MIXEDMAP`，然后让内核继续。所有拒绝（Binder 所有权、驱动
检查、写封印、`F_SEAL_FUTURE_WRITE`、RLIMIT、内存记账、分配失败）都由内核
自己产生，与普通空洞完全一致。

匿名请求不经过文件处理器，保持同步 `EEXIST`；`may_expand_vm()` 仍被复现，
使耗尽的 `RLIMIT_AS`/`RLIMIT_DATA` 继续返回 `ENOMEM`。含普通 VMA 的区间也
保持同步拒绝：它不是 maps 空洞，内核会在文件处理器失败前先解除该 VMA。

### 2. 为什么加 `VM_MIXEDMAP`

ghost 叶是 `PTE_SPECIAL`。文件处理器失败的清理路径会对未链接的 VMA 调用
`unmap_region()`；普通 VMA 上的 special PTE 会让 `vm_normal_page()` 走
`print_bad_pte()`，产生 `BUG: Bad page map`（开发中已实测复现，见下文）。
`VM_MIXEDMAP` 让 `vm_normal_page()` 把 special PTE 当作 mixed 映射并静默清除；
它同时让本次 VMA 无法与相邻普通 VMA 合并，保证回滚时地址范围就是请求范围。

该标志是内核内部标志：`/proc/self/maps` 的权限串、文件处理器的正常 PTE 和
用户可观察的映射结果都不变。

### 3. 失败路径：内核错误码 + 叶修复

`mmap_file()` 失败后，内核的 `unmap_region()` 会清除请求范围内的 PTE，包括
ghost 叶。KCLF 在 `unmap_page_range()` 的 after hook（可选，`repair=1`）中
重新安装仍归本框架所有、当前值为 0 的叶；安装发生在 gather 的 TLB flush
之前，因此已经在执行预留页的线程不会观察到缺失 PTE。`ghost_mmap_after()`
在 guard 返回前再做一次修复，作为 hook 缺失或未命中的回退。

修复只处理已安装 chunk 的范围，并用 `ghost_pin()` 排除并发的 install/protect；
多 GB 的探测范围不会逐页遍历。`free_pgd_range()` 的窗口 floor/ceiling 保证
页表在修复前不会被释放。

### 4. 成功路径：`do_munmap()` 回滚

内核接受请求并创建 VMA 后，`ghost_mmap_after()` 在 mmap 写锁内调用
`do_munmap(mm, ret, len, NULL)`：

- VMA 完整 unlink，驱动 `vm_ops->close`、`fput`、rmap/interval tree、锁定记账
  都走正常 munmap 路径；
- 回滚中的 PTE 清除同样由 `unmap_page_range()` hook 修复；
- 最后返回 `EEXIST`，与第三轮一致。

如果 `do_munmap()` 自身失败（OOM 等），模块设置 `ghost_broken`、记录错误，
并把该范围的已安装叶清除，避免调用方的 VMA 暴露预留内容；之后的预留创建
失败关闭。

### 5. 依赖与回退

| 能力 | 作用 | 当前设备 |
| --- | --- | --- |
| `do_munmap` + 可验证 BTF | 允许文件请求 defer，成功时回滚 | 有（`defer=1`） |
| `unmap_page_range` + 可验证 BTF | 在清理路径内即时修复叶 | 有（`repair=1`） |
| `may_expand_vm` + 可验证 BTF | 匿名的 RLIMIT `ENOMEM` | 有 |
| `mmap_region`，存在时 `__mmap_region` | 最终准入 hook | `mmap_region` |

缺少 `do_munmap` 时 `defer=0`，guard 保持第三轮的同步 `EEXIST` 行为，不会
启用不完整的回滚。缺少 `unmap_page_range` 时仍可用 after-hook 修复，但修复
发生在内核清理之后，存在短窗口。

不新增 VMA、文件、fd、线程、syscall 或内核对象；`mmap_region` 的 after
回调和可选的 `unmap_page_range` after 回调复用现有 hook 链。

## 行为对照

单页请求，`MAP_FIXED_NOREPLACE`；ghost 页为已安装叶：

| 请求 | 普通空洞 | ghost 叶（第三轮） | ghost 叶（本轮） |
| --- | --- | --- | --- |
| 另一线程组的 Binder fd，`MAP_SHARED\|PROT_READ` | `EINVAL` | `EEXIST` | `EINVAL` |
| 同进程 Binder fd，`MAP_SHARED` | `EPERM` | `EEXIST` | `EPERM` |
| `F_SEAL_WRITE` memfd，共享可写 | `EPERM` | `EEXIST` | `EPERM` |
| `F_SEAL_FUTURE_WRITE` memfd，共享可写，无 VMA | `EPERM` | `EEXIST` | `EPERM` |
| 匿名固定映射，RLIMIT_AS 耗尽 | `ENOMEM` | `ENOMEM` | `ENOMEM` |
| 可读 memfd 固定映射 | 成功 | `EEXIST` | `EEXIST`（回滚，残余） |
| 匿名固定映射 | 成功 | `EEXIST` | `EEXIST`（残余） |
| 无效 `MAP_TYPE` 固定请求 | `EINVAL` | `EINVAL` | `EINVAL` |
| 单页 `mincore()` | `ENOMEM` | `ENOMEM` | `ENOMEM` |
| `/proc/self/maps` | 空洞 | 空洞 | 空洞 |

前五行不再有 errno 差异；后两行要求请求本身在空洞上会成功，属于 VMA-less
的固有残余，无法在不建立 VMA 或不覆盖隐藏页的条件下消除。

## 验证

### 主机

`make test` 的 23 个套件全部通过。`test/test_ghost.c` 新增/更新：

- 文件请求在最终准入处 defer，`vm_flags` 带 `VM_MIXEDMAP`，原函数继续执行；
- 内核错误（如 `EINVAL`）原样返回，被清除的 ghost 叶在 after hook 中恢复；
- 内核成功时调用 `do_munmap()` 回滚，返回 `EEXIST`，叶保持可执行；
- 含普通 VMA 的区间、缺少 `do_munmap`、匿名请求都保持同步拒绝；
- 匿名 RLIMIT 失败返回 `ENOMEM`；
- `unmap_page_range()` 的 after hook 在 gather flush 前恢复叶；
- 七个 BTF MM profile 的 init/失败回滚继续通过。

### 真机环境

Pixel 6 / Android 16 / Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739` /
ARM64 / 4 KiB / SELinux Enforcing / `ro.debuggable=0`。加载日志：

```text
kclf: ghost ready shift=12 callback=new gather=new notifier=16 hooks=df defer=1 repair=1
```

`hooks=df` 包含 `mmap_region` 的 before/after 和 `unmap_page_range` 的 after；
没有新增 `mmap_file` hook。

### 通用扫描

使用仓库内归档的 `org.codex.vmageneric` 夹具和真实 `manual,wake` 静默镜像。
管理端独立核对每次驻留为 8 页 / 32 KiB，且镜像区间在目标 maps 中没有任何
VMA。完整批次包含：

- 3 次静默加载，每次 12 轮 × 2 个开关顺序 + 低频 3 轮 × 2；
- 3 次约两秒的 `libhold.so` 自动卸载样本；
- 前台 / 后台 / 返回前台 / 重启后的生命周期窗口；
- 无 KPM、仅 KPM 的对照批次。

结果：**所有启用扫描的样本 `positive_rounds=0`、`repeated_rounds=0`，
没有候选页、没有 `unexpected`、没有成功映射**；全部 3 次静默加载的
`coverage_complete` 轮次都包含预留窗口所在的 maps 空洞，查询返回 `EINVAL`。
释放后的样本仍为 0。开发中间产物曾因普通 VMA 上的 special PTE 触发
`BUG: Bad page map in process ...`；加上 `VM_MIXEDMAP` 后，最终批次
`kernel_alerts=[]`，dmesg 无新增 `BUG/WARNING/Oops`。正式批次
`generic-7bccd994d8e9` 的 `harness_passed=true`。

证据目录（本地，不提交）：`build/app-self-check-ghost-repair-20261206/`。

### 分配器回归

`python3 test/device_memory.py --serial 25091FDF60063J --clang <NDK>/clang
--repeat 2 --threads 4 --rounds 16`：两轮 `MEMORY failed=0`，每轮 VmPTE
108 KiB，`ghost_bytes=0 ghost_busy=0`，`quiesce=idle` 后卸载，boot ID 和
SELinux 不变，无新增内核告警。`test/memory_payload.c` 新增可读与共享可写
memfd 固定映射探针，每轮验证“内核成功 → 回滚 → `EEXIST` → 叶仍可执行”。

### 清理

每次释放和退出后核对 backing 清空；KPM 卸载、测试 APK 卸载、远端目录删除；
boot ID 不变，SELinux 仍为 Enforcing。

## 残余可观测面

1. **会在空洞上成功的请求**：任意有效文件/匿名固定映射在已安装叶上仍是
   `EEXIST`。要消除只能允许覆盖隐藏页或建立长期 VMA，都会破坏当前后端。
2. **含普通 VMA 的区间**：保持同步 `EEXIST`，不先解除调用方的 VMA。
3. **成功回滚的瞬时 VMA**：内核接受请求到 after-hook 回滚之间，另一个线程
   读 maps 可能看到该 VMA；它由调用方自己的 mmap 产生，且在同一个系统调用
   返回前删除。驱动在 `mmap` 中分配的私有状态由 `do_munmap()` 的正常 close
   路径回收。
4. **`do_munmap()` 失败**：OOM 等极端情况下回滚可能失败；模块 fail-closed，
   清除该范围的叶并停止新的预留，不把内容留给调用方 VMA。
5. **依赖 `VM_MIXEDMAP` 的内核语义**：`vm_normal_page()` 对
   `VM_PFNMAP|VM_MIXEDMAP` 的 special PTE 返回 NULL。当前 6.1.134 已验证；
   其他内核需重新核对；若某个驱动根据 `VM_MIXEDMAP` 分支，它看到的瞬时
   `vm_flags` 会与空洞上的同请求不同。
6. **匿名分配失败**：`security_vm_enough_memory_mm()`/`vm_area_alloc()` 的
   `ENOMEM` 未在 guard 内复现；`arch_validate_flags()` 的 MTE 组合在支持 MTE
   的内核上仍是残余。
7. **符号/BTF 缺失**：没有 `do_munmap`、`unmap_page_range`、`may_expand_vm`
   或相关 BTF 时对应能力关闭，回退到第三轮行为；不能把本轮设备结果当作
   5.15/其他厂商内核的认证。
8. **性能**：`unmap_page_range` 的 after hook 对每次 unmap 做一次
   `ghost_count` 快路径检查；只有命中本 mm 的预留范围才进入 pin/遍历。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
python3 test/device_memory.py --serial <SERIAL> --clang <NDK>/clang \
    --repeat 2 --threads 4 --rounds 16
```

App 自检需要归档的 `org.codex.vmageneric`、`KCLF_SUPERKEY` 和一份
`manual,wake` 驻留载荷；步骤与 [通用扫描](VMA_LESS_APP_SELF_CHECK_GENERIC_SCAN.md)
相同。本轮把夹具的期望改为“驻留期零候选”，并用管理端独立标注镜像。

## English summary

The generic scan's last address-free signal was a late `mmap_file()` failure:
a Binder fd from another thread group returns `EINVAL` on an ordinary hole but
the admission guard answered `EEXIST` on a ghost leaf.

For `manual + ghost`, the admission hook now defers a conflicting file request
that has no ordinary VMA to the kernel instead of predicting its outcome.  The
deferred request's `vm_flags` carry `VM_MIXEDMAP`, so the transient VMA neither
merges with a neighbour nor makes `vm_normal_page()` warn on the reservation's
`PTE_SPECIAL` leaves when the handler's failure path unmaps it.  The kernel's
own errno is returned; the leaves cleared by that cleanup are reinstated by an
optional `unmap_page_range()` after-hook (and by the admission after-hook as a
fallback).  If the kernel accepts the request, `do_munmap()` removes the VMA
again and the caller still gets `EEXIST`, the inherent "would have succeeded on
a hole" residual.  Anonymous requests keep the synchronous refusal and
reproduce `may_expand_vm()`; invalid-type and address-selection behavior is
unchanged.  No VMA, file, fd, thread, syscall or kernel object is added.

Verified on Pixel 6 / Android 16 / Linux 6.1.134: 23 host suites; the full
generic Binder-fd scan (3 silent loads, normal and low-rate samples, transient
unloads and lifecycle windows) reports zero candidates and zero unexpected
errnos while the ground truth is 8 resident pages / 32 KiB per image; the
allocator regression passes with added file-rollback probes; unload, quiesce,
boot ID and SELinux are clean, with no kernel alerts.  A transient
`BUG: Bad page map` seen during development is what motivated `VM_MIXEDMAP`.
