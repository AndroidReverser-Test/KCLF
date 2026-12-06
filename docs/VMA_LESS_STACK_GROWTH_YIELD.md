# manual + ghost：栈增长与 brk 提交点准入（第十轮）

日期：2026-12-06。适用范围：`manual` 后端且 `ghost=on`，加载日志显示
`yield=1`（存在可验证的 `unmap_page_range()`）。`KCLF_VER` 仍为 1.7.1。
KPM SHA-256：

```text
本轮构建   4d548fd70036c5cd91ed21cf3459045189a4afd4f715667240b3659a3fd35468  (274208 字节)
基线构建   f0695141445edb8c4e3611ea055dfc43397737607f47ff944d94e770a33565b3  (272776 字节)
```

**结论：栈向下扩展与 brk 移动不再被预留窗口提前拒绝。**
第九轮后的[无地址自检](VMA_LESS_APP_SELF_CHECK_AFTER_EXPAND_YIELD.md)用
`MAP_GROWSDOWN` 锚点的向下扩展作为区间查询：普通空洞会先扩展增长 VMA、再因
`PROT_NONE` 返回 `EFAULT`，命中隐藏窗口时扩展被 `ghost_stack_before()` 拒绝，
于是**调用方自己的 VMA 起点**就给出了“该范围是否有隐藏叶”的布尔答案，而
`/proc/<pid>/maps` 在两种情况下都没有窗口条目。本轮把“内核真正覆盖后再撤销叶”
的准入扩展到 `expand_downwards()` 与 `do_brk_flags()` 两个提交点：内核自己的检查
决定是否扩展，成功后只撤销内核实际覆盖范围内的已安装叶，调用方 `munmap()`
后由既有 `unmap_page_range()` after hook 恢复。地址无关的区间查询消失。

同一 APK、同一载荷、同一控制器与同一台设备；基线对照行与本轮批次 1 还使用同一
boot：

| 构建 | 静默驻留镜像 | 驻留遍历 | 候选页 | mode 1 已知地址复核 | 已知地址增长标定 |
| --- | --- | --- | --- | --- | --- |
| 基线 `f0695141` | `passive-0`，8 页 | 3 | **8 / 轮** | 8/8 | 扩展被拒绝（`expanded=0`） |
| 本轮 `4d548fd7` | `passive-0`，8 页 | 3 | **0 / 轮** | 8/8 | 与空洞一致（`expanded=1`） |

本轮两个完整批次 `growth-audit-aad1a92d713f`（与基线对照同一 boot）和
`growth-audit-a3da34ab0168`（重启后，最终控制器与最终 KPM）各 6 个遍历、
30 个 mode 4 步骤（含无 KPM、KPM-only 与释放后三个阴性对照），全部
`scope_complete=1`、`omitted_bytes=0`、`processed_bytes == planned_bytes`、
候选 0。3 个驻留镜像在每个批次的两次 mode 1 已知地址复核（共 12/12 次）都在
已知地址增长标定**之后**找回全部 8 页，说明被扩展覆盖的叶确实在调用方 VMA
消失后恢复可读。

## 调用顺序与信号

本机内核（Pixel 6 / Android 16 / Linux `6.1.134-android14-11`）的栈增长路径：

```text
EL0 load/store（或内核 uaccess）缺页
  → arch/arm64/mm/fault.c: do_page_fault() → lock_mm_and_find_vma()（mm/memory.c）
      → find_vma()：地址在 VMA 之下且 VMA 有 VM_GROWSDOWN
      → mmap_read_unlock() + mmap_write_lock()
      → 重新查表 → expand_stack_locked(vma, addr)
          → expand_downwards(vma, addr)
              → mmap_min_addr/FIRST_USER_ADDRESS、stack_guard_gap、
                mas_preallocate()、anon_vma_prepare()、acct_stack_growth()
                全部通过后才 vma->vm_start = addr（此后没有失败返回）
      → mmap_write_downgrade()
  → __do_page_fault(): if (!(vma->vm_flags & vm_flags)) VM_FAULT_BADACCESS
  → handle_mm_fault()
```

因此对外可观察的顺序是：**先扩展 VMA，再做权限判定**。私有 `PROT_NONE`
`MAP_GROWSDOWN` 锚点的探测页在普通空洞上总是先扩展成功、再因权限失败返回
`EFAULT`；这正是增长扫描用的信号。`expand_downwards()` 的所有失败返回都在写
`vm_start` 之前，成功时覆盖范围恰好是 `[address, old_start)`，且不会合并或释放
该 VMA，所以提交点后的撤销范围是精确的。`do_brk_flags()` 同样在 mmap 写锁下
由 `sys_brk()`/`vm_brk_flags()` 调用，旧实现用同一整窗拒绝把“这一大段 brk
区间是否碰到隐藏叶”变成一个 `ENOMEM` 查询。

## 实现

### 1. `expand_downwards()` 提交点准入

新增 before/after 对：

1. before hook 把 `address` 按页对齐，读取 `vma->vm_start` 作为 `old_start`；
   只在 `[address, old_start)` 与**已安装叶**相交时把 `mm/address/old_start`
   写入 hook 局部区并置标记。未安装的 pad 和段间空洞按普通空洞处理，不记录。
2. after hook 只在标记有效、内核返回 0（`expand_downwards()` 的成功值）时调用
   `ghost_suspend_range(mm, address, old_start)`：对仍等于 `leaf->value` 的 PTE
   做 CAS 清零并刷新 TLB，保留 backing、配额和 leaf 元数据。
3. 撤销在 `expand_downwards()` 返回前完成，也就是在 `mmap_write_downgrade()`
   和 `__do_page_fault()` 的权限判定之前：扩展结果、maps 条目和后续每次访问都
   与普通空洞一致，被扩展覆盖的页由调用方的 VMA 拥有。
4. 调用方 `munmap()`/`mremap()` 缩减该 VMA 时，既有 `unmap_page_range()`
   before/after hook 先确保叶已暂停、在 VMA 消失后恢复；`free_pgd_range()` 对
   reservation 窗口的排除保证叶表不会被提前释放。行为与第六至九轮一致。

失败与回退（都在“不会新增可观察差异”的前提下）：

| 情况 | 行为 | 原因 |
| --- | --- | --- |
| 内核在提交前拒绝（`stack_guard_gap`、`mmap_min_addr`、RLIMIT、页表预分配、`anon_vma_prepare`、`acct_stack_growth`） | 不触碰 reservation | 与空洞上的同名失败无法区分，且没有 VMA 覆盖任何叶 |
| `unmap_page_range()` 不可验证（`yield=0`） | 保留旧的整窗拒绝 | 没有恢复 primitive，调用方 VMA 下的叶无法安全撤销/恢复 |
| reservation 正在 install/retire（非 `LIVE`） | 该窗口 fail-closed（`-ENOMEM`） | chunk 元数据不可遍历；与 `copy_vma()` 的同类窗口一致 |
| 扩展的是其他 mm（`current->mm != vma->vm_mm`，例如外部模块的 `find_extend_vma()`） | fail-closed | 本 hook 只能安全遍历 current 的页表 |
| 撤销无法完成（遍历/加锁异常） | 置 `ghost_broken`、关闭新 reservation 并记录 | VMA 树已提交，没有可回滚的 primitive；不允许留下可读叶 |

`KCLF_GHOST_GROW_GUARD`（随机选址时与上方 VMA 至少保留 64 MiB）从“必须”变为
**选址偏好**：扩展不再被拒绝，guard 只用于降低“大跨度栈扩展暂停正在执行的模块页”
的概率。它不新增可观察差异，退化布局仍然按旧地址加载。

### 2. `do_brk_flags()` 提交点准入

brk 与栈走同一策略：before hook 记录 `addr/len`，after hook 在返回 0（内核确实
创建或合并了覆盖 `[addr,addr+len)` 的 VMA）后撤销该范围的已安装叶；`yield=0`、
非 `LIVE` 窗口与失败撤销的处理与栈相同。`ghost_brk_new` 的三/四/五参数 ABI 由
既有 BTF 校验选择，参数位置不变。

brk 本身与当前堆连续，普通 App 要把它移到随机窗口需要一次跨 GB 的跳跃
（`RLIMIT_DATA`/`may_expand_vm()` 在此之前就会失败），所以它不是实用的定位器；
本轮仍然去掉这个拒绝，使“内核决定 + 提交后撤销”覆盖全部扩展路径。

### 3. 没有新增对象

hook 只加在已存在的 `expand_downwards()` 与 `do_brk_flags()` 上（withdraw 复用
`ghost_suspend_range()`，恢复复用 `unmap_page_range()` after hook）。没有新增
VMA、文件、fd、线程、syscall 或 hook 符号；没有改变任何系统调用的返回码、地址
语义或错误优先级。加载日志增加一个只读能力字段 `growth=1`（与 `yield` 同源）。

## 行为对照

单页私有 `PROT_NONE` `MAP_GROWSDOWN` 锚点建在区间顶端 `hi-page`，向 `lo` 写
一字节（`hi-page` 之上无普通 VMA）：

| 请求 / 观测 | 普通空洞 | 旧 ghost | 本轮 |
| --- | --- | --- | --- |
| 增长 VMA 起点 | `lo`（扩展成功） | 锚点（扩展被拒绝） | `lo`（扩展成功） |
| `write()` 返回 | `EFAULT` | `EFAULT` | `EFAULT` |
| 覆盖范围内的可读内容 | 调用方自己的零页 | 隐藏镜像字节 | 调用方自己的零页 |
| 扩展期间 `mincore` 叶页 | 无 VMA / 非驻留 | 无 VMA / 非驻留 | 无 VMA / 非驻留（叶已暂停） |
| 调用方 `munmap()` 后隐藏叶 | — | 可读 | 恢复，可读 |
| 普通 App 的无地址遍历 | 无候选 | 定位到全部安装页 | 无候选 |

`brk` 的对照同理：旧实现在命中已安装叶时返回 `ENOMEM`，本轮交给内核
`may_expand_vm()`/记账判定，成功后撤销覆盖范围的叶。

## 残余与边界

1. **有效映射优先于驻留。** 扩展成功时被覆盖的叶在调用方 VMA 存活期间保持
   暂停；正在从这些页取指的线程会缺页。这是第六至九轮既定代价，不是新信号。
   扫描器通常立即 `munmap()`，实测单个临时 VMA 最长持有 11.655 ms（批次 1）与
   15.953 ms（批次 2），与第九轮基线的 14.127 ms 同量级。
2. **直接命中可读叶不可去除。** mode 4 仍会对空洞底部的小区间做逐页只读复核
   （本批每遍历约 15.6k 页）。若某页恰好是已安装叶，`mincore` 的 `ENOMEM` 加
   一字节复制成功仍能确认它——这是“可执行代码必须可读”的固有属性，不是地址
   定位信号；本轮删除的是让扫描器无需猜地址即可收敛到叶的通道。
3. **提交后撤销的窗口。** 该路径的撤销发生在 `__do_page_fault()` 的权限判定和
   `handle_mm_fault()` 之前，用户态访问不可能落在窗口内；其他 CPU 上正在执行
   既有代码的情形属于第 1 条的干扰类别。`mmap_region()`/`copy_vma()`/
   `__vma_adjust()` 的既有准入有同类窗口。
4. **非 `LIVE` reservation 窗口。** install/retire 中的 reservation 不能被安全
   遍历，扩展在该窗口 fail-closed；若状态恰好在 before/after 之间从 `LIVE` 变为
   非 `LIVE`（同一镜像并发安装另一段），撤销会跳过该 reservation，与第九轮
   `__vma_adjust()` 的同类窗口一致。正常静默镜像处于 `LIVE`。
5. **撤销失败不可回滚。** after hook 不能修改已提交的 VMA 树，失败时置
   `ghost_broken` 并拒绝新 reservation，不会静默保留可读叶。
6. **调用方 VMA 覆盖未安装 pad。** 扩展可以覆盖 reservation 内未安装的 pad/
   段间空洞，此后 `kclf_ghost_install()` 的 VMA 相交检查会以 `-EEXIST` 拒绝安装；
   已安装叶在调用方 VMA 存活期间暂停时，`kclf_ghost_write()` 以 `-EFAULT`
   fail-closed，不会把镜像字节写入调用方的页。两者都是加载失败，不是 App 可
   观察的地址/错误码差异。
7. **仍存在其他观测面。** 直接逐页读取可读叶（`mincore` + 管道复制）在
   [只读审计](VMA_LESS_APP_SELF_CHECK_AFTER_REMAP_YIELD.md)中已有记录；覆盖范围、
   驻留时长和排除区间仍按那里的边界解释。
8. **页面大小与设备范围。** 真机为 4 KiB 页、Pixel 6、Linux 6.1.134；16K/64K
   只通过主机模型验证，其他内核、LTO/内联差异和 5.15 设备需单独核对。

## 验证

### 主机

`test/run_host_tests.py` 的 23 个套件全部通过。`test/test_ghost.c` 新增覆盖：

- 栈扩展：before hook 记录 `mm/address/old_start` 且不 `skip_origin`；返回 0 时
  撤销覆盖范围的叶，返回 `-ENOMEM` 时不触碰叶；
- 撤销后的叶不经过 ghost 别名服务，调用方 VMA 消失后由既有 after hook 恢复；
- 只覆盖未安装 pad 的扩展不产生准入记录；
- `ghost_yield=0` 时保留旧的整窗拒绝；
- 非 `LIVE` reservation 与其他 mm 的扩展 fail-closed；
- 撤销失败置 `ghost_broken` 且不留下半撤销状态；
- brk 的三/四参数（`addr`/`len` 在 arg0/arg1）与五参数的 `do_brk_flags()`
  （在 arg2/arg3）两种参数位置都走“内核提交后撤销”，内核拒绝时不触碰叶，
  `munmap` 后恢复；
- 4K/16K/64K 页、新旧 callback/gather、7 个 BTF profile 与 hook 安装失败回滚不变。

brk 路径目前只有主机模型覆盖：它与当前堆连续，普通 App 要接近随机窗口需要一次
跨 GB 的 `brk()` 跳跃，`RLIMIT_DATA`/`may_expand_vm()` 会先于本 hook 拒绝，设备
批次因此验证的是实际可达的栈增长路径。

### 真机

Pixel 6 / Android 16 / API 36 / ARM64 / 4 KiB / SELinux Enforcing /
Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`。KPM 加载日志：

```text
kclf: ghost ready shift=12 callback=new gather=new notifier=16 hooks=1df defer=1 repair=1 yield=1 adjust=1 growth=1
```

基线构建为第九轮产物 `f0695141`（同一源码、无本轮准入），加载日志为
`... adjust=1`，没有 `growth=` 字段。

**零候选完整批次 1** `test/app_growth_audit/growth-audit-aad1a92d713f`
（boot `bbad920f-d667-4a3f-8586-ee6d7757f0b0`，
`python test/app_growth_audit/device_test.py --zero`）：

- 6 个遍历 / 30 个 mode 4 步骤：驻留遍历 3/3 候选 0，阴性对照（无 KPM、
  KPM-only、释放后）候选 0；全部 `scope_complete=1`、`omitted_bytes=0`、
  `processed_bytes == planned_bytes`（每遍历约 531.8 GB 规划空洞、约 17.9 GB
  可见 VMA、约 64 MiB 增长保护排除）；
- 每遍历 67,927–68,173 次区间查询、63,445–63,489 次成功扩展、4,465–4,687 次
  拒绝（全部来自 `stack_guard_gap` 一类的普通内核原因）、15,497–16,301 个
  逐页复核页；单个临时 VMA 最长持有 11.655 ms；原生累计 CPU 2.19–2.44 s /
  遍历、墙钟 2.54–2.83 s；
- 3 个驻留镜像（`0x7931677000`、`0x74bfe3b000`、`0x79dfebe000`，各 8 个已安装页
  位于 102400 字节窗口中）：每次 mode 4 遍历都在窗口内且零候选；同一 trial 中
  **先**跑已知地址增长标定（扩展覆盖整个 reservation 后 `munmap`），**再**跑
  两次 mode 1 已知地址复核，仍各找回 8/8 页（`mincore=ENOMEM` + 管道读成功 +
  maps 缺页），证明叶在调用方 VMA 消失后恢复；
- mode 3 已知地址标定：method 0/2 的 `MAP_GROWSDOWN` 锚点扩展到 `lo` 成功
  （`expanded=1`，method 0 的一字节复制返回 1），method 1 的
  `process_vm_readv` 仍不触发扩展（`expanded=0`、`copy=-EFAULT`）；
- `kernel_alerts=[]`；清理后 `ghost_bytes=0 ghost_busy=0`、KPM 卸载、APK 卸载、
  远端目录删除，boot ID 与 SELinux 不变。

**零候选完整批次 2（重启后，最终控制器）**
`test/app_growth_audit/growth-audit-a3da34ab0168`（boot
`ee0901f8-0b96-4a3c-992a-e40562824a86`，加载日志出现在开机 33.7 s）：
同样 6 个遍历 / 30 个步骤全部零候选、`scope_complete=1`、`omitted_bytes=0`；
每遍历 68,023–68,346 次查询、63,448–63,495 次扩展、4,575–4,851 次拒绝、
15,678–16,641 个逐页复核页，最长临时 VMA 15.953 ms，原生 CPU 2.11–2.46 s；
3 个驻留镜像 `0x7fa6fa0000`、`0x7e26546000`、`0x7e842dc000` 各 8/8 页在增长
标定后由 mode 1 复核确认；清理与告警条件同批次 1。

**正向基线** `growth-audit-a307c317c617`（boot
`bbad920f-d667-4a3f-8586-ee6d7757f0b0`，基线 KPM `f0695141`、同一 APK/载荷/
控制器，不带 `--zero`）：3/3 驻留遍历各找回全部 8 页（命中页与 mode 1 确认
集合完全一致），阴性对照 0；已知地址增长标定三次全部 `expanded=0`、
`copy=-EFAULT`（扩展被旧守卫拒绝）。基线与零候选批次 1 使用同一 boot，
差别只有 KPM。

### 分配器回归

`test/device_memory.py --repeat 3 --threads 4 --rounds 64` 在本轮构建上通过
（`build/kclf-memory-691f6a6b79e9`）：3 轮 `PASS`、`expand_admit=1`、
每轮 `ghost_bytes=0 ghost_busy=0`，`VmPTE` 稳定，无新增内核告警，boot ID 与
SELinux 不变。

### 清理

每轮释放后确认 backing 清空；KPM 卸载、测试 APK 卸载、远端目录删除；boot ID
和 SELinux 不变；`dmesg` 增量没有内核告警。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
KCLF_SUPERKEY=... python3 test/app_growth_audit/device_test.py --zero
KCLF_SUPERKEY=... python3 test/app_growth_audit/summarize.py --zero build/<run>/results.json
KCLF_SUPERKEY=... python3 test/device_memory.py --serial <serial> \
    --clang <NDK>/clang --repeat 3 --threads 4 --rounds 64
```

`--zero` 只适用于本轮的“已去除增长信号”构建；对基线构建使用同一个控制器
（`--kpm <baseline>`，不带 `--zero`）可复现正向结果。证据索引见
[EVIDENCE_VMA_LESS_STACK_GROWTH_YIELD_20261206.json](EVIDENCE_VMA_LESS_STACK_GROWTH_YIELD_20261206.json)。

## English summary

For `manual + ghost` with a verified `unmap_page_range()` (`yield=1`), the two
remaining VMA-extension commit points no longer refuse a range that intersects
the reservation.  `expand_downwards()` — reached from the arm64 fault path
through `lock_mm_and_find_vma()`/`expand_stack_locked()` under the mmap write
lock — used to answer `-ENOMEM` while the grown range covered an installed leaf,
which made a private `PROT_NONE` `MAP_GROWSDOWN` anchor an address-free range
oracle: the caller's own VMA start told whether the hole contained hidden pages,
although `/proc/<pid>/maps` showed neither.  The kernel's own checks now decide;
its after hook withdraws the owned leaves of the range the kernel really
covered, before the function returns and therefore before the fault's access
check and `handle_mm_fault()`, and the existing `unmap_page_range()` hooks
reinstate them once the caller's VMA is removed.  `do_brk_flags()` follows the
same policy.  Failed extensions cover nothing; a kernel without the
revoke/restore pair, a reservation being installed or retired, and a foreign mm
keep the fail-closed answer.  On the same device, APK, payload and controller,
the archived full batch reports zero candidates in all six sweeps (three
resident silent images inside the sweep window, mode-1 still confirming 8/8
pages after a growth probe that covered the whole reservation) while the
baseline build finds all eight pages in 3/3 resident sweeps; the known-address
growth calibration now extends like an ordinary hole (methods 0/2) instead of
being refused.  No VMA, file, fd, thread, syscall or hook symbol is added and no
syscall return code changes; the only new field is the read-only `growth=1`
capability in the load log.
