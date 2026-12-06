# manual + ghost：非固定映射放行与 hint 绕行去除（第七轮）

> 第八轮（2026-12-06）把同一“有效映射优先”规则扩展到 `mremap` 的
> `copy_vma()` 目的准入：非固定 `MREMAP_MAYMOVE | MREMAP_DONTUNMAP` hint 落在
> reservation 内时不再返回 `ENOMEM`，普通 App 的 remap 范围搜索因此零候选。
> 本文保留第七轮的行为、证据和边界；`copy_vma` 的整窗拒绝已被
> [第八轮](VMA_LESS_APP_SELF_CHECK_REMAP_YIELD.md)替换。

日期：2026-12-06。适用范围：`manual` 后端且 `ghost=on`，并且加载日志显示
`yield=1`（存在可验证的 `unmap_page_range()`）。工作树基于提交 `5976a07` 之后
的本轮修改，`KCLF_VER` 仍为 1.7.1。KPM SHA-256：

```text
d67157c9bf5a174af6441f6daaf44162dfe5e8280abf233f727d2f18763b75c0
```

**结论：有效非固定映射不再被改址。** 带有效 `MAP_TYPE` 的非固定请求在
`get_unmapped_area()` 返回后不再被搬到预留窗口之后；内核选中的地址原样进入
`mmap_region()`，只有内核真正创建了调用方 VMA，`ghost_mmap_after()` 才撤销该
范围内框架拥有的 PTE，`munmap` 后再由 `unmap_page_range()` after hook 恢复。
因此[通用隐藏内存搜索](VMA_LESS_GENERIC_HIDDEN_MEMORY_SEARCH_20261206.md) 使用的
“非固定 hint 改址”定位信号消失：同一个普通 App 搜索器在真机完整批次中
**0 候选**，而报告时的框架在同一设备上能找到全部 8 个 ELF 页。有效固定映射路径
沿用第六轮；没有 `unmap_page_range()` 的内核保留旧改址回退，不属于本轮设备结果。

## 信号来源

第六轮后仍存在的差异在 [`ghost_area_after()`](../kclf_ghost_mm.h)：
非固定分配要避开**整个预留窗口**，发现冲突时保留原参数、把 hint 改成窗口之后
再调用原选址函数。普通 Linux 对 hint 允许改址，所以改址本身不是错误；但同一
请求在普通空洞上通常原址返回，在隐藏预留上返回窗口之后的地址。普通 App 只需
用非固定 `mmap` 查询 maps 空洞，按“是否改址”细分区间，再对叶页做
`mincore`/管道复核，就能在不接收任何地址输入的情况下定位隐藏页。该方法的
完整实验见[通用隐藏内存搜索](VMA_LESS_GENERIC_HIDDEN_MEMORY_SEARCH_20261206.md)。

第六轮的固定映射 `yield` 只覆盖了固定请求，没有消除这条非固定路径。本轮把
“有效映射优先”扩展到非固定请求，同时保留“内核先创建、框架后撤销”的顺序。

## 实现

### 1. 非固定有效请求不再改址

`ghost_area_after()` 在 `ghost_yield` 可用时，对有效 `MAP_TYPE` 的非固定请求
直接返回，不再调用原选址函数重试：

```c
if (fixed) return;
if (ghost_yield) return;   /* 内核选中的地址就是观测结果 */
/* 仅无 yield 能力时保留整窗改址回退 */
```

因此 `mmap((void *)hint, len, ...)` 在空洞和隐藏预留上的返回地址都是内核正常
选择的结果。地址选择阶段不再出现 ghost 专属重试、错误码或额外开销；文件权限、
写封印、RLIMIT、驱动检查等仍由 `do_mmap()` 自己执行。

无效 `MAP_TYPE` 的固定请求仍按已安装 span 检查，保持第六轮的
`EEXIST`/`EINVAL` 优先级；这是给 `vma_expandable()`、`check_brk_limits()` 等
不经过 `mmap_region()` 的内部选址调用使用的 fail-closed 检查，不是普通 mmap
路径。`stack`/`brk` 扩展、`copy_vma` 迁移和共享页表释放的整窗保护不变。

### 2. 只有真实 VMA 才触发撤销

`ghost_mmap_before()` 挂在 `mmap_region()`（存在时也挂 `__mmap_region()`）入口。
请求范围与已安装叶相交时，yield 模式只保存 `mm/start/len` 并让内核继续：

- 内核拒绝：返回内核自己的错误码；预留、叶和 backing 都不变；
- 内核真正创建 VMA：`ghost_mmap_after()` 检查返回地址页对齐、非 0、无溢出，
  然后调用 `ghost_suspend_range()`，只对仍等于 `leaf->value` 的 PTE 做 CAS
  清零。文件处理器安装的 foreign PTE 不被覆盖，只把叶标记为暂停；
- 调用方保留完整 VMA；`maps`、`mincore`、读写内容和错误码都与普通空洞一致；
- 调用方解除映射后，`unmap_page_range()` 的 after hook 在范围内已无 VMA 时恢复
  叶。`madvise`/truncate 这类保留 VMA 的 zap 不恢复，地址继续归调用方。

撤销失败时仍按第六轮 fail-closed：设置 `ghost_broken`，有 `do_munmap()` 时回滚
该 VMA 并返回 `EEXIST`，没有时停止新预留。

### 3. 能力边界与回退

| 能力 | 本轮行为 | 当前设备 |
| --- | --- | --- |
| `unmap_page_range()` 可验证，`yield=1` | 有效固定/非固定请求都由内核创建；成功后暂停/恢复叶 | 有 |
| 没有 `unmap_page_range()` | 非固定请求仍按整窗改址；固定请求走 defer/回滚或同步 `EEXIST` | 未验证 |

改址回退仍需要保留，因为缺少 unmap hook 时框架无法安全撤销并恢复调用方 VMA
下面的叶；在这种内核上把 VMA 插进预留窗口会破坏 PTE 所有权模型。回退路径的
`ghost_area_after()` 仍保留原 ABI 参数并重新调用原选址函数，错误码由内核重新
校验。

## 行为对照

单页有效非固定匿名请求，hint 指向已安装 ghost 叶：

| 请求 / 观测 | 普通空洞 | 旧 ghost（改址） | 本轮 yield |
| --- | --- | --- | --- |
| `mmap()` 返回 | hint | 预留窗口之后 | hint |
| 映射期间 `maps` | 普通 VMA | 无条目 | 普通 VMA |
| 映射期间单页 `mincore()` | 0，非驻留 | `ENOMEM` | 0，非驻留 |
| 通过映射写入/读回 | 调用方自己的页 | — | 调用方自己的页 |
| `munmap` 后隐藏页 | — | 可读 | 叶已恢复，可读 |
| 普通 App hint 搜索 | 无候选 | 定位到隐藏页 | 无候选 |

有效文件映射、`MAP_SHARED`/`MAP_SHARED_VALIDATE`、早期失败和晚期失败的错误码
继续沿用第二至第六轮的结论；本轮只改变非固定请求的地址选择。

## 残余与边界

1. **有效映射优先于驻留。** 非固定 hint 覆盖预留时，范围内的叶在调用方 VMA
   存活期间保持暂停；正在从这些页取指的线程会缺页。这与第六轮固定映射的代价
   相同，不能用“隐藏 PTE 继续服务调用方 VMA”来回避。调用方长期保留该映射时，
   模块对应页保持暂停，需要重新加载或释放；`munmap` 后恢复。
2. **布局假设。** 预留仍位于 `[mmap_base, TASK_SIZE)`。top-down 分配器的上界是
   `mmap_base`，所以无 hint 的普通 `mmap()` 不会选中该窗口；legacy bottom-up
   布局的内核可能选中它，此时该有效映射也会被放行并暂停重叠叶（旧实现会改址）。
   本轮设备是 top-down，未对 legacy 布局做真机认证。
3. **未安装的 pad/段间空洞。** 非固定或固定 VMA 可以落在未安装页上；之后该范围
   的 `kclf_ghost_install()` 会以 `EEXIST` fail-closed，而不是覆盖调用方 VMA。
   并发线程在加载窗口内抢到 pad 可以让一次加载失败，但不会让调用方读到隐藏页。
4. **内部选址接口不变。** `vma_expandable()`/`check_brk_limits()` 的无效类型固定
   请求、stack/brk 扩展、`copy_vma` 迁移和 `free_pgd_range` 窗口保护仍按整个
   预留窗口 fail-closed；`mremap` 目的地落在预留窗口内仍可能失败。这些路径
   不创建普通非固定 mmap，未在本轮改变。
5. **没有 unmap hook 的内核。** 保留旧改址回退，因此“hint 绕行”信号在这些
   内核上仍可能存在；这是能力边界，不能把本机结果当成所有内核的认证。
6. **并发。** 多个调用方 VMA 可以同时覆盖同一预留的不同部分；`unmap_page_range()`
   after hook 按实际 zap 范围检查 VMA，范围仍被 VMA 覆盖时不恢复，避免把叶
   重新安装到调用方地址下面。独立范围的恢复互不影响。
7. **开销。** 撤销/恢复只遍历与请求范围相交的已安装 chunk，1 GiB 的查询不会
   逐页扫描整个范围；但 mmap 写锁会覆盖撤销和 TLB 失效，扫描仍可能竞争内核
   映射锁。该成本已在第六轮固定 yield 中测量，本轮没有新增 syscall/hook。
8. **不是认证。** 其他内核、`mmap_region`/`unmap_page_range` hook 覆盖差异、
   16K/64K 页、legacy 布局和厂商路径均需单独验证。

未新增 VMA、文件、fd、线程、syscall 或 hook 符号；`hooks=df` 和
`defer=1 repair=1 yield=1` 的加载日志不变。

## 验证

### 主机

`make test` 的 23 个套件全部通过。`test/test_ghost.c` 新增/更新覆盖：

- yield 模式下 ABI 5/6 的非固定 hint 原址返回，且不调用原选址函数；
- 无 yield 能力时同一请求仍改址到窗口之后，原参数完整保留；
- 无效 `MAP_TYPE` 固定请求的 `EEXIST`/`EINVAL` 优先级不变；
- 非固定/固定请求在内核真正创建 VMA 后暂停叶，`munmap` 后恢复。

### 真机

Pixel 6 / Android 16 / API 36 / ARM64 / 4 KiB / SELinux Enforcing /
Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`。KPM 加载日志：

```text
kclf: ghost ready shift=12 callback=new gather=new notifier=16 hooks=df defer=1 repair=1 yield=1
```

### 分配器回归

`test/device_memory.py --repeat 3 --threads 4 --rounds 64` 全部通过，每轮
`ghost_bytes=0 ghost_busy=0`，`VmPTE=88 KiB`，无新增内核告警；boot ID 和
SELinux 不变。更新后的 payload 明确验证：有效非固定 hint 在 ghost 叶上原址
成功、`mincore` 为普通 VMA、调用方读到自己的页、`munmap` 后叶恢复且
`mincore=ENOMEM`；没有 yield 能力时仍按旧路径改址。

### 普通 App hint 搜索（零候选）

使用归档的普通 App 扫描器 `org.codex.vmahintlive` 和真实 `manual,wake` 静默
镜像，执行 `python device_test.py --serial <serial> --zero`。扫描器仍按原方法
从 64 KiB 到校准上界遍历 maps 空洞，1 GiB 大块非固定 `PROT_NONE` 查询，
按返回地址细分，并对叶页做 `mincore`、私有管道复制和两份新 maps 复核；控制器
仍不向检测器提供地址或镜像信息。

统计（运行目录 `test/app_hint_scan/hint-live-e502e0f306a1`）：14 个进程实例、
7 次真实加载、198 个启用轮次全部 `complete`；其中
75 个驻留/生命周期启用轮次（passive 36、低频 3、lifecycle 18、短驻留 18）
候选为 0，报告时框架在同类场景为 114/114 轮匹配全部 8 页；123 个阴性、释放后
和重启启用轮次候选为 0。170,058 次非固定查询全部成功创建映射，620 次改址后
均未产生候选（普通 VMA 竞争可产生同样结果，不能单独据此判定）；`unknown=0`、
`unstable=0`、`omitted_bytes=0`，0 次预算/容量让出。每轮计划并完成覆盖
495.25–495.58 GiB，预留区在全部 57 个影像真值轮次（passive 36、低频 3、
lifecycle 18）的扫描窗口内；18 个短驻留轮次只验证生命周期内零候选。扫描线程
CPU 中位数 39.5 ms/轮、墙钟中位数 77.6 ms/轮，最长单次查询 11.155 ms；
10,963 帧（启用 7,415）0 超时、0 报告丢失，业务、插件和普通分配错误均为 0，
`kernel_alerts=[]`。清理后 boot ID 和 SELinux 不变。

### 清理

每轮释放后确认 `ghost_bytes=0 ghost_busy=0`；KPM 卸载、测试 APK 卸载、远端目录
删除；最终模块清单和包名查询为空。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
KCLF_SUPERKEY=... python3 test/device_memory.py --serial <serial> \
    --clang <NDK>/clang --repeat 3 --threads 4 --rounds 64
KCLF_SUPERKEY=... python3 test/app_hint_scan/device_test.py --serial <serial> --zero
```

`test/app_hint_scan/test.apk` 是归档的扫描器夹具；重新构建 APK 时执行
`python build.py`。`--extended` 仍保留旧阳性基线，在当前框架上会出现零候选，
不能作为本轮通过条件。

## English summary

For `manual + ghost` with a verified `unmap_page_range()`, a valid non-fixed
request is no longer moved past the reservation.  The kernel keeps the address
it selected and creates the VMA; `ghost_mmap_before()` defers to the kernel and
`ghost_mmap_after()` withdraws only the reservation's own leaves inside the
mapping the kernel really created.  The caller owns the address exactly as on
an ordinary hole (`maps`, `mincore`, data and errno), and `unmap_page_range()`
restores the leaves when the caller's VMA is gone.  A rejected request leaves
the reservation untouched.  This removes the non-fixed hint relocation that the
generic hidden-memory search used: the same ordinary-App scanner reports zero
candidates against a resident silent image while the reservation is inside
every scanned window, instead of the 8 ELF pages found on the same device
before this round.  Kernels without `unmap_page_range()` keep the old whole-
window relocation and its residual signal.  No VMA, file, fd, thread, syscall
or hook symbol is added; fixed, invalid-type, stack/brk and `copy_vma`
guards keep their previous fail-closed behavior.  The tradeoff is explicit: a
valid mapping wins over the hidden pages it covers, so those leaves stay
suspended for the lifetime of the caller's VMA; top-down layouts keep
unhinted `mmap()` below `mmap_base`, while legacy bottom-up allocation can be
admitted into the window and is not certified here.
