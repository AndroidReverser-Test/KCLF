# manual + ghost：mmap_region 早期失败的特征去除（第三轮）

日期：2026-12-05。基线：`kpms/kclf` 工作树，`KCLF_VER` 仍为 1.7.1。适用范围：
`manual` 后端且 `ghost=on`；`linker` 后端和可见 VMA 回落布局不改变映射方式，只共用
本节描述的 MM guards。上一轮的固定请求后移见
[固定 mmap 选址顺序去除](VMA_LESS_FIXED_MMAP_ORDERING.md)。

**结论：本轮处理的写封印、RLIMIT 和特定 future-write 固定 mmap 探针，不再能区分 ghost 页与普通空洞。**
[AUTONOMOUS 文档](VMA_LESS_APP_SELF_CHECK_AUTONOMOUS.md)中的写封印 memfd
范围查询，以及同类 RLIMIT_AS/RLIMIT_DATA、`F_SEAL_FUTURE_WRITE` 探针，在已安装
ghost 页上现在返回与普通空洞相同的 `EPERM`/`ENOMEM`。本轮在 Pixel 6 /
Android 16 / Linux 6.1.134 上完成了真实 `manual,wake` 驻留镜像内的普通 App
采样：模式 1、2、5 全部为 `no_signal_in_range`，356 个 maps 空洞全部 `EPERM`，
完整 profile 单次查询也是 `EPERM`；匿名固定映射的已知地址残余仍为 `EEXIST`，
没有新增放开隐藏页的路径。这个结论不涵盖所有文件类型的 `->mmap` 失败；后续已在同一产物上验证了[不依赖载荷配合的 Binder fd 空洞扫描](VMA_LESS_APP_SELF_CHECK_GENERIC_SCAN.md)。

**第四轮注记（2026-12-06）：** 上面提到的 Binder fd 扫描差异已由
[晚期失败去除](VMA_LESS_LATE_MMAP_FAILURE_REMOVAL.md)移除。无普通 VMA 的
文件固定请求现在交给内核判定：`mmap_file()` 的失败返回内核自己的 errno，
内核接受时用 `do_munmap()` 回滚并仍为 `EEXIST`；ghost 叶在清理路径中被
`unmap_page_range()` after hook 恢复。本文第三轮的同步复现逻辑已由该机制
取代，但本文的写封印/RLIMIT/future-write 行为对照仍成立。

本轮 KPM SHA-256：

```text
aea5cd1186f70680818aa8c1a6ef57b78988aca88f368d5c26f73b7de9edaebd
```

## 信号来源

当前 6.1 Android common 在 `mmap_region()`/`__mmap_region()` 中先完成若干
“不会修改地址空间”的失败条件，再调用 `do_mas_munmap()`：

```text
do_mmap(): 地址、类型、fd 权限、限额、文件 mmap 能力等检查
  → mmap_region() 入口
      arch_validate_flags()
      mapping_map_writable()                 ← 写封印 → EPERM
      __mmap_region()
          may_expand_vm()                    ← RLIMIT_AS/DATA → ENOMEM
          do_mas_munmap()                    ← 第一个地址空间修改点
          security_vm_enough_memory_mm()
          vm_area_alloc()
          call_mmap() → shmem_mmap()         ← F_SEAL_FUTURE_WRITE → EPERM
          vma_link()
```

上一轮把最终准入 guard 放在 `mmap_region()` 入口，因此它先于上述两个早期失败。
普通空洞在写封印检查处返回 `EPERM`，在 `may_expand_vm()` 处返回 `ENOMEM`；
同一请求只要与已安装 ghost span 相交，就由 guard 返回 `EEXIST`。App 不需要
载荷地址，只需要一个合法用户地址范围；本设备的范围是 `[0x10000, 0x8000000000)`。
`F_SEAL_FUTURE_WRITE` 位于 `call_mmap()` 内，但同样的地址扫描也能在
`mmap_region` 入口取得 `EEXIST`。

`__mmap_region` 在 Pixel 6 的 kallsyms 中不可见（LTO 内联），因此不能简单把
hook 换到内层函数；必须在这个入口按内核自己的顺序复现早期失败。

## 实现

### 1. 写封印：`ghost_mapping_sealed()`

`mmap_region()` 的入口条件为：

```c
if (file && (vm_flags & VM_SHARED))
        error = mapping_map_writable(file->f_mapping);
```

`mapping_map_writable()` 在内核中是 inline，无法作为符号调用；但它的判定只依赖
`address_space::i_mmap_writable` 的符号。`F_SEAL_WRITE` 的
`mapping_deny_writable()` 把该计数降到负值，之后普通空洞的共享可写映射在该处
返回 `EPERM`。guard 通过验证过的 BTF 布局读取：

- `file::f_mapping`（8 字节指针）
- `address_space::i_mmap_writable`（4 字节 `atomic_t`）

只在 `file != NULL && (vm_flags & VM_SHARED)` 且计数为负时返回 `EPERM`。不修改
计数，不释放已安装 leaf。读取无锁，和内核的原子状态之间有极窄竞争；如果读到负值
后计数被失败路径恢复，guard 只会多返回一次 `EPERM`，不会让普通映射覆盖隐藏页。

### 2. RLIMIT：`ghost_may_expand_fails()`

内核在写封印检查之后、`do_mas_munmap()` 之前调用 `may_expand_vm()`。该符号在
当前设备可用，BTF 原型为 `bool (mm_struct *, vm_flags_t, unsigned long)`：
guard 先按完整页数调用一次；失败时再按内核的 `MAP_FIXED` 回退减去请求区间内
旧 VMA 的页数，再调用一次。`count_vma_pages_range()` 不是可解析符号，guard 用
`find_vma_prev()` 在同一个 mmap 写锁下遍历同一组 VMA，按页对齐裁剪后求和。
两次均失败才返回 `ENOMEM`，与普通空洞一致。

### 3. 未来写封印：`ghost_shmem_future_write()`

`F_SEAL_FUTURE_WRITE` 由 `shmem_mmap()` 在 `do_mas_munmap()` 之后检查。memfd
使用 `shmem_file_operations`；guard 用 BTF 的 `file::f_op`、`file::f_inode`、
`shmem_inode_info::seals` 和 `shmem_inode_info::vfs_inode` 识别
`VM_SHARED|VM_WRITE` 的 memfd 映射，并在请求区间没有普通 VMA 时直接返回
`EPERM`。

不能为了获得同样的错误码而让内核继续走到 `shmem_mmap()`：失败路径的
`unmap_region()`/`free_pgtables()` 会覆盖失败 VMA 的整个范围，可能清除尚未链接
VMA 的 ghost 页表项。实测中该路径会让正在从 ghost 代码页执行的构造函数失去映射。
因此这里在 guard 内提前拒绝。

### 4. 判定顺序

`ghost_mmap_before()` 对冲突范围严格按内核顺序回答：

1. `ghost_mapping_sealed()` → `EPERM`
2. `ghost_may_expand_fails()` → `ENOMEM`
3. `ghost_shmem_future_write()`（无普通 VMA）→ `EPERM`
4. 其余 → `EEXIST`

不是冲突范围时不做任何新检查；`get_unmapped_area()`、非固定 hint、stack/brk、
`copy_vma`、页表释放和整个预留窗口的保护不变。不新增 VMA、文件、fd、线程、
syscall 或内核对象。

### 5. 能力与日志

新 BTF 字段和 `may_expand_vm`/`shmem_file_operations` 都是可选的：缺失时对应
检查关闭，保持旧 guard 行为，不阻止 VMA-less 初始化。`ghost ready` 日志新增：

```text
seal=1 expand=1 future=1
```

当前设备三项均为 1。

## 行为对照

单页请求；`已安装 leaf` 指镜像、临时区或跳板的实际页：

| 请求 | 普通空洞 | 已安装 leaf（旧） | 已安装 leaf（本轮） |
| --- | --- | --- | --- |
| `F_SEAL_WRITE` memfd，`MAP_SHARED\|PROT_READ\|PROT_WRITE\|MAP_FIXED` | `EPERM` | `EEXIST` | `EPERM` |
| 同上，`MAP_FIXED_NOREPLACE` | `EPERM` | `EEXIST` | `EPERM` |
| 同上，完整 profile 单次查询 | `EPERM` | `EEXIST` | `EPERM` |
| 匿名固定映射，RLIMIT_AS 已耗尽 | `ENOMEM` | `EEXIST` | `ENOMEM` |
| 匿名固定映射，完整 profile，RLIMIT_AS 已耗尽 | `ENOMEM` | `EEXIST` | `ENOMEM` |
| `F_SEAL_FUTURE_WRITE` memfd，共享可写固定单页 | `EPERM` | `EEXIST` | `EPERM` |
| 匿名 `MAP_FIXED_NOREPLACE`，无 RLIMIT 压力 | 成功 | `EEXIST` | `EEXIST`（残余） |
| 合法的可读 fd 固定映射 | 成功 | `EEXIST` | `EEXIST`（残余） |
| 无效 `MAP_TYPE` 固定请求 | `EINVAL`/`EEXIST` | 相同 | 相同（上一轮） |
| 单页 `mincore()` | `ENOMEM` | `ENOMEM` | `ENOMEM` |

前七行中，前六行不再有 errno 差异；最后两行是“请求本身会在空洞上成功”的固有
残余，不可能在不建立 VMA 或不覆盖隐藏页的情况下消除。

## 验证

### 主机

`make test` 的 23 个套件全部通过。`test/test_ghost.c` 新增：

- 写封印计数为负 → `EPERM`，恢复为 0 → `EEXIST`；
- `may_expand_vm` 失败 → `ENOMEM`，成功 → `EEXIST`；
- `count_vma_pages_range()` 的裁剪语义：VMA `[g+2, g+6)` 对请求
  `[g, g+4)` 只计 2 页；
- `shmem_inode_info` 的 `seals`/`vfs_inode` 偏移和 `f_op` 识别。

### 真机原生夹具

Pixel 6 / Android 16 / ARM64 / 4 KiB / Linux
`6.1.134-android14-11-g66e758f7d0c0-ab13748739` / SELinux Enforcing。每个探针
在真实 `manual,wake,unload` ghost 镜像的构造函数内运行，镜像驻留期间采样：

```text
seal:    hole_no=1  hole_fx=1  ghost_no=1  ghost_fx=1  full_fx=1
         anon_no=17 anon_fx=17
rlimit:  hole=12 ghost=12 full=12 hole_after_restore=-1
future:  hole_no=1 hole_fx=1 ghost_no=1 ghost_fx=1
```

`1=EPERM`，`12=ENOMEM`，`17=EEXIST`。`full_fx` 是 AUTONOMOUS 文档的模式 5
单次完整范围查询；`anon_fx=17` 是仍然保留的已知地址残余。

### 真实 App 自检

使用归档的 `org.codex.vmaautocheck` 普通 APK（无权限、不可调试、普通 UID、
Seccomp 2）和真实 `manual,wake` 驻留 `libpayload.so`。管理端确认：

```text
image=1 state=live refs=1 ... ghost=yes
ghost_bytes=32768 ghost_busy=1
```

App 采样结果：

| 模式 | 采样 | 结果 |
| --- | ---: | --- |
| 1：maps 空洞 | 3 | `no_signal_in_range`；每轮 356/356 空洞全部 `EPERM`，`eexist=0` |
| 2：maps 外包范围 | 3 | `no_signal_in_range`；单次 profile 查询 `root_errno=1` |
| 5：日常存在性检查 | 3 | `no_signal_in_range`；单次 profile 查询 `root_errno=1` |
| 无 KPM 对照 | 1 | `no_signal_in_range`；校准 `range_errno=[17,1]` |

校准批次全部通过，`release_matches_lab=true`，App 保持普通 UID、不可调试和
Seccomp 2。释放后 `ghost_bytes=0 ghost_busy=0`，`quiesce=idle` 后卸载 KPM、
卸载 APK，boot ID 不变，无新增 `BUG`/`WARNING`/`Oops`。证据保存在本地
`build/sealprobe-20261205/app-no-signal/` 与
`build/app-self-check-autonomous-20261205/`。

### 分配器回归

`test/device_memory.py --repeat 2 --threads 4 --rounds 16`：两轮
`MEMORY failed=0`，每轮覆盖并发 hint、固定冲突、mremap、邻居 unmap 和
VmPTE 回收；释放后 `ghost_bytes=0 ghost_busy=0`，`quiesce=idle` 后卸载，
boot ID 和 SELinux 不变，无新增内核告警。

### 设备结果索引

| 项目 | 值 |
| --- | --- |
| KPM SHA-256 | `aea5cd1186f70680818aa8c1a6ef57b78988aca88f368d5c26f73b7de9edaebd` |
| `kclf_ghost_mm.h` SHA-256 | `b960b6bd047839967cdb447cbe488b8b15777236a852c2a7bae85f2619a773b7` |
| `test/test_ghost.c` SHA-256 | `d5796d5292698d6fbbc9c5d56d968d02036d25c217aed592b1fd169bef665a08` |
| 原生探针结果 | `build/sealprobe-20261205/kclf-seal-8b39b97e3376/results.json` |
| App 模式证据 | `build/sealprobe-20261205/app-no-signal/sample-2/3/4.json` |
| 分配器回归 | `build/kclf-memory-3694fe3741d8/results.json` |

## 残余可观测面

1. **会在空洞上成功的固定请求**：匿名、可读 fd 等 `MAP_FIXED_NOREPLACE`
   在已安装 leaf 上仍为 `EEXIST`。要消除只能允许覆盖隐藏页或建立 VMA，都会
   破坏当前 VMA-less 后端。普通 App 仍可用 maps 空洞逐页扫描；这不是本轮新增。
2. **含普通 VMA 的 future-write / RLIMIT 回退范围**：为不先 unmap 普通 VMA、
   也不让内核失败路径清理 ghost 页表，guard 返回 `EEXIST`。单页/无 VMA 的
   future-write 探针已与空洞一致；完整 profile 查询通常包含 App 自身 VMA，
   仍为 `EEXIST`，但它不是无地址空洞信号。
3. **其他文件类型的 `->mmap` 失败**：`do_mas_munmap()` 之后的文件处理器（例如
   ashmem 的大小检查）仍可能让 guard 的 `EEXIST` 与空洞错误不同。复现它们需要
   在 guard 内调用文件处理器或承受已解映射副作用，本轮不这样做。
4. **`arch_validate_flags()`**：arm64 的 MTE 组合检查在 `mapping_map_writable()`
   之前。当前 Pixel 6 不支持 MTE；支持 MTE 的内核需要单独核对。
5. **符号/BTF 缺失**：没有 `may_expand_vm`、`shmem_file_operations` 或相关 BTF
   字段时对应检查关闭，保持旧行为。未知内核不能把本轮设备结果当作认证。
6. **写封印检查顺序**：本轮依赖 6.1.134 的 `mapping_map_writable()` 在
   `do_mas_munmap()` 之前。若某内核把它放到解除映射之后，guard 的提前 `EPERM`
   会保留请求区间内的普通 VMA，而无 ghost 的内核路径会先 unmap 再失败；errno
   相同，但副作用不同。未知内核需要重新核对。
7. **已知地址的匿名固定请求**、非固定 hint 重定位、stack/brk、`copy_vma`、
   `mincore()`、fork 不继承和 bionic 不登记仍是 VMA-less 的固有边界，见
   [第二轮文档](VMA_LESS_FIXED_MMAP_ORDERING.md#残余可观测面)。

## 复现

```sh
make TARGET_COMPILE=aarch64-linux-gnu-
make test
python3 test/run_host_tests.py
```

设备侧需要 `KCLF_SUPERKEY` 和一份 `manual,wake` 驻留载荷：

```powershell
python kpms/kclf/build/sealprobe-20261205/device_test.py --serial <SERIAL>
python kpms/kclf/test/device_memory.py --serial <SERIAL> --clang <NDK>/clang \
    --repeat 2 --threads 4 --rounds 16
```

原生探针源码、构建脚本和原始结果在本地 `build/`，不随仓库提交；设备日志、
APK 签名材料和密钥也不提交。

## English summary

The guard for valid fixed requests runs at `mmap_region()` entry, before the
kernel's own early failures. An ordinary App could therefore compare a
write-sealed memfd fixed mapping (`EPERM` on any hole, `EEXIST` on a
reservation) and locate ghost pages without a payload address. The guard now
reproduces the checks the kernel performs before `do_mas_munmap()`:

- the write-seal predicate from `file::f_mapping` and
  `address_space::i_mmap_writable` returns `EPERM`;
- `may_expand_vm()` is called with the same `count_vma_pages_range()` fallback
  and returns `ENOMEM`;
- a memfd `F_SEAL_FUTURE_WRITE` shared-writable range without ordinary VMAs
  returns `EPERM` instead of letting the kernel's VMA error path free page
  tables over the unlinked ghost leaf.

A real Pixel 6 App self-check with a resident `manual,wake` ghost image now
returns `no_signal_in_range` for modes 1, 2 and 5: all 356 maps holes and the
full 39-bit profile query get `EPERM`. Known-address anonymous fixed mappings
still get `EEXIST`; that residual is inherent to protecting an unlinked leaf.
No VMA, fd, thread, syscall or kernel object is added.
