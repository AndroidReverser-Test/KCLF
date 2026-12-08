# KCLF 1.7.4：VMA-less 冗余设计优化

日期：2026-12-08。以工作区现有 1.7.3 为基线，修改 allocator、MM 生命周期封装及其内部调用方。此前已有的兼容性修改和 README／docs 删除状态保留。正式产物是 [kclf.kpm](kclf.kpm)。

## 完成的优化

- **每页只保留一份物理地址。** `kclf_ghost_leaf` 删除 `pa`，保护属性变更从 `value & ghost_pa_mask` 提取 PA。每页记录从 24 字节减为 16 字节。现有初始化检查继续拒绝超过 48 位 PA 和 LPA2，因此此提取规则没有扩大硬件支持范围。
- **合并块分配及所有权。** 每块使用一个 `vzalloc(payload + leaf records)`，元数据放在完整 payload 页之后，仅前 `npages` 页进入目标页表。删除单独的 leaf 分配、指针、清零和释放分支；地址由块的 `kva`、页数计算。块描述符从 32 字节减为 24 字节，回滚和正常释放均只释放一个分配。
- **取消无效初始化及重复排序。** 扩容仅复制已使用的描述符，每个新描述符在增加 `nchunk` 前初始化，不再清零整个容量后覆盖前缀。安装完成只排序新增后缀，保持原有已排序前缀。
- **收敛状态来源。** 已安装 hook 位同时作为能力判断和撤销记录，移除 `ghost_yield`、`ghost_adjust`、`ghost_unmap_hooked` 等重复标记。`defer` 从已验证的 `do_munmap` 指针得出；brk 参数位置从参数数量得出；area 目标表仅保存撤销所需地址。原日志字段继续输出，由单一状态计算。
- **收敛生命周期字段。** notifier 注册成功是发布 reservation 的前提，仅在 reserve 失败处理保留局部 `registered`；正常 release 固定注销一次。一次性页表释放令牌以 `pass_end == 0` 表示无效，删除额外布尔值。
- **统一重复逻辑。** 三处 extent 覆盖判断共用 `ghost_extent_overlap`，两处 TLB gather／页表释放／finish 共用一个旧、新 ABI 封装。
- **移除无效内部参数。** 删除未被使用的 `near` 参数及仅内部使用的 `kclf_ghost_near` 接口，更新 exec、manual、TLS 和测试调用方。这是内部 C 接口调整，KPM 控制命令不变。

固定的 spans 视图、busy 引用计数和 MUTATING／RETIRING 状态继续保留：chunk 数组可以在 mmap 写锁外扩容，MM 回调需要另一份在锁内发布、地址稳定的覆盖视图。`dead`、`unmapped`、`detached` 分别表示退出通知完成、页表撤销完成、所有权转交，也不能合并。

## 正确性与兼容性修复

安装失败且随后的页表回滚也失败时，保留的 PTE 可能尚未发布到 spans。现在在释放 mmap 锁前标记整个 reservation 仍被持有，避免遗失覆盖信息；后备内存保持到成功撤销。修改前副本能复现这一缺陷，见 [回归前日志](build/vma-less-20261208/regression-before.log)，修改后相同故障模型在三种页大小和两种回调 ABI 下均通过。

`apply_to_page_range` 回调只接受 BTF 验证结果，删除按版本猜测的回退，并在每次 compat 初始化时重置缓存。原注释和 5.4 模拟配置误将 ABI 变化点写成 5.8；上游 [5.0 memory.c](https://raw.githubusercontent.com/torvalds/linux/v5.0/mm/memory.c) 包含四参数回调，而 [5.4 memory.c](https://raw.githubusercontent.com/torvalds/linux/v5.4/mm/memory.c) 已是三参数。测试已纠正 5.4 配置并新增 5.0 配置。厂商回移植仍以实际 BTF 为准。

初始化还补齐 `get_task_pid`／`put_pid` 成对能力检查。每个必需 hook 安装失败、可选 hook 失败、回收线程创建失败及 PID 引用获取失败均验证完整回滚；可选能力安装失败不会残留启用标记。

PA 的提取与现有支持范围内的 arm64 描述符一致，参见 [5.4 pgtable-hwdef.h](https://raw.githubusercontent.com/torvalds/linux/v5.4/arch/arm64/include/asm/pgtable-hwdef.h) 和 [6.1 pgtable-hwdef.h](https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/pgtable-hwdef.h)。

## 可复现收益

以下是执行生产 allocator 的 host 计数及结构体大小，不是整个加载流程的耗时提升。

| 项目 | 修改前 | 修改后 |
| --- | ---: | ---: |
| 每页 leaf 记录 | 24 B | 16 B（减少 33.3%） |
| 每个 chunk 描述符 | 32 B | 24 B（减少 25%） |
| 每块 payload＋元数据分配 | 2 次 | 1 次 |
| 已有容量时，新增三个块的分配调用 | 6 次 | 3 次 |
| 4 KiB 页、1 MiB 满块的 leaf 请求量 | 6144 B | 4096 B |
| 正式 KPM 文件大小 | 278296 B | 277424 B |

4 KiB 页下，1 MiB 满块的元数据页取整由两页变为一页。16／64 KiB 页下，元数据通常仍占一页，主要收益是分配次数及记录大小下降。合并分配会清零元数据所在尾页；没有测量不同内存初始化配置的端到端耗时。

`ghost_bytes` 和 256 MiB 全局上限继续统计目标后备页，不含元数据、页表及分配器开销，与原接口语义一致。

## 验证记录

严格 AArch64 GCC 构建通过，启用 `-Wall -Wextra -Werror`；完整强制重编译得到相同二进制哈希。26 个主机套件全部通过，使用现有 ASan／UBSan。专项覆盖：

- 4／16／64 KiB 页，三参数／四参数页表回调，旧／新 gather ABI。
- 脏 vmalloc 数据、逐个分配失败、分配重试、块扩容和跨块访问。
- 每个已安装 PFN 仅指向 payload，元数据尾部不进入用户页表。
- PROT_NONE／R／RX／RW 往返、PA 保持、外部 PTE 所有权检查、安装及回滚双重失败。
- 5.0、5.4、5.10、5.15、Android 5.15、6.1、6.6、6.12 的八个 ABI 模型及初始化失败回滚。这些是模拟接口配置，不是八个已启动内核。
- 当前设备重新读取的 5,636,966 字节 BTF，通过生产初始化逻辑的 host 校验。

设备为 Pixel 6、Android 14、Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`、4 KiB 页。

| 场景 | 结果 | 记录目录 |
| --- | --- | --- |
| VMA-less manual，8 MiB BSS | 5 次加载／卸载、失败文件回收、驻留镜像进程退出回收通过 | `build/compat-7e6e69ed3ec8/` |
| linker，共用 VMA-less 临时区 | 3 次加载／卸载及失败回收通过 | `build/compat-c1ba556d5b63/` |
| 并发内存回归 | 3 轮，每轮 4 线程 × 32 次操作通过；每轮结束 VmPTE 均为 104 KiB | `build/kclf-memory-af521a31222d/` |
| TLS | 77 项断言通过，含原生测试进程和测试 APK 的八线程访问、复用、拒绝提前释放、key 耗尽回滚、退出回收 | `build/kclf-tls-95cd36cecb08/` |
| 强制关闭 BTF，默认初始化回退 VMA | manual 3 轮，8 MiB BSS，通过 | `build/compat-07769249c8f7/` |
| 显式 vma-only | manual 2 轮，8 MiB BSS，通过 | `build/compat-e935c74c6733/` |

TLS 测试最初固定要求 native TLS，但当前设备的修改前、后模块都使用已有 pthread-key 回退，两个严格 native 测试均在同一断言失败。记录分别位于 `build/kclf-tls-317b147ffa45/` 和 `build/kclf-tls-7cfc5526e431/`。测试工具新增显式 `--expect-tls pthread-key`，检查实际回退契约；默认仍严格要求 native。当前设备没有完成 native TLS 加载路径的端到端认证，独立 native TLS runtime fixture 已通过。

各轮清理均完成，最终 `ghost_bytes=0 ghost_busy=0`、镜像注册表为空、quiesce 完成后测试模块已卸载。未发现新增 BUG／WARNING／Oops／panic；boot ID 和 SELinux 模式保持不变。

**兼容性边界：**保留 Linux 5.x／6.x 的运行时 ABI 适配；BTF、符号或硬件能力不足时，默认初始化使用原有普通 VMA 回退。无法验证的接口不会猜测调用。真实 5.x、其他 6.x、16／64 KiB 设备仍需实机验证，不能据此声称所有厂商内核的 VMA-less 后端均可用。

## 复现及产物

Linux／WSL，在模块目录执行：

```sh
make -B -j4 TARGET_COMPILE=aarch64-linux-gnu-
python3 test/run_host_tests.py
```

设备生命周期测试使用 `test/device_compat.py`：`--mapping ghost --backend manual --repeat 5 --bss-mib 8 --exit-resident`。无 BTF 变体使用 `--mapping fallback --expect-btf 0`；显式普通 VMA 使用 `--mapping vma`。TLS 测试使用 `test/tls/device-test.py --expect-tls pthread-key --repeat 2`，另传设备 serial、KPM 和已构建 fixture 路径。密钥只通过 `KCLF_SUPERKEY` 环境变量传入。

正式模块 SHA-256：`b9de6450be8782af40f872af161b3904cbe3b623c293ddf2844e99d5530ee5ad`。

[审计目录](build/vma-less-20261208/)保存本轮修改前源码、增量补丁、主机日志、设备日志索引、当前设备 BTF、正式模块副本及无 BTF 测试构建。`manifest.json` 记录源码和产物哈希；`changes.patch` 仅包含相对于本轮开始时工作区的修改。
