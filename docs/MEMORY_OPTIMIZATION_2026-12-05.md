# 内存机制审计与优化（2026-12-05）

## 结果与范围

本轮在已有未提交修改上继续完成 VMA-less 后端重构及调用方修复，保留原方案。
最终源码已构建，22 个主机测试套件和当前 Pixel 6 的完整设备回归通过。
实现目标覆盖 Linux 5.x/6.x 的已知 ARM64 ABI；实际能力不满足时使用既有 VMA 后端。
这不是所有 5.x/6.x 厂商内核的兼容认证。

工作区基线 HEAD：`645bcfff6f39e982e7b9e423934498105160531a`。
接续前源码和差异备份在 `build/memory-complete-20261205/`，不覆盖用户其他修改。
代码没有提交或发布。当前结构说明见 [VMA-less 内存后端](VMA_LESS_MAPPING.md)，
机器可读证据见 [证据索引](EVIDENCE_MEMORY_2026-12-05.json)。

最终普通构建：`kclf.kpm`

```text
SHA-256 1ee8abded585d2322ad5a3f1492ef1f2e80494e1f4cb40bb48d92db0f186506c
```

回退验证构建：`build/memory-complete-20261205/fallback/kclf.kpm`，
仅为测试定义 `KCLF_TEST_NO_BTF` 和 `KCLF_TEST_NO_NOFAULT`。

```text
SHA-256 158928cb2d34936eb9567a175e34a19cf43bfa52cbc85df5afd94987cd4e837d
```

## 框架及分配路径

`kclf.c` 管理控制请求、worker 和 task_work；worker 借用目标 mm 完成 ELF 准备。
`kclf_manual.c` 分配 PT_LOAD 镜像、处理重定位、TLS 和依赖；`kclf_exec.c`
分配临时参数/栈、生成跳板、在 EL0 执行构造/析构并处理完成与清理。
`kclf_ghost.c` 管理 reservation、分块 backing、leaf 所有权和别名访问；
`kclf_ghost_mm.h` 管理 mm 生命周期、ABI 校验及 MM guards。

每个 reservation 有明确状态与访问 pin。backing 在 mmap 写锁外分配，随后按 chunk
安装 PTE；所有失败路径保留调用方可追踪的句柄。正常释放依次清 owned PTE、完成
用户 TLB 失效、回收空页表、同步注销 notifier、归还 backing，最后才复用槽位。
目标线程退出只触发所有权移交，不能代替整个共享 mm 退出的证明。

## 对照原审计

[原审计](VMA_LESS_MEMORY_AUDIT_2026-12-04.md)保留当时源码的问题编号和证据。

| 项 | 已实现的修复 | 验证方式 |
| --- | --- | --- |
| G01 TLB 与释放顺序 | 清 PTE → TLB 同步 → vfree；比较预期 PTE，不覆盖外来条目 | host 释放钩子验证无可达 PA、无脏 TLB |
| G02 回滚所有权 | 只撤销本次 first chunk 之后的新增安装，失败块退还预算 | 分配/PTE 安装逐点失败，保留早先高地址块 |
| G03 槽位复用 | MUTATING/RETIRING 与 FREE 分离，最终释放后才复用 | busy pin、失败释放、共享页表与重复安装测试 |
| G04 引用计数 | put 无需再次抢锁；discard 非阻塞移交；reaper 等访问结束 | 锁竞争、busy release、detached 延迟回收 |
| G05 地址所有权 | 查完整 VMA/PTE；MM guards 保护选址、fixed、stack/brk、VMA 建立与页表释放 | 未驻留 VMA、hint、fixed、mremap、邻近 unmap 及真机并发 |
| G06 mm 生命周期 | notifier 持 mm_count，操作短暂持 mm_users；最终 mm release 清映射后回收 | shared-mm 模型、App 退出/取消、TLS NODELETE 目标退出 |
| G07 mm 匹配 | access/protect 在当前 mm 中查找并 pin；删除返回未 pin 句柄的 find 接口 | 不同 mm 相同 VA、越界跨窗口、并发 pin |
| G08 ABI/页属性 | BTF 验证宽度/偏移/原型；PFN/MAIR 校验；新旧 callback/gather/brk/选址 ABI | 六组 ABI profile、真实设备 BTF、4K/16K/64K 模型 |
| G09 权限/边界 | PROT_NONE 描述符、非法权限拒绝、复制前验证完整 span | null/overflow/hole/跨 chunk/读保护测试 |
| G10 资源收敛 | 回收空表并保护共享表；失败块不占预算；全局配额；quiesce 等线程真实退出 | hook 安装失败回滚、预算边界、VmPTE/ghost 计数及卸载测试 |

PTE 操作重新走当前页表，避免直接解引用过期的缓存 PTE 指针。若出现所有权异常，
返回 ESTALE 并保留句柄/配额；不能为了“归零”释放仍可能可达的页。shutdown 对未排空
对象返回错误，不再无限循环。该隔离行为保留诊断，不能被解释为异常资源已成功回收。

## 本轮复现并修复的问题

最初的 4 线程测试卡在 loader，后续清理剩余 20480 字节
（`build/kclf-memory-a1d07abcc695`）。后续发现设备 boot ID 改变；设备报告
`shutdown,userrequested`，pstore 为空。因此没有证据把该重启判定为本模块 kernel panic。
最初超时现场未保留足够线程栈，不能声称已从那个现场证明唯一根因。

缩小到单线程后，明确复现 mmap 普通 hint 返回正在执行的 ghost code_page。
只 hook `get_unmapped_area` 不足以覆盖该 Android 内核的实际调用路径；LTO 内联
分发函数是与现象一致的解释。新增架构和可用文件选址回调保护后，同一测试通过。
最终又在 mmap_region / 可用的 __mmap_region / copy_vma 添加范围检查，防止
定制文件回调造成重叠。新增测试不只检查返回码，还校验原映射数据和后续回收。

另一次卸载明确记录 `Voluntary context switch within RCU read-side critical section`，
调用栈指向 kthread_stop（`build/kclf-memory-a30640321f2a/dmesg-after.txt`）。
旧 KP 的卸载入口可能持 RCU，因而 quiesce 改成要求空闲线程自行返回，再利用保留的
PID 引用确认内核已经将其脱离 PID 表。主机测试覆盖“线程函数返回、PID 尚未脱离”
的间隙；控制器轮询到 idle 后，exit 不再等待运行中的 helper。

设备测试现在在清理之前保存目标线程状态、syscall/stack 和 dmesg，失败时仍保存证据，
并只终止本次运行且可执行文件路径匹配的 native fixture。

## 效率变化与成本

- 每个 ≤1 MiB chunk 一次 apply_to_page_range；4K 页下 1 MiB 为一次入口调用，
  主机测试明确断言跨两个 chunk 只有两次调用。内核仍需处理每个 PTE。
- backing/元数据在 mmap 写锁外分配，减少目标 mm 的锁占用。
- chunk 二分定位和完整跨度预检；非故障访问不睡眠，可睡眠访问对 EAGAIN 有界重试。
- ≤32 页采用按 VA 的广播 TLB 失效，更大区间才全局刷新；别名写入进行 cache 同步。
- reaper 仅在有 detached 对象时扫描；与 ghost 无关的 mm 不获取注册表锁。
- 默认 backing 总配额 256 MiB；元数据和内核页表页另计，vmalloc 对小分配存在页粒度开销。

上述是算法和调用次数的优化。未执行同负载的优化前后延迟基准，因此不宣称总吞吐量
提升某个百分比，也不宣称此后端比标准 mmap 更快。

## 最终版本验证

设备：Pixel 6 / Android 16 / ARM64 / 4K 页 / 39 位用户 VA /
Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739` / SELinux Enforcing。
所有普通构建测试使用上面的同一 SHA-256，远端已推送文件再次校验。

| 验证 | 结果 | 本地证据目录或日志 |
| --- | --- | --- |
| 严格警告构建 | 通过 | `build/memory-complete-20261205/build-final.log` |
| ASan/UBSan 等 22 主机套件 | 全部通过 | `build/memory-complete-20261205/host-final.log` |
| 实际设备 BTF 初始化 | 通过，hooks=5f | `build/memory-complete-20261205/device-btf-final.log` |
| 并发内存：4 线程 × 64 轮 × 10 次 | 通过 | `build/kclf-memory-40f14eb7fe96` |
| manual tmp，Repeat=3，全套 App 生命周期 | 通过 | `build/kclf-app-84d90f8aaebb` |
| manual 普通文件 non-dumpable，Repeat=3 | 通过 | `build/kclf-app-78602e20f932` |
| linker，Repeat=3 | 通过 | `build/kclf-app-89c65520533c` |
| TLS native/App，Repeat=2 | 77 assertions 通过 | `build/kclf-tls-0f4f7379a118` |
| 无 BTF / 无 nofault，VMA/poll，Repeat=3 | 通过（独立测试构建） | `build/kclf-app-47d08e5cc82b` |

并发负载轮换 private anonymous、shared anonymous、memfd shared，测试普通 hint、
MAP_FIXED/NOREPLACE、mremap 扩展、MREMAP_FIXED 覆盖拒绝、邻近 munmap 和 ghost
地址 munmap。每次加载后 ghost_bytes=0/ghost_busy=0，10 次的 VmPTE 都为 96 KiB。
这表明该工作负载没有观察到累积表页增长，不是全系统内存泄漏的数学证明。
所有最终设备测试均确认 boot ID 与 SELinux 模式不变，保留的内核日志没有新增
BUG/WARNING/Oops/panic；测试模块均在 quiesce=idle 后卸载。

## 兼容性与仍需验证的条件

- 主机 ABI profile 为 5.4、5.10、5.15、6.1、6.6、6.12；4K/16K/64K 模型均通过。
  没有当前版本的 5.x、16K 或 64K 真机测试，不能用模拟替代认证。
- 未知/不匹配 BTF 原型、缺失符号或不支持的页表格式关闭 ghost。已有 VMA 后端继续工作；
  这属于能力选择，不是放弃现有方案。测试验证了无 BTF/no-fault 的完整回退路径。
- 无 VMA 的映射不自动继承 fork，不具备标准 mmap 的 GUP、rmap、swap、COW、
  共享 futex 等全部语义。调用方必须遵守模块生命周期和既有执行边界限制。
- 厂商额外的映射路径、LPA2/更宽 PA、特殊页表配置仍需独立适配与设备回归。
- KernelPatch 的 hook trampoline 回收和模块卸载同步是外部依赖。旧宿主可能忽略
  exit 返回错误；必须先排空得到 quiesce=idle。本轮未修改父仓库的宿主加载器，
  也不能用分配器测试证明该宿主所有 hook 并发解除路径安全。

## 核验过的上游依据

- notifier 的 mm_count 与注销/最终 release 顺序：
  [Linux 5.4 mmu_notifier.c](https://raw.githubusercontent.com/torvalds/linux/v5.4/mm/mmu_notifier.c)。
- free_pgd_range 的 floor/ceiling 和页表回收边界：
  [Linux 6.1 memory.c](https://raw.githubusercontent.com/torvalds/linux/v6.1/mm/memory.c)。
- mremap 的扩展/迁移选址与 copy_vma 调用关系：
  [Linux 6.1 mremap.c](https://raw.githubusercontent.com/torvalds/linux/v6.1/mm/mremap.c)、
  [Linux 6.12 mremap.c](https://raw.githubusercontent.com/torvalds/linux/v6.12/mm/mremap.c)。
- 新旧 get_unmapped_area、brk、mmap_region/copy_vma：
  [Linux 5.4 mmap.c](https://raw.githubusercontent.com/torvalds/linux/v5.4/mm/mmap.c)、
  [Linux 6.12 mmap.c](https://raw.githubusercontent.com/torvalds/linux/v6.12/mm/mmap.c)、
  [Linux 6.12 vma.c](https://raw.githubusercontent.com/torvalds/linux/v6.12/mm/vma.c)。
