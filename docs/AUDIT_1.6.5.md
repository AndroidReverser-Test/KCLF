# KCLF 1.6.5 审计与测试记录

审计日期：2026-11-29（Asia/Shanghai）。范围是独立 `kclf` 仓库的当前源码、
已有未提交的共享后备文件实现、示例及测试。本轮未修改外围 KernelPatch 仓库。
起点为 `dev` / `main` 的 `6632088`；修改前源码、差异及 KPM 保存在
`build/audit-20261129/source-before.zip`、`before-diff.patch` 和 `kclf-before.kpm`。

本轮修复实际复现的生命周期、边界检查和宿主兼容问题，源码版本更新为 1.6.5。
21 组主机测试、严格编译及当前 Android 13 / Linux 5.15.74 设备回归通过。
这不等同于所有 5.x/6.x 内核、厂商回移或页大小均通过认证。

## 实现与规范评价

框架通过 KPM `ctl0` 接收请求，以 PID/mm 标识绑定四个请求槽。准备 worker 借用
目标 mm 和凭据完成映射/重定位，目标线程的 `task_work` 在返回 EL0 时切入生成的
跳板；跳板执行构造或析构函数并发布完成 token，之后由内核回收临时映射。
默认 manual 后端自行解析 ELF 和已驻留依赖，显式 linker 后端调用 bionic loader。
manual 镜像表维护引用、TLS/NODELETE、后备文件和代码槽所有权。

```mermaid
flowchart LR
    A[ctl0 / PID与mm身份] --> B[请求槽]
    B --> C[准备worker或目标task_work]
    C --> D[ELF映射与重定位 / linker入口解析]
    D --> E[目标返回EL0 / 构造与析构]
    E --> F[完成token / 保护与清理]
    F --> G[镜像引用或回收]
```

模块分层、有界解析、明确错误码和严格编译选项是现有优点。`-Wall -Wextra -Werror
-Wformat=2 -Wshadow -Wframe-larger-than=2048` 及内核 ARM64 的寄存器/原子约束均保留。
本轮构建无编译告警，未引入新的原子运行库或用户态 C 库导入。
此前测试对短代码块、双重清理失败、锁竞争及外层宿主 RCU 的模拟不完整；
单凭测试全绿不能认定实现完全符合内核上下文和资源所有权要求。

本轮将资源保留和重试结果写入函数契约，新增测试抽取生产函数而不是重写加载器。
统一 runner 纳入已有 App 自检示例，避免新增测试文件游离于 `make test`。
大型控制/加载文件、部分数值阶段和复杂跨线程状态依然存在维护成本，未作无关大规模重排。

## 修复清单

| 问题 | 修复与证据 |
| --- | --- |
| **高：TLS 代码越界读取。** 私有代码映射复制整页，但汇编代码块远小于 4K，更小于 16K/64K；可能把相邻 KPM 内存复制到目标或触发无效访问 | `kclf_map_file_code` 显式接收实际代码长度，检查 `0 < code_size <= page <= 65536`。旧函数加短代码 fixture 被 ASan 报告 `global-buffer-overflow / READ of size 4096`；新用例覆盖 4K/16K/64K |
| **高：旧宿主 RCU 内睡眠。** 第一次 `ctl0 inject` 延迟创建 kthread，旧 KP 在外层持 RCU；取消/失败引用释放也可能同步 `mmput` | 线程在模块初始化创建；控制路径只发布请求，准备引用通过 `mmput_async` 释放。实机初次回归出现 `rcu_note_context_switch -> __kthread_create_on_node` 警告；修复后完整回归无新增警告 |
| **中：代码槽记录丢失。** 注册表 trylock 失败仍清空请求的 slot，镜像位图却未释放，重复使用后可耗尽槽位 | 释放返回 `-EAGAIN` 且保留双方记录，清理在 image commit 前重试；活映射返回 `-EBUSY`。故障测试覆盖锁竞争、32 次复用和恰好一次 commit |
| **高：代码页回滚失败失去所有权。** 复制或范围检查失败后忽略 `vm_munmap` 返回值 | unmap 失败时通过输出地址保留 VMA，调用方同时记录长度；普通代码页、TLS 和共享代码页都由既有清理路径重试。测试注入复制/范围失败及 unmap 失败 |
| **中：共享布局失败后使用半解析 ELF。** `ke_open` 会清空并逐步填充 object，失败后直接用于私有回退 | 从未修改的源快照重新执行头部与文件布局校验，再进行私有映射；测试覆盖严格拒绝、默认回退、残留映射拒绝回退、文件引用和 staging 失败 |
| **中：文件区间溢出。** 只检查起始偏移，未检查写入终点；代码槽加法可回绕，也未防止代码槽重叠 | I/O 前用减法检查整个 signed `loff_t` 区间；代码槽要求页对齐、文件内有序且互不重叠；补充 UINT64_MAX/INT64_MAX、越界及重叠用例 |
| **中：BTF 校验不完整。** 仅检查 task_work_add 的通知参数；存在但无法解析的函数声明被当作“缺少原型” | 校验 task/callback 指针及 32 位返回值；区分缺少声明和不兼容声明。后者拒绝相应 ABI，不能落入版本号回退；覆盖通知、取消和可选文件接口 |

失败证据在 `build/audit-20261129/before-*.log`。这些是具体反例；主机 mocks
不是对内核 SMP 内存模型、KASAN/KCSAN 或所有厂商配置的证明。

## 跨内核策略与边界

运行时仍按精确符号、BTF 类型/布局、内核访问器和 procfs 回退选择能力；不读取固定
VMA、rb-tree 或 maple-tree 布局。缺失 `find_vma` 时保留经过布局/锁验证的
`find_vma_prev`。页大小及用户地址上限来自运行时 TCR_EL1。
ABI 明显不匹配时拒绝加载或禁用可选能力，不按版本号强行调用。

task_work 的取消接口确实存在不同原型，不能只凭符号名推断：参见
[Linux 5.15 task_work.h](https://github.com/torvalds/linux/blob/v5.15/include/linux/task_work.h)
与 [Linux 6.12 task_work.h](https://github.com/torvalds/linux/blob/v6.12/include/linux/task_work.h)。
TIF 宏不属于 BTF 信息；当前版本选择仍有厂商回移假设，6.16 的位号可核对
[arm64 thread_info.h](https://github.com/torvalds/linux/blob/v6.16/arch/arm64/include/asm/thread_info.h)。

| 维度 | 本轮证据与限制 |
| --- | --- |
| 实机 | 小米 13（fuxi），Android 13，Linux 5.15.74-android13-8，ARM64，4K，SELinux Enforcing |
| 真实 BTF | 当前设备导出 5,610,468 字节；pt_regs=336、task.mm=1312、mmap_lock=104，原型与加锁访问器测试通过 |
| 无 BTF/nofault | 同一台设备单独构建禁用两能力，验证 procfs/mm accessor 与完成 poll；不等于实际旧内核认证 |
| 版本选择 | 主机模拟 5.0–6.18 标签、缺符号和不兼容原型；4.19/7.0 在既定支持范围外拒绝 |
| 页大小 | 4K 实机；4K/16K/64K 的 codegen、布局、TLS 和短代码复制由主机用例验证；16K/64K 真机未验证 |
| 构建宿主 | 用外围 KP 已提交的 `406c85ce79a5e1c19b53be34c04baadc1ec68bc5` 头文件独立重建，与工作区头文件构建的 KPM SHA-256 相同 |

历史 6.1 设备结果见旧审计报告，本轮未连接该设备。仍需满足协作返回边界的 x16
限制；保持 manual 依赖驻留，防止并发 dlclose/文件替换；完整 bionic TLS/JNI、
SVE/SME 和任意异步位置的无损注入不在保证范围内。未知厂商 ABI、mount/PID
命名空间差异和宿主卸载语义仍需单独验证。`quiesce=idle` 是卸载前提。

## 最终测试

构建使用 WSL Ubuntu 24.04 / AArch64 GCC 13.3；Android fixtures 用 NDK
27.0.12077973，APK 用 SDK android-36 / build-tools 36.0.0 重新构建。

| 回归 | 结果 | 本地证据 |
| --- | --- | --- |
| 全部主机用例 | 21 suites，ASan/UBSan 通过 | `build/audit-20261129/host-final.log` |
| 正常/回退/独立 KP 头文件编译 | 严格告警通过 | `build/audit-20261129/build-*.log` |
| 当前设备 BTF | 类型、ABI、布局和缺符号回退通过 | `build/audit-20261129/real-btf.log`、`real-compat.log` |
| manual，Repeat 5 | 214 项断言 | `build/kclf-app-9cc4a3ae60e9/results.txt` |
| linker，Repeat 3 | 175 项断言 | `build/kclf-app-98c183c5da15/results.txt` |
| manual tmp + non-dumpable，Repeat 5 | 238 项断言 | `build/kclf-app-3966dd0084e5/results.txt` |
| 无 BTF/nofault，manual tmp，Repeat 3 | 230 项断言 | `build/kclf-app-5f8fef60489b/results.txt` |
| TLS，Repeat 2 | 66 项断言 | `build/kclf-tls-6fd0a6cc5b95/results.json` |
| 无 BTF/nofault TLS，Repeat 1 | 44 项断言 | `build/kclf-tls-6c5af7f0b839/results.json` |

最终实机共 **967** 项断言通过，包含普通 App 与 native fixture 的构造/析构、
精确目标线程、FPSIMD、排队、取消、重复引用、进程退出、TLS key 耗尽、NODELETE、
删除源文件后的重入、release、排空和安全卸载。六次回归 boot ID 与 SELinux 模式
保持不变，日志中没有新增保留的内核 BUG/WARNING/Oops/panic；四组 App 回归还检查
了新增目标 AVC 及 App 致命崩溃。日志检查是测试窗口内的证据，不能证明设备永无异常。
测试 KPM 已排空并卸载，测试 App 已停止，APK 保留。

初次 `build/kclf-app-52bec50c02db` 回归因 RCU 警告失败，未计入最终通过结果，
原始日志保留。中间构建的通过记录也没有计入最终构建的 967 项。

正常 KPM SHA-256：
`69febb4cfab6eb3aefffcc24aaa039d1341e03ee4825132344facd8fcb8a942d`。
回退 KPM SHA-256：
`216286d8e2ada8d9426efac701ba71353e4fe8db2ec827a1078d2a33ffc6e48d`。
完整产物/测试日志散列见 [证据索引](EVIDENCE_1.6.5.json)。密钥、原始设备日志、
签名文件和二进制不提交 Git。

## 成本与未量化项目

最终 KPM text/data/bss 为 109,752 / 88 / 55,176 字节，文件大小另由 ELF 元数据决定。
为兼容旧宿主，准备线程现在随模块初始化启动；现有空闲 20 ms 轮询仍约为每秒
50 次定时唤醒，70 个 syscall 观察点的开销未重新做全机基准。准备过程仍有 VMA
扫描和依赖解析成本；本轮修复以正确性和失败后可回收为目标，没有声称加载更快。
