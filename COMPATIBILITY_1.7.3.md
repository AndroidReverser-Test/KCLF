# KCLF 1.7.3：内核 API 封装与 manual VMA 映射优化

日期：2026-12-07—2026-12-08。修改以当前目录的 1.7.2 实现为基线，范围是 KCLF 内调用内核 API 的申请、映射、读取和回收封装。产物为 `kclf.kpm`。没有修改工作区外的 Android 内核，也没有修改 KernelPatch 核心。

## manual 内存申请与映射

`kclf_manual.c` 中的 `map_reserve`、`map_fixed`、`map_segment` 现在使用以下约束：

- **申请前校验。** 验证 4/16/64 KiB 页、ELF 区间、页对齐、p_align、长度与地址上限。已有映射记录时返回 EBUSY；没有成对的申请／释放 API 时不申请。
- **准确计算对齐余量。** 内核返回页对齐地址，额外对齐空间只需要 `alignment - page`。相同布局下，每个普通 VMA 镜像比原实现少预留一页虚拟地址空间，既有 PROT_NONE 前导区继续保留。
- **固定地址映射受所持区间约束。** `map_fixed` 显式接收镜像所有者，检查页对齐、非零长度、文件偏移、地址溢出及 W+X 权限。请求超出该镜像预留区时，调用内核之前即失败。
- **非零 ELF 起始虚址。** 使用 `bias + high` 校验实际段末端，不再用 `bias + (high - low)` 代替；每段再次检查实际地址在所持区间内。
- **减少重复清零。** 私有可写段只显式清理文件页内的 `.bss` 部分；完整匿名页依赖内核提供的初始零值。纯 `.bss` 无须重复写零。只读／可执行段的文件页尾部仍完整清零。
- **回收保留所有权。** 维持申请成功后立即记录地址／长度、成功 unmap 后才清除记录的规则。新增故障测试验证：第二段 mmap 失败、写入失败或 unmap 被中断时，不会丢失可重试的映射记录。

这条路径继续使用 `vm_mmap`／`vm_munmap`，不直接依赖 VMA 红黑树或 Maple Tree 的内部布局。5.4 和 6.1 中 `vm_mmap` 的最后一个参数均为字节偏移，由包装函数转换为页偏移；实现参考 [Linux 5.4 mm/util.c](https://raw.githubusercontent.com/torvalds/linux/v5.4/mm/util.c)、[Linux 6.1 mm/util.c](https://raw.githubusercontent.com/torvalds/linux/v6.1/mm/util.c)。文件末尾不足一页的 `.bss` 需要单独处理，参见 [Linux 6.1 ELF 加载器的 padzero](https://raw.githubusercontent.com/torvalds/linux/v6.1/fs/binfmt_elf.c)。

### 可复现的工作量变化

`test/test_manual_mapping.py` 直接执行生产映射函数并统计写入。下表用 8 MiB memsz、100 字节文件内容、页内偏移 37 的可写段；旧次数按原 256 字节循环计算，新次数由测试实际统计。

| 页大小 | 原显式写零调用 | 新显式写零调用 | 新写零字节 |
| --- | ---: | ---: | ---: |
| 4 KiB | 32,768 | 16 | 3,959 |
| 16 KiB | 32,768 | 64 | 16,247 |
| 64 KiB | 32,768 | 256 | 65,399 |
| 纯匿名 `.bss`，上述三种页大小 | 32,768 | 0 | 0 |

这是冗余写入量的减少，不是端到端耗时提升倍数；镜像所需的 `.bss` 容量、后续访存和既有预取策略仍然存在。共享文件映射的 `.bss` 初始化不使用这一私有映射优化。

## 其他兼容性与健壮性修复

1. 有 BTF 锁偏移但缺失 down_read/up_read 时，可以选择完整的 mmap_read_lock/unlock 包装函数对；获取和释放始终选择同一实现。
2. `pt_regs` 不仅检查字段偏移，也检查寄存器数组、SP、PC、PSTATE、orig_x0、syscallno 的实际存储宽度。
3. 内核准备线程读取 HWCAP 时，procfs 回退指向目标 `/proc/<tgid>/auxv`；支持短读并保留 EACCES、EFAULT 等原始错误。
4. maps 和 provider 文件读取检查返回长度与文件位置推进，拒绝零进展、倒退、跳跃及超额返回。单条 maps 记录有 64 KiB 消费上限，避免异常输入导致不终止循环。
5. 超长映射路径不再截断后作为另一个文件路径使用；地址和权限仍可保留供枚举使用。
6. VMA 枚举允许恰好 16,384 个条目；只有第 16,385 个才返回 E2BIG，最后一个条目的回调结果也能正常返回。

BTF 成员校验遵循 [BTF 类型和成员编码](https://docs.kernel.org/bpf/btf.html)。厂商回移植可能改变 ABI，因此版本标签测试不能代替设备验证。

## 验证

严格 AArch64 GCC 构建通过，启用 `-Wall -Wextra -Werror`；26 个主机套件全部通过，现有测试使用 ASan／UBSan。覆盖 4/16/64 KiB、对齐与非零 low、W+X 拒绝、边界及分配／读取／回收失败。保存的当前设备 BTF 也通过运行时兼容性解析。

新增回归在修改前的副本上复现了：maps 无进展循环超时、provider 错误位置未拒绝、pt_regs 成员宽度未校验、auxv 短读未处理。对应记录位于 `build/compat-hardening-20261207/regression-before/`。该目录是诊断副本，不是发布源码。

最终设备验证：Pixel 6，Android 14，Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`，4 KiB 页。每组均执行 5 次加载／卸载与 1 次不存在文件的失败回收。

| 路径 | BTF / HWCAP | 证据目录 |
| --- | --- | --- |
| manual，共享文件 | BTF / 内核访问器 | `build/compat-ffd9debf44b6/` |
| manual，私有文件＋匿名尾页 | BTF / 内核访问器 | `build/compat-201bf32780bc/` |
| manual，共享文件 | 强制无 BTF / auxv | `build/compat-178c49095bd2/` |
| manual，私有文件＋匿名尾页 | 强制无 BTF / auxv | `build/compat-7920ac7fef03/` |
| linker | BTF / 内核访问器 | `build/compat-46081c9a4a98/` |
| linker | 强制无 BTF / auxv | `build/compat-381758369fc0/` |

合计 **30 次成功加载／卸载、6 次失败回收**。测试库逐字节检查 8 MiB `.bss`，通过外部 memcpy 重定位执行拷贝，并检查构造／析构标记、镜像注册表、目标存活、quiesce 和模块卸载。已保存的 ELF 证据确认设备 libc 的 memcpy 类型为 IFUNC。无新增 BUG/WARNING/Oops/panic，boot ID、SELinux 模式保持一致。测试模块已卸载。

所有设备测试均以 `vma-only` 初始化模块，manual 使用 `keepelf`。**真实 5.x、其他 6.x 以及 16/64 KiB 页设备尚未实测。强制关闭 BTF 只是回退路径验证，不代表 5.x 实机认证。** 本次没有修改或验证 VMA-less 后端的页表分配／释放机制；模块空参数的原有自动选择行为保持现状。

## 构建和复现

在 WSL／Linux 的模块目录：

```sh
make -B -j4 TARGET_COMPILE=aarch64-linux-gnu-
python3 test/run_host_tests.py
python3 test/test_compat.py build/compat-audit-20261207/device.btf
```

设备测试通过环境变量 `KCLF_SUPERKEY` 读取密钥，不写入记录：

```text
python test/device_compat.py --serial <serial> --clang <NDK-clang>
  --kpm <kclf.kpm> --expect-btf 1 --expect-hwcap kernel
  --expect-tmp-backing 1 --backend manual --repeat 5 --bss-mib 8
```

上例是折行展示，实际执行时放在同一行。正常模块以 `kpm load <path> vma-only` 选用本次验证的普通映射路径；卸载前需先取得 `quiesce=idle`。

测试构建可在独立源码副本使用 `KCLF_TEST_NO_BTF`、`KCLF_TEST_NO_HWCAP`、`KCLF_TEST_NO_TMP_BACKING`；这些宏不在正常产物中启用。不同 CFLAGS 的构建需要完整重编译，避免复用旧对象。

正式模块 SHA-256：`e5aad9307c99807cd57bf789a5fc68d81163161974ada69df3c1e9a9ac82ac47`。完整构建日志、来源补丁、清单及各测试构建位于 `build/compat-hardening-20261207/`。
