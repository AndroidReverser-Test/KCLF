# KCLF 1.7.2 通用内存管理与兼容性检查

后续的 1.7.3 内核 API 封装、manual VMA 映射与设备验证见 [COMPATIBILITY_1.7.3.md](COMPATIBILITY_1.7.3.md)。下文保留为 1.7.2 历史记录。

本次完成的是通用解析、临时内存分配和普通 VMA 加载路径的优化与验证。没有优化 VMA-less 隐蔽映射的分配、隐藏或扫描规避机制，也没有完成所有 5.x／6.x 内核的实机认证。版本号更新为 1.7.2；工作区原有 README、docs 删除状态保持不变。

## 实现梳理

| 文件 | 职责与关键约束 |
| --- | --- |
| `kclf.c` | KPM 控制入口、四个请求槽、PID/mm 身份与引用管理、准备工作线程、task_work、完成观察和 quiesce。状态由 armed/preparing/ready/running 转为 done/failed/cancelled。 |
| `kclf_compat.c`、`kclf_btf.h` | 解析内核 BTF，验证布局与部分函数原型；缺少布局时采用 get_task_mm/procfs 回退，缺少关键能力时拒绝操作。 |
| `kclf_exec.c`、`kclf_codegen.c` | 访问目标地址空间、枚举映射、解析系统加载入口、准备临时区域及执行代码、恢复现场、完成后释放临时映射。 |
| `kclf_elf.c` | ELF64/AArch64 的有界解析、动态符号与版本匹配、RELA/RELR/APS2 重定位及 TLS 描述检查。 |
| `kclf_manual.c`、`kclf_file.c` | 文件快照、映射与依赖扫描、符号缓存、初始化/终止调用、TLS 生命周期、镜像注册表和失败回收。 |
| `kclf_ghost.c`、`kclf_ghost_mm.h` | 现有直接页表映射与生命周期处理。此次未修改这些文件；它们仍有独立于普通 VMA 路径的兼容和正确性风险。 |

系统 linker 模式通过目标进程的加载器执行加载/卸载；manual 模式自行解析与重定位，并依赖已驻留的库提供符号。后者并不等价于完整实现 Android linker 的命名空间、CFI、异常和 TLS 析构语义，现有拒绝策略应保留。

## 已落地的修改

1. **VMA 权限表按需增长。** 原先每次新建 manual 镜像固定分配 `16384 × 24 = 393216` 字节并清零。现在从 128 项开始按需增长，空表不分配，每项写入后才计数，扫描结束后立即释放，不再与后续重定位/TLS 临时数据共同存活。上限、遍历失败和分配失败都会释放已持有的表，不返回不完整结果。
2. **符号缓存延迟且合并分配。** 原先无条件分别分配 `8N` 字节值表和 `N` 字节状态表。现在首次解析符号时才分配一个 `9N` 字节区域，状态表是该区域尾部的别名，只清零状态字节，统一通过值表指针释放。只含相对重定位的镜像无需该缓存；状态有效前不会读取未初始化的值。
3. **去掉覆盖前的重复清零。** 文件快照和符号名缓冲区由后续成功的完整读取/复制初始化，不再由框架先 memset。文件读取新增位置推进检查，拒绝零进展、倒退、跳跃、超额返回及提前 EOF。任何不完整快照都不进入解析阶段。这不意味着关闭内核自己的内存初始化配置。
4. **BTF 字段边界加固。** 除结构体总边界外，还检查实际成员存储宽度及每层匿名结构/联合体边界；支持限定符、typedef、数组和 arm64 指针宽度，循环/无效类型引用拒绝使用。BTF 起止地址仅出现一个时拒绝初始化。
5. **写锁成对校验。** 同时具备 down_write/up_write 才允许获取写锁，避免获取后无法释放。
6. **ELF 页对齐边界加固。** 独立检查 program header 数量、页尺寸、地址上限和页对齐后的镜像跨度，防止向上取整溢出或使实际映射突破镜像大小限制。测试覆盖 4/16/64 KiB。
7. **显式普通 VMA 配置。** KPM 初始化参数新增 `vma-only`，不初始化直接页表映射后端。空参数保留原有选择行为；其他非空参数现在返回 EINVAL，此前会被忽略。设备测试使用这一配置，manual 测试同时保留 ELF 头。

## 内存收益及代价

以下来自直接运行生产函数的 host 分配计数测试，单位是请求的缓冲区字节数，不含 vmalloc 元数据、页表和物理页取整，也不是整个加载过程的峰值。

| VMA 数量 | 原权限表 | 新表保留量 | 扩容瞬时峰值 |
| ---: | ---: | ---: | ---: |
| 0 | 393216 | 0 | 0 |
| 1–128 | 393216 | 3072 | 3072 |
| 129 | 393216 | 6144 | 9216 |
| 1000 | 393216 | 24576 | 36864 |
| 16384 | 393216 | 393216 | 589824 |

1,000 项时该表保留量减少 93.75%。在最大项数附近，几何扩容期间新旧表短暂共存，峰值高于旧固定表，这是减少常见情况预分配的代价。表在依赖收集结束后释放，避免继续占用后续阶段内存。没有测得端到端加载速度数据，不能将分配量下降等同于某个耗时提升百分比。

符号缓存从两次分配减为一次；若无需符号解析则从两次减为零。需要缓存时仍保留完整索引语义，理论请求大小仍为 `9N`，收益主要是减少分配调用、页取整和不必要的值表清零。文件快照保留完整副本，避免引入分块解析期间源文件变化的额外语义风险。

## 5.x／6.x 兼容结论

框架以运行时符号/BTF/访问器能力选择路径，而不是使用构建主机的结构体偏移。新的临时分配逻辑继续使用已有 vmalloc/vfree 接口，没有引入 folio、Maple Tree 内部接口或新的内存分配 ABI。

| 覆盖项 | 证据 | 结论边界 |
| --- | --- | --- |
| Linux 5.0–6.18 的选定版本标签 | host `test_compat.py`、`test_symbols.py` | 验证分支与模拟原型，不是启动这些内核实测。 |
| 4/16/64 KiB 页 | host ELF、codegen 测试 | 覆盖边界和生成逻辑；设备只有 4 KiB。 |
| Pixel 6 / Android 14 / 6.1.134 | 普通 VMA 下 linker/manual，各三轮 | 12 次成功加载/卸载，四次不存在文件的失败回收。 |
| 有 BTF / 强制关闭 BTF | 同一设备、分别构建 | 分别验证布局访问和 procfs/get_task_mm 回退；无 BTF 构建不等同于真实 5.x 设备。 |
| 真实设备 BTF | 保存 5,636,966 字节并在 host 解析 | 验证当前设备布局、相关原型与缺失符号回退。 |
| 其他厂商内核、真实 5.x、其他 6.x | 未连接相应设备 | 尚未实机验证，不能宣称全面兼容。 |
| VMA-less 分配和跨版本运行 | 未进行本次设备验证 | 没有完成用户要求的该路径专项优化。 |

上游的 task_work 原型确有差异：5.4 使用 bool 通知参数，6.1 使用枚举，现有代码因此需要区分。参见 [Linux 5.4 task_work.c](https://raw.githubusercontent.com/torvalds/linux/v5.4/kernel/task_work.c) 与 [Linux 6.1 task_work.c](https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/task_work.c)。6.1 内存管理代码使用 Maple Tree，普通路径通过内核访问器/procfs 避免解析其内部树结构，参见 [Linux 6.1 mmap.c](https://raw.githubusercontent.com/torvalds/linux/v6.1/mm/mmap.c)。成员类型、数组及匿名聚合的检查依据 [BTF 格式文档](https://docs.kernel.org/bpf/btf.html)。厂商回移植可能改变这些前提，版本号本身不构成 ABI 证明。

VMA-less 内存不具备普通 VMA 所提供的完整内核管理语义；地址空间退出、共享 mm、撤销映射、页表同步和回收需要单独证明。不能用普通路径成功、单次构建成功或版本标签测试代替这些证明。

## 验证记录与复现

`build/compat-audit-20261207/` 保存构建日志、完整 host 日志、真实设备 BTF 和证据清单。完整主机测试包括已恢复的 `examples/app-self-check`：24 个套件全部通过，使用现有 ASan/UBSan 检查，并加入分配失败、带脏数据的内存、短读及位置不推进测试。没有保留跳过应用自检的临时选项。

设备记录：

| 配置 | 记录目录 |
| --- | --- |
| BTF / manual / keepelf | `build/compat-d32090c986d4/` |
| 无 BTF / manual / keepelf | `build/compat-43b1cf37b567/` |
| BTF / linker | `build/compat-59453b39c1cd/` |
| 无 BTF / linker | `build/compat-55b619878731/` |

每组检查构造/析构次数、请求终态、镜像注册表、目标存活、quiesce 和模块卸载；无新增 BUG/WARNING/Oops/panic 日志，boot ID 与 SELinux 模式保持不变。测试结束后测试模块已卸载。测试不操作第三方进程、不修改设备安全设置，凭据只从测试进程环境读取，不保存到证据文件。

在 Linux/WSL 的模块目录执行：

```sh
make -B -j4 TARGET_COMPILE=aarch64-linux-gnu-
python3 test/run_host_tests.py
python3 test/test_compat.py build/compat-audit-20261207/device.btf
```

独立副本以 `CFLAGS=-DKCLF_TEST_NO_BTF` 构建无 BTF 测试模块，避免不同编译选项复用主目录的旧对象文件。`test/device_compat.py --help` 提供普通 VMA 测试参数，密钥通过 `KCLF_SUPERKEY` 环境变量传入。

主模块 `kclf.kpm` 与 `build/compat-audit-20261207/kclf-1.7.2.kpm` 的 SHA-256 均为 `fa6484391b87438e1980de19bbdd8d86a1342324a4a54b9f9144d71a8dd0d11f`；强制完整重编译后的哈希一致。无 BTF 测试模块 SHA-256 为 `da9da6829a3e86f667f57bb63cebe2bc1031e44f20ffe41a382d7b3c4e1eea2d`。
