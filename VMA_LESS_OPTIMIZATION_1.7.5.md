# KCLF 1.7.5：VMA-less API 与线程简化

日期：2026-12-08。在工作区现有 1.7.4 的基础上继续优化，正式产物为 [kclf.kpm](E:/KernelPatch/kpms/kclf/kclf.kpm)。已有修改及 README／docs 删除状态保持原状。

这次完成两项调整：移除逐页 `vmalloc_to_pfn()` 依赖，以已有的 KernelPatch 页表接口按叶表读取映射；将独立的回收线程并入现有工作线程，统一创建、退出和 PID 引用管理。

| 项目 | 1.7.4 | 1.7.5 |
| --- | --- | --- |
| 正常模式的模块工作线程 | `kclf-prep`、`kclf-reclaim` 两个 | `kclf-worker` 一个 |
| 回收线程专属状态 | task、PID、stop 标志及退出循环 | 删除，复用共享服务 |
| `vmalloc_to_pfn` | 符号解析、BTF 原型要求、每页调用 | 全部删除 |
| 4 KiB 页、1 MiB 块的物理地址查询 | 256 次 PFN 查询，另加 1 次别名页表遍历 | 1～2 次页表遍历，随后在叶表内读取 |
| 16 KiB 页、1 MiB 块 | 64 次 PFN 查询，另加 1 次遍历 | 1～2 次遍历 |
| 64 KiB 页、1 MiB 块 | 16 次 PFN 查询，另加 1 次遍历 | 1～2 次遍历 |
| KPM 文件大小 | 277,424 字节 | 276,008 字节 |

上述遍历数量只描述别名物理页信息的收集，不包含目标用户页表的安装、校验和 TLB 操作，也不代表整个加载过程的耗时比例。每个叶子仍逐项验证和保存。

从整个 KPM 的内核符号依赖看，实际删除的是 **`vmalloc_to_pfn` 这一个 API**。VMA-less 后端不再直接使用 `kthread_create_on_node`、`kthread_should_stop`、`kthread_stop`、`wake_up_process`、`msleep`、`get_task_pid`、`put_pid` 这七个生命周期接口；共享工作线程仍需要它们，不能将这七个接口计为整个模块的依赖减少。

实现位于 [kclf_ghost.c](E:/KernelPatch/kpms/kclf/kclf_ghost.c)、[kclf_ghost_mm.h](E:/KernelPatch/kpms/kclf/kclf_ghost_mm.h)、[kclf.c](E:/KernelPatch/kpms/kclf/kclf.c) 和 [kclf_internal.h](E:/KernelPatch/kpms/kclf/kclf_internal.h)。

- `ghost_alias_leaves()` 只访问调用者仍持有的 vmalloc 分配。每批先通过现有 `pgtable_entry()` 定位，确认 PAGE 描述符后，按当前叶表剩余条目数限定读取范围。跨表重新定位，不手写另一套多级页表遍历。
- 每页检查描述符类型、普通 write-back 内存属性和非零物理地址，并保留该页自己的属性。支持非连续 PFN；不把前一页的属性作为整块模板。只读取 payload 的 `npages`，不把尾部元数据映射给用户。
- BLOCK、无效页、设备内存和零 PA 都会进入现有失败回滚。继续拒绝超过 48 位 PA 和 LPA2；首次映射的 nofault 端到端检查保留。
- 共享线程在每次准备／回滚之前及退出前执行 `kclf_ghost_reap()`。回收发生在可睡眠上下文，位于借用 mm、凭据覆盖、RCU 和注册表锁之外。准备重试也会经过回收。
- `kclf_worker_running()` 表示维护服务已建立；`kclf_worker_available()` 仍表示后台准备能力。缺少准备所需的可选接口时，目标线程继续负责准备，共享线程继续负责回收。
- 初始化先创建共享服务，再启用 VMA-less。若线程生命周期能力不足，VMA-less 不启用，并保留普通 VMA 后端。卸载继续要求资源归零以及 PID 从内核任务表脱离，不能仅凭线程函数返回或 stop 标志判断完成。

共享线程的取舍是：一次耗时较长的准备会延后其他已退出目标的后台回收。相关资源在此期间继续保留所有权，待该次准备结束后释放；不承诺固定的回收延迟。空闲轮询间隔仍为 20 ms，少了一条独立轮询线程。

兼容判断仍依赖经过验证的 BTF 原型和实际页大小，保留旧／新 page callback、TLB gather／finish ABI，以及 5.8 之前的 `use_mm`／`unuse_mm` 配对回退。不了解的内核布局不以版本号猜测。

主机验证使用 GCC 严格告警构建及 ASan／UBSan，全部 26 组测试通过。新增和更新的重点覆盖：

- 4／16／64 KiB 页分别跨三个叶表读取 515／2051／8195 个非连续物理页，确认恰好三次定位；检查每页属性及尾部元数据边界。
- 在批首、批内、跨表处注入无效、BLOCK、设备属性和零 PA；验证失败前未发布用户 PTE、分配计数归零且重试成功。
- 八组 BTF 模型：5.0、5.4、5.10、5.15、Android 5.15、6.1、6.6、6.12；模型已移除 `vmalloc_to_pfn`，符号 mock 也禁止解析它。另以当前设备的 BTF 验证初始化。
- 分别移除十项准备接口，确认维护服务仍能回收；分别移除八项线程生命周期接口，确认初始化拒绝；覆盖线程创建失败及 PID 引用失败的清理。
- 确认资源未释放时 quiesce 不停止共享线程，准备重试不饿死回收，回收不进入借用 mm／凭据／RCU 上下文，退出仍等待 PID 脱离。

真机为 Pixel 6、Android 14、内核 `6.1.134-android14-11-g66e758f7d0c0-ab13748739`、4 KiB 页。下列七组运行全部通过：

| 场景 | 证据目录（位于 `build/`） | 结果 |
| --- | --- | --- |
| ghost + manual，5 次加载释放，8 MiB BSS，常驻后退出 | `compat-0936d51599c9` | 单共享线程；退出后 backing 与 registry 归零 |
| 缺少 `access_remote_vm`，3 次加载释放，8 MiB BSS，常驻后退出 | `compat-476205a9d443` | `prep=task`；ghost 继续可用；共享回收完成 |
| 并发内存操作，3 轮 × 4 线程 × 32 次 | `kclf-memory-86560702eb4c` | 每轮结束 VmPTE 均为 104 KiB |
| TLS 原生测试进程和测试 APK，2 轮 | `kclf-tls-5fcc36aef8cc` | 77 项断言；使用设备现有 pthread-key 回退 |
| ghost + linker，3 次加载释放 | `compat-66f571f5fba4` | transient 映射和卸载正常 |
| 无 BTF，默认 VMA 回退，3 次 manual 加载释放 | `compat-bf15139c3080` | `ghost=off`，回退正常 |
| 显式 `vma-only`，3 次 manual 加载释放 | `compat-da186674107d` | 普通 VMA 路径正常 |

各组检查均未发现新的内核 BUG／WARNING／Oops／panic，boot ID 与 SELinux 模式未变，测试模块已卸载。TLS 的 pthread-key 选择是设备既有行为，本次没有声称修复或通过原生 TLS 注册要求。

**验证范围：** 5.x 及其他 6.x 目前通过 ABI 模型与失败回退测试；没有相应实体设备。16／64 KiB 页也只完成主机模拟。以上结果不等于所有内核版本和厂商配置的真机认证。

可复现命令（WSL／Linux，在模块目录）：

```sh
make -B -j4 TARGET_COMPILE=aarch64-linux-gnu-
python3 test/run_host_tests.py
```

设备脚本 [test/device_compat.py](E:/KernelPatch/kpms/kclf/test/device_compat.py) 新增可选的 `--expect-prep worker|task`，同时验证只有一个共享服务线程。维护服务专用测试变体以 `CFLAGS=-DKCLF_TEST_NO_WORKER_PREP` 构建，模拟缺少 `access_remote_vm`；无 BTF 变体使用 `CFLAGS=-DKCLF_TEST_NO_BTF`。正式 KPM 不启用这两个宏。密钥只通过进程环境传入，不写入证据文件。

正式 KPM 已强制重编译并逐字节比对一致，SHA-256 为：

```text
f3a428380eda44121e6cbd964b08c88f0b215586380538b6b37d3322cded3d9d
```

本轮增量补丁、修改前快照、构建日志、测试日志和哈希清单位于 [build/vma-less-api-1.7.5](E:/KernelPatch/kpms/kclf/build/vma-less-api-1.7.5)。增量以本轮开始时的工作区为基准，便于区分已有改动。
