# KCLF manual + tmp/shmem 映射布局设计

> **1.7.0 更新（2026-12-04）**：本文描述的 SME（随机 `memfd:` + 每段 `MAP_SHARED`）
> 已不再是默认路径。1.7.0 默认使用 **VMA-less 映射**，目标进程的
> `/proc/<pid>/maps` 中不包含框架建立的映射区间，详见
> [VMA-less 映射实现](VMA_LESS_MAPPING.md)。本文保留为**回落布局**的设计记录：
> 当目标设备无法证明页表后端的前提（BTF 布局、`pgtable_entry`、
> `apply_to_page_range`、`copy_from_user_nofault`）或构建时选择
> `KCLF_GHOST_FALLBACK=1` 时，仍走这里的 SME/私有 memfd 布局。

> **1.6.7 更新（2026-12-03）**：当时的新文件名称改为 `memfd:` + 随机 9–19 个
> 小写 ASCII 字母（`a-z`），共享和私有回退一致。下文设计稿、代码示意及
> 2026-11-29 证据保留当时的 32 位十六进制格式，不代表当前名称。
> 当时的实现与测试见 [1.6.7 兼容性报告](COMPATIBILITY_1.6.7.md)。

> 状态：**已实现**（设计稿 v1 2026-11-29，实现同日完成并真机验证；见第 13 节
> 实现记录）。当前代码是随机 `memfd:<128-bit hex>` + 每段 `MAP_SHARED`
> 最终权限（`r--s` / `r-xs` / `rw-s`），兼容回退路径仍为
> `memfd:<random>` + `MAP_PRIVATE`。
>
> 适用范围：`kpms/kclf` 的 `manual` 后端；模块位于 `/data/local/tmp/`
> 且启用 shmem 后备的模式。普通路径 manual、显式 `linker` 后端不在本文范围。
>
> 观测设备：Pixel 6 / Android 16 / Linux 6.1.134 / ARM64 / 4 KiB /
> SELinux Enforcing。16/64 KiB 只有主机模拟，没有真机认证。

## 1. 问题与结论

实现前的该模式映射是（保留作为回退/对照）：

```text
r--p 00000000  /memfd:libkclfapp_hold.so (deleted)
r-xp 000b1000  /memfd:libkclfapp_hold.so (deleted)
rw-p 000b6000  /memfd:libkclfapp_hold.so (deleted)
```

它已经去掉了 `/kclf:`，但仍与系统映射有稳定差异：

- 模块 basename 出现在 maps；
- 可执行页是私有 `r-xp`；
- 映射布局是普通 ELF 的 R/RX/RW 段，带随机前导 pad 和段间空洞；
- 地址、大小、偏移由模块决定，没有系统映射的形状。

本文的推荐方案叫 **SME（System Mapping Envelope，系统映射包络）**：
把 tmp/shmem 后备文件做成一个**随机命名的普通 memfd**，所有模块段使用
`MAP_SHARED` 和最终权限（`r--s` / `r-xs` / `rw-s`），文件内容在映射前
通过 `kernel_write` 预填充，运行时不再对只读页做 FOLL_FORCE 写。

SME 的设计目标不是消除可观测差异，而是：

1. 不再产生固定、可归因到 KCLF 的路径/名称；
2. 不再产生模块私有的可执行映射；
3. 不新增 fd、磁盘文件、线程、syscall、内核对象或系统 singleton；
4. 把残余可观测面压缩到“一个普通匿名 memfd + 共享代码页”这一类，
   而不是引入一个新的框架标识。

**重要边界：** 在不修改 bionic soinfo、不接管 ART JIT cache、不安装 fd 的
前提下，无法让手工加载的镜像变成“已注册的系统库”。SME 只能让映射的
**类型、权限、命名和生命周期**接近系统匿名映射；它不能消除“多了一个
匿名 memfd”这一事实。详细残余见第 8 节。

**两个目标的冲突：** “完整克隆 `/memfd:jit-cache`”最像系统映射，但会把
ART 的 singleton 变成两个 inode / 六个 VMA，这本身就是新标识；本文优先
满足“不引入新标识”，因此选择随机 `memfd:<hex>` 的 SME，而不是采用
JIT cache 的命名。第 4 节给出量化对比。

## 2. 术语与“不能引入新标识”的定义

本文把 App 可观测的“标识”限定为以下任一项：

- 固定的、正常 Android 进程不会出现的路径/名称；
- 固定的文件名、大小、偏移、地址或 VMA 数量模式；
- 只有 KCLF 才会产生的映射类型/权限组合；
- 新增的 fd、磁盘文件、线程、syscall、内核对象或系统 singleton；
- 模块 basename、源码路径、`kclf` 字样等可关联标记；
- 可稳定匹配的 VMA 布局（例如固定 3 段、固定 32/64 MiB、固定顺序）。

“不引入新标识”在本文中意味着：

| 约束 | SME 的处理 |
| --- | --- |
| 固定名称 | 不使用；每次随机 `memfd:<128-bit hex>` |
| 与系统 singleton 同名 | 不使用 `memfd:jit-cache` / `jit-zygote-cache` |
| 新增 fd | 不安装；映射本身持有 file 引用 |
| 新增磁盘文件 | 不创建；仍是匿名 shmem inode |
| 新增线程/syscall | 不新增；沿用现有 task_work 和 vm_mmap/kernel_write |
| 新增权限类型 | 只用系统中已存在的 `r--s` / `r-xs` / `rw-s` |
| 匿名 RX | 禁止；可执行页必须文件后备 |
| 模块 basename | 不再进入 maps |
| 固定大小/偏移/地址 | 不使用；随机页填充、内核选地址 |

这组约束允许“多一个普通匿名 memfd 实例”，但不允许“多一个
`/memfd:jit-cache` 这种系统 singleton”。后者看似更像系统，实际是更强的
新标识；第 4 节会量化原因。

## 3. 真机观测基线

### 3.1 `/memfd:jit-cache`

Pixel 6 上 ART 进程的典型映射：

```text
5d33f000-5f33f000 r--s 00000000 00:01 1411  /memfd:jit-cache (deleted)   32 MiB
5f33f000-6133f000 r-xs 02000000 00:01 1411  /memfd:jit-cache (deleted)   32 MiB
774dd40000-7751d40000 rw-s 00000000 00:01 1411  /memfd:jit-cache (deleted) 64 MiB
```

`smaps` 对应：

```text
5d33f000-5f33f000 r--s  /memfd:jit-cache   Size: 32768 kB  Shared_Dirty: 1760 kB
5f33f000-6133f000 r-xs  /memfd:jit-cache   Size: 32768 kB  Shared_Dirty: 3568 kB
774dd40000-7751d40000 rw-s /memfd:jit-cache Size: 65536 kB  Shared_Dirty: 5328 kB
```

可观测标识：

- 同一个 tmpfs inode，三个 VMA；
- `r--s` 在文件偏移 0，`r-xs` 在 `0x2000000`，`rw-s` 是高地址写别名；
- 全部 `MAP_SHARED`；
- `/proc/<pid>/fd` 中通常没有对应的 memfd（ART 建好后关闭 fd）；
- 地址落在 ART 预留的低地址区和高地址别名区；
- 这是**每个 ART 进程恰好一个**的 singleton。

2026-11-29 对全系统 `/proc/*/maps` 的 VMA 行统计：

```text
404  /memfd:jit-cache
278  /memfd:jit-zygote-cache
```

本次抽查的 30 个 ART 进程中，`jit-cache` 均为 1 个 inode / 3 个 VMA；
测试 App 中 `jit-zygote-cache` 为 1 个 inode / 2 个 VMA。

因此“再加一个 `/memfd:jit-cache`”不是融入系统，而是把 singleton 变成
两个 inode、六个 VMA，计数即可发现。

### 3.2 `/dev/ashmem/*`

同一设备上的 ashmem 映射：

```text
7a4642f000-7a46430000 rw-s 00000000 00:01 5130  /dev/ashmem/MessageQueue (deleted)
7a4eab0000-7a4eab1000 r--s 00000000 00:01 6144  /dev/ashmem/d69ac227-... (deleted)
7a52464000-7a52467000 r--s 00000000 00:01 4096  /dev/ashmem/ApplicationSharedMemory (deleted)
```

全系统扫描结果：

```text
245  /dev/ashmem/e20d72c3-0c38-492f-b6b2-16a76475b89c
240  /dev/ashmem/MessageQueue
178  /dev/ashmem/1b8bfd55-79f1-4cc8-932e-f1da15ab4b28
135  /dev/ashmem/fontMap
135  /dev/ashmem/ApplicationSharedMemory
...
```

可观测标识：

- 名称和数量高度可变，UUID/十进制随机名很常见；
- 大多数是 `r--s` / `rw-s`；
- **本次全系统扫描没有发现可执行的 ashmem 映射**；
- 部分 ashmem 有 `/dev/ashmem<name>` fd，部分没有；
- 因此“可执行 ashmem”本身是一个异常类型，不适合作为代码载体。

### 3.3 普通 App 库

```text
r--p 00000000  /data/app/.../lib/arm64/libfoo.so
r-xp 00001000  /data/app/.../lib/arm64/libfoo.so
rw-p 00002000  /data/app/.../lib/arm64/libfoo.so
```

可观测标识：

- 私有 `r-xp`，但已在 bionic `soinfo` 登记；
- `dl_iterate_phdr()` 会覆盖代码区间；
- 文件/inode 是真实安装文件；
- 手工加载没有这三项，不能只靠修改路径命名。

## 4. 候选载体评估

| 载体 | maps 接近度 | 新标识风险 | 可行性 | 结论 |
| --- | --- | --- | --- | --- |
| 完整克隆 `/memfd:jit-cache` | 最高 | **高**：singleton 计数、额外 inode、内容/大小/地址不匹配 | 需要 64 MiB 文件、32/32/64 MiB 布局、共享映射 | 否决 |
| `/dev/ashmem/<uuid>` | 高（名称/数量自然） | 中高：系统无可执行 ashmem；fd 关联不自然 | 共享映射可行 | 否决为代码载体 |
| 普通 App 库路径 + 私有 `r-xp` | 高（权限/路径自然） | 高：未登记、inode/路径不匹配 | 需 bionic 注册或真实文件 | 否决 |
| 随机 `memfd:<hex>` + 共享 `r-xs` | 中高（类型/权限自然） | 低到中：多一个匿名 memfd；名称非系统固定名 | 需要共享映射改造 | **推荐（SME）** |
| 复用 ART JIT cache 空闲页 | 最高（同 inode/VMA） | **极高**：破坏 ART、execmod、容量未知 | 不可安全实现 | 否决 |
| bionic 注册 / fd 安装 | 最高 | 高：新 fd、soinfo ABI、版本绑定 | 大改 | 超出范围 |
| 匿名 RX | 低 | 高：非预期代码映射的常见形态 | 简单 | 否决 |

### 4.1 为什么不能直接用 `/memfd:jit-cache`

路径和权限看起来最像，但：

1. ART 每个进程只有一个 jit-cache inode，固定 3 个 VMA；
2. 增加一个就是 2 inode、6 VMA，App 只需计数；
3. 真实 JIT cache 的 32/32/64 MiB、偏移 `0x2000000`、低地址区和高写别名
   都需要复现；任意一项不一致就会形成新的“非 ART JIT cache”标识；
4. 真实 JIT 内容是 ART 元数据和 JIT 代码；SME 的模块是 ELF 代码，
   内容是另一种可核验差异；
5. 如果为了消除额外 inode 而接管 ART 的 cache，需要改写/重映射 ART 的
   64 MiB 文件，风险远高于收益。

所以“名字完全一样”不等于“没有新标识”，反而可能更容易被计数和核验。

### 4.2 为什么不用可执行 ashmem

全系统未发现可执行 ashmem；一个 `r-xs /dev/ashmem/<uuid>` 会立刻成为
“可执行匿名共享内存”的异常样本。ashmem 的 fd 关联也比 memfd 更复杂。
因此 ashmem 只适合普通数据，不适合代码。

## 5. 推荐方案：SME

### 5.1 总览

每个 manual 镜像创建一个匿名 shmem 文件：

```text
名称：   memfd:<32 位十六进制随机串>
路径：   /memfd:<hex> (deleted)
inode：  tmpfs 00:01，每镜像一个
fd：     不安装
映射：   每个 PT_LOAD 一个 MAP_SHARED VMA，最终权限
```

映射结果示例（目标形态）：

```text
7a34b0c000-7a34b0d000 r--s 00000000 00:01 3471  /memfd:9f3c... (deleted)
7a34b10000-7a34b11000 r-xs 00002000 00:01 3471  /memfd:9f3c... (deleted)
7a34b14000-7a34b15000 rw-s 00004000 00:01 3471  /memfd:9f3c... (deleted)
```

不在 maps 中出现：

```text
/kclf:...
/libfoo.so (deleted)          # 裸根路径
/data/local/tmp/...
```

也不新增：

```text
/memfd:jit-cache              # 不改写 ART singleton
/dev/ashmem/...               # 不使用 ashmem 名称
```

### 5.2 文件名生成

```c
static void kclf_stage_name(char *name, size_t len)
{
    u64 a = get_random_u64();
    u64 b = get_random_u64();
    kclf_scnprintf(name, len, "memfd:%016llx%016llx",
                   (unsigned long long)a, (unsigned long long)b);
}
```

要求：

- 不使用模块 basename、源路径、`kclf` 或固定词；
- 每次加载重新生成，重复加载同一 SO 也得到不同名称；
- 长度不超过 `KCLF_PATH_MAX`，且留出 `"memfd:"` 6 字节；
- 不使用 `memfd:jit-cache`、`memfd:jit-zygote-cache` 或其他系统固定名；
- 随机失败时回退到时间/地址混合值，不能退回固定名。

### 5.3 文件布局

当前 `kclf_stage_tmp_file()` 只是把原始 SO 快照整体写入偏移 0。SME 需要
**合成布局**：每个 PT_LOAD 在文件中有独立、页对齐、互不重叠的区间。

```c
struct kclf_stage_segment {
    u64 src_off;    /* 原始快照中的页内起始偏移 */
    u64 dst_off;    /* 合成文件中的页对齐偏移 */
    u64 filesz;     /* 需要复制的文件字节数 */
    u64 memsz;      /* 虚拟段大小，含 BSS */
    u64 map_len;    /* 页对齐后的映射长度 */
    u32 prot;       /* R / RW / RX */
};

struct kclf_stage_plan {
    struct kclf_stage_segment seg[KE_PHNUM];
    unsigned nseg;
    u64 header_off; /* 需要擦除的 ELF 头在文件中的位置 */
    u64 header_len;
    u64 tls_code_off;
    u64 tramp_off[KCLF_MAX_REQ];
    u64 file_size;
};
```

布局规则：

1. 段按 PT_LOAD 顺序放入合成文件，但每个段之间插入
   `0..7` 页随机填充；
2. `dst_off` 页对齐；复制范围从 `p_offset & ~(page-1)` 开始，
   以保证 `p_offset` 的页内偏移正确；
3. 文件大小 = 最后一段末尾 + 随机尾部填充 + TLS/跳板代码槽；
4. 可写段的 `filesz` 之后到 `memsz` 的字节在文件里显式写零
   （实现细节，见 5.4）；只读段的尾部保持 shmem 空洞，读零；
5. ELF 头和程序头在写入前清零（`keepelf` 例外）；清零位置按
   `header_off/header_len` 计算，不能依赖映射后的 COW；
6. TLS 代码页和每个请求的跳板页在文件末尾各占一页，先随机选槽，
   再 `kernel_write` 写入，再映射；
7. 总文件大小超过 `KCLF_STAGE_MAX`（仍为 64 MiB）时回退到私有布局
   （兼容模式）或拒绝加载（严格模式），不能截断。

staging 的伪代码：

```c
cursor = random_pad();                 /* 0..7 页 */
for (i = 0; i < o->phnum; i++) {
    if (o->ph[i].type != PT_LOAD || !o->ph[i].memsz)
        continue;
    u64 page      = kclf_page_size;
    u64 page_off  = o->ph[i].offset & (page - 1);
    u64 src_page  = o->ph[i].offset & ~(page - 1);
    u64 copy_len  = page_off + o->ph[i].filesz;
    u64 map_len   = page_align((o->ph[i].vaddr & (page - 1)) +
                               o->ph[i].memsz);
    plan->seg[i].dst_off = align_up(cursor + random_pad(), page);
    plan->seg[i].map_len = map_len;
    plan->seg[i].prot    = segment_prot(&o->ph[i]);

    /* 复制文件内容；页内前导字节也复制，保持 p_offset 对齐 */
    kclf_write_file(file, plan->seg[i].dst_off,
                    (const u8 *)snapshot + src_page, copy_len);
    /* filesz 之后到 memsz 不写，shmem 空洞读零 */
    cursor = plan->seg[i].dst_off + map_len;
}
/* 在对应 dst_off 内清零 ELF 头/程序头（keepelf 例外） */
/* 末尾追加 TLS/跳板代码槽，每个槽一页 */
```

映射时：

```c
u64 first = bias + (p->vaddr & ~(page - 1));
u64 len   = page_align((p->vaddr & (page - 1)) + p->memsz);
map_fixed(first, c->file, len, plan->seg[i].prot,
          plan->seg[i].dst_off);
```

### 5.4 预填充，不做映射后写

共享只读页不能再用 `kclf_uwr_force()`：

- `MAP_SHARED` + `PROT_READ` 的 VMA 没有 `VM_MAYWRITE`，
  `FOLL_FORCE|FOLL_WRITE` 不会做 COW，写入失败；
- `MAP_SHARED` + `PROT_WRITE` 再 `mprotect(PROT_EXEC)` 在 app 域通常触发
  `execmod`，而 untrusted_app 没有该权限；
- 因此必须在建立最终映射前把所有要写的内容写进 shmem 文件。

写入路径统一为：

```c
kclf_write_file(file, off, data, len);   /* 内部用 kernel_write，检查短写 */
```

需要预写的对象：

| 对象 | 写入时机 | 位置 |
| --- | --- | --- |
| ELF 头/程序头清零 | staging | `header_off` |
| PT_LOAD 文件内容 | staging | `dst_off + 页内偏移` |
| `.bss` / 可写段尾部 | staging 写零页 | `dst_off + filesz` |
| TLS runtime 代码页 | `prepare_tls_runtime()` | `tls_code_off` |
| 每请求跳板代码页 | 请求准备时 | `tramp_off[slot]` |
| IFUNC/RELRO 结果 | 运行时通过共享 RW 数据页写 | 不需要预写 |

只读段的 `.bss` 尾部保持空洞（读零）；**可写段的 `.bss` 尾部在 staging 时
显式写零页**。两者文件内容完全相同，但后者让页缓存提前持有真实页，被借用
线程首次写 `.bss` 时不会为框架安装的内存产生 minor fault，保持
`/proc/<pid>/task/<tid>/stat` 的 `min_flt` 不因加载而增长。

数据段是 `rw-s`，ELF 重定位和模块的普通写直接落到 shmem 文件；
因为每个镜像独占一个文件，不会影响其他镜像。RELRO 仍由完成路径
`mprotect` 成 `r--s`，不涉及 execmod。

### 5.5 映射实现

保留现有“先匿名预留、再逐段 MAP_FIXED”的结构，只改文件来源和 flags：

```c
unsigned long flags = KM_MAP_SHARED | KM_MAP_FIXED;
u64 first = bias + (p->vaddr & ~(page - 1));
u64 end   = bias + ((p->vaddr + p->memsz + page - 1) & ~(page - 1));
u64 len   = end - first;

rc = map_fixed(first, c->file, len, segment_prot(p), plan.seg[i].dst_off);
```

要点：

- `map_fixed()` 增加 `shared` 参数；普通路径仍用 `MAP_PRIVATE`；
- 不再调用 `file_backed_length()` 和 `.bss` 尾部匿名 RW 补页；
  合成文件已经覆盖完整 `memsz`；
- 不再调用 `kclf_uwr_force()` 写段内零页；
- 前导 pad、段间空洞和尾部 slack 仍是匿名 `PROT_NONE` 预留页，
  `protect_image()` 仍把前导 pad 改成匿名 RW，不产生匿名 RX；
- 地址由 `vm_mmap(0, ...)` 选择，不固定到 ART 低地址；
- 不使用 32/64 MiB 固定大小，避免形成固定的大小差异。

### 5.6 TLS 和跳板

当前 `kclf_map_file_code()` 的行为是：

1. 映射文件页 0 为 `r-xp`；
2. 用 `kclf_uwr_force()` 覆盖成代码；
3. 每请求一页。

SME 改为：

```c
/* 1. 从镜像文件槽位写入代码 */
kclf_write_file(file, code_off, code, page);
/* 2. 共享 RX 映射，不再写 */
kclf_map_shared_code(file, code_off, page, &addr);
```

- TLS 代码页在 `prepare_tls_runtime()` 中写入一次并保持驻留；
- 每个请求从 `tramp_off[]` 取一个未占用槽位，写入后映射；
- 请求完成/失败时 `vm_munmap` 该页；
- 槽位不足时拒绝新请求，或回退到旧私有页（见 5.8）；
- 共享代码页的路径/inode 与模块段相同，都是随机 memfd；
- 写文件后、跳转执行前仍调用现有 `flush_icache_all()`；
  `kclf_exec` 当前已经在最后一条代码映射后调用它，改为 shared
  映射后调用点保持不变。

### 5.7 生命周期

与当前 shmem 模式保持一致：

- `kclf_manual_image` 持有 shmem 文件引用；
- 每个 VMA 持有自己的 file 引用；
- `kclf_manual_finish()` 释放最后一个引用时 `fput`；
- `kclf_manual_reap()` 只回收已死进程的镜像；
- `kclf_manual_shutdown()` 只释放引用，不拆活进程映射；
- 源文件删除后，镜像仍可重入、执行析构、释放；
- 不安装 fd、不创建磁盘文件、不新增线程。

新增字段：

```c
struct kclf_manual_image {
    ...
    struct file *backing;
    u64 backing_size;
    u64 tls_code_off;
    u64 tramp_off[KCLF_MAX_REQ];
    u32 tramp_used;
    u8  shared_backing;
    ...
};
```

`kclf_req` 增加 `code_file_off` 和 `code_slot`，避免多个请求误用同一槽位。

### 5.8 失败与回退

| 失败点 | 处理 |
| --- | --- |
| `shmem_file_setup` 失败 | 现有错误路径，不加载 |
| `kernel_write` 短写/失败 | 短写在推进后的位置重试；失败则 `fput`、回滚、不映射 |
| 文件超 64 MiB | 回退当前私有布局或拒绝 |
| `vm_mmap(MAP_SHARED, RX)` 被 SELinux 拒绝 | 回退当前私有布局，记录 `backing=memfd shared=no` |
| 代码槽耗尽 | 拒绝新请求，保留已驻留镜像 |
| 页大小非 4 KiB | host 模拟 4/16/64 KiB；真机需重新验证 |
| `KCLF_F_KEEPELF` | 不清零 header，其余相同 |

回退会重新出现旧的私有 `r-xp` 标识，因此实现提供两种显式模式
（`kclf_internal.h` 的 `KCLF_SME_FALLBACK`）：

- **兼容模式** `KCLF_SME_FALLBACK=1`（默认）：共享映射失败时回退私有
  memfd 布局，`probe` 显示 `sme=shared policy=fallback-private`，
  `images` 显示 `backing=memfd shared=no`；
- **严格模式** `-DKCLF_SME_FALLBACK=0`：共享映射失败即拒绝加载，
  `probe` 显示 `policy=reject`。

两者不会同时声称“已消除差异”：`shared=no` 就是回退状态的显式标记。

## 6. 与现有代码的对应修改

### 6.1 `kclf_file.c`

- 新增 `stage_name()` 随机名生成（实现名，不再另设 `kclf_stage_name`）；
- 新增 `kclf_stage_tmp_image()`：
  - 输入原始快照、`struct kclf_stage_plan`；
  - `shmem_file_setup(name, file_size, 0)`；
  - 逐段 `kernel_write`，可写尾部写零，清零 header；
  - 返回 `struct file *`；
- 新增 `kclf_write_file()` / `kclf_zero_file()` 偏移写辅助；
- 保留现有 `kclf_stage_tmp_file()` 作为回退路径，同样改用随机名；
- 不新增内核符号，继续只用 `shmem_file_setup` / `kernel_write` / `fput`。

### 6.2 `kclf_internal.h`

- 定义 `kclf_stage_segment`、`kclf_stage_plan`；
- 定义 `KCLF_STAGE_MAX`、`KCLF_SME_FALLBACK`；
- `struct kclf_req` 增加 `code_file_off` / `code_slot` / `code_shared`；
- 声明 `kclf_stage_tmp_image()`、`kclf_map_shared_code()`、
  `kclf_write_file()`、`kclf_zero_file()`、`kclf_manual_code_slot()`、
  `kclf_manual_release_code()`；
- `KCLF_MAX_REQ` 与请求槽数量保持一致。

### 6.3 `kclf_manual.c`

- `read_snapshot()`：只读取快照，不在其中做 staging；
- `map_image()`：`ke_headers()`/`ke_file_layout()` → `map_shared_image()`
  （plan + staging + 共享映射）→ 失败时按策略回退 `kclf_stage_tmp_file()`
  + 私有映射；
- `map_fixed()`：新增 shared 参数；`map_reserve()`/`map_segment()`/
  `map_layout()` 拆分；
- `scrub_headers()`：SME 下跳过（header 已在 staging 清零），
  `keepelf` 时也不调用；
- `prepare_tls_runtime()`：使用文件槽 + `kclf_map_shared_code()`；
- `kclf_exec_prepare()` 中为请求分配跳板槽，`kclf_exec_finish()` 在 unmap
  之后释放；
- `kclf_manual_finish()`/`abandon()`/`reap()`/`shutdown()`：
  清理槽位、unmap、fput；
- `kclf_manual_status()`：显示 `backing=memfd|file` 与 `shared=yes|no`；
  这是控制器输出，不是 App 可见标识。

### 6.4 `kclf_exec.c`

- `kclf_map_file_code()` 保留给普通路径/回退；
- 新增 `kclf_map_shared_code(struct file *, u64 offset, u64 page, u64 *addr)`：
  - `vm_mmap(file, 0, page, PROT_READ|PROT_EXEC, MAP_SHARED, offset)`；
  - 不写映射，写完文件再调用；
- `kclf_manual_prefault()` 仍 prefault 已映射的模块/TLS 页。

### 6.5 `kclf_compat.c`

- 不需要新符号；
- `kclf_tmp_backing` 仍表示 `shmem_file_setup` + `kernel_write` 可用；
- **不增加** `kclf_shared_exec` 探测映射：共享能力直接由第一个真实段映射的
  返回值判断，失败即回退，避免多一次可观测的临时映射。

## 7. 验证计划

### 7.1 主机

实际实现（见 13.3）：

- 扩展 `test/test_file_backing.py`：
  - 随机名格式：`memfd:` + 32 hex，不含模块 basename / `kclf`，每次不同；
  - 每段 `dst_off` 页对齐、互不重叠；
  - header 清零位置正确；
  - 可写尾部写零、只读尾部保持空洞、映射长度覆盖 `memsz`；
  - `kernel_write` 短写重试/失败回滚；
  - shared 标志和最终权限正确；
  - 64 MiB 上限；
- 新增 `test/test_stage_plan.py`：4/16/64 KiB 页、非页对齐 `p_offset`、
  纯 `.bss`、`keepelf`、随机间隔/槽位、`image_view_read()` 翻译；
- `test/tls/prepare.py` 覆盖私有/共享两种 TLS 代码页；
- 现有 18 个 suite 全部通过。

### 7.2 真机

`device-test.ps1 -TmpSource` 增加：

- maps 中无 `/kclf:`、无裸根 `.so`、无 `/data/local/tmp/`；
- 模块可执行段是 `r-xs`，不是 `r-xp`；
- 数据段是 `rw-s`，只读段是 `r--s`；
- 所有模块 VMA 共享同一随机 `memfd:` inode；
- 不新增 `/memfd:jit-cache`（计数仍为 1 inode / 3 VMA）；
- `/proc/<pid>/fd` 不新增 memfd/ashmem fd；
- 构造/析构、源文件删除后重入、release、reap、quiesce、unload 正常；
- 4 KiB 页、SELinux Enforcing；无新增 avc/BUG/WARNING。

### 7.3 对照

- 正常 App 基线：JIT/ashmem/库映射计数不变；
- 旧版 `/kclf:` 构建：仍能被旧规则命中（证明测试有效）；
- 非 ART JIT cache 对照：应被“额外 singleton”规则命中（证明没有采用错误方案）；
- App 自检样例：`is_kclf_staging_name()` 不命中；私有可执行模块
  页数为 0；共享可执行扫描仍是残余（见第 8 节）。

## 8. 残余标识与边界

SME 不能消除：

1. **多了一个匿名 memfd inode**
   - 当前 shmem 模式本来就会多一个 inode；SME 没有增加数量；
   - 但相对“未加载”基线，计数仍变化。要消除只能复用 ART/已有 inode，
     那会破坏 ART 或需要新机制。

2. **共享可执行映射**
   - `r-xs /memfd:<hex>` 是全系统存在的类型（JIT），但随机名称不是系统
     固定名；
   - 只检查“私有可执行”映射的实现不会列出模块代码；
   - 检查“所有共享可执行”映射的实现仍会列出它，并可核对名称白名单。

3. **未在 bionic 登记**
   - `dl_iterate_phdr()` 不覆盖；
   - 共享 memfd 代码本来也可能不在 linker 清单里（JIT/packer），所以这
     不是 KCLF 独有，但仍是手工加载的共性。

4. **布局和内容**
   - 每个 PT_LOAD 一个 VMA，带 ELF 的 R/RX/RW 结构；
   - 模块代码/数据内容可被读取、比对、行为分析；
   - 地址/大小随机化只降低匹配率，不能据此声称不可观测。

5. **调用链和副作用**
   - 构造函数、析构函数、线程、fd、时序、CPU 开销仍由模块决定；
   - 框架的 task_work 借用、vm_mmap、kernel_write 不产生用户态 syscall，
     但内核侧行为不在普通 App 的直接观测范围内。

结论：SME 能消除“固定路径、模块 basename、私有可执行模块页”
这三类稳定标识；不能消除“多一个匿名代码 memfd”这一事实。若要求连这个
也消除，只能：

- 接管/复用 ART JIT cache（高风险，可能破坏 ART）；
- 通过 bionic 注册（需要 fd/soinfo，新标识且版本绑定）；
- 使用真实安装库文件（无法承载任意模块）。

这三条都超出“不能引入新标识”的约束，本文不采用。

## 9. 被否决方案

### 9.1 完整克隆 `/memfd:jit-cache`

否决原因：

- 每个 ART 进程恰好一个 singleton，新增即计数异常；
- 32/32/64 MiB、偏移 `0x2000000`、低地址区、高写别名，任一不匹配都是
  新标识；
- 真实 JIT 内容是 ART 元数据/代码，模块内容不同；
- 需要 64 MiB 文件和大量虚拟地址，收益不抵风险。

### 9.2 可执行 `/dev/ashmem/<uuid>`

否决原因：

- 全系统未发现可执行 ashmem；
- ashmem 的 fd/名称关联比 memfd 复杂；
- `r-xs /dev/ashmem` 会成为新的异常类型。

### 9.3 复用 ART JIT cache

否决原因：

- 需要读取/改写 ART 的 64 MiB 文件；
- 代码/数据必须同基址，JIT 的 r-xs/rw-s 分区不满足任意 ELF 的权限布局；
- `mprotect` 共享页到 RX 可能触发 execmod；
- 会破坏 ART 的 allocator/元数据，风险不可接受。

### 9.4 bionic 注册 / fd 安装

否决原因：

- 需要安装 fd、修改 soinfo 或调用 linker；
- 引入新的 fd、ABI 绑定和版本兼容问题；
- 超出 manual 后端“不调用 bionic loader”的设计边界。

### 9.5 普通 App 库路径 + 私有 `r-xp`

否决原因：

- 未登记，仍是 App 自检的“未登记私有可执行”；
- 路径不存在时是 `(deleted)`，存在时 inode 不匹配；
- 不能只靠修改命名。

### 9.6 匿名 RX

否决原因：

- 非预期代码映射的常见形态；
- 与现有 manual 后端“所有可执行页文件后备”的设计冲突。

## 10. 验收清单

实现 SME 后，必须同时满足（2026-11-29 真机 + 主机验证结果，证据见 13.3）：

- [x] maps 中无 `/kclf:`；
- [x] maps 中无裸根 `.so` 路径；
- [x] maps 中无模块 basename / `/data/local/tmp/`；
- [x] 模块可执行段为 `r-xs`，无 `r-xp` 模块页；
- [x] 只读/数据段为 `r--s` / `rw-s`；
- [x] 同一镜像的所有模块 VMA 共享同一随机 `memfd:` inode；
- [x] 不新增 `/memfd:jit-cache` / `jit-zygote-cache`；
- [x] 不新增 memfd/ashmem fd（`/proc/<pid>/fd` 中不出现镜像路径）；
- [x] 不新增磁盘文件/线程/syscall；
- [x] 构造/析构/TLS/RELRO/重入/release/reap/quiesce/unload 通过；
- [x] 源文件删除后仍可重入和释放；
- [x] 4 KiB 真机 + 4/16/64 KiB 主机通过（16/64 KiB 仅主机模拟）；
- [x] SELinux Enforcing 下无新增 avc（`device-test.ps1` 归属检查）；
- [x] 旧版 `/kclf:` 对照仍可被旧规则命中（历史证据保留，见 12.1；新构建
      的 `is_kclf_staging_name()` 不再命中，见 `APP_SELF_CHECK.md`）；
- [x] 文档明确记录残余“多一个匿名 memfd”和“未登记”。

## 11. 实施顺序建议

1. **Host-only staging 引擎**
   - 新增 plan 结构和 `kclf_stage_tmp_image()`；
   - 单元测试覆盖布局/清零/短写/页大小；
   - 不接入真机路径。
2. **Shared mapping**
   - `map_fixed()` 增加 shared；
   - `map_image()` 使用 plan；
   - 先在测试 App 上加载无 TLS 的小模块。
3. **TLS/跳板槽**
   - `prepare_tls_runtime()` 和每请求跳板改用文件槽；
   - 并发请求/取消/失败回滚测试。
4. **回退与诊断**
   - `shared` 能力探测、`backing=memfd` 状态、失败回退策略；
   - 明确“严格模式”和“兼容模式”。
5. **真机矩阵**
   - 4 KiB Pixel 6，TmpSource，重复 3 次；
   - 非 dumpable、无 BTF、源文件删除、并发请求、进程退出；
   - 记录 maps/smaps/fd/probe/images 证据。
6. **文档与默认值**
   - 只有全部验收通过后才考虑默认启用；
   - 保留旧路径回退，直到 16/64 KiB 和更多内核验证完成。

## 12. 附录：证据与复现

### 12.1 本机观测

- 当前私有 memfd 映射：
  [`../build/kclf-app-66c7c9e46f4a/maps-running.txt`](../build/kclf-app-66c7c9e46f4a/maps-running.txt)
- 真机 JIT/ashmem maps：Pixel 6，2026-11-29，命令：

```sh
for f in /proc/[0-9]*/maps; do
  grep -h -o '/memfd:[^ ]*' "$f" 2>/dev/null
done | sort | uniq -c | sort -nr
```

```sh
for f in /proc/[0-9]*/maps; do
  grep -h -o '/dev/ashmem/[^ ]*' "$f" 2>/dev/null
done | sort | uniq -c | sort -nr
```

### 12.2 相关源码

- 合成文件/随机命名/预填充：[`kclf_file.c`](../kclf_file.c)
- 手动映射/plan/擦头/镜像视图：[`kclf_manual.c`](../kclf_manual.c)
- 私有与共享代码页映射：[`kclf_exec.c`](../kclf_exec.c)
- 兼容/符号：[`kclf_compat.c`](../kclf_compat.c)
- 现有 tmp 行为：[`TMP_SO_LOADING.md`](TMP_SO_LOADING.md)
- App 自检分析：[`APP_SELF_CHECK.md`](APP_SELF_CHECK.md)

### 12.3 版本

- 设计基线：`6632088` + 当前工作树；
- 设备：Pixel 6 / Android 16 / Linux 6.1.134 / 4 KiB / SELinux Enforcing；
- 实现记录见第 13 节（含与设计稿的差异）。

## 13. 实现记录（2026-11-29）

### 13.1 代码落点

| 设计项 | 实现 |
| --- | --- |
| 随机名 | `kclf_file.c: stage_name()` → `memfd:%016llx%016llx`，RNG 全零时用时间/栈地址混合，绝不回退固定名 |
| 偏移写入 | `kclf_file.c: kclf_write_file()` / `kclf_zero_file()`，短写在推进后的位置重试，错位即 `-EIO` |
| 合成镜像 | `kclf_file.c: kclf_stage_tmp_image()`（校验 plan、逐段复制、可写尾部写零、擦 ELF 头） |
| plan | `kclf_internal.h: struct kclf_stage_plan/segment`；`kclf_manual.c: build_stage_plan()` 生成 0..7 页随机间隔、TLS 槽与 `KCLF_MAX_REQ` 个跳板槽 |
| 共享映射 | `kclf_manual.c: map_reserve()/map_segment()/map_layout()`；`map_fixed(..., shared)` 使用 `MAP_SHARED`，每段直接采用最终权限 |
| 镜像校验 | `kclf_manual.c: struct km_image_view` + `image_view_read()`：VA→快照偏移，供 `ke_open()` 在 header 已擦除后重新校验 |
| TLS/跳板槽 | `kclf_manual.c: prepare_tls_runtime()`、`kclf_manual_code_slot()/kclf_manual_release_code()`；`kclf_exec.c: kclf_map_shared_code()` |
| 生命周期 | `kclf_manual_image.backing/backing_size/tls_code_off/tramp_off/tramp_used/shared_backing`；finish/abandon/reap/shutdown 释放槽与引用 |
| 诊断 | `probe`: `sme=shared policy=fallback-private|reject`；`images`: `backing=memfd shared=yes|no` |

### 13.2 与设计稿的差异（有意为之）

1. **可写段 `.bss` 尾部显式写零页**（设计稿写“不写入”）。文件内容仍是零，
   但页缓存提前持有真实页，被借用线程首次写 `.bss` 不会产生 minor fault，
   维持框架“不把框架安装的页故障记到目标线程”的既有目标。只读段尾部仍是
   空洞。
2. **`ke_open()` 改从快照视图校验**。ELF 头在 staging 时就被清掉，映射后
   无法再从用户内存读回；`image_view_read()` 用同一份快照和同一组程序头把
   虚拟地址翻译回文件偏移，证明映射与解析对象一致。这比“读映射后的用户页”
   更严格（不依赖目标页可读），也避免了一次额外的 GUP。
3. **默认兼容回退**。共享映射失败（SELinux/内核/地址空间）时回退旧的私有
   memfd 布局，并用 `shared=no` 显式标注；`-DKCLF_SME_FALLBACK=0` 可构建
   严格模式。回退时清空上一次失败原因，避免成功请求携带旧错误文本。
4. **私有回退也使用随机名**。旧设计只要求 SME 随机命名；实现中兼容回退
   同样使用 `memfd:<hex>`，因此回退后 maps 里仍没有模块 basename，
   只剩 `r-xp` 私有可执行这一项标识。
5. **槽位随机起点**。跳板槽按随机起点扫描 bitmap，避免固定的 first-fit
   顺序。

### 13.3 验证结果

主机（WSL，`make test`，18 个 suite 全绿）：

- `test_file_backing.py`：随机名格式/唯一性、整文件与分段 staging、header
  擦除、可写尾写零、只读尾空洞、plan 边界/超限/短写/回滚、共享 RX 映射
  参数与 4/16/64 KiB 页偏移；
- `test_stage_plan.py`：4/16/64 KiB 页、非页对齐 `p_offset`、纯 `.bss`、
   `keepelf`、随机间隔/槽位、64 MiB 上限，以及 `image_view_read()` 的
   header/phdr/文件偏移差异/.bss 翻译与越界拒绝；
- `tls/prepare.py`：私有与共享两种 TLS 代码页路径，写文件/写零/映射失败
  回滚与引用计数；
- 其余 15 个 suite 无改动通过。

真机（Pixel 6 / Android 16 / 6.1.134 / 4 KiB / Enforcing）：

```text
7a339d4000-7a339d5000 r--s 00009000 00:01 3520  /memfd:68e493de94445359302cccf40252cb1e (deleted)
7a339d8000-7a339d9000 r-xs 0000c000 00:01 3520  /memfd:68e493de94445359302cccf40252cb1e (deleted)
7a339dc000-7a339dd000 rw-s 00010000 00:01 3520  /memfd:68e493de94445359302cccf40252cb1e (deleted)
7a4e803000-7a4e804000 r-xs 00013000 00:01 3520  /memfd:68e493de94445359302cccf40252cb1e (deleted)
```

- `test/app/device-test.ps1 -TmpSource -NonDumpable`（Repeat 10）：298 项
  断言全过，含 r--s/r-xs/rw-s、同 inode、无 basename、无 `/data/local/tmp/`、
  jit-cache inode 不新增、镜像不经 fd 安装、无新增 avc；
  证据：`build/kclf-app-e0165c5ae02f/`（`maps-running.txt`、`results.txt`）。
- `-TmpSource` Repeat 2、普通路径 manual、`-Backend linker` 三种模式全过；
- `test/tls/device-test.py --repeat 2`：66 项 TLS 断言全过，其中
  `/data/local/tmp` 下的模块镜像为 `backing=memfd shared=yes`，
  `TLS failed=0 threads=8`；App 私有目录下的模块仍为 `backing=file shared=no`。

复现命令：

```powershell
cd kpms\kclf
make KP_DIR=..\.. TARGET_COMPILE=aarch64-linux-gnu-   # WSL/Linux
powershell -File test\app\device-test.ps1 -SuperKey <key> -TmpSource -NonDumpable
$env:KCLF_SUPERKEY='<key>'; python test/tls/device-test.py --serial <serial> --repeat 2
```

### 13.4 仍存在的残余

与第 8 节一致，未消除：每个镜像多一个匿名 memfd inode、共享可执行 VMA、
未在 `dl_iterate_phdr()` 登记、模块内容/调用副作用可观测。随机名和
共享权限只降低“按名称/权限归类”的命中率，不能据此声称不可观测。
