# ELF Headers — 结构深度解析

## 概述

ELF（Executable and Linkable Format）格式由三个核心结构层组成：
1. **ELF Header** — 文件级元数据，定义架构和结构表位置
2. **Program Header Table** — 运行时视图，描述内存段映射
3. **Section Header Table** — 链接时视图，描述代码/数据/符号等节

这三个层次分别服务于操作系统的加载器（运行时）和链接器/调试器（静态时）。理解它们之间的映射关系是深入 ELF 分析的基石。

## ELF Header 详解

### e_ident 魔术字节（16 bytes）

```
偏移  大小  字段              含义
0x00   4    EI_MAG            "\x7fELF" — ELF 魔术字节
0x04   1    EI_CLASS          1=32-bit (ELFCLASS32), 2=64-bit (ELFCLASS64)
0x05   1    EI_DATA           1=LSB(little-endian), 2=MSB(big-endian)
0x06   1    EI_VERSION        1=当前版本
0x07   1    EI_OSABI          0x00=UNIX System V, 0x03=GNU/Linux, 0x09=FreeBSD
0x08   1    EI_ABIVERSION     ABI 版本
0x09   7    EI_PAD            填充字节（通常为 0，但恶意软件可能隐藏数据于此）
```

**异常检测要点**:
- `EI_PAD` 非零 → 可能隐藏数据
- `EI_OSABI` = 0x00 但编译平台为 Linux → 可能是跨平台构建或老旧工具链
- `EI_OSABI` 为不常见值 → 可能为嵌入式/RTOS 目标

### 关键 Header 字段

```
字段                  大小    含义
e_type                2      文件类型: ET_NONE(0)/ET_REL(1)/ET_EXEC(2)/ET_DYN(3)/ET_CORE(4)
e_machine             2      目标架构: EM_386(3)/EM_X86_64(62)/EM_ARM(40)/EM_AARCH64(183)/EM_MIPS(8)/EM_RISCV(243)
e_version             4      版本号
e_entry               4/8    入口点虚拟地址
e_phoff               4/8    Program Header Table 文件偏移
e_shoff               4/8    Section Header Table 文件偏移
e_flags               4      处理器特定标志
e_ehsize              2      ELF Header 大小
e_phentsize           2      Program Header 单个条目大小
e_phnum               2      Program Header 条目数
e_shentsize           2      Section Header 单个条目大小
e_shnum               2      Section Header 条目数
e_shstrndx            2      Section 名称字符串表索引
```

### e_type 与 PIE 判定

`e_type` 是判定 PIE 的关键字段：

| e_type 值 | 名称 | 含义 | PIE? |
|----------|------|------|------|
| ET_EXEC (2) | Executable | 传统可执行文件，固定加载地址 | **No** — 地址固定 |
| ET_DYN (3) | Shared Object | PIE 可执行文件 或 .so 共享库 | **Yes** — 地址随机化 |
| ET_REL (1) | Relocatable | 目标文件(.o) | N/A — 不可直接执行 |
| ET_CORE (4) | Core | Core dump 文件 | N/A |

**判定逻辑**: 仅凭 `e_type` 无法区分 PIE 可执行文件和 .so 共享库（都是 ET_DYN）。需结合 `e_entry`（PIE 有入口点，共享库通常为 0）和 Program Header 中的 INTERP 段来判定。

## Program Header 详解

Program Header Table 是**运行时视图**，告诉内核加载器如何将文件映射到内存。

### 常见 Segment 类型全解

#### PT_LOAD — 可加载段

最关键的 segment 类型。每个 PT_LOAD 对应一个需要映射到内存的区域。

```
字段      含义
p_type    PT_LOAD(1)
p_offset  文件中的偏移
p_vaddr   虚拟地址（加载目标地址）
p_paddr   物理地址（通常 = p_vaddr，嵌入式系统可能不同）
p_filesz  文件中的大小
p_memsz   内存中的大小（>= p_filesz，.bss 由差值填充为0）
p_flags   权限: PF_R(4)|PF_W(2)|PF_X(1)
p_align   对齐要求（通常为 0x1000 = 4K 页边界）
```

**典型 LOAD 布局**:

```
代码段 (text segment):
  p_flags: R E (5) → 只读 + 可执行
  p_vaddr: 0x400000 (典型 x86-64 基址)
  .text / .rodata / .plt 等位于此 segment

数据段 (data segment):
  p_flags: RW (6) → 可读 + 可写
  p_vaddr: 0x600000 或更高
  .data / .bss / .got 等位于此 segment
```

**异常检测**:
- `p_filesz > p_memsz` → 异常（文件比内存映射大）
- `p_flags` = RWE (7) → 代码段可写 → 可能是自修改代码（SMC）或反分析技术
- `p_vaddr` = 0 且非 REL 类型 → 加载地址异常
- 多个 LOAD segment 的 p_flags 组合不标准 → 自定义加载器或 packer

#### PT_DYNAMIC — 动态链接信息

指向 `.dynamic` 节，包含动态链接器所需的所有信息：NEEDED 库列表、符号表位置、重定位表位置、init/fini 函数等。

```
通过此 segment 可以定位到:
- DT_NEEDED: 依赖库
- DT_SYMTAB: 动态符号表地址
- DT_STRTAB: 动态字符串表地址
- DT_REL/DT_RELA: 重定位表
- DT_INIT/DT_FINI: 初始化/终止函数
- DT_INIT_ARRAY/DT_FINI_ARRAY: 初始化/终止函数数组
```

#### PT_NOTE — 辅助信息

包含 ABI tag（操作系统版本需求）、Build ID（构建哈希）、GNU Properties（x86 CET 状态）等。

```bash
readelf -n <binary>  # 解析 NOTE 内容
# 显示:
#   ABI: Linux 3.2.0
#   Build ID: a1b2c3d4...
#   GNU_PROPERTY: IBT, SHSTK  ← x86 CET 支持
```

#### PT_INTERP — 动态链接器路径

指向解释器路径字符串，如 `/lib64/ld-linux-x86-64.so.2`。

**安全关注点**:
- 被篡改的解释器路径 → 可能加载恶意 ld.so
- 非标准路径（如 `/tmp/.ld.so`）→ 高可疑
- 静态链接程序无此段 → 但可伪造

#### PT_GNU_STACK — 栈权限

这是 ELF 特有的安全机制。通过 p_flags 控制栈的内存权限。

```
p_flags 含义:
  RW (6)  → 栈可读可写，不可执行 → NX enabled (标准)
  RWE (7) → 栈可读可写可执行 → NX disabled (危险)
  缺失    → 默认 RW (与 RW 等同)
```

```bash
# 检查 NX
readelf -l <binary> | grep -A1 GNU_STACK
# Flags: RW  → NX enabled
# Flags: RWE → NX disabled → 栈 shellcode 可行
```

**注意**: GNU_STACK 段通常 `p_filesz=0, p_memsz=0`（不占用文件空间，只是一个权限声明）。但某些 packer/保护器会设置 RWX 来迷惑分析工具。

#### PT_GNU_RELRO — 重定位只读

指定一块内存在重定位完成后变为只读。

```
VirtAddr + MemSiz → RELRO 区域结束地址
通常范围为: [数据段起始, .got 结束]
```

| RELRO 级别 | 条件 | GOT 状态 | 利用影响 |
|-----------|------|---------|---------|
| No RELRO | 无 PT_GNU_RELRO | GOT[1-*] 全部可写 | 任意 GOT 覆写可行 |
| Partial RELRO | PT_GNU_RELRO 存在，无 BIND_NOW | GOT[1-2] 只读，GOT[3-*] 可写（延迟绑定） | 可覆写延迟绑定的 GOT 条目 |
| Full RELRO | PT_GNU_RELRO 存在，BIND_NOW 存在 | GOT 全部只读 | GOT 完全不可写，需转向其他目标 |

#### PT_TLS — 线程局部存储

定义线程局部存储的初始化和大小。多线程程序中的 canary 值通常存储在 TLS 中。

```
TLS 数据结构:
  p_vaddr:  TLS 初始化镜像的虚拟地址
  p_filesz: 初始化数据大小
  p_memsz:  总 TLS 大小（包括零初始化部分）
  p_align:  对齐要求
```

## Section Header 详解

Section Header Table 是**链接时视图**。虽然运行时不需要（可以被 strip），但对静态分析至关重要。

### 核心 Section 功能表

| Section 名称 | 类型 | 功能 | 安全相关性 |
|-------------|------|------|-----------|
| `.text` | PROGBITS | 可执行代码 | 反汇编目标 |
| `.rodata` | PROGBITS | 只读数据（字符串常量、跳转表） | 隐藏数据可能 |
| `.data` | PROGBITS | 已初始化的可读写数据 | 全局变量分析 |
| `.bss` | NOBITS | 未初始化的可读写数据（不占文件空间） | 运行时分配 |
| `.plt` | PROGBITS | 过程链接表 | GOT 劫持入口 |
| `.got` / `.got.plt` | PROGBITS | 全局偏移表 | GOT 覆写目标 |
| `.init` / `.fini` | PROGBITS | 初始化/终止代码 | 在 main 之前/之后执行 |
| `.init_array` / `.fini_array` | INIT_ARRAY / FINI_ARRAY | 构造函数/析构函数指针数组 | `__libc_csu_init` 调用 |
| `.ctors` / `.dtors` | PROGBITS | 旧版构造/析构函数指针（GCC < 4.7） | 可能不含此节 |
| `.dynamic` | DYNAMIC | 动态链接信息 | DT_NEEDED 等 |
| `.dynsym` | DYNSYM | 动态符号表 | PLT 使用 |
| `.dynstr` | STRTAB | 动态字符串表 | 符号名称 |
| `.rel.dyn` / `.rela.dyn` | REL/RELA | 数据重定位 | 运行时地址修正 |
| `.rel.plt` / `.rela.plt` | REL/RELA | PLT 重定位 | GOT 表项对应的重定位 |
| `.symtab` | SYMTAB | 完整符号表（含静态符号） | stripped 后缺失 |
| `.strtab` | STRTAB | 字符串表 | 符号名称 |
| `.interp` | PROGBITS | 解释器路径字符串 | 动态链接器路径 |
| `.note` | NOTE | 注释信息 | ABI/build-id |
| `.comment` | PROGBITS | 编译器版本信息 | 构建环境识别 |
| `.eh_frame` / `.eh_frame_hdr` | PROGBITS | 异常处理帧信息 | unwind 表 |
| `.gnu.hash` / `.hash` | HASH | 符号哈希表 | 加速符号查找 |
| `.tdata` / `.tbss` | TLS/TBSS | 线程局部存储模板 | TLS canary |
| `.gnu_debuglink` | PROGBITS | 外部调试文件链接 | debug info 分离 |

### 异常 Section 检测

```bash
# 高危权限组合
readelf -S <binary> | grep -E "WAX|WA.*X"
# 任何 section 同时具有 Write+Execute → 可疑（可能是 packer/自修改代码）

# 异常的 section 名称（恶意软件常用）
readelf -S <binary> | grep -ivE "\.(text|data|bss|rodata|plt|got|init|fini|dynamic|\
dynsym|dynstr|rel|rela|symtab|strtab|interp|note|comment|eh_frame|gnu|tdata|tbss|debug)"


# Section 数量异常
# 大量名字随机的 section → 可能被 packer/混淆器修改
# 极少的 section（<5个）→ 可能被 strip 或人为精简
```

## 抗分析技巧检测

### Section Header Table 破坏

某些恶意软件/保护器会破坏或删除 Section Header Table（因为运行时不需要），但保留 Program Header Table：

```
检测方法:
- e_shoff = 0 → section header table 被移除
- e_shnum = 0 → 声明无 section (但文件实际有)
- e_shstrndx 指向无效索引 → 无法解析 section 名称

应对策略:
- 基于 Program Header 的 segment 视图进行粗粒度分析
- 使用 segment 的 p_flags + p_vaddr 推断 .text/.data/等区域
- radare2 可以在无 section header 时工作: r2 -n <binary> (不加载 sections)
```

### 异常的 Program Header 布局

```
- 重叠的 LOAD segment → 可能是 packer 解压后的布局
- 非标准数量的 PT_LOAD → 正常的 dynamically-linked 程序通常有 2 个 LOAD
- p_filesz = 0 但 p_memsz != 0 → 纯运行时分配区域
- p_offset 与 p_vaddr 对不齐 → 可能是自定义加载器
```

### 修复损坏的 ELF Header

某些样本故意破坏 ELF header 字段来反制自动化分析工具：

```bash
# 修复 e_shoff (重定向 section header table 位置)
# 使用 readelf -l 找到最后一个 program header 结束位置
# 通常 section header table 紧跟其后

# 修复 e_shstrndx
# 在所有 section header 中找到名称类型为 STRTAB 且大小为合理的那个
# 检查其内容是否为 section 名称字符串集合
```
