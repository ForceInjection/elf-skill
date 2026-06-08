# ELF Triage — 阶段 1 完整指南

## 概述

ELF triage 是整个分析流程中最关键的信息收集阶段。目标是快速建立二进制的基础画像，并提取**决策向量**——一组用于路由后续分析路径的关键特征。每个命令的输出不只是数据，而是后续决策的输入条件。

## 命令序列（按依赖关系排序）

### 第 1 步：文件类型识别

```bash
file <binary>
# 输出示例:
# ELF 64-bit LSB executable, x86-64, version 1 (SYSV),
# dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2,
# for GNU/Linux 3.2.0, not stripped
```

**提取字段**:

| 输出片段 | 提取信息 | 决策影响 |
|---------|---------|---------|
| `64-bit` / `32-bit` | 字长 | 决定地址宽度(8字节 vs 4字节)和寄存器上下文 |
| `LSB` / `MSB` | 端序 | Little-endian (x86/ARM) vs Big-endian (MIPS/PowerPC) |
| `executable` / `shared object` / `relocatable` | 文件类型 | EXEC(非PIE固定基址) / DYN(PIE或.so) / .o |
| `x86-64` / `AArch64` / `ARM` / `MIPS` | 目标架构 | 决定反汇编器和调用约定选择 |
| `dynamically linked` / `statically linked` | 链接方式 | static→无PLT/GOT; dynamic→需分析库依赖 |
| `interpreter /lib/ld-linux.so.2` | 动态链接器路径 | 可能被篡改指向恶意ld |
| `not stripped` / `stripped` | 符号表状态 | **关键路由**: stripped→启发式函数识别策略 |
| `UPX` 关键词出现 | 加壳标记 | **关键路由**: 跳过常规静态分析，直接加载脱壳策略 |
| `GCC:` / `clang` / `Go` / `rustc` | 编译器指纹 | 语言特性影响分析策略(Go→无传统PLT; Rust→panic路径) |

### 第 2 步：安全特征检查

```bash
# 方法 1: checksec (pwntools)
checksec --file=<binary>

# 方法 2: 手动等效检查
# NX: GNU_STACK 的 Flags 中不含 'E'
readelf -l <binary> | grep -A1 GNU_STACK
# 若 Flags 包含 'E' → 栈可执行 → NX disabled

# Canary: 搜索 __stack_chk_fail 符号
readelf -s <binary> | grep __stack_chk_fail
# 无输出 → Canary disabled

# PIE: ELF header Type 字段
readelf -h <binary> | grep Type:
# Type: EXEC (Executable file) → PIE disabled (地址固定)
# Type: DYN (Shared object file) → PIE enabled

# RELRO: Dynamic Section 中同时存在 BIND_NOW
readelf -d <binary> | grep -E "BIND_NOW|FLAGS_1"
readelf -l <binary> | grep GNU_RELRO
# GNU_RELRO 存在:
#   + BIND_NOW/FLAGS_1 NOW → Full RELRO
#   - BIND_NOW              → Partial RELRO
# GNU_RELRO 不存在          → No RELRO

# FORTIFY: 检查是否使用 _chk 变体函数
objdump -T <binary> | grep -E "_chk@"
# 有输出 → FORTIFY enabled

# RPATH/RUNPATH:
readelf -d <binary> | grep -E "RPATH|RUNPATH"
```

**安全特征决策矩阵**:

| 缓解措施 | 启用条件 | 绕过难度 | 对利用策略的影响 |
|---------|---------|---------|----------------|
| NX (No-Execute) | GNU_STACK 无 E flag | ★★★ | 栈/堆不可执行 → 需要 ROP/JOP/ret2libc |
| Stack Canary | `__stack_chk_fail` 符号存在 | ★★★ | 栈溢出需先泄露 canary 值 (TLS 或栈上) |
| PIE | ELF Type = DYN | ★★ | 代码段地址随机化 → 需要信息泄露获取基址 |
| Full RELRO | BIND_NOW + GNU_RELRO 同时存在 | ★★★★ | GOT 完全只读 → 无法 GOT 覆写，需转向 `__free_hook`/`__malloc_hook`/`_fini_array` |
| Partial RELRO | GNU_RELRO 存在但无 BIND_NOW | ★★ | GOT 部分可写 → 可覆写 GOT 中延迟绑定的条目 |
| No RELRO | 无 GNU_RELRO | ★ | GOT 完全可写 → 任意 GOT 覆写可行 |
| FORTIFY_SOURCE | `_chk` 变体函数存在 | ★ | 部分危险函数被替换为带边界检查版本 |
| seccomp | 需动态分析确认 (prctl/seccomp 调用) | ★★★★★ | 系统调用受限 → 需分析 BPF filter |

**组合评估优先级**:
1. Full RELRO → GOT 路径封堵，这是最高优先级的约束
2. NX + PIE → 需要 info leak + ROP 链
3. Canary + Full RELRO → 需要 canary leak + 非 GOT 目标
4. 全部启用 + seccomp → 极度受限，可能需要 kernel exploit 或纯侧信道

### 第 3 步：ELF Header 深度解析

```bash
readelf -h <binary>
```

**重点字段解析**:

```
ELF Header:
  Magic:   7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00
           │  │  │  │  │  │  │
           │  │  │  │  │  │  └─ EI_ABIVERSION: ABI 版本
           │  │  │  │  │  └──── EI_OSABI: 0x00=SYSV, 0x03=Linux
           │  │  │  │  └─────── EI_DATA: 1=LSB(little-endian), 2=MSB(big-endian)
           │  │  │  └────────── EI_CLASS: 1=32-bit, 2=64-bit
           │  │  └───────────── ELFMAG3: 'F' (0x46)
           │  └──────────────── ELFMAG2: 'L' (0x4c)
           └─────────────────── ELFMAG0: 0x7f

  Type:    EXEC (Executable file) 或 DYN (Shared object file) 或 REL (Relocatable file)

  Entry point address: 0x401000  ← 执行入口点，关键分析起点

  Start of program headers: 64 (bytes into file)
  Start of section headers: 14352 (bytes into file)  ← 可能为0（被故意抹除）

  Number of program headers: 11
  Size of program headers: 56
  Number of section headers: 29
  Size of section headers: 64
  Section header string table index: 28
```

**异常检测**:
- Section header offset = 0 或 count = 0 → section header table 被剥离/损坏
- 但 program header 通常保留（运行必需），仍可基于 segment 视图分析
- Entry point = 0 → 可能是库(.so)或损坏的 header

### 第 4 步：Program Header 分析（运行时视图）

```bash
readelf -l <binary>
```

这是理解 ELF **内存布局**的核心命令。Program Header 描述了二进制加载到内存时的段(segment)映射。

```
重点关注的 Segment 类型:

LOAD           — 加载到内存的代码和数据
  ├─ Flags: R E  → 代码段 (.text)
  ├─ Flags: RW   → 数据段 (.data, .bss)
  └─ VirtAddr/FileSiz/MemSiz → 虚拟地址映射

GNU_STACK      — 栈权限控制
  ├─ Flags: RW  → 标准 (NX enabled)
  └─ Flags: RWE → 栈可执行 (NX disabled) ← 高危！

GNU_RELRO      — 重定位只读区域
  └─ VirtAddr  → RELRO 段起始地址

DYNAMIC        — .dynamic 节位置
  └─ 包含动态链接信息入口

TLS            — 线程局部存储
  └─ 多线程程序需要关注

INTERP         — 动态链接器路径
  └─ 指向 /lib64/ld-linux-x86-64.so.2 等

NOTE           — 辅助信息
  └─ ABI tag, build-id, gold version 等
```

### 第 5 步：Dynamic Section 分析

```bash
readelf -d <binary>
```

```
关键 Dynamic Tag:

NEEDED         — 依赖的共享库列表
  libc.so.6, libpthread.so.0, libdl.so.2 ...
  → 构建库依赖图

SONAME         — 共享库自身的 canonical 名称

RPATH/RUNPATH  — 库搜索路径
  → RPATH 优先级高于 RUNPATH
  → 可能是 LD_PRELOAD 攻击目标

BIND_NOW       — 立即绑定 (所有符号在加载时解析)
  → 配合 GNU_RELRO = Full RELRO

FLAGS_1        — Now 子标志 = BIND_NOW 等价

INIT/FINI      — 初始化/终止函数地址
  → INIT 在 main 之前执行
  → FINI 在 exit 时执行
  → 可能是隐藏代码的藏身之处

INIT_ARRAY/FINI_ARRAY — 初始化/终止函数数组
  → 构造函数和析构函数列表
```

### 第 6 步：库依赖分析

动态链接二进制需要在运行时加载其依赖的共享库。`ldd` 是查看这些依赖的最直接方式。

```bash
# ldd: 列出动态依赖树（第一层）
ldd <binary>
# 输出示例:
#   linux-vdso.so.1 (0x00007fff72f72000)
#   libc.so.6 => /lib64/libc.so.6 (0x00007f4e1db65000)
#   libpthread.so.0 => /lib64/libpthread.so.0 (0x00007f4e1d950000)
#   ...
# 格式: libname => resolved_path (load_address)
# "not found" → 库缺失 → 可能无法运行或需 LD_LIBRARY_PATH/RPATH 修正

# lddtree (pax-utils): 显示完整的递归依赖树
lddtree <binary>
# 输出示例:
#   /usr/bin/ps (interpreter => /lib64/ld-linux-x86-64.so.2)
#       libc.so.6 => /lib64/libc.so.6
#           ld-linux-x86-64.so.2 => /lib64/ld-linux-x86-64.so.2
#       libdl.so.2 => /lib64/libdl.so.2
#           ld-linux-x86-64.so.2 => /lib64/ld-linux-x86-64.so.2
# 树状结构显示依赖层次——比 ldd 更适合发现异常的间接依赖
```

**安全关注点**:

| 发现 | 含义 | 后续行动 |
|------|------|---------|
| `not found` 的库 | 依赖缺失或库路径不标准 | 检查 RPATH/RUNPATH 是否指向缺失路径 |
| 指向 `/tmp/`/`/dev/shm/` 的库 | LD_PRELOAD/RPATH 注入 | 立即标记为高危 |
| 非预期的库版本 | 库版本降级/升级攻击 | 对比系统默认版本 |
| `ldd` 警告 `not a dynamic executable` | 静态链接或非 ELF 文件 | 跳过后续动态链接分析 |
| 异常多的依赖（>20 个） | 可能是框架应用或包含大量可选依赖 | 非异常，但需关注不常见的库 |

```bash
# ldd 安全检测脚本
ldd <binary> 2>&1 | rg -i "(not found|/tmp/|/dev/shm/|/var/tmp/)"
# 如果输出任何内容 → 需要深入分析

# 通过 LD_DEBUG 追踪动态链接过程（运行时）
LD_DEBUG=libs ./<binary> 2>&1 | head -50
# 显示每个库的搜索路径和最终选择
```

**注意**: 不要在不可信的二进制上运行 `ldd`！`ldd` 实际上会执行二进制，可能触发恶意代码。对于可疑样本，使用备选方案：

```bash
# 安全的备选方案: readelf 已覆盖 (Step 5 的 DT_NEEDED)
# 进一步获取完整的依赖路径可以通过:
objdump -p <binary> | grep NEEDED        # 只看库名
readelf -d <binary> | grep NEEDED        # 同上
```

### 第 7 步：符号表分析

```bash
# 静态符号表 (.symtab)
readelf -s <binary> 2>&1 | head -5

# 动态符号表 (.dynsym)
readelf --dyn-syms <binary>

# nm 简化视图
nm <binary> 2>&1 | head -5          # 静态符号
nm -D <binary>                       # 动态符号

# 重点关注的敏感符号
nm -D <binary> | grep -E "system|execve|mprotect|mmap|mremap|\
socket|connect|send|recv|accept|bind|listen|\
pthread_create|clone|fork|vfork|\
dlopen|dlsym|dlerror|\
ptrace|prctl|seccomp|prlimit|\
strcpy|strcat|sprintf|gets|scanf|read|\
open|openat|write|read|unlink|rename|chmod|\
setuid|setgid|geteuid|capset"
```

**Stripped 判定与策略分流**:
- `readelf -s` 输出为空或只有动态符号 → **stripped binary**
- 静态符号表被移除，但动态符号表（PLT/GOT 所需）可能保留
- Stripped 策略（见 `references/static-analysis.md`）

### 第 8 步：字符串提取与模式搜索

```bash
# 全量提取（保存到文件，不直接在聊天中输出）
strings <binary> > case/02-strings/strings_all.txt

# ASCII 字符串
strings <binary> | wc -l                    # 了解总量

# Unicode (UTF-16LE) 字符串
strings -e l <binary> > case/02-strings/strings_utf16le.txt

# 带偏移的字符串（用于交叉引用）
strings -t x <binary> > case/02-strings/strings_offset.txt

# === 模式搜索（使用 rg 高效检索，不重复读取文件）===

# URL
rg -i "(https?|ftp)://[a-zA-Z0-9./?&=_%:@+-]+" case/02-strings/strings_all.txt

# IP 地址
rg -o "[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}" case/02-strings/strings_all.txt \
  | sort -u

# 文件路径
rg -o "((/[\w.-]+)+/[\w.-]+)" case/02-strings/strings_all.txt | sort -u

# 敏感关键字
rg -i "(password|passwd|secret|token|apikey|api_key|auth_token|private_key|\
certificate|cert|credential|login|admin|root|sudo|\
backdoor|shell|exploit|payload|c2|command|control|bot|\
ransomware|encrypt|decrypt|cipher|aes|rsa)" \
  case/02-strings/strings_all.txt | sort -u

# 持久化路径
rg -i "(/etc/init.d/|/etc/systemd/|/etc/cron|crontab|\.bashrc|\.profile|\
/etc/rc\.local|/lib/systemd/|\.config/autostart|/etc/ld\.so\.preload|\
\.ssh/authorized_keys)" \
  case/02-strings/strings_all.txt

# 编译器/构建信息
rg -i "(GCC:|clang version|GNU C\+\+|rustc|Go build|nim|dmd|fpc|ldc2)" \
  case/02-strings/strings_all.txt

# UPX 特征
rg -i "(UPX!|\$Info:.*UPX|This file is packed|PROT_EXEC|UPX0|UPX1)" \
  case/02-strings/strings_all.txt

# 加密相关
rg -i "(expand 32-byte|ChaCha|Salsa|AES|RC4|XTEA|blowfish|md5|sha1|sha256|\
0x[0-9a-fA-F]{8}.*0x[0-9a-fA-F]{8})" \
  case/02-strings/strings_all.txt
```

## 辅助分析工具

除了核心的 `readelf`/`objdump`/`checksec`，以下工具可以加速 ELF triage，提供更直观的视图。它们在第一步探测时可能不一定存在，但如果已安装，优先使用。

### hexdump — 查看 ELF header 原始字节

对于快速验证魔术字节和数据完整性，`hexdump` 比 `readelf` 更直观：

```bash
# 查看 ELF header 的前 64 字节 (ELF64 header 大小)
hexdump -C -n 64 <binary>
# 输出示例:
# 00000000  7f 45 4c 46 02 01 01 00  ...  |.ELF............|
# 00000010  02 00 3e 00 01 00 00 00  ...  |..>.............|
# 00000020  40 00 00 00 00 00 00 00  ...  |@...............|
# 00000030  00 00 00 00 40 00 38 00  ...  |....@.8.........|

# 关键字节位解读 (以 hexdump 输出为例):
# offset 0x00: 7f 45 4c 46 → ELF magic
# offset 0x04: 02 → ELF64;  01 → ELF32
# offset 0x05: 01 → LSB(小端);  02 → MSB(大端)
# offset 0x10: 02 00 → e_type=2 (ET_EXEC，非 PIE)
# offset 0x12: 3e 00 → e_machine=62 (x86-64)
# offset 0x18: entry point (8 bytes, little-endian)
```

### scanelf — 批量安全特征扫描 (pax-utils)

```bash
# scanelf -a: 显示 ELF 安全特征的完整概览
scanelf -a <binary>
# 输出示例:
# TYPE    PAX   PERM ENDIAN STK/REL/PTL TEXTREL RPATH BIND FILE
# ET_EXEC PeMRxS 0755 LE RW- R-- RW-    -      -   LAZY /usr/bin/ps
# 解读:
#   STK=RW- → GNU_STACK 不可执行 (NX enabled)
#   REL=R-- → RELRO 区域只读
#   BIND=LAZY → 延迟绑定 (Partial RELRO); BIND=NOW → Full RELRO

# 递归扫描整个目录
scanelf -aR /usr/bin/ | grep "STK=RWE"      # 找出栈可执行的文件
scanelf -aR /usr/bin/ | grep "TEXTREL"       # 找出有文本重定位的文件
```

### execstack — 查询/修改栈可执行标志

```bash
# execstack -q: 查询栈是否可执行
execstack -q <binary>
# 输出:
#   - <binary>    → 标准栈(NX)
#   X <binary>    → 可执行栈(NX disabled) ← 危险

# execstack -c: 清除栈可执行标志 (修复)
execstack -c <binary>
```

### dumpelf — 结构化展示 ELF 全貌

```bash
# dumpelf (pax-utils): 以人类友好的格式完整展示 ELF 内部结构
dumpelf <binary>
# 输出类似 ELF 规范中 header 文件的结构化展示
# 比 readelf -h/-l/-S 三合一的输出更适合学习 ELF 格式
```

### eu-readelf (elfutils) — readelf 的增强替代

elfutils 包提供的 `eu-readelf` 在某些场景下提供更详细的输出：

```bash
# 比标准 readelf 更详细的程序头
eu-readelf --program-headers <binary>

# 比标准 readelf 更详细的节头
eu-readelf --section-headers <binary>
```

**工具可用性速查**:

| 工具 | 所属包 | 安装命令 (CentOS/RHEL) | 安装命令 (Debian/Ubuntu) | 后备方案 |
|------|--------|------------------------|--------------------------|---------|
| `hexdump` | util-linux | 系统自带 | 系统自带 | `xxd` |
| `scanelf` | pax-utils | `yum install pax-utils` | `apt install pax-utils` | `readelf -l/-d` + `checksec` |
| `execstack` | prelink | `yum install prelink` | `apt install execstack` | `readelf -l \| grep GNU_STACK` |
| `dumpelf` | pax-utils | `yum install pax-utils` | `apt install pax-utils` | `readelf -h -l -S` 组合 |
| `eu-readelf` | elfutils | `yum install elfutils` | `apt install elfutils` | `readelf` (标准) |
| `ldd` | glibc | 系统自带 | 系统自带 | `readelf -d \| grep NEEDED` |
| `lddtree` | pax-utils | `yum install pax-utils` | `apt install pax-utils` | `ldd` |

## 决策向量提取模板

Triage 完成后，汇总生成决策向量：

```markdown
## Triage Decision Vector: <sample_name>

### 架构信息
- Word size: [32 / 64]
- Endian: [LSB / MSB]
- Arch: [x86-64 / ARM64 / ARM32 / MIPS / RISC-V / other]
- Link: [dynamic / static]
- Interpreter: [path / N/A (static)]
- Stripped: [yes / no]
- Packed: [yes (type) / no]
- Compiler: [gcc / clang / rustc / go / unknown]

### 安全态势
- NX: [Yes / No]
- Canary: [Yes / No]
- PIE: [Yes / No]
- RELRO: [Full / Partial / No]
- FORTIFY: [Yes / No]
- RPATH/RUNPATH: [present / absent]

### 关键发现
- Interesting strings count: [N]
- Network indicators: [URLs / IPs]
- Sensitive symbols: [list]
- Suspicious patterns: [list]

### 路由决策
- 加载 reference: [list based on findings]
- 静态分析策略: [standard / stripped heuristic]
- 动态分析是否建议: [yes (reason) / no]
- 脱壳是否必要: [yes / no]
```
