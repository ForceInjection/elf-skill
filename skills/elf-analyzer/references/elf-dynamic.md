# ELF Dynamic Linking — 动态链接深度解析

## 概述

动态链接是 ELF 区别于静态链接的核心机制。理解 GOT/PLT 的工作原理、延迟绑定的执行流程、以及 LD_PRELOAD/rpath 的攻击面，是 ELF 深度分析的必备知识。本文件从安全分析的角度，系统拆解每个机制的工作原理和潜在攻击路径。

## 一、GOT 和 PLT 的工作机制

### 1.1 架构总览

```
调用 printf() 时实际发生了什么:

  用户代码
  │
  ▼
  call printf@plt          ← PLT (Procedure Linkage Table)
  │                          位于 .plt 节，代码段的一部分
  ▼
  jmp *GOT[printf]         ← GOT (Global Offset Table)
  │                          位于 .got.plt 节，数据段的一部分
  ├─[首次调用]─────────────→ GOT[printf] 当前指向 PLT 的解析代码
  │                          │
  │                          ▼
  │                          push reloc_index       ← 告诉 _dl_runtime_resolve 哪个符号
  │                          jmp _dl_runtime_resolve
  │                          │
  │                          ▼
  │                          查找 printf 的真实地址 (在 libc 中)
  │                          更新 GOT[printf] = 真实地址
  │                          跳转到 printf
  │
  └─[后续调用]────────────→ GOT[printf] 现在直接指向 libc 中的 printf
                             │
                             ▼
                             printf 真实实现
```

### 1.2 GOT 的三段式结构

```
GOT[0]  → 地址: .dynamic section 的地址
GOT[1]  → 地址: link_map 结构体的地址 (动态链接器的内部数据结构)
GOT[2]  → 地址: _dl_runtime_resolve 的地址 (延迟绑定解析函数)

GOT[3+] → 各动态函数的实际地址 (或 PLT 解析 stub 地址)
          GOT[3]  → 函数 1 的地址
          GOT[4]  → 函数 2 的地址
          ...
```

**GOT[1] 和 GOT[2] 的安全意义**:
- GOT[1] (`link_map`) 包含加载的共享库链表。篡改 `link_map` 可影响动态链接器的符号解析行为。
- GOT[2] (`_dl_runtime_resolve`) 是延迟绑定的核心。如果此条目被覆写，所有后续的延迟绑定调用都会被劫持。

### 1.3 PLT stub 结构 (x86-64)

```asm
; 典型的 PLT stub (以 printf@plt 为例):
; .plt 节偏移 0x20 (假设)

printf@plt:
    jmp    QWORD PTR [rip + 0x2000]    ; 跳转到 GOT[printf]
                                         ; 首次: GOT[printf] = 下一条指令地址
    push   0x1                           ; 重定位索引 (reloc_index for printf)
    jmp    .PLT0                         ; 跳转到 PLT[0] (解析器入口)

.PLT0:
    push   QWORD PTR [rip + 0x2008]     ; push GOT[1] (link_map)
    jmp    QWORD PTR [rip + 0x2010]     ; jmp  GOT[2] (_dl_runtime_resolve)
```

### 1.4 查看 GOT/PLT

```bash
# 查看 PLT 条目
objdump -d -j .plt -M intel <binary>

# 查看 GOT 内容（动态重定位表）
objdump -R <binary>                     # 重定位条目
readelf -r <binary>                     # 同上，更详细

# 查看所有动态重定位
readelf -r <binary> | grep -E "JUMP_SLOT|GLOB_DAT"

# 用 radare2
r2 -q -c "aaa; ii" <binary>            # 导入表
r2 -q -c "aaa; iS" <binary> | grep got  # GOT section 信息
```

## 二、延迟绑定 (Lazy Binding)

### 2.1 工作机制

延迟绑定的设计哲学是"按需解析"——只有实际被调用的函数才解析，减少启动时间。

```
关键区别:

BIND_NOW (立即绑定 / Full RELRO):
  → 加载时解析所有 GOT 条目
  → 启动较慢，但 GOT 在解析后变为只读
  → _dl_runtime_resolve 不再被调用
  → 安全: GOT 不可写

Lazy Binding (延迟绑定 / Partial RELRO):
  → 函数首次调用时才解析
  → 启动更快，但 GOT 可写（除 GOT[0-2] 的 RELRO 区域外）
  → _dl_runtime_resolve 在运行时可被调用
  → 安全: 可通过 GOT 覆写劫持函数调用
```

### 2.2 ret2dlresolve 攻击

当 Partial RELRO 时，可以利用 `_dl_runtime_resolve` 解析任意伪造的符号：

```
攻击前提:
  - Partial RELRO (GOT[2] 和 _dl_runtime_resolve 可用)
  - 可控的栈或数据区域

攻击步骤:
  1. 在可控内存中构造伪造的 Elf64_Rela 条目
  2. 在可控内存中构造伪造的 Elf64_Sym 条目
  3. 在可控内存中构造伪造的符号名字符串 (如 "system")
  4. 调用 PLT[0] (push reloc_index; jmp _dl_runtime_resolve)
     但 reloc_index 指向伪造的重定位条目
  5. _dl_runtime_resolve 解析伪造条目 → 实际调用 system()

检测方法:
  readelf -d <binary> | grep BIND_NOW
  # 无 BIND_NOW → 可能存在 ret2dlresolve 攻击面
```

## 三、动态节 (Dynamic Section) 深度解析

### 3.1 关键 DT_ 标签

```bash
readelf -d <binary>
```

```
DT_NEEDED         → 依赖的共享库 (.so 名称)
  libc.so.6, libpthread.so.0, libdl.so.2, ...

DT_SONAME         → 共享库自身的 canonical 名称

DT_RPATH          → 运行时库搜索路径 (已弃用，但仍有二进制使用)
DT_RUNPATH        → 运行时库搜索路径 (较新，优先级低于 RPATH)

DT_INIT           → 初始化函数地址 (在 main 之前由动态链接器调用)
DT_FINI           → 终止函数地址 (在 exit 时调用)
DT_INIT_ARRAY     → 初始化函数指针数组 (多个构造函数)
DT_FINI_ARRAY     → 终止函数指针数组 (多个析构函数)

DT_DEBUG          → 调试器接口 (用于 GDB 获取 link_map)

DT_FLAGS          → 各种标志位
DT_FLAGS_1        → 扩展标志位 (包含 DF_1_NOW = BIND_NOW)

DT_SYMTAB         → 动态符号表 (.dynsym) 地址
DT_STRTAB         → 动态字符串表 (.dynstr) 地址
DT_STRSZ          → 字符串表大小

DT_REL / DT_RELA  → 重定位表地址
DT_RELSZ / DT_RELASZ → 重定位表大小
DT_RELENT / DT_RELAENT → 单个重定位条目大小

DT_JMPREL         → PLT 重定位 (.rela.plt) 地址
DT_PLTRELSZ       → PLT 重定位表大小

DT_BIND_NOW       → 存在 = 立即绑定 (所有符号在加载时解析)
DT_TEXTREL        → 存在 = 代码段需要重定位 → 高危! (代码段可写)
                    现代系统上通常不应出现
```

### 3.2 异常检测

```
DT_TEXTREL 存在 → 代码段可写 → 自修改代码或老旧工具链
  → 利用: 可在运行时修改代码段

不常见的 DT_NEEDED 条目 → 可能加载恶意库
  如: libevil.so, libbackdoor.so

DT_RPATH/DT_RUNPATH 指向非标准路径
  如: /tmp/, /dev/shm/, $ORIGIN/../../ → 库劫持可能

DT_INIT/DT_FINI 指向非 .init/.fini section 的地址
  → 可能是隐藏的初始化/清理代码

DT_INIT_ARRAY 中包含多个函数 → 逐一检查每个初始化函数
```

## 四、LD_PRELOAD 注入

### 4.1 工作原理

`LD_PRELOAD` 环境变量指定在加载其他库之前优先加载的共享库列表。由于动态链接器先搜索 LD_PRELOAD 指定的库，这些库中的函数会覆盖同名系统函数。

```bash
# 示例: 劫持所有程序中的 getpid() 调用
# inject.c:
int getpid() { return 1337; }
# 编译: gcc -shared -fPIC inject.c -o inject.so
# 使用: LD_PRELOAD=./inject.so ./program

# 检测二进制是否调用可能被劫持的函数
nm -D <binary> | grep -E "getpid|getuid|geteuid|time|rand|open|read"
```

### 4.2 检测 LD_PRELOAD 攻击

```bash
# 在二进制中搜索 LD_PRELOAD 相关字符串
strings <binary> | grep -i "LD_PRELOAD"

# 检查是否通过 /proc/self/maps 检查加载的库路径
strings <binary> | grep "/proc/self/maps"

# 反汇编中搜索 dlopen/dlsym 调用来动态加载模块
objdump -d -M intel <binary> | grep -A5 "dlopen\|dlsym"

# 恶意软件常见的 LD_PRELOAD 持久化:
# 写入 /etc/ld.so.preload
# export LD_PRELOAD 在 .bashrc/.profile
```

## 五、RPATH/RUNPATH 库劫持

### 5.1 RPATH vs RUNPATH

```
库搜索优先级 (从高到低):
  1. LD_PRELOAD 指定的库
  2. RPATH (DT_RPATH) — 如果存在
  3. LD_LIBRARY_PATH 环境变量
  4. RUNPATH (DT_RUNPATH) — 如果存在
  5. /etc/ld.so.cache 缓存
  6. /lib, /usr/lib 默认路径

关键区别:
  RPATH: 优先级高于 LD_LIBRARY_PATH
         → 即使设置了 LD_LIBRARY_PATH，RPATH 依然优先
  RUNPATH: 优先级低于 LD_LIBRARY_PATH
         → 可被 LD_LIBRARY_PATH 覆盖

检测:
  readelf -d <binary> | grep -E "RPATH|RUNPATH"
  # 如果 RPATH/RUNPATH 包含 "." 或 "$ORIGIN" → 库劫持风险

  # 特别是:
  RPATH = "." → 优先从当前目录加载库 → 极高风险
  RPATH = "/tmp/xxx" → 优先从可写目录加载库 → 极高风险
  RUNPATH = "$ORIGIN/../lib" → 相对路径 → 中等风险
```

### 5.2 $ORIGIN 攻击

`$ORIGIN` 在运行时被替换为二进制所在的目录路径：

```bash
# 如果二进制位于 /opt/app/bin/program
# DT_RPATH = $ORIGIN/../lib
# 则实际搜索路径 = /opt/app/lib

# 攻击场景:
# 二进制有 SUID 权限，且 RPATH 包含 $ORIGIN
# 攻击者在 $ORIGIN 指向的目录创建恶意 libc.so.6
# 程序以 root 权限加载攻击者的 libc
```

## 六、动态链接器内部结构

### 6.1 link_map 结构

`link_map` 是动态链接器的核心数据结构，维护所有加载的共享库链表：

```c
struct link_map {
    Elf64_Addr l_addr;     // 共享库的加载基址
    char      *l_name;     // 共享库的完整路径
    Elf64_Dyn *l_ld;       // 指向该库的 .dynamic section
    struct link_map *l_next; // 下一个库
    struct link_map *l_prev; // 上一个库

    // 内部字段 (因 glibc 版本而异)
    // 包含符号解析、重定位等信息
};
```

**安全意义**: 如果攻击者能够覆盖 `link_map` 中的字段（如 `l_addr` 或 `l_info`），可以操控符号解析过程，使"合法"的库函数调用实际上调用攻击者控制的代码。

### 6.2 _dl_fini 攻击

`_dl_fini` 在程序退出时被调用，遍历 `link_map` 链表，调用每个库的 `fini` 函数：

```
攻击路径:
  - Full RELRO 时 GOT 不可写
  - 但 _dl_fini 从 link_map 读取 fini 函数指针
  - 伪造 link_map → 调用 _dl_fini 的伪造 fini 函数指针
  - 等同于任意代码执行

前提: 需要任意地址写来修改 link_map (或通过其他方式控制)
```

### 6.3 .fini_array 劫持

```bash
# 查看 .fini_array 的内容
readelf -S <binary> | grep fini_array
objdump -s -j .fini_array <binary>

# .fini_array 包含程序终止时调用的函数指针数组
# 即使 Full RELRO 保护了 GOT，
# .fini_array 通常仍然可写（位于数据段，不是 RELRO 区域）

# 攻击:
# 覆写 .fini_array[0] → 指向 system()
# 程序退出时调用 system() 而非预期的清理函数
```
