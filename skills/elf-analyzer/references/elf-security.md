# ELF Security — Linux 安全缓解机制全解

## 概述

Linux ELF 的安全模型建立在多层缓解机制的组合之上。每层机制单独都可以被绕过，但组合起来会大幅增加利用难度。理解这些机制的**原理、检测方式、绕过策略和组合效应**，是漏洞评估的核心能力。

## 1. RELRO (Relocation Read-Only)

### 原理

RELRO 保护 GOT（Global Offset Table）不被覆写。动态链接器在完成重定位后，将包含重定位表项的内存区域设置为只读。

```
Partial RELRO:
  → GOT[0] 和 GOT[1] 设为只读（存放 .dynamic 地址和 link_map 指针）
  → GOT[2] 起仍可写（支持延迟绑定，_dl_runtime_resolve 需要）
  → .got.plt 表项在首次调用后才被填充

Full RELRO:
  → 加载时解析所有 GOT 条目（立即绑定）
  → 整个 GOT 区域设为只读
  → 此后无法通过 GOT 覆写劫持函数调用
```

### 检测

```bash
# 方法 1: readelf
readelf -l <binary> | grep -A1 GNU_RELRO        # RELRO 段存在?
readelf -d <binary> | grep -E "BIND_NOW|FLAGS_1"  # 立即绑定?

# 判定:
# 有 GNU_RELRO + (BIND_NOW 或 FLAGS_1 含 NOW) → Full RELRO
# 有 GNU_RELRO 但无 BIND_NOW → Partial RELRO
# 无 GNU_RELRO → No RELRO

# 方法 2: checksec
checksec --file=<binary> | grep RELRO
```

### 绕过策略

| RELRO 级别 | GOT 状态 | 绕过路径 |
|-----------|---------|---------|
| Full RELRO | GOT 完全只读 | ① `__free_hook`/`__malloc_hook` (glibc < 2.34) → ② `_fini_array` 覆写 → ③ `__libc_atexit` → ④ FSOP (`_IO_list_all`) → ⑤ `__call_tls_dtors` → ⑥ ret2dlresolve (如果 Partial) |
| Partial RELRO | GOT[3-*] 可写 | 除上述路径外，还可直接覆写 GOT 中未解析的条目 |
| No RELRO | GOT 完全可写 | GOT 任意覆写，最简单 |

**glibc 2.34+ 的重要变化**: `__free_hook` 和 `__malloc_hook` 被移除。此时 Full RELRO 下的主要转向目标：
- `_IO_list_all` (FSOP — File Stream Oriented Programming)
- `_dl_fini` 中的函数指针
- `link_map` 结构体中的函数指针
- TLS 中的 `__call_tls_dtors` 函数指针

## 2. Stack Canary (Stack Protector)

### 原理

在函数栈帧中的返回地址之前插入一个随机值（canary），函数返回前检查 canary 是否被修改。

```
栈布局:
  [高地址]
  ...
  函数参数
  返回地址         ← 攻击目标
  旧的 RBP
  Canary 值        ← 防护值 (通常从 TLS 读取)
  局部变量 [N-1]
  ...
  局部变量 [0]
  [低地址]
```

### 检测

```bash
# 方法 1: 符号表检查
readelf -s <binary> | grep __stack_chk_fail
nm <binary> | grep __stack_chk_fail
# 存在 → Canary enabled (至少部分函数)

# 方法 2: 反汇编模式
objdump -d <binary> | grep -B2 "__stack_chk_fail@plt"
# 找到 canary 检查位置

# 方法 3: x86-64 canary 特征指令
# fs:0x28 → x86-64 上 canary 存储在 TLS (fs 寄存器) 偏移 0x28
objdump -d -M intel <binary> | grep "fs:0x28"
```

### 绕过策略

| 条件 | 策略 |
|------|------|
| Canary 值可通过格式化字符串泄露 | `%p`/`%lx` 逐字节泄露 TLS canary |
| 覆盖指针而非线性溢出栈 | 修改函数指针、vtable 指针、数据指针，不触发 canary 检查 |
| 子进程 fork 不重新随机化 canary | 逐字节爆破 canary（fork server 场景，最多 256×8=2048 次尝试） |
| `__stack_chk_fail` 本身可以被覆写 | GOT 覆写 `__stack_chk_fail` 地址指向 `ret` 指令 |
| SIGSEGV handler 被注册 | 触发 canary 违例 → SIGSEGV → 自定义 handler 可能恢复执行 |

### x86-64 Canary 特征

```asm
; canary 设置 (函数序言中)
mov    rax, QWORD PTR fs:0x28     ; 从 TLS 读取 canary 值
mov    QWORD PTR [rbp-0x8], rax   ; 存到栈上 (返回地址下方)

; canary 检查 (函数尾声前)
mov    rax, QWORD PTR [rbp-0x8]   ; 从栈上读取 canary
xor    rax, QWORD PTR fs:0x28     ; 与 TLS 原始值比较
je     .safe                       ; 相等 → 安全
call   __stack_chk_fail@plt       ; 不相等 → 中止程序
```

## 3. NX (No-Execute) / DEP

### 原理

通过内存页的权限位，标记栈和堆所在的内存页为不可执行。任何尝试在栈/堆上执行代码的操作都会触发 SIGSEGV。

### 检测

```bash
# 方法 1: GNU_STACK program header
readelf -l <binary> | grep -A1 GNU_STACK
# p_flags: RW (6) → NX enabled (栈不可执行)
# p_flags: RWE (7) → NX disabled (栈可执行!)

# 方法 2: checksec
checksec --file=<binary> | grep NX
```

### 绕过策略

| 策略 | 适用条件 | 复杂度 |
|------|---------|--------|
| **ret2libc** | 任何 NX 启用场景 | ★★ |
| → 调用 `system("/bin/sh")` 或 `execve` | libc 基址已知 | — |
| **ROP (Return-Oriented Programming)** | 任何 NX 启用场景 | ★★★★ |
| → 利用以 `ret` 结尾的指令片段 (gadgets) 构建利用链 | 足够的 gadgets 可用 | — |
| **JOP (Jump-Oriented Programming)** | ROP gadgets 不足时 | ★★★★★ |
| → 利用以间接跳转结尾的指令片段 | — | — |
| **mprotect 改变页权限** | 可控参数传递给 mprotect | ★★★★ |
| → ROP 链调用 `mprotect(addr, size, PROT_READ|PROT_WRITE|PROT_EXEC)` | — | — |
| **mmap 分配新可执行页** | 可控参数传递给 mmap | ★★★★ |
| → ROP 链调用 `mmap(NULL, size, RWX, MAP_ANON|MAP_PRIVATE, -1, 0)` | — | — |

### NX disabled 的利用路径

当 NX disabled（栈可执行）时，攻击变得简单得多：
1. 将 shellcode 放入输入缓冲区（栈上）
2. 覆盖返回地址指向该缓冲区
3. 函数返回时跳转到 shellcode

这是最经典的栈溢出利用模式，在现代系统上已很少见。

## 4. PIE (Position Independent Executable) / ASLR

### 原理

PIE 使代码段的加载地址随机化。每次执行时，基址不同。没有 PIE 时，代码段加载在固定地址（如 x86-64 的 0x400000）。

### 检测

```bash
# 方法 1: ELF header e_type
readelf -h <binary> | grep "Type:"
# Type: EXEC (Executable file) → PIE disabled
# Type: DYN (Shared object file) → PIE enabled

# 方法 2: 确认 .interp 存在（排除 .so）
readelf -p .interp <binary> | grep "ld-linux"
# 存在 → 是 PIE 可执行文件，非共享库

# 方法 3: checksec
checksec --file=<binary> | grep PIE
```

### 没有 PIE 的影响

```
非 PIE 二进制的便利:
  - 所有代码地址固定且已知
  - GOT/PLT 地址固定
  - ROP gadgets 地址固定
  - 不需要信息泄露步骤即可构建 ROP 链
  - .bss 地址已知，可作为 pivot 目标

PIE 二进制的额外步骤:
  - 必须先泄露代码段基址（通常通过泄露返回地址/GOT 条目）
  - 然后计算所有其他地址的偏移
  - 增加了利用复杂度
```

### 绕过策略

```bash
# GOT 泄露:
# 通过格式化字符串或 UAF 泄露任意 GOT 条目
# GOT[func] = libc 中的 func 地址
# 基址 = 泄露值 - func_offset_in_libc

# 返回地址泄露:
# 泄露栈上的返回地址（指向代码段）
# 代码段基址 = 泄露值 & ~0xFFF  (4K 对齐)

# 没有 PIE 时（直接使用）:
# 基址已知: 0x400000 (x86-64) 或 0x08048000 (x86)
```

## 5. FORTIFY_SOURCE

### 原理

编译期替换机制。当启用时，`gcc -D_FORTIFY_SOURCE=2` 会将 `sprintf`/`strcpy`/`memcpy` 等危险函数替换为带边界检查的 `__sprintf_chk`/`__strcpy_chk`/`__memcpy_chk` 变体。

### 检测

```bash
# 检查 _chk 变体函数的使用
objdump -T <binary> | grep "_chk@"
nm -D <binary> | grep "_chk@@"
# 典型出现的函数:
# __sprintf_chk, __snprintf_chk, __vsprintf_chk
# __strcpy_chk, __strcat_chk, __stpcpy_chk
# __memcpy_chk, __memmove_chk, __mempcpy_chk, __memset_chk
# __read_chk, __readlink_chk, __getcwd_chk
# __realpath_chk, __ptsname_r_chk, __ttyname_r_chk
```

### 绕过

FORTIFY_SOURCE 只在**编译期能确定缓冲区大小**时才有效：
- 栈上固定大小缓冲区 → 有效保护
- 堆上动态分配 → 通常无法在编译期确定大小 → 无效
- `read()`/`fgets()` 等不受 FORTIFY 保护

## 6. seccomp (Secure Computing Mode)

### 原理

通过 BPF（Berkeley Packet Filter）规则限制进程可执行的系统调用。seccomp 有两种模式：
- **Strict mode**: 只允许 `read`/`write`/`_exit`/`sigreturn`（极少使用）
- **Filter mode (seccomp-bpf)**: 通过 BPF 程序定义精确的系统调用允许/拒绝规则

### 检测

```bash
# 静态检测: 反汇编中搜索 prctl 或 seccomp 调用
objdump -d -M intel <binary> | grep -B5 "seccomp"
objdump -d -M intel <binary> | grep -B5 "prctl"

# 动态检测:
strace -e trace=prctl <binary> 2>&1 | grep SECCOMP

# 反汇编特征:
# prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, filter_addr)
# 或者通过 libseccomp:
# seccomp_init() / seccomp_rule_add() / seccomp_load()
```

### 绕过策略

| 策略 | 说明 |
|------|------|
| **分析 BPF filter** | 用 `seccomp-tools dump <binary>` 可视化 BPF 规则，找出允许的系统调用 |
| **open/read/write 替代 execve** | 如果 `open`/`read`/`write` 未被禁止，可以读取 flag 文件并通过 stdout 输出 |
| **mmap + 文件描述符** | `mmap` 文件到内存，再 `write` 输出 |
| **跨架构切换** | x86-64 → x86 (32-bit) 系统调用号不同，可能绕过 seccomp 规则 |
| **io_uring** | 使用 io_uring 替代传统 syscall 进行 I/O |
| **retf (far return)** | x86-64 `retf` 切换到 32-bit 兼容模式，使用 32-bit syscall 号 |

## 7. 其他安全机制速查

### ASAN (Address Sanitizer)

```
检测:
- 搜索 __asan_ 前缀函数 (__asan_init/__asan_report_*)
- 大量 redzone 填充 (0xFD/0xFA 模式)
- 影子内存操作指令

利用: ASAN 仅用于调试构建，生产环境不会启用。
CTF 场景下需注意: 破坏 ASAN 影子内存可触发信息泄露。
```

### CET (Control-flow Enforcement Technology) — Intel

```
- IBT (Indirect Branch Tracking): endbr64/endbr32 指令
  检测方法: 搜索 endbr64 指令
  绕过: 以 endbr64 为起点的 gadgets 才可用于间接跳转

- Shadow Stack: 硬件级返回地址保护
  检测: readelf -n <binary> | grep SHSTK
```

### CFI (Control Flow Integrity)

```
- Clang CFI: 检测间接调用目标类型是否匹配
- 绕过: 同类型的函数间可互相替换
```

## 安全态势综合评估

分析二进制时，填入此表以快速评估利用难度：

```markdown
| 缓解措施 | 状态 | 对利用的影响 |
|---------|------|------------|
| NX | [Yes/No] | |
| Stack Canary | [Yes/No] | |
| PIE | [Yes/No] | |
| RELRO | [Full/Partial/No] | |
| FORTIFY | [Yes/No] | |
| seccomp | [发现/未发现/待动态确认] | |

可利用性评估:
- 最佳绕过路径: [基于组合约束的最优策略]
- 需要的信息泄露: [code base/libc base/canary/stack/heap]
- 预估利用步骤: [step 1] → [step 2] → [step 3]
```
