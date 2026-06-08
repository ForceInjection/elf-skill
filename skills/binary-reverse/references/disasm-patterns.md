# Disassembly Patterns — 多架构反汇编模式库

## 概述

反汇编分析的核心不是逐条翻译指令，而是**识别高层次模式**。一个经验丰富的逆向工程师在阅读反汇编时，看到的不是 `mov rax, [rbp-8]`，而是"这是第 3 个参数被加载到寄存器"。本文件收集了 x86-64 和 ARM64 两大主流架构中最常见的模式，帮助快速将反汇编指令映射到源代码语义。

## 一、x86-64 (System V AMD64 ABI)

### 1.1 调用约定速查

```
参数传递:
  RDI → 第1参数    RSI → 第2参数    RDX → 第3参数
  RCX → 第4参数    R8  → 第5参数    R9  → 第6参数
  第7+参数 → 栈 (从右向左压入)

返回值:
  RAX → 返回值 (64-bit)
  RAX+RDX → 128-bit 返回值

寄存器责任:
  Caller-saved (调用者负责保存): RAX, RCX, RDX, RSI, RDI, R8-R11, XMM0-XMM15
  Callee-saved (被调用者负责保存): RBX, RBP, R12-R15
  (注意: XMM0-XMM15 在 System V AMD64 ABI 中全部为 caller-saved)

栈帧结构 (调用新函数时):
  [高地址]
  参数 N (>6)
  ...
  参数 7
  返回地址          ← call 指令压入
  旧的 RBP          ← push rbp
  [可能: canary]
  局部变量
  [可能: 为子函数调用预留的 shadow space]
  [低地址] ← RSP
```

### 1.2 函数序言/尾声

```asm
; === 标准序言 (有栈帧指针) ===
push   rbp                ; 保存调用者的栈帧基址
mov    rbp, rsp           ; 建立当前函数的栈帧基址
sub    rsp, 0x40          ; 分配 64 字节局部变量空间

; 解释: 此函数有局部变量 (sub rsp, N>0) 且可能调用子函数

; === 叶函数序言 (不调用其他函数) ===
; 可能省略栈帧指针设置
sub    rsp, 0x18          ; 直接分配局部变量空间
; 无 push rbp / mov rbp, rsp

; === 标准尾声 ===
leave                     ; mov rsp, rbp; pop rbp
ret                       ; 返回调用者

; 等价于:
; mov    rsp, rbp
; pop    rbp
; ret

; === 无栈帧尾声 ===
add    rsp, 0x18
ret
```

### 1.3 控制流模式

```asm
; === if (condition) { body } ===
cmp    eax, 0             ; test condition
je     .L_skip            ; jump if false
; ... body ...
.L_skip:

; === if (a < b) — 有符号比较 ===
cmp    eax, ebx
jge    .L_skip            ; jump if greater or equal (signed)
; ... a < b body ...
.L_skip:

; === if (a < b) — 无符号比较 ===
cmp    eax, ebx
jae    .L_skip            ; jump if above or equal (unsigned)
; ... a < b body ...
.L_skip:

; === for (i = 0; i < n; i++) ===
xor    ecx, ecx           ; i = 0
.L_loop:
cmp    ecx, edx           ; i < n ?
jge    .L_end             ; jump if i >= n
; ... loop body ...
inc    ecx                ; i++
jmp    .L_loop
.L_end:

; === while (*p != 0) (字符串遍历) ===
.L_while:
movzx  eax, BYTE PTR [rdi] ; 取一个字节
test   al, al               ; 是 NULL 吗?
je     .L_end               ; 是 → 结束
; ... process *p ...
inc    rdi                  ; p++
jmp    .L_while
.L_end:

; === switch (value) — 跳转表 ===
mov    eax, [rbp-4]          ; switch variable
cmp    eax, max_case
ja     .L_default            ; 超出范围 → default
movsxd rax, [jump_table + rax*4]
add    rax, jump_table       ; 相对跳转
jmp    rax
; jump_table: .long case_0 - ., case_1 - ., case_2 - ., ...
```

### 1.4 数据结构访问

```asm
; === 数组访问 array[i] ===
; sizeof(element) = 1: movzx eax, BYTE  [rbx + rcx]
; sizeof(element) = 4: mov    eax, DWORD [rbx + rcx*4]
; sizeof(element) = 8: mov    rax, QWORD [rbx + rcx*8]

; === 结构体访问 struct->field ===
; struct 已知布局:
;   offset 0:  int    field_a
;   offset 4:  char   field_b
;   offset 8:  long   field_c  (注意 4 字节 padding)
;   offset 16: short  field_d
mov    eax, DWORD [rdi + 0]    ; s->field_a
movzx  eax, BYTE  [rdi + 4]    ; s->field_b
mov    rax, QWORD [rdi + 8]    ; s->field_c
movzx  eax, WORD  [rdi + 16]   ; s->field_d

; === 链表遍历 ===
; while (node != NULL) { process(node); node = node->next; }
.L_list_loop:
test   rdi, rdi           ; node == NULL?
jz     .L_list_end
; ... process node ...
mov    rdi, [rdi + 8]     ; node = node->next (假设 next 在 offset 8)
jmp    .L_list_loop
.L_list_end:
```

### 1.5 类型恢复规则

```asm
; === 指针大小的操作 → 64-bit (指针) ===
mov    rax, [rdi]        ; 加载一个 8 字节值 → 可能是指针或 long

; === 1 字节操作 → char/bool/byte ===
movzx  eax, BYTE [rdi]   ; 零扩展 → unsigned char (或 bool)
movsx  eax, BYTE [rdi]   ; 符号扩展 → signed char

; === 2 字节操作 → short ===
movzx  eax, WORD [rdi]   ; unsigned short
movsx  eax, WORD [rdi]   ; signed short

; === 4 字节操作 → int/float ===
mov    eax, DWORD [rdi]  ; int
movss  xmm0, DWORD [rdi] ; float (使用 XMM 寄存器)

; === 8 字节操作 → long/double/pointer ===
mov    rax, QWORD [rdi]  ; long/pointer
movsd  xmm0, QWORD [rdi] ; double

; === 调用约定推断参数类型 ===
; 参数在 RDI 中 → 第1个参数
mov    rdi, [rbp-8]      ; 意味着 func(param1, ...)
; 如果 RDI 在 call 前被 dereference 两次 → 参数可能是 char**
```

### 1.6 常见库函数调用特征

```asm
; === strlen(s) ===
; 返回: RAX = 字符串长度
call   strlen@plt         ; 或者
; 内联版本:
xor    eax, eax
or     rcx, -1
repne  scasb              ; 扫描直到遇到 '\0'
not    rcx
dec    rcx               ; rcx = strlen

; === strcmp(s1, s2) ===
; 返回: RAX = 0 (相等), <0 (s1<s2), >0 (s1>s2)
call   strcmp@plt
test   eax, eax
je     .L_strings_equal

; === memcpy(dst, src, n) ===
; 参数: RDI=dst, RSI=src, RDX=n
call   memcpy@plt
; 内联版本:
rep    movsb             ; RCX 次数的字节拷贝

; === memset(ptr, val, n) ===
; 参数: RDI=ptr, ESI=val, EDX=n
call   memset@plt
; 内联版本:
rep    stosb             ; RCX 次数的 AL 填充

; === malloc(size) ===
; 参数: RDI=size, 返回: RAX=ptr
mov    edi, 0x100       ; 256 bytes
call   malloc@plt
mov    [rbp-8], rax      ; 保存返回的指针

; === printf(format, ...) ===
; 变量参数 → 注意 format 字符串
lea    rdi, [rip + .Lfmt]  ; format string
call   printf@plt
; .Lfmt: .string "%s: %d\n"
```

## 二、ARM64 (AArch64)

### 2.1 调用约定速查

```
参数传递:
  X0  → 第1参数    X1  → 第2参数    X2  → 第3参数    X3  → 第4参数
  X4  → 第5参数    X5  → 第6参数    X6  → 第7参数    X7  → 第8参数
  第9+参数 → 栈

返回值:
  X0 → 返回值 (64-bit)
  X0+X1 → 128-bit 返回值

寄存器责任:
  Caller-saved: X0-X18, V0-V7, V16-V31
  Callee-saved: X19-X30 (X29=FP, X30=LR), V8-V15

特殊寄存器:
  X29 (FP): Frame Pointer — 栈帧基址
  X30 (LR): Link Register — 返回地址
  SP:       Stack Pointer — 栈顶
  XZR:      Zero Register — 始终为 0

栈帧结构:
  [高地址]
  callee-saved registers (X19-X30, 按需)
  局部变量
  [低地址] ← SP
```

### 2.2 函数序言/尾声

```asm
; === 标准序言 ===
stp    x29, x30, [sp, #-32]!  ; 保存 FP 和 LR 到栈，SP-=32 (pre-index)
mov    x29, sp                 ; 设置新的栈帧指针
; 如果有 callee-saved 寄存器:
stp    x19, x20, [sp, #16]    ; 保存 callee-saved

; === 标准尾声 ===
ldp    x19, x20, [sp, #16]    ; 恢复 callee-saved
ldp    x29, x30, [sp], #32    ; 恢复 FP 和 LR，SP+=32
ret                            ; 返回到 LR (X30)

; === 叶函数 (无子函数调用) ===
; 可能不保存 LR，直接使用 X30
sub    sp, sp, #0x10           ; 分配局部变量
; ... body ...
add    sp, sp, #0x10           ; 释放
ret
```

### 2.3 控制流模式

```asm
; === if (condition) ===
cmp    x0, #0
b.eq   .L_skip            ; branch if equal (zero)
; ... body ...
.L_skip:

; === 条件分支助记符 ===
; b.eq  / b.ne   — equal / not equal
; b.lt  / b.ge   — signed less than / greater or equal
; b.lo  / b.hs   — unsigned lower / higher or same
; b.le  / b.gt   — signed less or equal / greater than
; b.ls  / b.hi   — unsigned lower or same / higher

; === for 循环 ===
mov    w8, #0              ; i = 0 (w8 = 32-bit)
.L_loop:
cmp    w8, w9              ; i < n?
b.ge   .L_end
; ... body ...
add    w8, w8, #1          ; i++
b      .L_loop
.L_end:

; === switch (jump table) ===
adrp   x9, .Ljump_table
add    x9, x9, :lo12:.Ljump_table
ldrsw  x8, [x9, x8, lsl #2]  ; 符号扩展加载
add    x8, x8, x9
br     x8                    ; 间接跳转
```

### 2.4 数据结构访问

```asm
; === 数组访问 ===
; array[i] (8字节元素): ldr x8, [x0, x1, lsl #3]
; array[i] (4字节元素): ldr w8, [x0, x1, lsl #2]
; 加载字节:             ldrb w8, [x0, x1]
; 加载半字:             ldrh w8, [x0, x1, lsl #1]

; === 结构体访问 ===
; struct { int a; char b; long c; short d; }
ldr    w8, [x0]           ; s->a (offset 0, 4 bytes)
ldrb   w9, [x0, #4]      ; s->b (offset 4, 1 byte)
ldr    x10, [x0, #8]      ; s->c (offset 8, 8 bytes)
ldrh   w11, [x0, #16]     ; s->d (offset 16, 2 bytes)

; 注意: ARM 使用 ldrb/strb, ldrh/strh 操作不同宽度
;       32-bit 用 w 寄存器, 64-bit 用 x 寄存器
```

### 2.5 PC-relative 寻址

ARM64 没有 x86 那样的 RIP-relative 寻址。大地址需要两步加载：

```asm
; === 加载全局变量地址 ===
adrp   x0, :got:var_name    ; 加载 GOT 页地址到 X0
ldr    x0, [x0, :got_lo12:var_name]  ; 从 GOT 加载变量实际地址

; === 加载字符串常量 ===
adrp   x0, .Lstr@PAGE       ; 加载字符串所在页
add    x0, x0, .Lstr@PAGEOFF ; 加上页内偏移
```

## 三、密码学常量识别

在反汇编中搜索以下字节序列，可快速定位密码学算法：

### AES

```
S-Box (前16字节):
  63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76

Reverse S-Box (前16字节):
  52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB

搜索方法:
  xxd <binary> | grep "637c 777b"  或
  objdump -s -j .rodata <binary> | grep "637c777b"
```

### SHA-256

```
初始哈希值 (H0-H7, big-endian):
  6a09e667 bb67ae85 3c6ef372 a54ff53a
  510e527f 9b05688c 1f83d9ab 5be0cd19

轮常量 K[0..7] (big-endian):
  428a2f98 71374491 b5c0fbcf e9b5dba5
  3956c25b 59f111f1 923f82a4 ab1c5ed5
```

### RC4

```
初始化模式:
  在 .rodata 或栈上找到 0x00 到 0xFF 的连续序列:
  00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
  10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F
  ... 共 256 字节

搜索方法:
  python3 -c "print(bytes(range(256)).hex())"
  # 输出: 0001020304050607...fcfdfeff
  # 在 .rodata 中搜索此序列
```

### ChaCha20

```
常量字符串 (ASCII):
  "expand 32-byte k"

搜索方法:
  strings <binary> | grep "expand 32-byte k"
```

### CRC32

```
查找表 (前16字节):
  00000000 77073096 EE0E612C 990951BA
  └─ 0x00000000 和 0x77073096 的交替出现是 CRC32 的强特征
```

### Base64

```
编码表:
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  或 URL-safe 变体: 末尾为 "-_" 代替 "+/"

搜索方法:
  strings <binary> | grep "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
```

## 四、危险模式识别

### 4.1 栈溢出特征

```asm
; === gets(buf) — 无条件栈溢出 ===
lea    rax, [rbp - 0x40]   ; 栈缓冲区 (64 字节)
mov    rdi, rax
call   gets@plt             ; 无长度限制!

; === scanf("%s", buf) — 无条件栈溢出 ===
lea    rsi, [rbp - 0x40]
lea    rdi, .Lfmt           ; "%s"
xor    eax, eax
call   scanf@plt

; === strcpy(dst, src) — 潜在溢出 ===
; 如果 src 来自用户输入且 dst 是栈缓冲区
mov    rdi, [rbp - 0x40]   ; 栈缓冲区
mov    rsi, [rbp - 0x38]   ; 用户输入指针
call   strcpy@plt           ; 无边界检查

; === read(fd, buf, len) — len 直接来自用户 ===
; 如果 len 参数未经验证或过小
mov    edx, [rbp - 0x4]    ; len (来自用户)
lea    rsi, [rbp - 0x100]  ; 256 字节栈缓冲区
mov    edi, 0               ; fd = stdin
call   read@plt             ; 可能写入 >256 字节
```

### 4.2 格式化字符串特征

```asm
; === printf(user_input) — 格式化字符串漏洞 ===
mov    rdi, [rbp - 8]      ; 直接使用用户输入作为 format
xor    eax, eax
call   printf@plt            ; 危险! 用户可以用 %p/%n 泄露/写入

; === 安全做法 ===
; printf("%s", user_input) — 将用户输入作为 %s 参数
lea    rdi, .Lfmt           ; "%s"
mov    rsi, [rbp - 8]      ; 用户输入作为数据参数
xor    eax, eax
call   printf@plt            ; 安全

; === 检测方法 ===
; 搜索 printf/fprintf/sprintf/snprintf 调用
; 检查调用前是否加载了 format 字符串常量
; 如果 RDI 不是指向 .rodata 中的常量，而是栈/堆指针 → 可疑
```

### 4.3 反调试/反分析检测

```asm
; === ptrace(PTRACE_TRACEME, ...) ===
xor    edi, edi             ; PTRACE_TRACEME = 0
xor    esi, esi
xor    edx, edx
xor    r10d, r10d
call   ptrace@plt
test   eax, eax
js     .L_debugger_detected ; 返回 -1 = 已被跟踪

; === /proc/self/status TracerPid 检查 ===
; 打开 /proc/self/status 文件
; 搜索 "TracerPid:\t" 字符串
; 如果 TracerPid != 0 → 检测到调试器

; === 时间反调试 (RDTSC) ===
rdtsc                        ; 读时间戳计数器
mov    esi, eax
; ... 一些指令 ...
rdtsc
sub    eax, esi
cmp    eax, threshold
ja     .L_debugger_suspected ; 执行时间过长 → 可能单步调试中

; === INT3 扫描 ===
; 扫描自己的代码段，检查是否有 0xCC (INT3) 字节
; 0xCC 是调试器断点的特征
```
