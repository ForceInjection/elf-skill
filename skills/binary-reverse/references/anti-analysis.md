# Anti-Analysis — 反分析技术识别与绕过

## 概述

恶意软件和保护器广泛使用反分析技术来阻碍逆向工程。这些技术分为四大类：反调试、反虚拟机/沙箱、反动态二进制插桩(DBI)、以及反反汇编。理解每种技术的原理、代码特征和绕过方法，是深度 ELF 分析的必备技能。

## 一、反调试 (Anti-Debugging)

### 1.1 ptrace 自追踪

最经典的反调试手法——一个进程不能同时被两个追踪者附加。

```c
// 反调试块：自我追踪
if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) {
    // 已经被调试 → 退出或执行异常行为
    exit(1);
}
// 正常执行
```

```asm
; x86-64 ptrace 反调试特征
xor    edi, edi             ; PTRACE_TRACEME = 0
xor    esi, esi
xor    edx, edx
xor    r10d, r10d
call   ptrace@plt
test   eax, eax
js     .L_debugger_detected  ; 返回 -1 → 已附加调试器
```

**绕过方法**:

```
方法 1: GDB catch + 伪造返回值
  (gdb) catch syscall ptrace
  (gdb) commands
  > set $rax = 0       # 伪造 ptrace 返回成功
  > continue
  > end

方法 2: LD_PRELOAD 劫持
  // fake_ptrace.c
  long ptrace(int request, ...) { return 0; }
  // 编译: gcc -shared -fPIC fake_ptrace.c -o fake_ptrace.so
  // LD_PRELOAD=./fake_ptrace.so ./target

方法 3: 二进制 patch
  # 将 test eax, eax; js ... 替换为 xor eax, eax; nop; nop
  # 或直接 NOP 掉整个 ptrace 调用块
```

### 1.2 /proc/self/status TracerPid 检测

```c
// 读取 /proc/self/status 检查 TracerPid
FILE *f = fopen("/proc/self/status", "r");
char buf[512];
while (fgets(buf, sizeof(buf), f)) {
    if (strncmp(buf, "TracerPid:", 10) == 0) {
        int pid = atoi(buf + 10);
        if (pid != 0) exit(1);  // 检测到追踪者
    }
}
fclose(f);
```

**检测特征**: `open("/proc/self/status")` 或 `open("/proc/self/stat")` + 字符串 "TracerPid"。

**绕过**: 同上 — LD_PRELOAD hook `fopen`/`open` + 返回假文件内容；或 GDB 中在 open 后修改 read 返回值。

### 1.3 父进程名检测

```c
// 检查父进程是否为调试器 (gdb/lldb/strace)
// 通过 /proc/[ppid]/comm 或 /proc/[ppid]/cmdline
```

```bash
# 检测特征
strings <binary> | grep "/proc.*cmdline\|/proc.*comm"
```

**绕过**: 重命名 GDB/shell 进程（实际上不太需要，大多数场景中不是主要障碍）。

### 1.4 时间反调试 (Timing Check)

```asm
; RDTSC — 读取时间戳计数器
rdtsc                       ; 第一次读取
mov    esi, eax
mov    edi, edx

; ... 少量指令 ...

rdtsc                       ; 第二次读取
sub    eax, esi              ; 计算时间差
sbb    edx, edi
cmp    edx, 0
ja     .L_debugger_detected   ; 执行时间过长 → 单步调试中
cmp    eax, 0x10000          ; 阈值
ja     .L_debugger_detected
```

```c
// clock_gettime / gettimeofday 变体
struct timespec t1, t2;
clock_gettime(CLOCK_MONOTONIC, &t1);
// ... code ...
clock_gettime(CLOCK_MONOTONIC, &t2);
if ((t2.tv_nsec - t1.tv_nsec) > THRESHOLD) {
    // 检测到调试器（单步执行会大幅增加执行时间）
}
```

**绕过**: 在 GDB 中对时间检查指令设置断点，然后直接 jump 到后续代码；或使用 `set $rax=0` 跳过阈值比较。

### 1.5 SIGTRAP 自陷

```c
// 通过 raise(SIGTRAP) 和自定义 handler 实现反调试
// 如果调试器存在，SIGTRAP 被调试器拦截 → 程序行为异常
void handler(int sig) { /* 正常运行路径 */ }
signal(SIGTRAP, handler);
raise(SIGTRAP);  // 正常执行会触发 handler
// 如果调试器断在 SIGTRAP，handler 不被调用 → 异常行为
```

### 1.6 INT3 代码段扫描

```c
// 扫描自己的 .text 段，检查是否有 0xCC (INT3) 断点
unsigned char *code = (unsigned char*)main;
for (int i = 0; i < 0x1000; i++) {
    if (code[i] == 0xCC) {
        // 发现断点 → 执行异常行为
        exit(1);
    }
}
```

**绕过**: 使用硬件断点（不影响内存）而非软件断点（写入 0xCC）；或使用 GDB 的 watchpoint。

### 1.7 直接 syscall 绕过 libc

```c
// 绕过 libc 中可能被 hook 的 ptrace()
// 直接通过内联汇编调用 syscall
long ret;
__asm__ volatile(
    "mov $101, %%rax\n"   // ptrace syscall number
    "mov $0, %%rdi\n"     // PTRACE_TRACEME
    "syscall\n"
    : "=a"(ret)
);
if (ret == -1) exit(1);
```

**检测**: 反汇编中搜索直接 `syscall` 指令（而非 `call ptrace@plt`）。

## 二、反虚拟机/沙箱 (Anti-VM/Sandbox)

### 2.1 CPUID 检测

```asm
; 检测 hypervisor 签名
xor    eax, eax
inc    eax                    ; EAX = 1
cpuid                         ; CPUID.1
test   ecx, 0x80000000        ; bit 31 = hypervisor present
jnz    .L_vm_detected

; 检测 hypervisor 品牌字符串
mov    eax, 0x40000000        ; hypervisor leaf
cpuid
; EBX:ECX:EDX 包含 12 字符的 hypervisor ID
; 如: "VMwareVMware", "KVMKVMKVM", "XenVMMXenVMM", "Microsoft Hv"
```

### 2.2 文件系统/进程名检测

```c
// 检查 VM 特有的文件和目录
if (access("/proc/vz", F_OK) == 0)      // OpenVZ/Virtuozzo
    return IS_VM;
if (access("/proc/xen", F_OK) == 0)     // Xen
    return IS_VM;
if (access("/sys/hypervisor/type", F_OK) == 0)  
    return IS_VM;

// Docker 检测
if (access("/.dockerenv", F_OK) == 0)
    return IS_CONTAINER;
// 检查 /proc/1/cgroup 中的 docker/ 字符串

// 检查 VM 工具进程
// vmtoolsd, vboxservice, VBoxTray, ...
```

### 2.3 MAC 地址检测

```c
// 已知虚拟化平台的 MAC 地址前缀
// VMware:    00:0C:29, 00:50:56, 00:05:69
// VirtualBox: 08:00:27
// Xen:        00:16:3E
// QEMU/KVM:   52:54:00
```

### 2.4 硬件资源检测

```c
// 低内存/低 CPU → 可能是沙箱
long mem_pages = sysconf(_SC_PHYS_PAGES);
if (mem_pages < 1048576) {  // < 4GB
    // 可能是 VM/沙箱
}

// CPU 核心数
int nprocs = sysconf(_SC_NPROCESSORS_ONLN);
if (nprocs < 2) {  // 单核 → 可能是沙箱
}

// 磁盘大小
struct statfs fs;
statfs("/", &fs);
if (fs.f_blocks * fs.f_bsize < 60ULL * 1024 * 1024 * 1024) {  // < 60GB
}
```

### 2.5 反沙箱综合绕过

```bash
# 手动修改 VM 特征使其看起来像物理机
# 1. CPUID: 使用 KVM/QEMU 的 -cpu host 或 hypervisor=off
# 2. 文件: touch /.dockerenv 的相反操作
# 3. 网络: 修改 MAC 地址
# 4. 资源: 增加 VM 的内存/CPU/磁盘
# 5. 使用 Bare-metal analysis box

# Frida hook 绕过（代码级）:
Interceptor.attach(Module.findExportByName(null, "access"), {
    onLeave: function(retval) {
        if (this.context.rdi.toString().includes("vz") ||
            this.context.rdi.toString().includes("docker")) {
            retval.replace(-1);  // 伪造文件不存在
        }
    }
});
```

## 三、反 DBI (Dynamic Binary Instrumentation)

### 3.1 Frida 检测

Frida 注入时会留下多种痕迹：

```c
// 方法 1: 检查 /proc/self/maps 中的 frida 相关条目
// grep frida /proc/self/maps

// 方法 2: 检查端口 (frida-server 默认 27042)
// connect("127.0.0.1", 27042)

// 方法 3: 检查命名管道
// access("/tmp/frida-server-*")

// 方法 4: 检查 D-Bus
// dbus-send ... org.frida ...
```

```bash
# 反 Frida 检测的特征字符串
strings <binary> | grep -iE "frida|gum-js|linjector|frida-agent"
strings <binary> | grep "27042"  # frida 默认端口
```

**Frida 绕过 Frida 检测**:

```javascript
// 在 frida 检测代码之前注入 hook
var target_func = Module.findExportByName(null, "access");
Interceptor.attach(target_func, {
    onEnter: function(args) {
        var path = Memory.readUtf8String(args[0]);
        if (path && path.includes("frida")) {
            args[0] = Memory.allocUtf8String("/dev/null");
        }
    }
});
```

### 3.2 LD_PRELOAD 检测

```c
// 检查 /proc/self/maps 中是否有非标准路径的 .so
// 或检查 LD_PRELOAD 环境变量
char *preload = getenv("LD_PRELOAD");
if (preload != NULL) {
    // LD_PRELOAD 被设置 → 可能有库劫持
}
```

## 四、反反汇编 (Anti-Disassembly)

### 4.1 不透明谓词 (Opaque Predicates)

使用总为真/总为假的条件混淆反汇编器的控制流分析：

```asm
; 不透明谓词 — 总是跳转
xor    eax, eax         ; eax = 0
jz     .L_real_next     ; 总是跳转（因为 ZF = 1）
; --- 死代码（永不到达）---
db     0xE8              ; 这个字节是 call 的操作码起始
                         ; 但反汇编器会将其与后续字节组合成一条假的 call 指令
                         ; 导致后续所有指令的对齐发生偏移 → 错误的反汇编
.L_real_next:
; 真正的代码继续

; 不透明谓词 — 总是不跳转
mov    eax, 1
cmp    eax, 1
jne    .L_fake           ; 不会跳转（总为假）
.L_real:
; 真正代码
```

**识别方法**:
- 对比 radare2 和 objdump 的反汇编输出（不同反汇编器处理不透明谓词的方式不同）
- 搜索 `cmp reg, reg; jne/je` 且两个寄存器相同的模式
- 搜索 `xor reg, reg; jz` 模式

### 4.2 控制流平坦化 (Control Flow Flattening)

将所有基本块的控制流通过一个中心分发器（dispatcher）路由：

```c
// 原始代码:
if (x > 0) { do_A(); } else { do_B(); }

// 平坦化后:
int state = 0;
while (1) {
    switch (state) {
        case 0: state = (x > 0) ? 1 : 2; break;
        case 1: do_A(); state = 3; break;
        case 2: do_B(); state = 3; break;
        case 3: return;
    }
}
```

```asm
; 特征: 大量的间接跳转 + switch-dispatch 结构
.L_dispatcher:
mov    eax, [rbp - state]
cmp    eax, N
ja     .L_default
movsxd rax, [jump_table + rax*4]
add    rax, jump_table
jmp    rax
```

**绕过策略**:
- 使用符号执行（angr）遍历所有状态路径
- 动态执行 + 追踪实际执行路径
- 使用反混淆工具（D-810 Ghidra 插件）

### 4.3 垃圾字节/指令 (Junk Bytes)

在有效指令之间插入不影响结果的垃圾指令：

```asm
; 实际功能: mov rax, 0
; 但被垃圾指令间隔:
mov    rax, 0
jmp    .L_next1
db     0xEB, 0xFF        ; 虚假的跳转指令（指向中间）
.L_next1:
add    rax, 0            ; 无效操作 (加 0)
push   rbx
pop    rbx               ; 无效果 (保存并恢复)
; rax 始终为 0
```

### 4.4 重叠指令 (Overlapping Instructions)

同一条指令从不同的偏移解码得到不同的结果：

```asm
; 字节序列: B8 05 EB 01 90
; 从 offset 0 解码: mov eax, 0x01EB05
; 从 offset 1 解码: jmp +1; nop
; (实际上两个不同的入口都有效)
```

### 4.5 代码自修改 (Self-Modifying Code, SMC)

```c
// 在运行时修改代码段
int *code = (int*)0x401200;
// 修改内存页权限
mprotect((void*)((long)code & ~0xFFF), 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC);
// 修改代码
*code = 0x90909090;  // 替换为 NOP
```

**检测特征**:
- `mprotect` 调用且 prot 参数包含 PROT_WRITE|PROT_EXEC
- `.text` 段的 `p_flags` 包含 W (可写)
- `PT_GNU_STACK` 为 RWE

## 五、反分析检测的综合策略

### 5.1 快速扫描命令

```bash
# 搜索反分析相关的导入
objdump -T <binary> | grep -E "ptrace|prctl|seccomp|getenv|access|signal|sysconf|mprotect"

# 搜索反分析特征字符串
strings <binary> | grep -iE "ptrace|TracerPid|debug|trace|breakpoint|frida|dbg|gdb|lldb|strace|ltrace|vmware|virtualbox|qemu|xen|kvm|vbox|sandbox|detect|bypass|check"

# 搜索可疑路径
strings <binary> | grep -E "/proc/(self|ppid|\$PPID)|/sys/hypervisor|/\.dockerenv"

# 搜索反分析相关的汇编模式
objdump -d -M intel <binary> | rg -E "rdtsc|cpuid|int3|syscall.*101" | head -20
```

### 5.2 反分析严重程度评估

```
Level 0: 无反分析 — 直接调试
Level 1: ptrace PTRACE_TRACEME — 1 行绕过
Level 2: TracerPid + timing check + INT3 扫描 — 需要多步绕过
Level 3: 控制流平坦化 + 代码虚拟化 — 需要符号执行或专用反混淆工具
Level 4: 自定义 VM + SMC + 反 DBI — 极度复杂，需定制化分析环境
```

### 5.3 绕过决策树

```
检测到反分析?
├─ ptrace?        → GDB catch syscall / LD_PRELOAD 劫持
├─ TracerPid?     → Hook fopen+read 返回假数据
├─ Timing check?  → GDB jump 跳过检查块
├─ INT3 scan?     → 使用硬件断点
├─ VM detection?  → 修补 VM/QEMU 特征 或 hook access/readdir
├─ Frida check?   → 先于检测代码注入 hook
├─ Control Flow Flat? → angr 符号执行 / D-810 反混淆插件
└─ Virtualized?   → 分析 VM bytecode 语义（最高难度）
```
