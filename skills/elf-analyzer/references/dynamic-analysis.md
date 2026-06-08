# Dynamic Analysis — 动态分析工具链指南

## 概述

动态分析通过观察二进制在运行时的行为来补充静态分析的盲区。它特别适合应对：加壳/加密字符串（运行时必然解密）、控制流混淆（运行时路径是确定的）、反静态分析机制（只能通过动态方式绕过）。

**安全警告**: 动态分析必须在隔离环境中执行（VM/Docker/沙箱）。切勿在个人设备或生产服务器上运行可疑二进制。

## 一、strace — 系统调用追踪

### 1.1 基础用法

```bash
# 完整系统调用追踪
strace -f -s 500 -o strace.log ./<binary> [args]

# 参数说明:
#   -f:   追踪子进程（fork/clone 创建的子进程也会被追踪）
#   -s N: 字符串参数的最大显示长度（默认32，通常不够）
#   -o:   输出到文件（而非 stderr）

# 仅追踪特定类别的系统调用
strace -e trace=network ./<binary>        # 网络相关
strace -e trace=file ./<binary>           # 文件操作
strace -e trace=process ./<binary>        # 进程管理
strace -e trace=signal ./<binary>         # 信号处理
strace -e trace=ipc ./<binary>            # 进程间通信
strace -e trace=memory ./<binary>         # 内存映射

# 统计系统调用
strace -c ./<binary>                       # 统计摘要
strace -c -f ./<binary>                    # 含子进程统计
```

### 1.2 关键系统调用解读

```
=== 网络通信 ===
socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)  → 创建 TCP 套接字
connect(fd, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, ...)
  → 连接到 1.2.3.4:443
sendto(fd, "GET /api/beacon HTTP/1.1\r\n...", ...)
  → 发送 HTTP 请求
recvfrom(fd, ...)                           → 接收响应

=== 文件操作 ===
open("/etc/passwd", O_RDONLY)              → 读取 passwd 文件
open("/tmp/.hidden", O_WRONLY|O_CREAT)     → 创建隐藏文件
open("/root/.ssh/authorized_keys", O_WRONLY|O_APPEND)
  → 附加 SSH authorized_keys → 持久化
unlink("/var/log/auth.log")                → 删除日志 → 反取证

=== 进程操作 ===
execve("/bin/sh", ["/bin/sh", "-c", "..."]) → 执行 shell 命令
fork()                                      → 创建子进程
clone(child_stack=..., flags=CLONE_VM|...) → 创建线程
ptrace(PTRACE_TRACEME)                      → 反调试
prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)
  → 设置 seccomp 过滤器

=== 内存操作 ===
mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_ANONYMOUS|MAP_PRIVATE, -1, 0)
  → 分配可执行内存 (RWX) → JIT/代码注入
mprotect(addr, len, PROT_READ|PROT_WRITE|PROT_EXEC)
  → 修改内存页权限为 RWX → 自修改代码
brk(0x...) / sbrk(...)                     → 扩展堆

=== 反调试/反分析 ===
ptrace(PTRACE_TRACEME, 0, 0, 0)           → 被调试时返回 -1
prctl(PR_SET_DUMPABLE, 0)                  → 禁止 core dump
personality(ADDR_NO_RANDOMIZE)             → 临时禁用 ASLR
```

### 1.3 追踪输出分析

```bash
# 提取所有打开的文件路径
rg "open\(" strace.log | rg -o '"[^"]*"' | sort -u

# 提取网络连接
rg "connect\(" strace.log | rg -o "inet_addr\(\"[^\"]*\"\)" | sort -u

# 提取执行的命令
rg "execve\(" strace.log | rg -o '\["[^"]*"' | sort -u

# 查找失败的调用（返回 -1）
rg " = -1" strace.log

# 查找 ptrace 相关调用
rg "ptrace|prctl.*SECCOMP|PR_SET_DUMPABLE" strace.log
```

## 二、ltrace — 库函数调用追踪

### 2.1 基础用法

```bash
ltrace -o ltrace.log ./<binary> [args]
ltrace -f -o ltrace.log ./<binary>        # 追踪子进程
ltrace -s 200 -o ltrace.log ./<binary>    # 增大字符串显示长度

# 仅追踪特定库函数
ltrace -e "strcmp+strncmp+memcmp" ./<binary>
ltrace -e "system+execve+popen" ./<binary>
ltrace -e "malloc+free+realloc+calloc" ./<binary>
```

### 2.2 关键库函数解读

```
=== 字符串比较（常用于密码/输入验证）===
strcmp(input, "secret_password") = 1     → 输入与 "secret_password" 不同
strcmp(input, "expected_key") = 0        → 输入等于 "expected_key" ← CTF flag!

=== 加密/哈希 ===
MD5(ptr, len, output)                    → MD5 哈希
SHA256(ptr, len, output)                 → SHA256 哈希
AES_set_encrypt_key(key, 256, &ctx)      → AES-256 密钥设置
AES_cbc_encrypt(input, output, len, &ctx, iv, AES_ENCRYPT)
  → AES-CBC 加密

=== 动态库加载 ===
dlopen("/tmp/libevil.so", RTLD_LAZY)      → 加载恶意库
dlsym(handle, "backdoor")                 → 解析 "backdoor" 函数
```

### 2.3 ltrace 的局限性

- 只能追踪动态链接函数的调用
- 静态链接的函数、内联函数、自定义函数不可见
- 某些程序检测 ltrace (通过 LD_PRELOAD 环境变量检测)

## 三、GDB — 交互式调试

### 3.1 会话配置

```bash
# 启动调试
gdb -q <binary>                    # 安静模式
gdb -q -p <pid>                    # 附加到运行中的进程

# 基础配置
(gdb) set pagination off           # 不分页
(gdb) set logging file gdb.log     # 启用日志
(gdb) set logging on
(gdb) set disassembly-flavor intel # Intel 语法
(gdb) set follow-fork-mode child   # 追踪子进程
(gdb) set follow-fork-mode parent  # 追踪父进程
(gdb) set detach-on-fork off       # 同时追踪父子

# 反汇编显示
(gdb) disas main                   # 反汇编 main 函数
(gdb) disas /m main                # 与源码交错（如有调试信息）
(gdb) disas /r main                # 显示原始字节+反汇编
```

### 3.2 断点策略

```bash
# === 程序入口断点 ===
(gdb) b __libc_start_main          # C runtime → 停在进入 main 前
(gdb) r                            # 运行

# === 敏感函数断点 ===
(gdb) b system                     # 任何 system() 调用
(gdb) b execve                     # 任何 execve() 调用
(gdb) b mprotect                   # 内存权限修改
(gdb) b ptrace                     # 反调试检测
(gdb) b dlopen                     # 动态库加载
(gdb) b fork                       # 进程创建

# === 条件断点 ===
(gdb) b strcmp                     # 所有 strcmp
(gdb) condition 1 $_streq((char*)$rdi, "password")
  # 只在比较 "password" 时触发

# === 系统调用捕获 ===
(gdb) catch syscall execve         # 捕获 execve
(gdb) catch syscall ptrace         # 捕获 ptrace
(gdb) catch syscall socket         # 捕获 socket
(gdb) catch syscall connect        # 捕获 connect

# === 内存断点（watchpoint）===
(gdb) watch *(int*)0x601000        # 监视 0x601000 处的 4 字节写入
(gdb) rwatch *(char**)0x601008     # 监视 0x601008 处的 8 字节读取
```

### 3.3 信息获取

```bash
# === 内存布局 ===
(gdb) info proc mappings           # 进程内存映射（等效 /proc/pid/maps）
(gdb) info files                   # 加载的 sections 和地址
(gdb) info sharedlibrary           # 加载的共享库及其基址

# === 寄存器 ===
(gdb) info registers               # 所有通用寄存器
(gdb) info all-registers           # 含 XMM/FPU/YMM
(gdb) p/x $rax                     # 以十六进制打印 RAX
(gdb) p (char*)$rdi                # 将 RDI 解释为字符串

# === 内存 ===
(gdb) x/20x $rsp                   # 查看栈顶 20 个 dword
(gdb) x/s $rdi                     # 将 RDI 指向内容作为字符串显示
(gdb) x/10i $rip                   # 显示当前 IP 后的 10 条指令
(gdb) x/8gx $rbp-0x20             # 以 8 字节为单位显示栈帧

# pwndbg 扩展:
(gdb) vmmap                        # 可视化内存映射
(gdb) heap                         # 堆状态概览
(gdb) bins                         # fastbin/tcache/unsorted bin 状态
(gdb) telescope $rsp 20            # 栈扫描（自动解引用指针）
(gdb) checksec                     # 在 GDB 内显示安全特征
```

### 3.4 执行控制

```bash
# === 单步执行 ===
(gdb) si                           # 单步执行一条指令（进入函数）
(gdb) ni                           # 单步执行一条指令（跳过函数调用）
(gdb) finish                       # 执行到当前函数返回
(gdb) continue                     # 继续执行

# === 地址跳转 ===
(gdb) jump *0x401200               # 跳转到 0x401200 继续执行
(gdb) set $rip = 0x401200          # 直接修改 RIP
(gdb) set $rax = 0                 # 修改返回值

# === 寄存器/内存修改 ===
(gdb) set {int}0x601000 = 0x1234   # 修改内存
(gdb) set $eflags |= (1<<6)        # 设置 ZF（零标志位）
```

### 3.5 常见分析场景

**场景 1: 查看到底比较了什么密码**

```bash
(gdb) b strcmp
(gdb) r
# 当断点触发时:
(gdb) x/s $rdi                     # 用户输入
(gdb) x/s $rsi                     # 期望值 → 这往往就是 flag/password
```

**场景 2: 绕过反调试**

```bash
# ptrace 反调试的常见绕过
(gdb) catch syscall ptrace
(gdb) r
# 断点触发时:
(gdb) set $rax = 0                 # 伪造 ptrace 返回成功
(gdb) continue
```

**场景 3: dump 加壳程序的解压后代码**

```bash
# 在疑似 OEP (Original Entry Point) 处设置断点
(gdb) b *0x401000
(gdb) r
# 到达真实入口点时:
(gdb) info proc mappings
# 找到代码段起始地址和大小
(gdb) dump memory dumped_code.bin 0x400000 0x410000
# 用 objdump/radare2 分析 dumped_code.bin
```

**场景 4: 信息泄露 — 获取 libc 基址**

```bash
(gdb) info proc mappings
# 找到 libc-2.XX.so 的加载基址
# 或在断点处:
(gdb) p/x __libc_start_main        # 获取 libc 中函数的实际地址
# libc 基址 = 实际地址 - 文件中偏移
```

**场景 5: 绕过 seccomp**

```bash
# 1. 首先确定二进制使用了 seccomp
# 2. 查看 seccomp filter
$ seccomp-tools dump ./<binary>
# 这会显示 BPF 过滤器的逻辑，列出允许/禁止的系统调用
# 3. 在允许的调用中找到可用的攻击路径
```

## 四、Frida — 动态插桩

### 4.1 安装与基础使用

```bash
pip install frida-tools
```

### 4.2 核心插桩脚本

**函数 Hook**:

```javascript
// hook_strcmp.js
// 使用: frida -l hook_strcmp.js ./<binary>
Interceptor.attach(Module.findExportByName(null, "strcmp"), {
    onEnter: function(args) {
        console.log("[strcmp] arg0 = " + Memory.readUtf8String(args[0]));
        console.log("[strcmp] arg1 = " + Memory.readUtf8String(args[1]));
    },
    onLeave: function(retval) {
        console.log("[strcmp] returns: " + retval);
    }
});
```

**内存扫描**:

```javascript
// memory_scan.js
// 扫描进程内存搜索特定模式
var pattern = "66 6c 61 67";  // "flag" in hex
Process.enumerateRanges('r--').forEach(function(range) {
    Memory.scan(range.base, range.size, pattern, {
        onMatch: function(address, size) {
            console.log("[!] Match at: " + address);
            console.log("    Context: " + hexdump(address, {length: 64}));
        },
        onComplete: function() {}
    });
});
```

**关键场景**:

```javascript
// hook_crypto.js — 捕获加密函数的输入和输出
var aes_encrypt = Module.findExportByName(null, "AES_cbc_encrypt");
if (aes_encrypt) {
    Interceptor.attach(aes_encrypt, {
        onEnter: function(args) {
            console.log("[AES] input: " + hexdump(args[0], {length: 32}));
            console.log("[AES] key:   " + hexdump(args[3], {length: 32}));
        },
        onLeave: function(retval) {
            console.log("[AES] output: " + hexdump(this.context.rdx, {length: 32}));
        }
    });
}
```

## 五、动态分析安全检查清单

```
准备阶段:
[ ] 确认在隔离环境中运行（VM/Docker/专用测试机）
[ ] 网络隔离（断网或仅连接到监控代理）
[ ] 快照/检查点已保存（运行后可恢复）
[ ] 样本文件完整性已验证（哈希比对）

执行阶段:
[ ] 记录所有系统调用 (strace -f)
[ ] 记录所有库函数调用 (ltrace)
[ ] 记录网络流量 (tcpdump/Wireshark)
[ ] 记录文件系统变化 (inotify/fswatch)
[ ] 捕获所有进程活动

分析阶段:
[ ] 检查打开/创建的文件（持久化痕迹? 数据窃取?）
[ ] 检查网络连接目的地（C2? 数据外泄?）
[ ] 检查子进程创建（dropper? 权限维持?）
[ ] 检查内存分配模式（shellcode? 堆喷射?）
[ ] 检查注册的信号处理器
[ ] 检查环境变量读取（配置? 反分析?）

清理阶段:
[ ] 回滚到干净快照
[ ] 记录分析发现
[ ] 销毁临时文件
```
