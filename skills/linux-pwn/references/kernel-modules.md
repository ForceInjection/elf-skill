# Kernel Modules — Linux 内核模块分析

## 概述

Linux 内核模块（.ko 文件）和 eBPF 程序代表了 ELF 分析的深层领域。这些内核空间的二进制有其独特的结构、加载机制和安全模型。本文件涵盖 .ko 模块分析和 eBPF 程序分析两个方向。

## 一、.ko 内核模块分析

### 1.1 模块基础结构

```bash
# .ko 文件是 ELF64 REL (Relocatable) 类型
file <module>.ko
# 输出: ELF 64-bit LSB relocatable, x86-64, version 1 (SYSV), not stripped

# 查看模块信息
modinfo <module>.ko
# 输出:
#   filename:       <module>.ko
#   license:        GPL
#   description:    <description>
#   author:         <author>
#   srcversion:     <hash>
#   depends:        <dependencies>
#   vermagic:       6.1.0 x86_64 SMP mod_unload
```

### 1.2 模块的 ELF 结构特征

```bash
readelf -h <module>.ko
# e_type = ET_REL (1) — 目标文件，非可执行
# 通常有 .modinfo section 包含模块元数据

readelf -S <module>.ko
# 特殊的 kernel section:
#   .modinfo       — 模块元数据（license, author, description）
#   .gnu.linkonce.this_module — struct module 结构体
#   .init.text     — 初始化代码（insmod 时执行，执行后可能释放）
#   .exit.text     — 卸载代码（rmmod 时执行）
#   __versions     — 导出的符号的校验和
#   __ksymtab      — 内核符号表引用
```

### 1.3 关键符号分析

```bash
# 查看模块的入口和出口
objdump -t <module>.ko | grep -E "init_module|cleanup_module"
# init_module — insmod 时调用的初始化函数
# cleanup_module — rmmod 时调用的清理函数

# 查看模块引用的内核符号
readelf -r <module>.ko | grep -E "printk|kmalloc|kfree|copy_from_user|copy_to_user|\
register_chrdev|unregister_chrdev|proc_create|remove_proc_entry|\
netlink_kernel_create|sock_create|kernel_sendmsg"

# 检查敏感的内核 API 调用
readelf -r <module>.ko | grep -E "sys_call_table|sys_close|sys_open|\
commit_creds|prepare_kernel_cred|set_memory_rw|set_memory_x|\
kallsyms_lookup_name|find_module|__module_address"
# 这些调用模式常见于 rootkit
```

### 1.4 常见恶意模块模式

```
Rootkit 特征:
  - 覆写 sys_call_table → 劫持系统调用
  - set_memory_rw/set_memory_x → 修改内核页权限
  - commit_creds(prepare_kernel_cred(0)) → 提权到 root

内核后门:
  - proc_create → 创建 /proc 接口（用于用户态通信）
  - netlink_kernel_create → 创建 netlink socket 接口
  - 注册字符设备 → /dev 接口
  - 定时器/callback → 定期执行恶意逻辑

隐藏技术:
  - kobject_del → 从 sysfs 移除自身
  - list_del → 从模块链表移除（躲避 lsmod）
  - kallsyms_lookup_name → 查找未导出的内核符号
```

### 1.5 模块逆向工具链

```bash
# objdump 反汇编
objdump -d -M intel <module>.ko > module_disasm.txt

# 重点关注:
# 1. init_module: 初始化函数
objdump -d -M intel --start-address=$(objdump -t <module>.ko | grep "init_module" | awk '{print "0x"$1}') <module>.ko | head -100

# 2. cleanup_module: 清理函数（可能包含反取证代码）
objdump -d -M intel --start-address=$(objdump -t <module>.ko | grep "cleanup_module" | awk '{print "0x"$1}') <module>.ko | head -100

# 3. 搜索 sys_call_table 引用
objdump -r <module>.ko | grep sys_call_table

# 使用 Ghidra 分析
# Ghidra 可以处理 ET_REL 的 ELF，正确分析重定位
```

## 二、eBPF 程序分析

### 2.1 eBPF 基础

eBPF 程序是运行在内核中沙箱化虚拟机的字节码。它们在加载前经过 verifier 验证，确保安全性。

```bash
# eBPF 程序可能以 ELF 格式存储（.o 文件，包含 eBPF instructions）
file <bpf_prog>.o
# 输出: ELF 64-bit LSB relocatable, eBPF, ...

# 查看 eBPF section
readelf -S <bpf_prog>.o
# 常见的 section 名称:
#   xdp/ingress      — XDP 程序
#   tc/ingress        — TC (Traffic Control) 程序
#   socket/filter     — Socket 过滤器
#   kprobe/*         — Kprobe 程序
#   tracepoint/*     — Tracepoint 程序
#   uprobe/*         — Uprobe 程序
#   cgroup/*         — Cgroup 程序
#   .maps            — BPF maps 定义
#   .rodata          — 只读数据（全局常量）
```

### 2.2 eBPF 指令集速查

```
eBPF 指令格式 (64-bit 固定宽度, 8 字节):
  opcode:8 dst:8 src:8 offset:16 imm:32

常见 opcode:
  0x07    dst += imm           (add immediate)
  0x0F    dst += src           (add register)
  0x17    dst -= imm
  0x1F    dst -= src
  0x27    dst *= imm
  0x2F    dst *= src
  0x57    dst &= imm
  0x5F    dst &= src
  0x61    dst = *(u32*)(src + offset)   (load word)
  0x79    dst = *(u64*)(src + offset)   (load double word)
  0x85    call <func_id>       (helper function call)
  0x95    exit                 (程序返回)
  0x05    ja +offset           (无条件跳转)
  0x15    jeq dst, imm, +offset
  0x1D    jeq dst, src, +offset
  0xB7    dst = imm            (mov 64-bit immediate)
```

### 2.3 eBPF 分析工具

```bash
# llvm-objdump — eBPF 反汇编
llvm-objdump -d <bpf_prog>.o

# bpftool — 查看加载的 BPF 程序
bpftool prog list
bpftool prog dump xlated id <prog_id>        # 翻译后的指令
bpftool prog dump jited id <prog_id>         # JIT 编译后的原生指令
bpftool map list
bpftool map dump id <map_id>

# 从加载的程序中提取 eBPF 字节码
bpftool prog dump xlated id <prog_id> visual # 可视化控制流

# 分析 BPF helper 调用
llvm-objdump -d <bpf_prog>.o | grep "call"
# helper function IDs:
#   1:  bpf_map_lookup_elem
#   2:  bpf_map_update_elem
#   4:  bpf_ktime_get_ns
#   5:  bpf_trace_printk
#   6:  bpf_get_prandom_u32
#   13: bpf_skb_load_bytes  (socket buffer操作)
#   25: bpf_skb_change_head
```

### 2.4 eBPF 安全边界

```
Verifier 保证（应被验证的）:
  - 程序终止（无死循环）
  - 所有内存访问都在边界内
  - 寄存器在读取前已初始化
  - 栈访问在分配范围内
  - 只能调用允许的 helper 函数

Verifier 的已知绕过历史:
  - 指针运算混淆导致 verifier 误判边界
  - JIT 编译器漏洞导致 verifier 批准的代码在 JIT 后有不同行为
  - 32-bit 子寄存器操作的状态追踪错误

分析关注点:
  - 检查是否有大小超过 verifier 限制的程序（通过分阶段加载绕过）
  - 检查 map 的使用模式（是否存在信息泄露）
  - 检查 helper 调用的参数（是否有可控的敏感操作）
```

## 三、io_uring 攻击面

### 3.1 io_uring 基础

`io_uring` 是 Linux 5.1+ 引入的高性能异步 I/O 接口。它通过共享内存环形缓冲区（ring buffer）进行用户态和内核态的通信，减少系统调用开销。

```
攻击面分析:
  - SQ (Submission Queue): 用户态写入 I/O 请求 → 内核态读取
  - CQ (Completion Queue): 内核态写入完成事件 → 用户态读取
  - 共享内存区域: 包含 SQ/CQ 的 head/tail 指针和 entry 数组

关键攻击向量:
  1. 用户态修改内核尚未处理的 SQ entry → 条件竞争
  2. 伪造的 SQE (Submission Queue Entry) → 触发意外 I/O 操作
  3. IORING_OP 操作类型注入 → 执行非预期的内核操作
  4. 固定缓冲区 (registered buffers) + 释放 → UAF
```

### 3.2 io_uring 漏洞检测

```bash
# 检测二进制是否使用 io_uring
strings <binary> | grep "io_uring"
nm -D <binary> | grep "io_uring"

# 相关系统调用:
# io_uring_setup, io_uring_enter, io_uring_register

# 反汇编中搜索
objdump -d -M intel <binary> | rg "io_uring" | head -20

# strace 追踪
strace -e trace=io_uring <binary>
```

## 四、netlink socket 分析

### 4.1 netlink 基础

```
netlink socket 类型:
  NETLINK_ROUTE      (0)  — 路由和链路管理
  NETLINK_KOBJECT_UEVENT (15) — 内核事件通知
  NETLINK_GENERIC    (16) — 通用 netlink 协议
  NETLINK_AUDIT      (9)  — 审计
  NETLINK_SELINUX    (7)  — SELinux 通知
  NETLINK_CRYPTO     (21) — 加密 API

自定义 netlink 家族:
  socket(AF_NETLINK, SOCK_RAW, <family>)
  bind(sock, ...)
  sendmsg(sock, ...)
  recvmsg(sock, ...)
```

### 4.2 检测方法

```bash
# 搜索 netlink socket 创建
objdump -d -M intel <binary> | rg -B3 "call.*socket@plt" | rg "AF_NETLINK\|0x10"

# 搜索 netlink 消息处理
objdump -d -M intel <binary> | rg "nlmsg_parse\|nlmsg_put\|genlmsg_put\|netlink_broadcast"
```

## 五、内核分析安全检查清单

```
.ko 模块分析:
[ ] 确认模块的 vermagic 与目标内核版本匹配
[ ] 列出所有内核符号引用
[ ] 检查 init_module 中的敏感操作
[ ] 检查 cleanup_module 中的清理逻辑
[ ] 搜索 sys_call_table 引用
[ ] 搜索 commit_creds / prepare_kernel_cred 调用
[ ] 搜索 set_memory_rw / set_memory_x 调用
[ ] 检查 /proc / /dev / netlink 接口创建
[ ] 搜索 kallsyms_lookup_name 使用

eBPF 程序分析:
[ ] 确定程序类型 (XDP/TC/kprobe/tracepoint/socket)
[ ] 列出所有 helper 函数调用
[ ] 分析 map 的访问模式
[ ] 检查是否有 verifier 绕过尝试（复杂指针运算）
[ ] 评估 JIT 后代码与 eBPF 字节码的一致性

io_uring 分析:
[ ] 检测 io_uring_setup/enter/register 使用
[ ] 分析 SQ/CQ 内存映射的安全性
[ ] 检查 IORING_OP 类型的校验
[ ] 评估固定缓冲区的生命周期管理

netlink 分析:
[ ] 确定 netlink 家族和消息类型
[ ] 分析消息解析逻辑（是否有越界）
[ ] 检查权限检查（CAP_NET_ADMIN 要求）
[ ] 评估 netlink 广播的范围
```
