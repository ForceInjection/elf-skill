# Advanced Tools — 高级逆向与利用工具

## 概述

当基础工具（objdump/radare2/GDB）不够用——需要自动化的符号执行、跨平台模拟、或二进制比较时——就需要更专业的工具链。本文件覆盖 angr、Qiling、Unicorn、Triton、BinDiff 等高级工具的实用指南。

## 一、angr — 符号执行引擎

### 1.1 安装与基础使用

```bash
pip install angr z3-solver
```

### 1.2 自动找到 CTF flag

```python
import angr
import claripy

# 创建项目
proj = angr.Project("./binary", auto_load_libs=False)

# 创建符号状态 (从入口点开始)
state = proj.factory.entry_state()

# 创建模拟管理器
simgr = proj.factory.simulation_manager(state)

# 找到 "Correct!" 的输出 → 目标地址
simgr.explore(find=lambda s: b"Correct" in s.posix.dumps(1),
              avoid=lambda s: b"Wrong" in s.posix.dumps(1))

# 获取输入
if simgr.found:
    print("Input:", simgr.found[0].posix.dumps(0))
```

### 1.3 约束求解

```python
# 从特定地址开始探索
state = proj.factory.blank_state(addr=0x401200)

# 设置符号变量
flag = claripy.BVS("flag", 8 * 16)  # 16 字节 flag
state.memory.store(flag_addr, flag)

# 添加约束 (如: flag 必须是可打印 ASCII)
for byte in flag.chop(8):
    state.solver.add(byte >= 0x20)
    state.solver.add(byte <= 0x7e)

# 执行并求解
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=success_addr, avoid=fail_addr)
if simgr.found:
    print(simgr.found[0].solver.eval(flag, cast_to=bytes))
```

### 1.4 VEX IR 分析

```python
# angr 使用 VEX (Valgrind 的中间表示)
# 将汇编转换为统一的 IR
block = proj.factory.block(0x401200)
for stmt in block.vex.statements:
    print(stmt)

# 对于反混淆非常有用:
# 控制流平坦化的代码在 VEX IR 中更易分析
# 可以追踪实际的状态转换
```

### 1.5 常见场景

```
场景 1: 密钥检查器破解
  → angr 自动探索, 找到 "成功" 路径

场景 2: 密码学哈希反演
  → 约束求解 MD5/SHA 前像 (有限长度)

场景 3: 去混淆
  → 符号执行追踪实际的控制流 → 重建 CFG

场景 4: 自动漏洞挖掘
  → 搜索可触发崩溃的状态 (符号地址访问等)

场景 5: 白盒密码学
  → 在 WB-AES 等实现中提取密钥 (通过符号执行)
```

## 二、Qiling — 跨平台模拟

### 2.1 安装

```bash
pip install qiling
```

### 2.2 基础模拟

```python
from qiling import Qiling

# 模拟执行 ARM ELF 在 x86-64 上
ql = Qiling(
    ["./arm_binary"],
    rootfs="./rootfs/arm_linux",  # ARM Linux rootfs
    output="debug"
)

# Hook 函数
@ql.os.set_api("printf")
def my_printf(ql, *args):
    fmt = ql.mem.string(args[0])
    print(f"[printf] {fmt}")

ql.run()
```

### 2.3 解密/脱壳

```python
# Qiling 配合内存 dump 提取运行时的解密数据
ql = Qiling(["./packed_binary"], rootfs="./rootfs/x8664_linux")

# 在假定的 OEP 处停止
ql.hook_address(lambda ql: ql.emu_stop(), 0x401000)

ql.run()

# dump 解压的代码段
code = ql.mem.read(0x401000, 0x10000)
with open("unpacked.bin", "wb") as f:
    f.write(code)
```

### 2.4 跨架构 Shellcode 测试

```python
# 直接在 Qiling 中测试 ARM shellcode
shellcode = bytes.fromhex("...")
ql = Qiling(
    code=shellcode,
    archtype="arm",      # ARM 架构
    ostype="linux",
    rootfs="./rootfs/arm_linux"
)
# Hook write() 来查看 shellcode 的输出
@ql.os.set_api("write")
def handle_write(ql, fd, buf, count):
    if fd == 1:  # stdout
        data = ql.mem.read(buf, count)
        print(f"[shellcode stdout] {data}")
ql.run()
```

## 三、Unicorn — CPU 模拟

### 3.1 基础使用

```python
from unicorn import *
from unicorn.x86_const import *

# 创建 x86-64 模拟器
mu = Uc(UC_ARCH_X86, UC_MODE_64)

# 映射内存 (2MB)
mu.mem_map(0x400000, 2 * 1024 * 1024)

# 写入代码
code = bytes.fromhex("48c7c0010000004831ff0f05")  # write(1, rdi, rdx)
mu.mem_write(0x400000, code)

# 设置钩子
def hook_code(uc, address, size, user_data):
    print(f"Executing at {hex(address)}")

mu.hook_add(UC_HOOK_CODE, hook_code)

# 执行
mu.emu_start(0x400000, 0x400000 + len(code))
```

### 3.2 符号模拟结合

```python
# Unicorn + angr 的混合方法:
# 1. 使用 Unicorn 模拟实际执行的指令
# 2. 对于控制流分支, 使用 angr 符号执行

# 或: Triton (动态符号执行框架)
import triton

ctx = triton.TritonContext()
ctx.setArchitecture(triton.ARCH.X86_64)

# 具体值执行 + 符号跟踪
# Triton 可以具体执行指令, 同时维护符号表达式
# → 适合分析混淆代码和提取算法
```

## 四、二进制比较工具

### 4.1 BinDiff (Ghidra 内)

```
用途: 比较两个二进制文件的异同
场景:
  - 补丁分析: 修补前后的差异 → 找到漏洞和补丁
  - 恶意软件变种: 识别变种之间的关系
  - 固件版本比较: 了解新版本做了什么修改

BinDiff 工作流 (Ghidra):
  1. 在 Ghidra 中分析两个二进制
  2. Tools → BinDiff → 选择两个项目
  3. 生成比较报告: 匹配的函数、新增/删除的函数、差异函数
```

### 4.2 Diaphora (IDA Pro)

```
Diaphora 的优势:
  - SQLite 数据库存储比较结果
  - 可脚本化
  - 支持伪代码级别的比较

使用:
  - 打开 IDA 分析第一个二进制
  - File → Export → Diaphora 数据库
  - 打开第二个二进制
  - File → Load → Diaphora 比较
```

## 五、反混淆框架

### 5.1 D-810 (Ghidra)

```
用途: 自动反混淆 Ghidra 中的代码
  - 检测并移除不透明谓词
  - 控制流平坦化恢复
  - 死代码消除

安装: Ghidra Script Manager → 添加 D-810 脚本
使用: 选择函数 → 运行 D-810 → 查看简化的反编译输出
```

### 5.2 GOOMBA (Ghidra)

```
用途: Ghidra 中的混淆检测和模式匹配
  - MBA (Mixed Boolean-Arithmetic) 表达式简化
  - 识别常见的混淆模式

安装: Ghidra 插件目录
```

### 5.3 Miasm

```python
from miasm2.analysis.machine import Machine
from miasm2.ir.ir import IRCFG
from miasm2.analysis.simplifier import IRSimplifier

# Miasm: 用于构建自定义反混淆 pipeline
# 优势: Python API, 完全控制分析流程
# 适合: 处理 Ghidra/IDA 无法处理的混淆
```

## 六、高级调试技巧

### 6.1 rr (Record and Replay)

```bash
# rr: 可逆调试
rr record ./<binary>
rr replay

# 在 replay 中:
# (gdb) reverse-continue  → 向后执行
# (gdb) reverse-stepi      → 向后单步
# (gdb) reverse-finish      → 反向执行到调用者

# 对于 race condition / non-deterministic bugs 极有用
# rr 记录所有不确定的输入 (时间, 信号, 网络) → replay 是确定的
```

### 6.2 GDB Python 脚本

```python
# GDB 中的自动化:
# gdb -q -x script.py <binary>

import gdb

# 定义自定义命令
class SearchMemory(gdb.Command):
    """搜索内存中的字节模式"""
    def __init__(self):
        super().__init__("search_mem", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        pattern = bytes.fromhex(arg)
        inferior = gdb.selected_inferior()
        # 遍历内存区域
        for region in inferior.mappings():
            data = inferior.read_memory(region.start, region.length)
            offset = data.find(pattern)
            if offset != -1:
                print(f"Found at {hex(region.start + offset)}")

SearchMemory()
```

### 6.3 LD_PRELOAD 高级用法

```c
// time_freeze.c — 冻结时间 (绕过时间反调试)
#define _GNU_SOURCE
#include <dlfcn.h>
#include <time.h>

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    static int (*real_clock_gettime)(clockid_t, struct timespec *) = NULL;
    if (!real_clock_gettime)
        real_clock_gettime = dlsym(RTLD_NEXT, "clock_gettime");
    int ret = real_clock_gettime(clk_id, tp);
    tp->tv_sec = 0x50000000;  // 固定时间
    tp->tv_nsec = 0;
    return ret;
}
// 编译: gcc -shared -fPIC time_freeze.c -o time_freeze.so -ldl
// 使用: LD_PRELOAD=./time_freeze.so ./target
```

## 七、工具选择决策树

```
需要自动化 flag 查找?
├─ 是, 二进制很简单 → angr (自动探索)
├─ 是, 二进制很复杂 → Qiling (符号+模拟混合)
└─ 否 → 继续

需要跨架构运行?
├─ 是, 需要 OS 模拟 → Qiling
├─ 是, 只需要 CPU 模拟 → Unicorn
└─ 否 → 继续

需要比较两个二进制?
├─ Ghidra 环境 → BinDiff
├─ IDA Pro 环境 → Diaphora
└─ 需要脚本化 → Python difflib + capstone

代码被混淆?
├─ 普通混淆 → D-810 (Ghidra)
├─ 虚拟机保护 → VMP/Themida 专项分析
└─ 极度混淆 → Miasm 自定义 pipeline

正调试不确定的行为?
├─ race condition → rr record/replay
├─ 随机崩溃 → rr reverse-continue
└─ 时间敏感 → gdb script + LD_PRELOAD
```
