# Static Analysis — 静态分析工具链指南

## 概述

静态分析是逆向工程的核心环节。本文件提供 objdump、radare2、Ghidra 三个层次工具的完整使用指南，覆盖从快速浏览到深度反编译的全场景，以及 stripped binary 的特殊应对策略。

## 一、objdump — 基础反汇编

### 1.1 快速获取全部信息

```bash
# 标准反汇编（Intel 语法，可读性优先）
objdump -d -M intel <binary> > disasm.txt

# 反汇编所有 sections（不仅仅是 .text）
objdump -D -M intel <binary> > disasm_full.txt

# 仅反汇编特定函数
objdump -d -M intel --start-address=0x4011a9 --stop-address=0x401200 <binary>

# 带源码交错（如二进制含调试信息）
objdump -S -M intel <binary>

# 显示所有 headers
objdump -p <binary>   # Program headers + Dynamic section
objdump -x <binary>   # 所有 headers + 所有 sections
```

### 1.2 符号与重定位

```bash
# 动态符号表（即使 stripped，动态符号通常保留）
objdump -T <binary>
objdump -T <binary> | grep -E "\*UND\*|\.text"

# 静态符号表
objdump -t <binary>

# 动态重定位
objdump -R <binary>   # .rela.plt / .rela.dyn

# 显示特定 section 内容（十六进制）
objdump -s -j .rodata <binary>    # 只读数据
objdump -s -j .data <binary>      # 已初始化数据
objdump -s -j .got.plt <binary>   # GOT（查看重定位地址）
```

### 1.3 反汇编后处理

```bash
# 列出所有函数调用
grep "call.*<" disasm.txt | sed 's/.*<\(.*\)>/\1/' | sort | uniq -c | sort -rn

# 列出所有字符串引用
grep -B1 "call.*puts@plt\|call.*printf@plt" disasm.txt

# 统计代码段中的指令类型分布
grep -oP '\t[a-z]+' disasm.txt | sort | uniq -c | sort -rn | head -20

# 搜索特定模式
rg -n "mov.*fs:0x28" disasm.txt            # canary 访问
rg -n "syscall" disasm.txt                 # 直接系统调用
rg -n "call.*system@plt" disasm.txt        # system() 调用
rg -n "call.*mprotect@plt" disasm.txt      # 内存权限修改
```

## 二、radare2 — 交互式分析

### 2.1 快速命令

```bash
# 自动化分析
r2 -q -c "aaa; afl~FUNC" <binary>          # 函数列表
r2 -q -c "aaa; afl" <binary> | wc -l       # 函数总数
r2 -q -c "aaa; iz" <binary>                # 数据段字符串
r2 -q -c "aaa; izz" <binary>               # 所有 sections 字符串
r2 -q -c "aaa; ii" <binary>                # 导入表
r2 -q -c "aaa; iE" <binary>                # 导出表
r2 -q -c "aaa; iS" <binary>                # Sections
r2 -q -c "aaa; pdc @ main" <binary>        # main 函数伪代码

# 批量反编译所有函数
r2 -q -c "aaa; pdf @@f" <binary> > all_funcs.txt

# 查找指令模式
r2 -q -c "aaa; /c xor eax, eax" <binary>   # 搜索字节码
r2 -q -c "aaa; /a mov eax, 0" <binary>     # 搜索汇编
```

### 2.2 交互模式常用命令

```
分析:
  aaa         — 完整自动分析
  aaaa        — 更激进的自动分析
  af          — 分析当前地址的函数
  afl         — 列出所有函数

反编译:
  pdc @ addr  — 伪代码反编译
  pdf @ addr  — 反汇编函数
  pdz @ addr  — 反汇编函数 (带源码注释，如有)
  VV @ addr   — 进入可视化图模式

信息:
  iz          — 数据段字符串
  izz         — 所有 sections 字符串
  ii          — 导入表
  ie          — 入口点
  iS          — Sections
  i~elf       — ELF 特定信息

导航:
  s addr      — 跳转到地址
  s sym.func  — 跳转到符号
  axt @ addr  — 查找对 addr 的交叉引用 (xrefs to)

搜索:
  / string    — 搜索字符串
  /c 90       — 搜索字节 (hex)
  /a jmp rax  — 搜索汇编指令
```

### 2.3 脚本化分析

```bash
# 用 r2 管道进行批量分析
r2 -q -c "aaa; afl" <binary> | awk '{print $1}' | while read addr; do
    r2 -q -c "aaa; pdc @ $addr" <binary>
done

# 列出所有调用 system 的函数
r2 -q -c "aaa; axt sym.imp.system" <binary>
```

## 三、Ghidra Headless — 批量化高级分析

### 3.1 创建项目并导入

```bash
# 创建项目
mkdir -p ghidra_projects
GHIDRA_HOME=<ghidra_install_dir>

# 导入二进制并运行自动分析
$GHIDRA_HOME/support/analyzeHeadless \
    ghidra_projects \
    MyProject \
    -import <binary> \
    -overwrite \
    -postScript AnalyzeAll.java
```

### 3.2 Ghidra Python/Java 脚本

**敏感函数调用查找** (Python):

```python
# find_dangerous_calls.py — 在 Ghidra Script Manager 中运行
from ghidra.program.model.symbol import RefType

dangerous = ["strcpy", "strcat", "sprintf", "gets", "scanf",
             "system", "execve", "popen", "mprotect", "ptrace"]

fm = currentProgram.getFunctionManager()
for func_name in dangerous:
    funcs = fm.getFunctions(func_name)
    for f in funcs:
        for ref in getReferencesTo(f.getEntryPoint()):
            if ref.getReferenceType().isCall():
                caller = getFunctionContaining(ref.getFromAddress())
                print(f"[!] {caller} calls {func_name} at {ref.getFromAddress()}")
```

**XOR 循环识别** (Python):

```python
# find_xor_loops.py
from ghidra.program.model.block import SimpleBlockModel
from ghidra.program.model.pcode import PcodeOp

fm = currentProgram.getFunctionManager()
for func in fm.getFunctions(True):
    listing = currentProgram.getListing()
    instr_iter = listing.getInstructions(func.getBody(), True)
    while instr_iter.hasNext():
        inst = instr_iter.next()
        if inst.getMnemonicString() == "XOR":
            # 检查后续指令是否构成循环
            pass  # 完整逻辑见 Ghidra 脚本开发文档
```

**自动重命名函数** (Java):

```java
// AutoRenameByStrings.java
FunctionManager fm = currentProgram.getFunctionManager();
Listing listing = currentProgram.getListing();
DataIterator dataIt = listing.getDefinedData(true);

while (dataIt.hasNext() && monitor.isCancelled() == false) {
    Data data = dataIt.next();
    if (data.hasStringValue()) {
        String str = data.getDefaultValueRepresentation();
        if (str.contains("password") || str.contains("http")) {
            Reference[] refs = data.getReferenceIteratorTo().getReferencesTo(null);
            for (Reference ref : refs) {
                Function func = fm.getFunctionContaining(ref.getFromAddress());
                if (func != null && func.getName().startsWith("FUN_")) {
                    func.setName("suspicious_" + func.getEntryPoint().toString(),
                                 SourceType.ANALYSIS);
                }
            }
        }
    }
}
```

## 四、Stripped Binary 应对策略

Stripped binary 的 `.symtab` 和 `.strtab` 被移除，无法通过符号名称定位函数。以下为系统化的应对策略：

### 4.1 函数边界识别

```bash
# 方法 1: radare2 自动分析
r2 -q -c "aaa; afl~FUNC" <binary>

# 方法 2: 函数序言模式扫描
# x86-64:
objdump -d -M intel <binary> | rg -n "push.*rbp" > prologues.txt

# ARM64:
objdump -d <binary> | rg -n "stp.*x29, x30" > prologues.txt

# 方法 3: 通过调用指令逆向识别
# 所有 call 的目标地址 → 函数起始候选
objdump -d -M intel <binary> | rg "call\s+([0-9a-f]+)" -o > call_targets.txt

# 方法 4: 通过入口点传播
# 从 ELF entry point 开始，追踪所有 call 指令到达的地址
```

### 4.2 关键函数定位（无符号表）

```bash
# 定位 main() — 通过 __libc_start_main 的调用
objdump -d -M intel <binary> | grep -B10 "call.*__libc_start_main@plt"
# __libc_start_main 的第1个参数 (RDI) 就是 main 的地址

# 定位动态链接相关函数
# 通过 PLT stub 模式识别:
# jmp [GOT_entry]  → PLT stub 的特征
# PLT stub 在 stripped binary 中保留，因为运行时需要

# 定位 init/fini 函数
readelf -d <binary> | grep -E "INIT|FINI"
# 然后 objdump -d 查看对应地址
```

### 4.3 字符串驱动的逆向

```bash
# 找到所有字符串的地址
strings -t x <binary> > string_addrs.txt

# 对于每个敏感字符串地址，在反汇编中找引用者
for addr in $(rg "http|password|/bin/sh|flag" string_addrs.txt | awk '{print $1}'); do
    echo "=== Refs to string at 0x$addr ==="
    objdump -d -M intel <binary> | rg -B5 "0x$addr" | head -6
done
```

### 4.4 库函数签名识别

即使 stripped，PLT 中的库函数名仍然保留。利用"已知库函数调用 → 推断调用上下文"的传递链：

```bash
# 提取 PLT 条目
objdump -d -M intel <binary> | rg "<[a-z_]+@plt>:" | head -30

# "如果看到 call recv@plt 的直接后面是 cmp eax, 0，那大概率是一个错误检查"
# "如果看到连续调用 socket + connect + send，那大概率是一个网络客户端"

# 利用这些调用模式推断周围代码的功能
```

## 五、capa — 能力检测

```bash
# 安装: pip install flare-capa

# 基础使用
capa <binary>                        # 检测能力
capa -v <binary>                     # verbose 模式
capa -j <binary> > capa_report.json  # JSON 输出

# 输出会显示检测到的能力:
# - 通信 (HTTP/DNS/TCP)
# - 加密 (RC4/AES/XOR)
# - 反分析 (anti-debug/anti-vm)
# - 持久化 (service/registry/cron)
# - 进程注入/操作
```

## 六、反汇编分析检查清单

对每个 ELF 二进制完成以下检查：

```
[ ] 确定所有代码段的范围 (.text 的开始和结束)
[ ] 对入口点函数进行反编译/反汇编
[ ] 识别 main() 函数（或等效的用户代码入口）
[ ] 列出所有导入的动态函数
[ ] 列出所有 PLT 条目
[ ] 检查所有敏感 API 调用的上下文（system/mprotect/ptrace等）
[ ] 识别 init_array/fini_array 中的函数
[ ] 搜索所有字符串的交叉引用
[ ] 标记所有 XOR/循环/查表操作的位置
[ ] 识别可能的反调试/反分析代码块
[ ] 检查 GOT 表项的内容（解析后的地址）
[ ] 确认二进制使用的 libc 版本（通过字符串/特征）
```
