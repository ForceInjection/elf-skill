# Unpacking — 加壳检测与脱壳策略

## 概述

加壳（Packing）是一种通过压缩或加密原始代码来阻碍静态分析的技术。被加壳的二进制在静态分析中只能看到壳代码（stub），原始程序逻辑在运行时才被解压到内存中。本文件提供系统化的壳检测、识别和脱壳方法。

## 一、壳检测方法

### 1.1 快速检测特征

```bash
# 1. file 命令检测
file <binary> | grep -i "UPX"
# 直接输出 "UPX compressed" 是明确标识

# 2. 熵分析 — 加壳二进制的高熵区域异常
#    正常 .text 熵: 5.5–6.5
#    加壳 .text 熵: >7.0 (接近随机数据)
python3 -c "
import math
data = open('<binary>', 'rb').read()
# 计算 .text 段的熵
# 高熵 = 加密/压缩内容
"

# 3. 字符串可读性
strings <binary> | wc -l
# 加壳: 极少的可读字符串 (壳 stub 的少量字符串)
# 正常: 丰富的函数名/错误消息/格式字符串

# 4. 导入表稀疏度
objdump -T <binary> | wc -l
nm -D <binary> | wc -l
# 加壳: 极少的导入函数 (通常只有 LoadLibrary/GetProcAddress 和解压所需)
# 正常: 丰富的导入表 (printf, malloc, socket 等)

# 5. Section 名称异常
readelf -S <binary> | grep -E "UPX0|UPX1|\.petite|\.aspack|\.upx|\\.mackt"
# UPX: UPX0, UPX1, UPX2
# 其他壳: 非标准 section 名称
```

### 1.2 常见壳字节签名

```
UPX (所有版本):    UPX0/UPX1/UPX2 section 名称
                    字符串 "UPX!" 或 "$Info: This file is packed with the UPX"

ASPack:            .aspack / .adata sections

PEtite:            .petite section

MPRESS:            .MPRESS1/.MPRESS2 sections

VMProtect:         .vmp0/.vmp1 sections (代码虚拟化保护器)

Themida:           .themida section (代码虚拟化 + 反调试)

Obsidium:          .obsidium section
```

### 1.3 静态分析确认

```bash
# 查看入口点附近的代码
objdump -d -M intel --start-address=$(readelf -h <binary> | grep Entry | awk '{print $NF}' | sed 's/0x//') --stop-address=$(python3 -c "print(hex(int('$(readelf -h <binary> | grep Entry | awk '{print $NF}' | sed 's/0x//')', 16) + 0x200))") <binary>

# 加壳程序的入口点特征:
# - 大量 push/pop (保存/恢复寄存器)
# - pushad/popad 或 pushfd/popfd
# - 循环 + XOR/movsb 模式（解压循环）
# - 不寻常的内存操作 (修改 .text 段)
# - 最终 jmp 或 call 到一个 "被解压" 的地址

# 检查 LOAD segment 权限
readelf -l <binary>
# 加壳: 可能只有 1 个 LOAD segment (而非标准的 2 个)
# 或 LOAD segment 同时有 W+E 权限
```

## 二、UPX 脱壳

### 2.1 标准解压

```bash
# 检测 UPX 版本
upx -l <binary>

# 标准解压
upx -d <binary> -o unpacked.elf
# -o 指定输出文件（避免覆盖原样本）

# 如果 upx -d 失败（版本不匹配、修改过的 header）
# 查看具体错误:
upx -d <binary> -o unpacked.elf -v   # verbose

# 强制解压（忽略 CRC 错误）
upx -d --force <binary> -o unpacked.elf
```

### 2.2 手动定位 OEP (Original Entry Point)

当标准 upx -d 失败时，手动定位 OEP 是关键：

```bash
# 方法 1: 通过尾部特征指令
# UPX 的 stub 在解压完成后以特定的尾调用跳转到 OEP
# x86:     popad; jmp OEP  (或 push OEP; ret)
# x86-64:  类似但没有 pushad (64-bit 没有 pushad)
objdump -d -M intel <binary> | grep -B10 "jmp.*0x" | grep -E "popa|popf|jmp"

# 方法 2: 通过 radare2 分析
r2 -A <binary>
# 交互式:
> aaa
> afl~main       # 可能找不到 main
> ie             # 入口点
> s entry0
> VV             # 可视化图 — 跟踪解压循环到尾部
# 解压循环尾部通常有一个大跳转 → OEP

# 方法 3: 字符串辅助定位
# OEP 之后通常跟着被解压程序的 __libc_start_main → main 调用
# 搜索 __libc_start_main 的第一个参数 (RDI)
```

### 2.3 动态 DUMP 解压后代码

```bash
# 1. 使用 GDB dump
gdb -q <binary>
(gdb) set pagination off
(gdb) set logging on
(gdb) b *<address_just_after_unpacking_loop>
(gdb) r
# 到达断点时，代码已解压到内存
(gdb) info proc mappings       # 找到 .text 段的内存范围
(gdb) dump memory dumped_text.bin <text_start> <text_end>
(gdb) dump memory dumped_data.bin <data_start> <data_end>
(gdb) quit

# 2. 分析 dump 出的代码
objdump -d -M intel -b binary -m i386:x86-64 dumped_text.bin
# 或:
radare2 -a x86 -b 64 dumped_text.bin

# 3. 重建 ELF（将 dump 出的段重新打包为可分析的 ELF）
# 这是一个高级技术，通常需要:
# - 提取原始 ELF header 作为模板
# - 修改 e_entry 指向 dump 出的 OEP
# - 修改 Program Header 中的 LOAD segments 指向 dump 数据
# - 修复 .dynamic section 和符号表
```

## 三、非 UPX 壳的通用脱壳策略

### 3.1 通过 strace 追踪解压

```bash
# 壳 stub 在运行时会解压/解密真实的 .text 和 .data
# 使用 strace 观察内存映射和修改操作

strace -f -o strace.log -e trace=memory,process ./<binary>

# 关键观察:
# - mmap PROT_READ|PROT_WRITE|PROT_EXEC → 分配可执行内存 → shellcode/JIT
# - mprotect 将只读区域改为 RWX → 自修改代码/解压
# - brk/sbrk → 堆扩展（可能用于解压缓冲区）
# - execve → 替换自身为新进程（少见的壳技术）
```

### 3.2 通过内存断点定位解压完成点

```bash
# 思路: 壳在解压完成后会跳转到 OEP
# 在 OEP 的可能范围设置内存执行断点

gdb -q <binary>
(gdb) r
# 程序停在入口点（壳代码开始）
(gdb) info proc mappings
# 记录当前的内存映射
# 注意 LOAD segment 的 RW 权限区域
(gdb) awatch *(int*) <address_in_text_segment>
# 当 text segment 被写入（解压完成）时触发
(gdb) c
# 停在写入点 → OEP 就在附近
(gdb) x/10i $rip
```

### 3.3 自定义解压 stub 分析

当面对自定义壳时（非 UPX/ASPack 等已知壳）：

```bash
# 1. 识别解压循环
#    在入口点附近的反汇编中寻找:
#    - 大的循环结构（几百字节内多次跳回）
#    - lodsb/stosb 或 lodsd/stosd (加载-存储循环)
#    - 或 mov + xor + 偏移递增 (XOR 解密循环)
#    - 循环计数器（ecx/rcx 赋大值）

objdump -d -M intel <binary> | rg -A20 "mov.*ecx, 0x[0-9a-f]{4,}" | rg "loop|rep|lods|stos|xor.*\[.*\+"

# 2. 在解压循环出口设置断点
#    解压循环之后的第一个非循环跳转 → OEP 跳转

# 3. 动态执行到 OEP 后 dump
gdb -q <binary>
(gdb) b *<address_after_decryption_loop>
(gdb) r
# 到达时所有代码已解密
(gdb) dump memory code_dump.bin <text_start> <text_end>
```

### 3.4 Scylla / LIEF 重建导入表

脱壳后，导入表可能被破坏或不完整：

```python
# 使用 LIEF 重建
import lief
binary = lief.parse("unpacked.elf")
# 修复导入表
# 添加缺失的导入函数
binary.add_imported_function("libc.so.6", "puts")
binary.write("unpacked_fixed.elf")
```

## 四、常见壳的特定处理

### 4.1 UPX

```bash
# 已知问题: 修改过的 UPX magic 或 LZMA 头
# 解决方法:
# 1. 用十六进制编辑器找到 UPX! magic (0x55505821)
xxd <binary> | grep "5550 5821"   # "UPX!"
# 2. 如果 magic 被修改，尝试恢复
# 3. 使用静态编译的 upx 版本（某些版本兼容性更好）

# UPX --lzma 变体 (使用 LZMA 而非 NRV)
# 需要 upx >= 3.91 且编译时启用 LZMA 支持
```

### 4.2 VMProtect / Themida

这些是**代码虚拟化保护器**，不只是简单的压缩壳：

```
特征:
- 自定义 VM 解释器（switch-dispatch 结构）
- 多态代码生成
- 大量反调试/反 DBI/反 VM 检查
- 导入表被混淆（通过 hash 解析 API）

策略:
- 不追求完全"脱壳"，而是分析 VM bytecode
- 使用 Triton/Pin 进行动态污点分析
- 识别 VM handler（每个 bytecode 对应的处理函数）
- 提升抽象层级: 理解 VM 语义 → 不必恢复原始 x86 代码
```

### 4.3 多层壳

```bash
# 某些恶意软件使用多层壳:
# 外层 UPX → 中层 XOR → 内层自定义压缩

# 检测: 如果 upx -d 后仍然高熵/不可读字符串 → 多层壳
# 策略: 递归解压，每次解压后重新评估熵/字符串/导入表
# 直到满足:
#   - 字符串数量 > 20
#   - 导入函数 > 10
#   - 能找到 main 函数特征
```

## 五、脱壳后验证

### 5.1 验证清单

```
[ ] file 命令报告正常的 ELF 类型（不再是 UPX）
[ ] 熵值下降到正常范围 (5.5–6.5)
[ ] strings 可以提取出有意义的字符串 (>50 个)
[ ] 导入表完整 (>20 个导入函数)
[ ] 可以找到 __libc_start_main 的调用
[ ] 可以识别 main 函数的特征
[ ] objdump -d 输出包含有意义的函数结构（有 call/ret，不全是垃圾数据）
[ ] readelf -h 显示合理的 ELF header
[ ] run 启动后不崩溃（如果允许动态测试）
```

### 5.2 失败时的后备方案

```bash
# 如果所有脱壳尝试都失败:
# 1. 保留原始壳样本作为动态分析的基础
# 2. 使用 Frida/GDB 进行运行时 hook 分析
# 3. 使用内存 dump 进行局部静态分析
# 4. 使用 angr 进行符号执行，追踪解压后的执行路径
# 5. 记录为 "unpacked failed — dynamic-only analysis"
#    更新到 AGENTS.md Decision Log
```
