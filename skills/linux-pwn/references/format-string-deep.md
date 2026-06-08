# Format String Deep — 格式化字符串深入利用

## 概述

格式化字符串漏洞是所有二进制漏洞中利用灵活性最高的原语之一。一个 `printf(user_input)` 调用既可以泄露任意地址的数据，也可以向任意地址写入任意值。本文件深入覆盖从基础利用到盲打、过滤绕过等高级场景。

## 一、格式化字符串基础回顾

### 1.1 格式化字符能力矩阵

| 字符 | 读取/写入 | 目标 | 参数位置 |
|------|---------|------|---------|
| `%p` | 泄露 8 字节 | 下一个栈参数 | 第 N 个 |
| `%lx` / `%llx` | 泄露 8 字节 | 下一个栈参数 | 第 N 个 |
| `%s` | 泄露字符串 | 下一个栈参数指向的地址 | 第 N 个 |
| `%n` | 写入 4 字节 | 下一个栈参数指向的地址 | 第 N 个 |
| `%hn` | 写入 2 字节 | 同上 | 第 N 个 |
| `%hhn` | 写入 1 字节 | 同上 | 第 N 个 |
| `%k$p` | 泄露第 k 个参数 | 第 k 个栈参数 | 第 k 个 |
| `%k$n` | 写入第 k 个参数 | 第 k 个栈参数指向的地址 | 第 k 个 |

### 1.2 参数偏移定位

```bash
# 发送递增的 %p 来找到用户输入在栈上的偏移
./<binary> <<< "AAAA%p.%p.%p.%p.%p.%p.%p.%p"
# 输出: AAAA0x7fff...0x0.0x41414141.0x70252e70...
#                               ↑ offset 3 (AAAA = 0x41414141)

# 或使用 pwntools:
from pwn import *
p = process("./binary")
p.sendline(b"AAAA" + b".%p" * 20)
# 找到 "0x41414141" 出现在第几个 %p → offset
```

## 二、写入原语

### 2.1 单字节写入 (%hhn)

```python
# 最精确的控制: 逐字节覆写目标地址
# 场景: 覆写 GOT 条目为 system()

# 步骤:
# 1. 在栈上放置目标地址 (如通过输入缓冲区)
# 2. 用 %hhn 逐字节写入
# 3. 将 GOT[printf] 的值从 libc_printf 改为 libc_system

# 示例: 写入 0x7f1234567890 到 target_addr
# 0x90 → 先打印 144 字节, 然后 %hhn
# 0x78 → 先打印 (0x178 - 0x90) = 232 字节 (回绕), 然后 %hhn
# ... 以此类推

# pwntools 自动化:
from pwn import *
writes = {target_addr: libc_system}
payload = fmtstr_payload(offset, writes, numbwritten=0)
```

### 2.2 双字节写入 (%hn)

```python
# 当精度不足或目标地址的高16位相同时, %hn 可以一次写入 2 字节
# 比 %hhn 快, 但精度较低
# 适用于覆写栈上的返回地址 (地址高 16 位通常已知)
```

### 2.3 四字节写入 (%n)

```python
# %n 写入 4 字节 — 最快但最不精确
# 确保写入值按照目标地址处的现有值计算
# 如果目标值 = 0 → 需要先打印 0 字节, 然后 %n → 写入 0
# 注意: %n 写入的计数是 4 字节, 可能覆盖相邻内存
```

## 三、泄露技术

### 3.1 栈泄露 (%p/%lx)

```python
# 基础: 泄露栈上的值
payload = b".%p" * 50
# 分析输出, 找到:
#   - canary  (通常格式: 0x????????00)
#   - libc 地址 (通常在 0x7f????)
#   - stack 地址 (通常在 0x7ff????)
#   - binary 地址 (通常在 0x40???? 或 0x55????)
```

### 3.2 指定地址泄露 (%s)

```python
# %s: 将栈上的值作为指针, 读取指向的字符串
# 场景: 栈上有指针 (如 saved RBP, 函数参数)
# → 通过 %s 泄露 saved RBP 指向的栈内容

# 利用:
# 1. 先在栈上放置目标地址 (通过输入缓冲区)
# 2. %k$s 读取地址处的字符串
# 注意: 如果目标地址中的字符串包含 0x00, 输出会截断
```

### 3.3 参数重定位

```python
# 当栈空间太小, 无法直接嵌入目标地址时:
# 使用已有的栈指针 + 偏移, 通过 %hhn 修改指针的低字节
# 使指针指向目标, 然后用 %s 泄露

# 例: 栈上有 return address (指向 binary .text)
# 修改 return address 的低 2 字节 → 指向 binary 中的其他位置
# → 泄露 .text 段内容
```

## 四、高级场景

### 4.1 Blind Format String

```
无二进制文件的利用:
  1. 发送递增的 %p 来确定偏移
  2. 泄露栈上的所有值 → 推测 binary 的基址
  3. 发送 %s 泄露 binary 内容 → 逐步重建 binary
  4. 找到 GOT 条目 → 泄露 libc 版本
  5. 根据泄露的 libc 版本构造最终写入

工具: blind-fmt 脚本
  for offset in range(1, 200):
      p.sendline(f"%{offset}$p")
      leaked = p.recv()
      # 分析每个泄露值, 建立栈的完整画像
```

### 4.2 过滤绕过

```
%p 被过滤 → 使用 %d 或 %x (数字格式同样泄露数据)
%n 被过滤 → 检查是否有其他写入方式 (如 syslog 的 format string)
%s 被过滤 → 使用 %p + 手动解引用

常见过滤模式:
  - 只过滤 "%" → 使用 %% 或双编码
  - 过滤 "$" → 使用非位置格式, 通过控制输入长度来对齐
  - __printf_chk 启用 → %n 不可用, 但 %p 仍可用于泄露
    → 绕过: 先通过 %p 泄露, 然后用其他手段 (如栈溢出) 写入
```

### 4.3 __printf_chk 绕过

```c
// 当使用 __printf_chk (FORTIFY_SOURCE=2) 时:
// %n 被完全阻止
// 但顺序 %p 仍然可用

// 绕过策略:
// 1. 仅使用 %p 泄露所有需要的信息
// 2. 利用泄露的信息 + 其他漏洞 (如栈溢出) 来实现写入
// 3. 两步攻击: printf 泄露 → 第二个漏洞执行代码
```

### 4.4 单调用泄露 + 写入

```c
// 场景: printf 调用后立即 exit() — 只能利用一次
// 策略: 在同一个 printf 调用中同时完成泄露和写入

// 实现: 双目标攻击
// 1. 利用 %s 泄露 GOT[libc_func] (获取 libc 地址)
// 2. 利用 %hhn 写入 GOT[另一个func] 的低字节 (修改行为)
// 3. 程序后续通过另一个函数继续执行 (而非 exit)
```

### 4.5 .rela.plt / .dynsym 修补

```c
// GOT 覆写的替代方案: 修改动态链接器的内部结构
// 如果 GOT 条目地址包含坏字符 (如 0x0A):
// → 修改 .rela.plt 中条目的 r_info 字段
// → 使动态链接器将 printf 解析为 system
// 需要: .rela.plt 可写 (部分 RELRO) 或通过其他方式可写
```

## 五、特殊原语

### 5.1 Saved EBP → .bss 枢轴

```c
// 场景: 格式字符串的缓冲区在 .bss 上
// 漏洞: printf(.bss_buffer) — buffer 在 .bss 而非栈上
// 此时没有直接的栈参数可用

// 策略:
// 1. 利用 %hhn 覆写 main 函数 saved EBP 的低字节
// 2. main 返回时 → leave;ret → 栈切换到 .bss
// 3. .bss 上已放置好的 ROP 链开始执行
```

### 5.2 argv[0] → Stack Smash Leak

```c
// 场景: Canary 触发 __stack_chk_fail → 打印 argv[0]
// 利用:
// 1. 溢出栈 → 故意触发 canary fail
// 2. 但在此之前, 覆写 argv[0] 为目标地址
// 3. __stack_chk_fail 输出: "*** stack smashing detected ***: <argv[0]>"
// 4. <argv[0]> 内容是目标地址处的字符串 → 信息泄露

// 循环利用:
// 多次触发不同的 argv[0] → 泄露多个地址的内容
```

### 5.3 .fini_array 循环

```c
// 多阶段格式字符串攻击:
// 阶段 1: 覆写 .fini_array[0] = __libc_csu_fini
//         → 程序退出时执行 __libc_csu_fini → 再次遍历 .fini_array
// 阶段 2: 同时覆写 .fini_array[1] = 目标函数
//         → 第二次遍历时执行目标函数
// 阶段 3: 重复阶段 1 (设 .fini_array[0] = __libc_csu_fini)
//         → 实现无限循环的利用

// 好处: 无需等待程序退出, 可以反复调用 printf 漏洞
```

### 5.4 ROT13 编码绕过

```
场景: 输入被 ROT13 或其他编码转换后再传递给 printf
解决: 构造一个经过 ROT13 编码后能正确工作的 payload
  → 使用只包含 ROT13 不变字符的写入链
  → 或先写入 ROT13 解码器, 然后在写入后自修改
```

## 六、scanf 族的特殊性

### 6.1 scanf 格式字符串

```c
// scanf("%s", buf) 是安全的 (读取字符串到 buf)
// BUT: scanf(fmt) 也是格式字符串!
// 如果用户控制格式参数, 可以:
//   - 使用 %s 读取栈上指针指向的数据
//   - 触发大范围的栈读取 (通过 %9999c)

// scanf 的 %n: 写入已成功读取的项数
// 这与 printf 的 %n (写入已输出的字节数) 不同
// 利用: 通过控制 %n 之前成功匹配的项数来控制写入值
```

### 6.2 长度截断绕过

```
scanf("%255s", buf): 读取限制为 255 字节
→ strlen(buf) < 256 → 格式字符串 payload 必须 < 256 字节

绕过:
  - 使用 %hhn 而非 %n (更紧凑)
  - 使用位置参数 (%k$) 而非重复地址 (更高密度)
  - 预填充格式参数, 只嵌入必要部分
```

## 七、格式字符串检测

```bash
# 搜索 printf/sprintf/fprintf 调用, 检查格式参数
objdump -d -M intel <binary> | rg -B5 "call.*printf@plt"

# 检查 RDI 是否来自用户输入:
# 安全: RDI 来自 .rodata 中的常量
#   lea rdi, [rip + .Lfmt]    ← 格式字符串是常量 → 安全
# 危险: RDI 来自栈/堆
#   mov rdi, rax               ← 格式字符串可能来自用户输入 → 漏洞

# 检查是否使用了 __printf_chk (FORTIFY保护)
objdump -T <binary> | grep "__printf_chk"
# 存在 → %n 不可用, 只能泄露
```
