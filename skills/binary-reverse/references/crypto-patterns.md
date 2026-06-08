# Crypto Patterns — 密码学算法与编码识别

## 概述

二进制中识别密码学算法是逆向工程的重要环节。每种密码算法都有独特的"指纹"——固定的初始化常量、特征字节序列、或特定的数据结构。本文件收集了最常见的密码学算法和编码方案的识别特征及检测方法。

## 一、对称加密

### 1.1 AES (Advanced Encryption Standard)

**特征指纹**: 四个查找表（S-Box, InvS-Box, T-tables 等），其中最可靠的特征是 Forward S-Box。

```
Forward S-Box (256 bytes) — AES 最可靠的指纹:
  63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76
  CA 82 C9 7D FA 59 47 F0 AD D4 A2 AF 9C A4 72 C0
  B7 FD 93 26 36 3F F7 CC 34 A5 E5 F1 71 D8 31 15
  04 C7 23 C3 18 96 05 9A 07 12 80 E2 EB 27 B2 75
  09 83 2C 1A 1B 6E 5A A0 52 3B D6 B3 29 E3 2F 84
  53 D1 00 ED 20 FC B1 5B 6A CB BE 39 4A 4C 58 CF
  D0 EF AA FB 43 4D 33 85 45 F9 02 7F 50 3C 9F A8
  51 A3 40 8F 92 9D 38 F5 BC B6 DA 21 10 FF F3 D2
  CD 0C 13 EC 5F 97 44 17 C4 A7 7E 3D 64 5D 19 73
  60 81 4F DC 22 2A 90 88 46 EE B8 14 DE 5E 0B DB
  E0 32 3A 0A 49 06 24 5C C2 D3 AC 62 91 95 E4 79
  E7 C8 37 6D 8D D5 4E A9 6C 56 F4 EA 65 7A AE 08
  BA 78 25 2E 1C A6 B4 C6 E8 DD 74 1F 4B BD 8B 8A
  70 3E B5 66 48 03 F6 0E 61 35 57 B9 86 C1 1D 9E
  E1 F8 98 11 69 D9 8E 94 9B 1E 87 E9 CE 55 28 DF
  8C A1 89 0D BF E6 42 68 41 99 2D 0F B0 54 BB 16
```

**检测方法**:

```bash
# 在 .rodata 中搜索 S-Box 前 16 字节
xxd <binary> | grep "637c 777b f26b 6fc5 3001 672b fed7 ab76"

# 或: 搜索第一个 "63" 的位置，然后验证后续 255 字节是否匹配
python3 -c "
sbox = bytes.fromhex('637c777bf26b6fc53001672bfed7ab76')
with open('<binary>', 'rb') as f:
    data = f.read()
    if sbox in data:
        print(f'[!] AES S-Box found at offset {data.index(sbox)}')
"

# 通过 radare2 搜索
r2 -q -c "/x 637c777bf26b6fc5" <binary>
```

**注意**: 许多 AES 实现使用 T-table (合并了 S-Box + MixColumns)，其字节序列与标准 S-Box 不同。对于 T-table 实现，需要搜索 T-table 的特定模式。

### 1.2 RC4

**特征指纹**: 初始化 S-Box: `0x00` 到 `0xFF` 的 256 连续字节。

```
RC4 初始状态 (256 bytes):
  00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
  10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F
  ...
  F0 F1 F2 F3 F4 F5 F6 F7 F8 F9 FA FB FC FD FE FF
```

**检测方法**:

```bash
# 搜索连续递增字节序列
python3 -c "
import sys
data = open('<binary>', 'rb').read()
target = bytes(range(256))
offset = data.find(target)
if offset != -1:
    print(f'[!] RC4 init S-Box found at offset {hex(offset)}')
"

# 辅助特征: KSA (Key Scheduling Algorithm) 的交换模式
# 反汇编中搜索 256 次迭代的循环 + swap(byte[i], byte[j])
objdump -d -M intel <binary> | grep -B5 "xchg\|xor.*\[" | head -30
```

### 1.3 ChaCha20

**特征指纹**: 字符串常量 `"expand 32-byte k"`（作为 128-bit 常数）。

```
ChaCha20 初始状态矩阵 (little-endian 32-bit 字):
constants[0] = 0x61707865  "expa"
constants[1] = 0x3320646E  "nd 3"
constants[2] = 0x79622D32  "2-by"
constants[3] = 0x6B206574  "te k"
```

**检测方法**:

```bash
strings <binary> | grep -i "expand 32-byte k"

# 或搜索对应的字节序列 (little-endian)
python3 -c "
import struct
const = b'expand 32-byte k'
with open('<binary>', 'rb') as f:
    data = f.read()
    if const in data:
        print(f'[!] ChaCha20 constant found')
"
```

### 1.4 Salsa20

**特征指纹**: 类似 ChaCha20，但常量不同: `"expand 32-byte k"` 在 Salsa20 中也可出现（取决于实现）。

```
Salsa20 20-round 版本特征:
  - 512-bit 状态，组织为 16 个 32-bit 字
  - 核心操作为列轮和行轮的交替
  - 反汇编中可识别: 多次 32-bit 旋转和加法
```

### 1.5 TEA / XTEA

**TEA 特征**:
```c
// TEA 魔术常量: delta = 0x9E3779B9
// 源自黄金比例 φ 的小数部分: (√5 - 1) / 2 * 2^32
```

```bash
# 搜索 TEA delta 常量
objdump -s -j .rodata <binary> | grep "9e3779b9"
python3 -c "
import struct
tea_delta = struct.pack('<I', 0x9E3779B9)
with open('<binary>', 'rb') as f:
    data = f.read()
    if tea_delta in data:
        print(f'[!] TEA delta constant found')
"
```

**XTEA 特征**:
- 使用相同的 delta 常量 0x9E3779B9
- 但轮函数不同（包含更多的移位和 XOR）

## 二、哈希函数

### 2.1 SHA-256

**特征指纹**: 8 个初始哈希值 (H0-H7) 和 64 个轮常量 (K0-K63)。

```
SHA-256 初始哈希值 (big-endian 32-bit):
  H0: 0x6A09E667 = ⌊2^32 * √2⌋
  H1: 0xBB67AE85 = ⌊2^32 * √3⌋
  H2: 0x3C6EF372 = ⌊2^32 * √5⌋
  H3: 0xA54FF53A = ⌊2^32 * √7⌋
  H4: 0x510E527F = ⌊2^32 * √11⌋
  H5: 0x9B05688C = ⌊2^32 * √13⌋
  H6: 0x1F83D9AB = ⌊2^32 * √17⌋
  H7: 0x5BE0CD19 = ⌊2^32 * √19⌋

SHA-256 前 8 个轮常量:
  K0: 0x428A2F98  K1: 0x71374491
  K2: 0xB5C0FBCF  K3: 0xE9B5DBA5
  K4: 0x3956C25B  K5: 0x59F111F1
  K6: 0x923F82A4  K7: 0xAB1C5ED5
```

**检测方法**:

```bash
# 搜索 H0 (0x6A09E667)
python3 -c "
import struct
h0 = struct.pack('>I', 0x6A09E667)
with open('<binary>', 'rb') as f:
    data = f.read()
    if h0 in data:
        print(f'[!] SHA-256 H0 found')
"

# 搜索多个轮常量
xxd <binary> | grep -i "428a2f98"
```

### 2.2 MD5

```
MD5 初始值 (little-endian 32-bit):
  A: 0x67452301
  B: 0xEFCDAB89
  C: 0x98BADCFE
  D: 0x10325476

MD5 轮常量 (64个, 绝对值):
  T[i] = ⌊|sin(i+1)| * 2^32⌋
  T[1] = 0xD76AA478
  T[2] = 0xE8C7B756
  ...
```

**检测方法**:

```bash
# 搜索 MD5 初始值中的任何一个
xxd <binary> | grep "67452301"
xxd <binary> | grep "efcdab89"
```

### 2.3 CRC32

**特征指纹**: CRC32 查找表。

```
CRC32 查找表 (前 8 个条目, 每个 4 字节):
  0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA,
  0x076DC419, 0x706AF48F, 0xE963A535, 0x9E6495A3
```

**检测**: 搜索头两个条目 0x00000000 后紧跟 0x77073096。

## 三、编码方案

### 3.1 Base64

```
标准 Base64 字母表 (64 + 1 字符):
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

URL-safe Base64 字母表:
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
  (末尾 -_ 代替 +/)
```

**检测方法**:

```bash
strings <binary> | grep "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
```

### 3.2 XOR 编码（单字节/多字节）

**检测特征**: 简单的 XOR 循环。

```asm
; 典型 XOR 解码循环
xor    ecx, ecx               ; i = 0
.L_xor_loop:
movzx  eax, BYTE [rsi + rcx]  ; data[i]
xor    al, 0x55               ; 单字节 XOR key
mov    [rdi + rcx], al        ; decoded[i]
inc    rcx                    ; i++
cmp    rcx, rdx               ; i < len?
jb     .L_xor_loop            ; continue
```

**自动化检测**:

```bash
# 在反汇编中搜索 XOR 循环模式
objdump -d -M intel <binary> | rg -A10 "xor.*byte.*\[.*\+" | rg "inc|add.*1" | rg "cmp|jb|jne"

# 多字节 XOR (固定 key 重复应用)
# 特征: 循环内使用 mov + xor + 偏移递增
```

### 3.3 自定义编码检测策略

当二进制使用未知的编码方案时，系统化的检测策略是：

```bash
# 1. 通过熵分析判断
#    高熵 (>7.0) → 加密或压缩
#    中熵 (4.0-7.0) → 编码或轻度混淆
#    低熵 (<4.0) → 明文或简单替换

# 2. 通过字节频率分布判断
#    均匀分布 → 加密（密钥流 XOR 或强密码）
#    特征分布 → Base64/Base32（有限的字母集中高频出现）
#    偏态分布 → 明文或压缩

# 3. 通过数据长度判断
#    4 的倍数 → 可能 Base64
#    16 的倍数 → 可能 AES-ECB/CBC (block size = 16)
#    8 的倍数 → 可能 DES/3DES/Blowfish (block size = 8)

# 4. 通过上下文判断
#    编码函数调用前: 检查参数（key 指针、长度、模式标志）
#    编码函数调用后: 检查输出缓冲区的可读性
```

## 四、查找表与初始化向量识别

### 4.1 检测策略

```python
# 通用密码学常量搜索脚本
import sys, struct

def search_constants(data, name, constants, endian='<'):
    """搜索一系列已知常量"""
    for i, c in enumerate(constants):
        packed = struct.pack(endian + 'I', c)
        offset = data.find(packed)
        if offset != -1:
            print(f"[!] {name} constant[{i}] = 0x{c:08X} found at offset {hex(offset)}")

# 检查二进制文件
with open(sys.argv[1], 'rb') as f:
    data = f.read()

# SHA-256
sha256_h = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
search_constants(data, 'SHA-256 H', sha256_h, '>')

# MD5
md5_init = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
search_constants(data, 'MD5 init', md5_init, '<')

# TEA
search_constants(data, 'TEA delta', [0x9E3779B9], '<')

# CRC32 table 头两个
search_constants(data, 'CRC32', [0x00000000, 0x77073096], '<')
```

## 五、密钥与敏感材料提取

### 5.1 静态密钥检测

```bash
# 在 .rodata 中搜索高熵 16/24/32 字节的序列（可能是 AES 密钥）
python3 -c "
import math
data = open('<binary>', 'rb').read()
# 滑动窗口 16 字节，计算熵值
for i in range(len(data) - 16):
    chunk = data[i:i+16]
    entropy = len(set(chunk)) / 16.0
    if entropy > 0.9:  # 高熵
        print(f'Potential key at offset {hex(i)}: {chunk.hex()}')
" | head -20

# 搜索 PEM 格式的密钥文件
strings <binary> | grep -E "-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----"

# 搜索硬编码的证书
strings <binary> | grep -E "-----BEGIN CERTIFICATE-----"
```

### 5.2 算法版本与实现识别

```bash
# 搜索加密库的版本字符串
strings <binary> | grep -iE "openssl|libcrypto|libssl|gnutls|mbedtls|wolfssl"
strings <binary> | grep -iE "OpenSSL [0-9]+\.[0-9]+"
strings <binary> | grep -iE "polarssl|cyassl|matrixssl|libtomcrypt"
```
