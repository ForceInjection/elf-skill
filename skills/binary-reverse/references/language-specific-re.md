# Language-Specific RE — 编程语言专项逆向

## 概述

不同编程语言编译出的二进制有不同的运行时特征、调用约定、数据布局和标准库模式。识别二进制使用的语言并采用针对性的逆向策略，可以大幅提高分析效率。

## 一、Go 二进制逆向

### 1.1 Go 二进制特征

```
识别特征:
  - file 命令: "statically linked" + 大量符号
  - strings 中大量 "runtime." / "main." / "sync." 前缀
  - 不存在传统 PLT/GOT (Go 使用自己的调用机制)
  - .gopclntab section (函数表, 即使是 stripped)

分析策略:
  - Go 二进制通常静态链接 → 不依赖 libc → ret2libc 不可用
  - goroutine 的栈是动态分配的小栈 (2KB → 可增长)
  - 无传统线程, 使用 M:N (goroutine:thread) 模型
```

### 1.2 关键工具

```bash
# GoReSym — 恢复 Go 符号 (即使 stripped)
GoReSym <binary> -t           # 完整符号恢复
GoReSym <binary> -d           # 提取 pclntab + moduledata

# IDAGolangHelper — IDA Pro Go 插件
# Ghidra 内置 Go 支持 (DWARF 解析)

# 反汇编技巧:
# Go 函数调用: CALL <direct_addr> (无 PLT)
# Goroutine 创建: runtime.newproc → 调用目标函数
# Channel 操作: runtime.chansend1 / runtime.chanrecv1

# Go 1.17+ 的基于寄存器的调用约定:
#  参数: AX, BX, CX, DI, SI, R8, R9, R10, R11 (共9个)
#  返回: AX, BX, CX, DI, SI
#  Go 1.16-: 全部通过栈传递

# 识别 Go 的关键字符串:
strings <binary> | rg "runtime\.|main\.|sync\.|fmt\.|net\.|os\."
```

### 1.3 Go 内存布局

```
Go 内存结构:
  mheap — 全局堆
  mcentral — 每大小类的中央缓存
  mcache — 每 P (processor) 的本地缓存

Goroutine 栈:
  初始 2KB, 可动态增长
  栈上的变量指针可能被 GC 追踪
  栈移动: GC 期间栈可能被整体复制到新位置

embed.FS 嵌入文件:
  搜索 "embed" 关键字
  嵌入文件被编译进 .data section
  → strings + xxd 可提取
```

### 1.4 Go 二进制 UUID 修补

```bash
# 某些 Go C2 使用 Go build ID 或二进制 UUID 作为认证
# 可以通过修改 UUID 来更改 C2 身份

# 查找 Go build ID
strings <binary> | grep -E "Go build ID|buildID"
# 或使用 GoReSym 找到 moduledata → build info

# 修改 UUID → GoReSym 或 hex edit
```

## 二、Rust 二进制逆向

### 2.1 Rust 特征识别

```
识别特征:
  - 大量使用 Result/Option 类型 (tagged union 模式)
  - 出现 panic 相关的字符串 (panic_bounds_check, unwrap_failed)
  - 编译器: rustc (strings 中可见)
  - 可能看到 alloc:: 前缀
  - 符号名经 name mangling (类似 C++)

Rust 符号反重组:
  rustfilt — 还原 Rust name mangling
  rust-demangle — 内置反重组
```

### 2.2 Rust 类型识别

```rust
// Option<T> 布局:
// None: 0x00 (discriminant) | padding
// Some(x): 0x01 | x value

// Result<T, E> 布局:
// Ok(x): 0x00 | x
// Err(e): 0x01 | e

// Vec<T>: { ptr, len, cap } — 3 × 8 bytes = 24 bytes

// String: { ptr, len, cap } — 与 Vec<u8> 相同

// &str: { ptr, len } — 2 × 8 bytes = 16 bytes

// Box<T>: 堆分配的指针 (类似 C++ unique_ptr)
```

### 2.3 Rust 利用注意事项

```
Rust 二进制的特殊情况:
  - 函数符号通常保留 (即使 stripped), 因为 Rust 使用符号进行 panic 回溯
  - 找到 "rust_begin_unwind" → panic 入口定位
  - 内存安全: 栈溢出在 Rust safe 代码中极罕见
  - FFI 边界: Rust ⇔ C 的 unsafe 块是漏洞主要来源

Rust 二进制分析技巧:
  strings <binary> | rg -i "panic|unwrap|expect|index out of bounds"

  # 找到 panic 位置 → 追踪调用者 → 找到 unsafe 区域
```

## 三、Swift 二进制逆向

### 3.1 Swift 特征

```
识别特征:
  - file: Mach-O (macOS/iOS) 或 ELF (Linux)
  - 符号中的 Swift 命名空间模式: $s, _$S, _$s
  - Swift 协议见证表 (protocol witness tables)
  - ARC (自动引用计数) 相关函数: swift_retain/swift_release
```

### 3.2 Swift 反重组

```bash
# Swift name mangling 示例:
#   $s5MyApp8MyStructV4nameSSvg → MyApp.MyStruct.name.getter : Swift.String
# 使用 swift-demangle 反重组:
swift-demangle '$s5MyApp8MyStructV4nameSSvg'
# → MyApp.MyStruct.name.getter : Swift.String
```

## 四、C++ 二进制逆向

### 4.1 C++ 核心难点

```
vtable (虚函数表):
  每个多态对象开头有一个 vtable 指针
  vtable = 函数指针数组
  vtable[-1] = type_info 指针 (RTTI)

分析策略:
  - 找到构造函数 → vtable 赋值 → 确定对象类型
  - 追踪虚函数调用 → 确定实际的派生类
  - 使用 RTTI (type_info::name) 恢复类名

STL 容器常见模式:
  vector: { ptr, ptr+size, ptr+capacity } — 3个指针
  string: { ptr, len, [capacity] } — SSO 优化
  map/set: 红黑树节点: { parent, left, right, color, key, value }
  shared_ptr: { ptr, control_block* }
```

### 4.2 C++ name mangling

```bash
# GCC 使用 Itanium C++ ABI name mangling
# 反重组:
c++filt _ZNSt6vectorIiSaIiEE9push_backERKi
# → std::vector<int, std::allocator<int>>::push_back(int const&)

# 在 Ghidra/IDA 中:
# 自动反重组 (Analysis → Demangle C++)
```

## 五、Kotlin/JVM 与 Android

### 5.1 Kotlin 协程

```
Kotlin 协程编译为状态机:
  - 每个 suspend 点是一个状态
  - suspend 函数编译为 Continuation 链
  - 状态机类包含: state, 局部变量, 异常处理

识别: 搜索 "kotlinx.coroutines" 字符串
```

## 六、其他语言速查

### 6.1 Haskell (GHC)

```
GHC 内部:
  INFO tables: 闭包和函数的元数据
  STG (Spineless Tagless G-machine) 中间语言
  CMM (C--) → 类 C 的 IR

识别特征:
  - 大量使用堆分配 (Lazy evaluation 导致)
  - 闭包: [info_ptr, payload...]
  - 红黑树排序 (Data.Set, Data.Map)
```

### 6.2 Brainfuck / Esolangs

```
Brainfuck 反编译器特征:
  - 极简单的解释器循环
  - 8 个操作符: > < + - . , [ ]
  - tape: char[30000] 数组 + ptr 指针

分析:
  - 从指令解码 switch 开始
  - 重建 tape 访问模式 → 推导高层次语义
```

### 6.3 .NET / CIL

```bash
# .NET 二进制逆向工具:
ilspycmd <binary.dll> -o output_dir/     # 反编译为 C#
de4dot <obfuscated.exe> -o cleaned.exe   # 反混淆

# NativeAOT (.NET 编译为本机代码):
# 搜索字符串 "NativeAOT" 或特征函数名
```

## 七、跨语言分析检查清单

```
[ ] 识别二进制使用的编程语言:
    strings <binary> | rg -i "gcc|clang|rustc|go|ghc|mono|dotnet|swift"
    file + readelf + 符号命名模式

[ ] 根据语言选择分析策略:
    Go → GoReSym + pclntab 分析
    Rust → rustfilt + Option/Result 类型识别
    C++ → vtable + RTTI + name demangling
    Swift → swift-demangle + protocol witness table

[ ] 识别特定语言的漏洞模式:
    C/C++ → 传统内存破坏
    Rust → unsafe 块 (FFI, raw pointer)
    Go → goroutine 泄漏, channel deadlock, race condition
    Swift → ARC 相关, unowned reference
```
