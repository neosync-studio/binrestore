# 专项方向：SSE 标量指令建模

状态：0.5.0 已交付 lane 指令建模。`pinsrw`、`pmovmskb`、`movmskps`、
`movmskpd`、`pcmpeqw`、`pminub`、`pminsw`、`psubusw`、`packuswb`、
`andnps`、`cmpunordss` 共 11 个助记符补上语义，`movapd` / `movupd`
按直通处理。`big_o0` 未建模指令从 818 降到 472。

## 1. 为什么选这个方向

0.4.0 规划时记录的缺口是 `sse_case_1` 仍有 36 条未建模指令。0.5.0 复核
发现该数字来自旧统计，五个压力函数实际 `unmodeled=0`；真正剩余的是
`big_o0` 全量语料里的 lane 指令族。这个数字可测量，用“未建模指令数下降”
和“位级差分 0 mismatch”双重验收。

另外两个候选暂不选：

- 间接调用静态解析：需要指针/常量分析，误命名比保留 `sub_...` 更危险；
  现有 `call [rip+iat]` 已经通过 import thunk 解决，剩余收益不够确定。
- switch fall-through 标注：当前内联只接受严格单块 case，给未内联的 goto
  输出标注 fall-through 需要重新建立 case 归属，容易把标签贴错；先不做。

实现方式与规划不同：0.5.0 没有新增开关，直接在默认 lift 路径补语义。
原因是这些指令此前落入 unmodeled，输出本来就不可信；再挂一个默认关闭的
开关不会改善默认结果，只会多一条分支。默认输出的变化只出现在真正命中
这些指令的函数上，`notepad` 基线只有 `binrestore_prelude.h` 的哈希变化。

SSE 建模只改 lift 层和 prelude，不碰 CFG、结构化、优化和显示名。

## 2. 范围边界

第一版只处理 SSE/SSE2 标量指令。所有不在白名单里的指令保持原样，继续以
`AsmHint` / unmodeled 形式出现。

### 2.1 允许的指令

移动：

- `movss` / `movsd` 的寄存器到寄存器、内存到寄存器、寄存器到内存。
- `movaps` / `movups` / `movapd` / `movupd` 仅作为 128 位整桶的 spill /
  reload，不把它们解释成四个标量或两个标量运算。
- `xorps xmm, xmm` / `xorpd xmm, xmm` 仅识别为零值惯用法。

算术：

- `addss` / `addsd`
- `subss` / `subsd`
- `mulss` / `mulsd`
- `divss` / `divsd`
- `sqrtss` / `sqrtsd`

转换：

- `cvtsi2ss` / `cvtsi2sd`
- `cvttss2si` / `cvttsd2si`
- `cvtss2sd` / `cvtsd2ss`

比较：

- `ucomiss` / `ucomisd` / `comiss` / `comisd` 暂不进入第一版。它们写 EFLAGS，
  需要和现有比较/分支模型一起验证；在没有完整 flags 语义前，宁可保持
  unmodeled，也不输出看似成立的比较。

### 2.2 明确排除

- AVX / AVX2 / AVX-512，包括 VEX/EVEX 形式的标量指令。
- packed 算术：`addps`、`mulpd`、`haddps`、`dpps` 等。
- FMA、round、min/max、shuffle、blend、pack/unpack。
- x87、MMX、SSE4.1 点积、字符串指令。
- MXCSR、舍入模式、异常掩码、非临时存储。
- 跨 cache line 的未对齐聚合访问优化。
- 结构体/数组的 SSE 参数和返回值；只做标量值。

## 3. IR 表示

现有模型已经把 XMM 当作 128 位桶，并通过 `Load(..., fp=True)` 和
`Cast(..., fp=True)` 投影出标量视图。这个方向继续复用，不新造表达式类型。

建议改动：

- `Reg` 保留 128 位桶身份；标量读写通过 `Load(addr=AddrOf(var), width=32/64,
  fp=True)` 表达。
- `Binary` / `Unary` 增加可选的 `fp: bool = False` 字段，放在 dataclass 末尾，
  保证现有位置参数构造不破。这样 `addsd` 可以生成带浮点标记的二元表达式，
  而不是靠外层 Cast 猜。
- `Cast` 继续表达整数/浮点转换，保留 `fp` 和宽度。
- 浮点常量继续走 `Load(Global, fp=True)` 的位级读取；立即数用整数位模式加
  `Cast(fp=True)`，不把 Python float 写进 `Const`。
- 不新增 `Stmt`；不改变 `Assign`、`If`、`Return` 的形状。
- 不改变 `Var.width` 的 128 位桶语义；标量视图由 Load/Cast 负责。

标记规则：

- 标量 `addss` 的结果宽度是 32；`addsd` 是 64。
- 源操作数是内存时，读 4 或 8 字节，标记 `fp=True`。
- 源操作数是 XMM 时，先投影到标量视图，再做运算。
- 目标写回 XMM 时，写回桶的对应标量视图，不覆盖整个 128 位桶的高位。
- 对 128 位 spill/reload，只做整桶复制，不产生浮点算术。

## 4. 语义规则

浮点语义比整数更容易出现“看起来对、位模式不对”的问题。第一版遵守：

- 使用 C 的 `float` / `double` 标量运算，编译时禁用 contraction 和 fast-math。
- 差分测试比较位模式，不比较打印值；`0.0` 和 `-0.0`、NaN payload、
  infinity、denormal 都要单独覆盖。
- `divss` / `divsd` 的除零结果按 IEEE 754 和宿主 SSE 行为比对；不在
  decompiler 里做特殊折叠。
- `sqrtss` / `sqrtsd` 只接受非负有限输入做常规验证；负数和 NaN 单独采样，
  但只要求位级一致，不承诺跨平台 payload 完全一致。
- `cvttss2si` / `cvttsd2si` 只对目标整数范围内的输入建模；越界、NaN、
  infinity 保持 unmodeled 或输出警告，不伪造“indefinite”值。
- `cvtss2sd` / `cvtsd2ss` 保留舍入行为；`cvtsd2ss` 可能溢出为 infinity，
  测试覆盖。
- 比较指令不进入第一版，避免在没有 EFLAGS 建模时把 `ucomiss` 错误接到
  `if` 上。
- 不假设 MXCSR 是默认值；文档明确“默认舍入、默认异常掩码”是边界。

## 5. 测试设计

新增 `samples/verify/sse_scalar.c`，导出以下函数：

- `float sse_add(float, float)`
- `double sse_addd(double, double)`
- `float sse_chain(float, float)`
- `double sse_div(double, double)`
- `float sse_sqrt(float)`
- `double sse_convert(int)`
- `int sse_trunc(double)`
- `float sse_spill(float)`
- `double sse_mixed(int, double)`

编译方式：

- zig cc，`-O0` 和 `-O2 -fno-inline -fno-fast-math -ffp-contract=off` 各一份。
- 目标 `x86_64-windows-gnu`，与现有 PE 差分链路一致。
- 如需 ELF，再加 `x86_64-linux-gnu`，但第一版验收以 PE 为准。

差分方法：

- 原始 DLL 用 ctypes 调用，反编译 C 编译成 DLL 后用同样参数调用。
- float/double 返回值按位比较，不按 `==` 比较。
- 每个函数至少 64 组随机输入，加固定特殊值：
  `0.0`、`-0.0`、`1.0`、`-1.0`、`1.5`、`inf`、`-inf`、`nan`、最小 denormal、
  最大有限值。
- 对 `int` 输入覆盖 0、正数、负数、边界值。
- 记录每个函数的 mismatch 数，任何非零都阻断发布。

未建模统计：

- `sse_case_1` 的 0.4.0 旧统计“36 条未建模”在 0.5.0 复核时已不成立：
  该函数实际 `unmodeled=0`，`--strict` 返回 0。
- 其他 19 个压力函数未建模数不能增加。
- `notepad` 默认输出只允许 SSE 相关函数的预期变化；非 SSE 函数哈希必须不变。
  0.5.0 实测只有 `binrestore_prelude.h` 一条变化，292 个 `.c` 全部不变。

编译门：

- 26 个压力 DLL 全部重新编译。
- 所有生成的 C 通过 GCC/Clang 编译；禁用 fast-math 和 contraction 的测试
  配置单独记录。
- 新生成的 SSE 函数不能出现 `__int128` 之外的 MSVC 不兼容语法；MSVC 仍不在
  支持范围。

回归：

- `selftest` 37/37。
- 各 `verify_*` 计数不下降。
- `smoke --portable` 10/10。
- 浮点/SSE 采样从 175 组扩展到新样本后仍为 0 mismatch。
- 默认 notepad 基线按预期更新；非 SSE 部分零变化。

## 6. 接入与开关

规划里建议用 `dec --sse-scalar` 显式开关分两步走。0.5.0 没有采用：这些
指令在默认路径上本来就是 unmodeled，补语义属于修正确性，不是可选增强。
因此 0.5.0 直接默认开启，并把“默认输出会变”写进 CHANGELOG。

不新增开关，也不影响：

- 跳转表识别。
- 结构化。
- 死存储裁剪。
- 显示名。
- 字符串注释。
- ABI 参数恢复。

## 7. 验收标准

0.5.0 实际验收：

- 新增的 11 个助记符全部有 helper 对照、汇编夹具端到端和压力函数差分。
- 白名单外指令保持 unmodeled，不静默降级。
- `sse_case_1` 等五个浮点/SSE 压力函数 `unmodeled=0`，4956 组对比 0 mismatch。
- `big_o0` 与 `switch_stress` 编译门 0 failed。
- 非 SSE 的 notepad 输出零变化，只有 prelude 头文件哈希更新。
- 文档明确“标量 + packed lane、默认舍入、默认异常掩码、无 AVX/x87”的边界。
