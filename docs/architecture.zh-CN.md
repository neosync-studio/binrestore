# 还原原理与算法细节

这份文档解释 `binrestore` 内部每一步在做什么、为什么这么做、以及在什么地方会失效。

---

## 1. 为什么「完美还原」在理论上就不存在

### 1.1 编译是有损映射

编译过程会永久丢弃这些信息：

- 标识符名（变量、函数、类型、命名空间）
- 注释、宏、模板实例化痕迹
- 原始代码的分块与抽象层次（哪些逻辑属于同一个函数、哪个循环是手写的哪个是展开的）

产物只剩两样东西：机器指令序列和内存布局。

### 1.2 映射是多对一的

```
源码 A ─┐
源码 B ─┼─→ 同一条二进制
源码 C ─┘
```

`for` 和 `while` 编出来可能一模一样；`a*2` 和 `a+a` 编出来也可能一模一样。逆向只能给出其中一个合理形态，无法判定开发者当时写的是哪个。

### 1.3 部分子问题不可判定

- 精确区分代码段与数据段（尤其是内联在代码里的跳转表）
- 求解所有间接跳转的目标（虚表、函数指针、计算跳转）
- 判定任意循环的终止性

这些在理论上是停机问题/莱斯定理的直接推论。所有工具（包括 IDA）都只能用启发式逼近。

结论：工具的目标不是「复原」，而是「生成一份功能等价、结构可读、可供人快速理解」的近似源码。

---

## 2. 近似 SSA 的提升模型

### 2.1 状态

每个函数维护两张表：

```
regs:  { "RAX": <Expr>, "RCX": <Expr>, ... }     寄存器当前装的表达式
cmp:   (left_expr, right_expr)                    最近一次比较的两个操作数
```

### 2.2 折叠规则

只有写内存才产生语句，寄存器赋值不进输出：

| 指令 | 处理 |
|------|------|
| `mov rax, 5` | `regs["RAX"] = Const(5)`，不输出 |
| `mov [rbp-4], eax` | 输出 `v1 = <rdi 当前表达式>` |
| `add eax, ecx` | `regs["RAX"] = Binary("+", regs["RAX"], regs["RCX"])`，不输出 |
| `lea rax, [rcx+3]` | `regs["RAX"] = Binary("+", regs["RCX"], Const(3))` |
| `cmp ecx, 0xa` | `cmp = (regs["RCX"], Const(10))` |
| `jge 0x...` | 用 `cmp` 装配条件：`negate(rcx >= 10)` |

这样编译器大量生成的「寄存器搬运噪声」会自动消失，输出里只剩下真正的数据流。

### 2.3 常量折叠

`Binary(Const, Const)` 直接算结果；同时做代数化简：

```
x + 0 → x        x - 0 → x        x * 1 → x
x ^ x → 0        x << 0 → x       x & 0 → 0
```

`xor eax, eax` 因此直接变成 `0`，这正是编译器清零的标准手法。

### 2.4 循环携带寄存器的实体化

纯线性符号执行有个致命问题：循环里 `s += i; i++` 全是寄存器操作，按 2.2 的规则一条语句都不会产生，循环体是空的。

解决办法：

1. 先做一遍提升，统计每个基本块「写了哪些寄存器 / 读了哪些寄存器」
2. 对每条回边 (tail → head)，取循环内所有块的读写集合
3. `写 ∩ 读` 的寄存器就是循环变量（它在下一轮迭代还会被读到）
4. 重新提升，把这些寄存器变成真正的变量 `r_eax / r_ecx`，每次写入都产生一条赋值

于是循环体变成：

```c
while (r_rcx < rdi) {
    r_rax = r_rax + r_rcx;
    r_rcx = r_rcx + 1;
}
```

### 2.5 块边界的状态传递规则

寄存器状态不能无脑沿地址顺序往下传，否则会把条件分支里的计算结果错误地当成所有路径都有：

```
B0: call foo        ; rax = foo()
B1: (条件跳转)
B2: ret             ; 错误的还原：return foo()
```

真实规则（本工具采用）：

- 当前块只有一个前驱、且前驱是顺序流（`fall`）→ 继承寄存器状态
- 否则（汇合点 / 分支目标）→ 清空临时寄存器，只保留参数寄存器（RCX / RDX / R8 / R9 及 SysV 对应），因为实参基本都是在前序块里设置好的

代价：汇合点之后的 `return rax` 只能打印成 `return rax`，而不知道 rax 的来历。这是为正确性牺牲的一点可读性。

---

## 3. 控制流结构化

### 3.1 基本块切分

leader 的判定：

- 函数入口
- 任何跳转指令的目标地址
- 跳转指令之后的地址（顺序流入口）

### 3.2 循环识别

```
回边：边 (tail → head) 存在，且 head 支配 tail
自然循环：从 tail 反向 BFS 到 head 的所有块
```

### 3.3 两种循环形态

形态 A（while）：循环头是条件判断，跳出目标在循环外

```
H:  cmp ...          → 转成 while (!cond) { body }
    jcc EXIT
    <body>
    jmp H
```

形态 B（do-while）：循环体尾部条件跳回头部

```
H:  <body>
    ...
    jcc H            → 转成 do { body } while (cond);
```

### 3.4 if / if-else 的判定

条件跳转有两个后继：目标 T 和顺序后继 F。汇合点取「两边都能到达的第一个块」，
按（两臂距离和、F 臂距离、块号）排序，缓存起来 —— 每次条件跳转都重算一遍，
300 条指令的函数会跑到分钟级。

汇合点是搜出来的，不是猜出来的。第一个候选通常就是编译器合并两臂的地方，
但不总是：共享尾巴可能只有一侧能进，真正的汇合点在更后面。所以匹配器会依次试
少量候选，对每个候选要求两臂停在同一块（或两边都以 `return` 结束）。
没验证通过就按日志回滚，再试下一个。

被接受的判据是「两臂的 `last_stop` 相同」，而不是「等于预测的汇合点」：
两臂都停在同一个块，那里就是一个合法的 `if/else`，不管预测器报的是哪个块。
要求严格相等会把大部分真实形状拒掉。

注意这里隐含的极性：候选如果就是跳转目标 T，那么要输出的 body 是顺序臂 F，
条件必须取反 —— 取反写反不会改变块计数，只会让结果算错，而这正是差分执行
（§21）存在的理由。

- `T` 是汇合点 → `if (!cond) { F... }`，然后接着处理 T
- `F` 是汇合点 → `if (cond) { T... }`，然后接着处理 F
- 两边都 `return` → `if (cond) { ... } else { ... }`，函数到此结束

旋转循环：`while (cond) { body }` 的另一种布局是条件判断在尾部、`jcc` 跳回
循环内、顺序流出循环 —— 这时 body 排在 header 之前发射，回边传 `latch = head`
变成隐式，不再需要 `goto`。

预算：`_chain` 带 `budget = 40 + 8 * len(blocks)`，每步递减，耗尽就发一条
`goto` 返回 `"dead"`，由残留块兜底。没有它，300 条指令的函数会因为嵌套推测指数
爆炸（3000+ 次 `_chain` 调用）。实测倍率 8/40/120 对平铺比例影响不到 2%，说明
剩下的 `goto` 来自「形状表达不出来」，不是预算太紧。

### 3.5 降级策略与去噪

两个后继都不是汇合点（典型的交叉跳转 / 不可归约流）：

```c
if (cond) goto loc_xxx;
```

结构化器拼不出的块，最后统一按地址顺序追加到函数尾部并打标签，保证指令不丢。
代价是输出会有 `loc_xxx:` 这种跳转标签，可读性下降，但信息完整。

结构完成后还有三道纯去噪的收尾（都在 `structurize.py` 末尾）：

- 连续 `if (c1) goto L;` / `if (c2) goto L;` 合成一条 `||`（编译器把
  `x == 1 || x == 2` 编成逐值比较时就会这样）
- 紧跟在 `L:` 前一行、什么也不改变的 `goto L` 删掉（包括 `if` body 末尾那条）
- 函数体末尾那个 `return;` 不再和 emit 收尾的 `return;` 重复

每条都是局部可证明的改写：只删「下一行本来就会做」的语句，不移动任何块。

---

## 4. 已知失效场景

| 场景 | 现象 | 原因 |
|------|------|------|
| 跳转表 switch | 变成一堆 `if + goto` | 没有专门做 switch 模式识别 |
| 虚函数 / 函数指针调用 | `g_xxx()` 或 `(*fn_ptr)()` | 目标地址运行期才确定 |
| 加壳 / 虚拟化 | 反汇编出大量垃圾指令 | 代码被加密，静态分析看不到真实逻辑 |
| 高度优化的模板代码 | 表达式奇长、可读性差 | 内联展开后一条表达式可能跨几十条指令 |
| 异常处理（SEH / EH） | 相关块变成游离 goto | `.pdata` / `.eh_frame` 表未纳入 CFG |
| ARM64 | 只有基础反汇编 | lift 层目前只实现了 x86 语义 |

---

## 5. 怎么评估还原质量

三个可操作的验收标准：

1. 语法合法：输出的 C 能被 `gcc -fsyntax-only` 接受（本工具保证这一点，goto/label 始终配对）
2. 控制流骨架正确：循环次数、分支层级和原始行为一致
3. 关键常量与调用正确：`cmp` 里的立即数、调用的导入函数名应当和汇编逐条对得上

第 3 条最实用：随便挑几条 `cmp xxx, 立即数`，和 `--asm` 输出的汇编核对，对得上就说明 lift 没有跑偏。

---

## 6. 想继续往上做的方向

- 跳转表识别：`mov eax, [table + idx*4]` + `jmp rax` → 还原成 `switch`
- 完整数据流：用真正的 SSA + φ 函数替代现在的「块边界清空」策略
- 异常表解析：把 `.pdata`（Windows x64）和 `.eh_frame`（ELF）纳入 CFG，正确还原 try/catch
- 类型推断：从结构体偏移访问模式反推结构体布局
- 语义命名模型：把伪代码喂给专用模型，做函数名和变量的语义级重命名（本项目已留出 `--llm` 接口）

---

## 11. 近期修复（2026-12）

这一版针对“看着像 C、其实语义丢了”的问题做了七处修正，附实测对比：

| 问题 | 原因 | 修复 |
|------|------|------|
| 条件跨块丢失（`js`/`jne` 只剩注释） | 每条边都把待定比较清空 | 比较保留到标志位被写为止；`js`/`jns` 纳入条件表 |
| `cmp; ja L1; je L2` 第二条分支消失 | 第一个 `jcc` 消费掉比较 | 比较不再被 `jcc` 清空 |
| `if (g != g)` 恒假 | 同一表达式自比较 | 自比较折叠成常量 |
| 导入桩输出 `void f(void) {}` | `jmp [iat]` 被当成普通跳转 | 出函数的 `jmp` 还原成 `return __imp_f(...)` |
| `[rsi]` 写成 `rsi = ...` | 指针寄存器被当成变量本身 | 只有栈槽才是变量，其余一律 `*(T*)ptr` |
| 每个已定义标签都被判成缺失 | 块 id 集合减去标签字符串集合 | 按渲染后的名字比较 |
| 试探分支被否决后代码消失 | `visited` 已污染 | 结构化改动全部写日志，否决时按日志回滚 |
| 循环里 `call` 被删、`return` 留在循环外 | 跨块去重 | 去重收窄到块内；跨块结果提升成 `r_rax` |

实测（全部函数）：

| 指标 | notepad.exe (298) | winmm.dll (380) |
|------|-------------------|-----------------|
| 有语句输出 | 100%（原 97.7%） | 100%（原 60.0%） |
| 无残留块 | 86.9%（原 50.0%） | 81.6%（原 62.0%） |
| 仅注释兜底的指令 | 1 行（原 262） | 1 行（原 181） |
| 自比较噪声 | 0（原 0） | 0（原 9.7%） |
| `goto` 行数 | 67 | 131 |
| 耗时 | 0.5s | 4.1s |

## 12. 第二轮修复：指令覆盖与标志位（2026-12）

上一版剩下的 95 / 34 行 `// asm:` 兜底，主要是没建模的指令形态。这一轮逐一补上：

| 指令 | 之前 | 现在 |
|------|------|------|
| `lock xadd` / `lock and` / `lock dec` | 整串助记符没进分发表，直接掉注释 | 先剥前缀再分发；`xadd` 先把旧值快照成 `old_<addr>`，再写回相加结果 |
| `lock cmpxchg` | 注释 | `old = *dst; *dst = (rax == old) ? src : old; rax = old`（与硬件语义一致），并使后续 `jne` 形成 CAS 重试循环 |
| `sbb` / `adc` | 一律注释 | 跟踪 CF：`sub a,b → a<b`、`add a,b → 结果<a`、`neg a → a!=0`、`and/or/xor/test → 0`；`neg; sbb rdi,rdi; and rdi,rcx` 现在输出 `rdi = -(rax != 0) & rcx` |
| `jb` / `jae` / `cmovb` / `setb` | 无 `cmp` 时无解 | 直接由 CF 表达式构造条件 |
| SSE（`movsd`/`movss`/`xorps`/`addsd`/`andps`/`pxor`…） | 注释 | 并入 mov 家族与二元运算家族 |
| 单操作数 `mul` | 注释 | `rax = rax * src`（低半积） |
| `cpuid` / `rdtsc` / `xgetbv` | 注释 | 生成不透明值（`cpuid_eax_<addr>`），避免旧寄存器值继续往下传染 |
| `int 0x29` | 注释 | `__fastfail(0x29)` |
| `bnd` 前缀分支 | 注释 | 剥前缀后按普通 `jcc` 处理 |
| `cmovo`（溢出位） | 注释 | 仍未建模，两个样本各剩 1 行 |

顺带修好的可读性问题：

- 只有一个 `jcc` 的块（别处跳到这条 `jcc` 上）不再丢掉前驱块刚设好的标志位，条件是沿顺序直落继承的；
- 一个块内以 `return` 结束的循环体不再套 `do { ... } while (1)`；
- 没有带值 `return` 的函数，签名降级成 `void`，不再出现 `uint32_t f() { ... return; }`；
- 紧跟在 `__fastfail` 之后的 `ret` 不再输出多余的 `return;`；
- `xchg` / `xadd` 的旧值先落到临时变量，避免 `r_rcx = g_140031390 + 1` 这种读到更新后内存的错误。

仍未解决：`switch` 跳转表（两个样本里没有真正的 `jmp [table+r*8]`，暂无法验证）、类型恢复、C++ 异常表、ARM64 语义。

## 13. 第三轮修复：字符串指令、溢出位、栈帧属性（2026-12）

针对上一份缺陷清单里“可复现、能改”的部分，逐条落地：

| 问题 | 原因 | 修复 |
|------|------|------|
| `rep movs` / `rep stos` 一律掉注释，或粗暴当成 `memcpy` | 字符串指令未建模，`std` 的方向语义完全丢失 | `movs`/`stos`/`lods` 按元素宽度建模；`rep` 形式输出 `memcpy`/`memset`；DF=1 时起始指针改成 `dst - (n-1)*size` 并加注释，绝不静默正向拷贝 |
| `std` / `cld` 不影响任何判断 | 没有方向标志状态 | lift 状态里加 `df`，由 `std`/`cld` 维护 |
| 溢出标志完全无建模（`jo`/`jno`/`cmovo`/`seto`） | 只跟踪 ZF/SF/CF | OF 也做成符号表达式：`add` 用 `((a^res)&(b^res))>>(w-1)&1`，`sub`/`cmp` 用 `((a^b)&(a^res))>>(w-1)&1`；`test`/`and`/`or`/`xor` 折 0 |
| `bt`/`bts`/`btr`/`btc` 被直接忽略，`bt; jae` 失去条件 | 只当作无副作用指令 | `bt` 把选中的位写进 CF，`bts/btr/btc` 同时写回操作数（寄存器/全局/栈槽/结构体字段） |
| `[rbp+x]` 一律当栈槽，即使 rbp 只是普通寄存器 | 没有区分“帧指针”和“被当通用寄存器用” | 只有见过 `mov rbp, rsp` 才把 RBP 当帧指针，否则按普通指针解引用，避免凭空造出栈变量 |
| 多个分支汇到同一个 `ret` 桩，输出重复 `return` | 清理阶段不合并 | `_cleanup` 丢弃紧跟在 `return` 之后的第二个 `return` |
| 同一寄存器先按 8 位、后按 64 位使用，声明被缩成 `uint8_t` | 变量宽度反复被覆盖 | 宽度只增不减（`max`） |
| 写在参数上的自增（`add ecx,1; jne`）把入参覆盖掉，导致 CF/OF 表达式自引用 | 回写复用参数变量 | 参数上做回写时改用临时变量 `t1`，参数本身保持原值 |
| `strings` 只有 ASCII，Windows 的 `L"..."` 全成乱码 | 只扫描单字节可打印区间 | 增加 UTF-16LE 成对扫描，按地址排序合并输出 |
| 超大函数可能长时间不返回 | 只有指令数/递归深度上限 | `dec --timeout N`：从 `analyze()` 入口起算；函数发现每记 64 条指令、每趟扫描各查一次，超时直接报 `timeout exceeded during function discovery` 并退出码 1；进入反编译后每 8 个块检查一次，标签合并、fallthrough 清理和 switch 内联也各查一次，超时的函数只输出 `// time budget exhausted` 加一条 `return`，保证文件仍能编译，CLI 同时在 stderr 提示 |

实测（全部函数，`scripts/audit.py`）：

| 指标 | notepad.exe (298) | winmm.dll (380) |
|------|-------------------|-----------------|
| 有语句输出 | 100% | 100% |
| 无残留块 | 87.6% | 81.6% |
| 仅注释兜底的指令 | 0 行 | 0 行 |
| `goto` 行数 | 67 | 130 |
| 耗时 | 0.5s | 4.0s |

自检从 5 个样本扩到 8 个：新增 `rep stosq`（锁住 `memset` 与 `memset(rdi, 8, 3 * 8)` 形态）、`add; jo`（锁住溢出位表达式 `>> 0x1f & 1`）和 `mov rax,[rcx+0x10]; call rax`（锁住虚调用槽位注释）。

额外压力测试：`kernel32.dll` 前 600 个函数全部反编译，0 异常，仅 2 行注释（`js` 跳进冷区、`psrldq` 向量移位）；原先两条 `jle` 因合并点开始继承「所有前驱一致的标志位」而消失。

## 14. 第四轮修复：合并点标志位、虚调用槽位（2026-12）

| 现象 | 根因 | 修法 |
|---|---|---|
| 两条前驱各自 `cmp` 后汇合，合并点把标志清空，`jle` 变成注释 | 合并点无条件丢弃 `(cmp, carry, overflow)` | 记录每块出口标志；若全部前驱的出口标志完全相同（`Expr` 逐项 `==`，不建集合以免 dataclass 不可哈希）则继承，否则照旧清空 |
| `call qword ptr [rcx+0x10]` 只剩 `(*fn_ptr)`，看不出用了哪个槽 | 只处理绝对地址/导入槽 | 用 `_address_of` 求有效地址，`_describe` 渲染成 `a1 + 0x10`，调用文本变 `(*(a1 + 0x10))(a1)`，并在前面加 `// indirect call through a1 + 0x10` |
| 间接调用在调用图里没有信息 | 目标名固定 | 目标名改成上面那个表达式，`xref` / CFG 里都能看到槽位 |
| `add dword ptr [rbp-0x20], imm; js` 直接掉注释 | 标志只从寄存器目标恢复 | 内存目标也算：把刚写回的槽位读回来（`Load`）当作 SF/ZF 的来源，kernel32 全量 `asm_only` 22 → 20、`goto` 1459 → 1447 |

仍未做：跳转表 `switch`（MSVC x64 的相对偏移表 `movsxd + add + jmp reg` 形态；本机 9 个系统二进制里 0 条 indexed jmp，需手工构造样本才能验证）、`jp/jnp` 奇偶位、`psrldq` 向量移位、`scas/cmps` 语义、重定位表过滤、真 SSA/phi、浮点常量折叠、类型恢复、ARM64。

## 15. 第五轮修复：比较宽度/符号、除法余数（2026-12）

| 现象 | 根因 | 修法 |
|---|---|---|
| `cmp ecx, edx; jl` 输出 `a1 >= a2`，参数按 64 位无符号比 | `_build_condition` 只看 `JCC_COND` 的算符字符串，`signed` 标志被丢掉；宽度用表达式自身宽度（参数是 64 位） | 新增 `self.cmp_width`（`_handle_cmp` 取 `ops[0].width`）+ `_as_width()`：宽度 < 64 时两侧统一截断成 `(int32_t)` / `(uint32_t)`；常量按二补码折成 `-1` 这类真负数 |
| `setcc`/`cmov` 同样问题 | `_cc_condition` 走另一条路径 | 同一套 `_as_width` 处理 |
| `movsxd rax, ecx` 输出 `(int64_t)a1`，把 64 位参数整个当符号扩展 | 只看目的宽度，忽略源宽度 | 源宽 < 目的宽时套一层 `(int32_t)`：`(int64_t)(int32_t)a1`；`movsx eax, cl` → `(int32_t)(int8_t)a1` |
| `div ecx` 之后用 `mov eax, edx` 读余数，输出 `return 0` / 别的寄存器旧值 | 只写商 `quot`，RDX 不动 | `self.regs["RDX"] = dividend % divisor`，商进 RAX；`idiv` 两侧加 `(int32_t)` |

自检 9 → 11 个样本：新增 `cmp_width`（`(int32_t)`）、`div_rem`（`% 3`）、`movsxd`（`(int64_t)(int32_t)`）。
代价：输出里约 5% 的行多出宽度转换（notepad 509/8999 行、winmm 660/11070 行），指标不变（残留块 37/70、`// asm` 仍 0 行、耗时不变）。

## 16. 第六轮修复：浮点、XMM 桶、被吃掉的初始赋值（2026-12）

| 现象 | 根因 | 修法 |
|---|---|---|
| `mov [rbp-4], ecx; add dword ptr [rbp-4], 5` 输出只剩 `*(uint32_t*)(rbp-4) = *(uint32_t*)(rbp-4) + 5`，原始赋值消失 | `_cleanup` 折叠「同一目标的连续写」时只检查前一条的源是否读目标，没检查后一条的源；`x = a; x = x + 1` 因此被折叠成 `x = x + 1` | 增加 `not self._reads(s.src, s.dst)` 条件：后一条读目标就必须保留两条 |
| 同一栈槽被写成 `rbp + -4` 和 `rbp - 4` 两种形态，导致上面的折叠误判 | `_address_of` 对负位移一律用 `+ Const(-4)` | 负位移统一生成 `Binary("-", ...)`，全局只保留 `rbp - 4` 一种写法 |
| `addsd` / `mulsd` 把 XMM 当 uint64 做整数加减乘除（静默错误，不出注释） | 没有浮点表达方式 | 新增 `Load(fp=True)` / `Cast(fp=True)`，`type_of` 输出 `float`/`double`；XMM 寄存器统一成 64 位桶变量，浮点指令通过 `*(double*)(&xmm0)` 视图读写 |
| `cvtsi2sd` / `cvttsd2si` / `cvtss2sd` / `cvtsd2ss` / `sqrtsd` 全成注释（msvcrt 里 145 行） | 未实现 | 同上，按源/目的宽度生成 `(double)(int32_t)a1`、`(int32_t)*(double*)(&xmm0)`、`sqrt(...)` |
| `ucomiss`/`ucomisd` 用无符号整数比，NaN 分支也错 | 走的是整数比较路径 | 单独分支：按 float/double 视图比较，CF 用 `a < b` 近似（NaN 语义仍不精确，已在 limits 表注明） |
| `jp`/`jnp` 直接丢注释 | 奇偶位没建模 | `__builtin_parity((uint8_t)(a - b))`，`jp` 取 `== 0`、`jnp` 取 `!= 0` |
| `movd` 53 行、`bswap`、`movaps` 整寄存器拷贝丢失 | 未实现 / 只存进 `self.regs` 不落语句 | `movd` 按低通道搬运；`bswap` → `__builtin_bswap32/64`；XMM 写一律落成 `Assign`，读到的是桶变量 |
| 打包运算（`cvtdq2pd`/`cvtpd2ps`）之前被当成整数加 | 需要 128 位通道 | 明确输出 `// asm:`，宁可少还原也不撒谎 |

实测（`msvcrt.dll`，1652 个函数）：`// asm` 注释 280 → 118 行（含注释的函数 87 → 57），剩余集中在打包转换 63 行、`js` 冷段 22 行、`stmxcsr`/`ldmxcsr` 12 行、`movntps`/`psrlq` 7 行；notepad/winmm 仍为 0 行，kernel32 前 600 函数仍 2 行，残留块与 `goto` 数量不变。

自检 11 → 15 个样本：新增 `fp_chain`、`keep_init`、`parity`、`bswap`。

## 17. 第七轮修复：打包 SSE、乘high、cdq/idiv、内联爆炸（2026-12）

| 现象 | 根因 | 修法 |
|---|---|---|
| msvcrt 里 280 行 `// asm` 中 240 行是 SSE：`cvtdq2pd`35、`cvtpd2ps`17、`cvtdq2ps`6、`cvtps2pd`5、`psrlq`3、`psubq`2… | 模型没有通道类型，打包指令只能丢 | 每条打包指令提升成与指令同名的调用：`xmm0 = __v_cvtdq2pd(xmm1)`、`__v_psrlq(xmm0, 8)`、`__v_paddd(xmm0, xmm1)`；操作数顺序、通道语义都与指令一致，README 里有对照表 |
| `addps`/`mulpd` 之前被折成 `xmm0 = xmm0 + xmm1` | XMM 当整数桶 | 打包指令一律走同名助手，只有 `xorps/pxor/andps/orps` 这类位运算仍按位算（那本来就正确） |
| XMM 桶只有 64 位，`movntps`（16 字节）`psrldq`（整寄存器移位）无从表达 | 桶太窄 | 桶改为 `unsigned __int128`；`*(double*)(&xmm0)` 仍是低通道标量视图；`movntps`/`movntdq` 变成 16 字节 store |
| `xorps xmm0, xmm0` 之后 `xmm0` 读到的是旧值 | 写 XMM 只更新 `self.regs`，读却总走桶 | `_write_operand` 对 XMM 目标一律落成 `Assign`，桶成为唯一存储；`_asm` 造成的「未知值」也记进 `regs`，`_read_reg` 优先认它 |
| 同一个寄存器出现 `r_xmm0` 和 `xmm0` 两个变量，数据流被拆成两半 | 循环内实体化走 `_reg_var`（`r:xmm0`），其他路径走 `_xmm_var`（`vec:xmm0`） | `_reg_var` 对 XMM 直接返回 `_xmm_var`，一个寄存器只有一个存储对象 |
| `mul ecx; mov eax, edx` 读到过期的 rdx | 单操作数乘只建模了低半 | `rdx = __mulhi_u32/u64`（有符号用 `_s` 变体），高低两半都在 |
| `cdq`/`cqo`/`cdqe`/`cwde` 被整条忽略，`idiv` 的除数被当成 rax 单值 | 把这四条当「无输出」 | 按符号扩展建模；`cdq` 紧跟 `idiv` 时直接用符号扩展值做被除数，输出 `(int64_t)(int32_t)a1 % 5` 而不是拼回 rdx:rax 再套两层 cast |
| `stmxcsr`/`ldmxcsr`、`fnstcw`/`fldcw` 全成注释（14 行） | 控制字没有建模 | 落到 `mxcsr` / `fpucw` 伪寄存器，存取成对的保存-恢复可见 |
| `shr eax, 5; sbb eax, eax` 输出注释（这是编译器造 `-(bit)` 的固定套路） | CF 只在 add/sub/and/or/xor/neg 上建模 | 移位也建模：`shr/sar` 取第 `imm-1` 位、`shl` 取第 `w-imm` 位，输出 `-(a1 >> 4 & 1)` |
| `add dword ptr [rbp-0x20], imm; js` 出注释，22 行全在 msvcrt | 内存目标分支只认 `Load`，栈槽读回来是变量本身，`self.cmp` 没建起来 | 判定放宽到 `(Load, Var, Global)` |
| 一次 shell32 全量跑十分钟以上还跑不完 | 值是按替换内联的：`x = (x*0x820) + (x>>2)` 每轮文本翻倍，36 轮展开后树超过 2^36 个节点；`_simplify` 按路径遍历 → 指数时间 | 加内联预算：`_node_size` 迭代算「打印尺寸」（按节点 memo，超上限早退），超过 96 节点的值落进 `t1`/`t2`… 临时变量。该函数 >10 分钟 → 0.16s，shell32 前 1200 个函数 4.3s |
| `prefetchw` 出注释 | 没列进忽略表 | 加进 `IGNORE_MNEMS` |
| `pyproject.toml` 用废弃的 `license = { text = "MIT" }`，还有编造的 Homepage | PEP 639 | 改 `license = "MIT"` + `license-files`，删掉 License classifier（新 setuptools 直接报错 `InvalidConfigError`）与占位 URL；`pip install -e .` 复验通过，元数据 `License-Expression: MIT` |

实测：`msvcrt.dll`（1652 函数）`// asm` 116 → 3 行（`jns`/`jle` 各 1、`sbb` 1），87252 行输出、0 异常；
`shell32.dll` 前 1200 函数 5 行；`kernel32.dll` 前 600 函数 1 行；notepad/winmm 仍 0 行。
代价：内联预算让不需要它的二进制慢约 1/3（msvcrt 7.3s → 9.8s），换掉的是「跑不完」。

自检 15 → 20 个样本：新增 `packed`、`mulhi`、`cdq_div`、`mxcsr`、`shift_carry`。

剩余 3 行都是跨块标志位：`jcc` 的条件在别的块里设置，而汇合点无法就标志达成一致（`_flags_agreed` 只接受所有前驱都相同的状态）。这是结构性问题，需要真正的 φ 节点或边条件传播，不是补一个 case 能解决的。

---

## 18. 第八轮修复：重复标签、无出口循环、助手头文件（2026-12）

| 现象 | 根因 | 修法 |
|---|---|---|
| msvcrt 11/1520 个函数里同一个 `loc_xxx:` 出现两次（非法 C） | `_emit_loop` 打出循环头后没有把它记进 `self.emitted`，`_append_leftovers` 又把「只能经跨块跳转到达」的同一块输出一遍。只补记账会把整段代码吞掉 —— 说明真根因是 shape A 丢了 header 自己的语句 | shape A 改为 `while (1) { <header 语句>; if (cond) break; <body> }`，用 `cond` 而不是取反：跳出循环正是被摘出来的那条 `jcc` |
| `do { … } while (1);` 无出口，把函数后半段全吞掉（143 处） | shape B 找不到回边时仍用 `Const(1)` 收尾 | `_emit_loop` 改为返回 `Optional`；要求循环内存在 `jcc` 且目标为循环头（`_has_latch_edge`），latch 条件为常量 1 时也放弃，退回「普通块 + 回边变 goto」。失败时用 `mark`/`rollback` 撤销 `visited/emitted/labeled/labels_used` 的污染 |
| 输出里 96 处 `__v_*`/`__mulhi_*` 调用在 C 里没有定义，`.c` 根本无法编译（C99 起隐式声明即错误） | 每条通道指令都提升成同名调用，但没人提供这些函数 | 新增 `prelude.py`：`dec --out` 写出 `binrestore_prelude.h`（`br_u128` + `br_vec` 联合体 + 64 个 `__v_*` + 8 个 `__mulhi_*`，纯 C，无 intrinsics），每个 `.c` 自动 `#include`；新增 `prelude` 子命令单独导出 |
| 助手里少一个名字就整段编译失败，但没人知道少了哪个 | 没有交叉检查 | 自检新增 `prelude coverage`：把 Lifter 的 `PACKED_UNARY/SHIFT/BIN/IMM_BIN` 四张表拼成 `__v_<mnem>`，再加 `__mulhi_{s,u}{8,16,32,64}`，与头文件里的名字做差集 —— 首跑就抓到漏掉的 `__v_movhpd` |

自检 20 → 21 passed（含 `prelude coverage`，72 个助手名全覆盖）。

---

## 19. 第九轮修复：编译门、名字冲突、位宽、palignr（2026-12）

这一轮换了方法：不再靠读代码猜，而是拿编译器当裁判。把 msvcrt 全部 1520 个函数导出成 `.c`，再用 clang（`zig cc`，`-Wall -Wextra`）逐个过编译门。开局成绩：

| 类别 | 数量 |
|---|---|
| 硬错误（编译失败） | 1 |
| `-Wdeprecated-non-prototype` | 1736 |
| `-Wuninitialized` | 1842 |
| `-Wunused-but-set-variable` | 835 |
| `-Wunused-label` | 753 |
| `-Wunused-parameter` | 522 |
| `-Wincompatible-library-redeclaration` | 64 |
| `-Wbitwise-op-parentheses` | 53 |

| 现象 | 根因 | 修法 |
|---|---|---|
| `strspn(r_rcx, r_rdx, v7)` 直接报 too many arguments to function call（唯一硬错误） | 与 C 库同名的符号被声明成 `extern uint64_t strspn();`，与编译器内建原型冲突；lifter 只要看到第三个参数寄存器还活着就会多传一个 | `LIB_COLLISIONS`（ctype/string/stdlib/stdio/math/wchar 家族）里的名字统一加 `imp_` 前缀，定义、调用点、`extern` 块三处一起改；真名留在文件头注释里 |
| 1842 条未初始化读取（真 UB） | 局部变量只声明不初始化 | 一律 `uint64_t v5 = 0;` |
| `uint32_t v2; (v2 << 0x20)` —— 既是 UB 也不是机器算出的值 | 声明按最窄宽度，移位却发生在 64 位 | `_static_width` 开始认识 `Var`/`Load`/比较/逻辑运算符的宽度；移位计数 ≥ 操作数宽度时把操作数加宽成 `uint64_t` |
| `*(uint32_t*)((x != 0) | …)` 触发 `-Wint-to-pointer-cast` | 比较表达式的宽度被当成 64 位（C 里是 `int`） | 比较与 `!`/`&&`/`||` 一律按 32 位算，`_ptr_operand` 因此补上 `(uintptr_t)` |
| 4 条符号混合比较：`(int64_t)x > uint64_t_y` 在 C 里变成无符号比较 | 一边是带符号 cast、另一边是裸值 | 关系比较里若一侧是 `Cast`，把另一侧按同宽度同符号也 cast 一遍 |
| 1736 + 835 + 753 + 522 条噪声 | 机械输出必然产生（寄存器模型保留所有见过的槽、跨块跳转留下的标签） | prelude 顶部一段 `#pragma` 一次性关掉，且故意不 pop：这些诊断由 include 之后的生成代码触发，用户想要可以自己 push/pop |
| C23 下 `()` 声明会被当 `(void)` 而拒绝调用 | 未知形参列表只能用 `()` | 文档明确要求按 C11/C17 编译（`-std=gnu11`） |

另外新增 `scripts/prelude_check.c`：把真正的 prelude 和 `<immintrin.h>` 一起编译，逐助手与它代表的指令做逐位比对（打包整数运算、通道移位、shuffle、`palignr`、六种转换、各宽度乘法高位；64 轮随机 + 越界/NaN 用例）。它当场抓到两个真 bug：

- `__v_haddps` 通道顺序错：正解 `[x0+x1, x2+x3, y0+y1, y2+y3]`，原来写成 `[x0+x1, y0+y1, x2+x3, y2+y3]`；
- `__v_palignr` 立即数 ≥16 时整段返回 0，而这时应该返回已经移位过的 dst 字节（只有 ≥32 才是全 0），判据从 `imm < 16` 改成 `imm < 32`。

修完两项后 `3013 checks, 0 mismatch(es)`。全量编译门（1520 个函数 + 1 个全局文件，
`-Wall -Wextra -Werror`）最终 0 失败、0 告警：`-Wsign-compare` 由「关系比较里另一侧补同宽
同符号 cast」消掉，`-Wnull-dereference` 是二进制本身就往空指针写（输出如实照写），在 prelude
里按 clang-only 关掉。`scripts/compile_gate.py` 同步改成默认 `-Werror`，并去掉了原来那个
`-fno-builtin` —— 它恰好会把这一轮修掉的库名冲突整类问题遮住。

## 20. 第十轮修复：ELF 编译门、自调用参数、一个槽位一个宽度（2026-12）

第九轮只开了 PE 一扇门，`ucrtbase.dll` 第一次过门还有 31/1200 失败，所以这一轮先把 ucrtbase
关掉，再加了两个新语料：用跑门的那个编译器现编两个 Linux 可执行文件
（`zig cc -target x86_64-linux-musl` 与 `-target x86-linux-musl`），分别是 43 和 48 个输出文件。
ELF32/ELF64 的 loader 早就支持，但从来没人编译过它的产物。

修复前的失败数：

| 语料 | 文件 | 失败 | 类别 |
|---|---|---|---|
| `ucrtbase.dll` | 1201 | 31 | `-Wimplicitly-unsigned-literal`（58）、`-Wincompatible-library-redeclaration`（18）、`-Wsign-compare`（7）、1 个硬错误 |
| `kernel32.dll` | 801 | 24 | too few arguments to function call、`-Winfinite-recursion`、`-Wtautological-constant-out-of-range-compare` |
| ELF64 | 43 | 3 | 未声明的 `fn_ptr`、`vsprintf` 冲突 |
| ELF32 | 48 | 4 | 同一族 `vsprintf` 冲突 |

逐条根因与修法：

| 现象 | 根因 | 修法 |
|---|---|---|
| `__v_pshufd(xmm2, xmm0, 0xee)` 三实参 | `pshufd`/`pshuflw`/`pshufhw` 被归进「打包立即数二元指令」，但立即数属于指令本身 | 新增 `PACKED_UNARY_IMM`，按 `ops[1]` 取源、只印两个实参 |
| 整数字面量超出带符号类型 | `0x8000000000000000` 及以上 | 大于 `2^63-1` 补 `ull`，大于 `2^64` 用两段拼 |
| 同一个告警撞上 `-9223372036854775809` | 低于 `INT64_MIN` 的负常量（`0x7fffffffffffffff` 掩码被符号扩展后就是这样） | 改印补码十六进制 |
| `(int64_t)a - b` 仍按无符号比较 | cast 只作用于第一个操作数 | 补成 `(t)(expr)` |
| `vsprintf` 被重复定义 | 冲突表只收了 `printf` 家族的一半 | 补齐 `<stdio.h>` / `<wchar.h>` 的 varargs 家族；ELF 里这些名字是真导出 |
| `Beep(a, b)` 撞上 `uint64_t Beep(a1, a2, a3)` | 调用点和定义对参数个数的估计不一致 | 自调用按本文件原型补 0 / 截断 |
| 无限递归告警 | 跳回自己入口的桩 | prelude 里 clang-only 静音，写进机械告警清单 |
| `fn_ptr` 用了却没声明 | lifter 对「说不清目标的间接槽」用的占位符被当成标识符输出 | 占位符改成 `(*?)`，交给 emitter 变成 `(uintptr_t)(0)` 并置 `indirect="slot"` |
| `-Wtautological-constant-out-of-range-compare` | `rax` 按第一次使用的宽度声明成 `uint32_t`，随后和 64 位常量比较 | 新增 `var_width`：每个槽位取最宽的一次使用，声明与 `_static_width` 都读它 |
| `a == b \| c` 触发 `-Wparentheses` | 合法且等于 `(a == b) \| c`，但读起来像写错 | `&`/\|/`^` 下嵌套比较或逻辑运算时两侧加括号 |
| `X == (int64_t)y` 仍混符号 | 符号规则原来只管 `<`、`>`、`<=`、`>=` | 把 `==`、`!=` 也纳入 |

还有一处没有编译门兜底的真 bug：`is_library()` 原来把任何以 `br_`、`__v_`、`__mulhi_` 开头的
导出都当成 prelude 自己的助手，于是名为 `br_xxx` 的真实函数会被静默丢掉。现在改成查
`HELPER_NAMES`（header 真正定义的名单）的成员关系。

最终状态（四个 Windows 模块加两个 ELF 共享对象、`-Wall -Wextra -Werror`）：
1521 + 1201 + 801 + 601 + 7 + 10，合计 4141 个文件、0 失败；`binrestore selftest` 现在是
22 passed；`scripts/prelude_check.c` 仍是 3013 checks、0 mismatch。这一串 bug 全是编译器
报出来的错误，不是「读代码觉得不对劲」。

---

## 21. 第十一轮：差分执行与结构器收敛（2026-12）

编译门只能证明「输出是合法 C」，证明不了「算得对」—— 一个错的 `jl`、一个建模错的
`sub`，都能一路编译通过。这一轮加了 `diffexec.py`，把反编译产物和原二进制放在同一组
输入下盲调，比对返回值。

```
screen -> harness .c -> zig -O1 -shared -> 每函数一个子进程
       -> ctypes：原导出 vs 包装函数 -> 按 64/32/16/8 四个宽度比
```

筛在指令层，不是筛在 IR 上。内联会把访存吃干净：`__AdjustPointer` 读 `[rdx]` 的
指令并进一条普通赋值后，body 里已经看不到内存访问，只看 IR 会把它当成纯函数，传个
假指针进去直接把 worker 打崩。所以 `_screen_insns` 在指令层拒掉：`call` / 间接 call /
尾调用、字符串指令、非栈基址的访存操作数、索引式 RIP 表、`xmm`/`ymm`/`mm`/`k`；
`lea` 不算解引用。IR 层再过一遍：可写全局、body 内被写的全局一律拒，有除法时置
`avoid_zero`。

为什么比四个宽度。原型是猜的 `uint64_t f(uint64_t, ...)`；返回 `int` 的函数 `rax`
高半未定义，只按 64 位比就是在比垃圾。四个宽度、所有轮次全一致才算 exact。

每函数一个子进程（`python -m binrestore.diffexec --worker job.json`）：原型猜错导致
段错误只损失一个函数。

符号撞名：导出名会和 harness 链接的运行时撞车（`fpreset` 撞 mingw 的
`CRT_fp10.obj`），撞了的名字在生成的定义里整体改名 `br_g_<addr>`，harness 用 ctypes
调真导出，两边各留各的符号。

语料 `scripts/diff_corpus.c` 18 个函数、11 个合格，64 轮：11 exact / 0 mismatch。
它抓到九类编译门看不见的缺陷：64 位有符号分支按无符号提升、`sub` 后的关系比较按结果
建模、合并点丢值、`div`/`mul` 隐式写在实体化后丢失、商与余数互相污染、寄存器别名、
`rol`/`ror` 当普通移位、8/16 位写不截断、变量移位计数不掩码。

结构器这一轮也重做了收敛判定：
`_join_candidates` 取「双方都能到的块」按代价排序，逐个试；判据放宽成「两臂停在同一块」；
条件取反的极性写成注释（写反不改变块数，只让结果错）；新增旋转循环形态、预算、
三道去噪（同标签分支合并、落入下一标签的 `goto` 删除、重复 `return` 去重）。

msvcrt 全量（1652 函数）：138360 行、11830 条 goto、413 个函数走平铺兜底，结构完整度
75.0%，另有 3 条 `// asm`、耗时 13.5 s；本轮开始前同口径是 150860 行 / 22909 条 goto / 536 个平铺。
goto 少了 48%、行数少了 8%，其中最大的一笔来自「删掉落在自己标签前的 goto」这一条。

## 22. 把参考输出当回归测试用（2026-12）

`examples/` 里六个函数来自 `notepad.exe` 和 `winmm.dll`，每个文件头写着地址、指令数和行数。
每次发版前重新生成、看 diff：行数掉了五行，要么是真简化了，要么是有五条语句不再被打印。

这条检查在一次改 README 的时候立了功。`winmm.dll` 的 `sub_180005ec4` 原本是一个干净的
`do { ... } while (i < 0x10)`，当时的构建却在输出：

```c
r_rbx = 0;
while ((uint32_t)r_rbx < 0x10) {
}
return r_rax;
```

循环体整个没了：调用、自增，全都不在。编译门没拦住——空循环是合法 C；`differ` 也没拦住——
这个函数不碰指针，但它不在语料里。根因是 `_emit_loop` 的 A2 形态：它处理旋转循环时递归进
分支目标，而自循环的目标就是循环头本身，递归因此立刻返回空 body，而循环头早已被标记成
「已输出」。加一个 `T != head` 就好了，`selftest` 现在把这个形状固化成 `self_loop`：

```
r_rax = 0;
do {
    r_rax = (uint32_t)(r_rax + 3);
} while ((int32_t)r_rax < (int32_t)r_rdi);
```

全语料口径：这个修复给 `msvcrt.dll` 补回 465 行（137 895 -> 138 360），同时少了 34 条
`goto`——丢掉循环体的那些函数原本还顺带掉进了平铺兜底。

## 23. 拿真实函数验收：pextrw 与 lea 帧指针（2026-12）

一段 24 行的数组清零计数函数，`-O0`/`-O1`/`-O2` 各编一份 DLL，逐个反编译。

`-O1`/`-O2` 里编译器把循环向量化：`pcmpeqd` 早已建模，但紧跟其后的
`pextrw r11d, xmm3, 2` 没有提升规则，于是每抽一个通道就落一条 `// asm` 加一个
`unk_r11_<addr>`。这些未知值初值为 0，`test r11b, 1` 永远走「不等」分支——
也就是第 2、3、4 个通道永远不被清零：能编译、能跑，结果错。
现在 `pextrb`/`pextrw`/`pextrd`/`pextrq` 统一走 `__v_pextr*(v, n)`，抽取结果零扩展。

验收不看输出像不像：把反编译文本编成 DLL，用 ctypes 和原 DLL 在 468 组输入上
（`len<=0`、0 命中、全命中、重复值、1..129 随机分布）比返回值和被改写的数组，
0 处不一致。`selftest` 里留了一条 6 字节的 `pextrw` 样本。

`-O0` 暴露了更危险的一个：zig 的调试构建不写 `mov rbp, rsp`，而是

```
push rbp
sub  rsp, 0x80
lea  rbp, [rsp + 0x80]
```

`lea` 这条不在帧指针识别里，`rbp` 就退化成一个普通值。结果同一组栈槽有两种写法：
前几个入参落到 `(uint64_t)(uintptr_t)&v4 - 0x10`，后面一部分落回 `rbp - 0x1c`——
而那个 `rbp` 声明之后再没被赋过值，是 0，真跑起来是往 `0xffffffffffffffe4` 写。
现在 `lea rbp, [rsp + N]` 也算帧指针建立，记下 `fp_off = rsp_rel + N`，
栈槽编号统一成 `disp + fp_off`。`selftest` 加 `fp_lea`（19 字节）钉住它，
输出是 `v1 = a1; return v1;`。

代价是全语料的栈槽声明变多：notepad 15 550 → 15 553 行，winmm 19 457 → 19 519，
msvcrt 138 360 → 138 633；`goto` 一条没变，结构完整度一位没掉。多出来的是声明。

`-O0` 剩下的噪音不打算动：那份构建每个下标访问前都带一段 `cmp`/`setcc` 真值链和一次
`sub_180047340(g_1800bd000, ...)`（调试运行时的检查桩），反编译器照实输出，不美化。

顺带把声明的排版改了。名字是按首次出现编号的（`v1`、`v2`…），声明却按栈偏移排序，
于是未优化构建的头部读起来是 `v21, v22, v19, v20, v16…`——名字和顺序互相打架。
现在声明按名字里的序号排，读起来是 `v4, v5, v6…`；`examples/` 六个参考输出一行没变。

## 24. 结构体加浮点的样本：xmm 参数、xmm0 返回值、字节寄存器（2026-12）

一段遍历 `{uint32 id; float weight; int64 score;}` 数组的函数：`score > 100` 就把
`weight * multiplier + (float)score` 累加，否则累减 `weight`，返回 float。输出暴露了
三个和浮点相关的问题。

一，浮点参数没进签名。`multiplier` 在 xmm2 里，模型只把 rcx/rdx/r8/r9 当参数，xmm2 于是
被声明成局部变量、初值 0——乘法乘的是 0，签名只有 `uint64_t a1, uint64_t a2`。现在
`_fp_operand` 读到没写过的 xmm0..xmm3 时按 Windows 的位置规则记成参数（xmmK 就是第 K+1 个
参数），签名变成 `float calc_score(uint64_t a1, uint64_t a2, float a3)`。

二，返回值只在 rax 里找。函数把结果留在 xmm0，模型却输出 `return r_rax`。单个 `ret` 看不到
别的块，所以判定挪到全部块提升完之后：xmm0 和 rax 谁的最后一次写更靠后，就返回谁；
`float` 还是 `double` 由写 xmm0 的指令宽度决定（`addss` 是 32 位，`addsd` 是 64 位）。
现在三处出口都是 `return *(float*)&xmm0;`。

三，`test dl, 1` 读的是 dl。rdx 在这个块里没有值（合并点把它丢了），原来造一个
`uint8_t rdx = 0` 的幽灵变量，判断恒真，奇数尾元素永远被跳过。现在字节/字宽的读，如果这个
寄存器在函数里第一次写都排在当前指令之后，就回退成参数本身，输出 `(uint8_t)a2 & 1`。
这个回退当时只对 Windows 的整数参数寄存器生效；0.3.2 补上了 SysV 的浮点实参槽位，0.3.3 又按首次读取顺序解决了混合签名的槽位分配。

参数寄存器现在集中在 `abi.py`：PE 用 Win64（`rcx, rdx, r8, r9` 和 `xmm0-3`），ELF 用 SysV（`rdi, rsi, rdx, rcx, r8, r9` 和 `xmm0-7`），寄存器先读后写才算参数，被清零过的临时寄存器不会把签名撑大。裸二进制没有容器，`abi.detect` 按加权证据逐函数打分：`rdi`/`rsi` 的读取计给 SysV；`rcx`/`r8`/`r9` 的读取、Win64 的 home space 存储（`[rsp+8..0x20]`）、一条 `sub rsp, 0x20..0x80` 的 shadow space、`[rbp+0x30]` 的栈实参计给 Win64；平票保持 Win64，`--abi` 可以强制。投票只看函数前 16 条指令，函数中段临时复用的寄存器不再冒充参数。SysV 的整数与 SSE 参数是两条独立序列，参数槽位按被调函数首次读取参数寄存器的顺序分配（`-O0` 下就是源码顺序），所以 `f(int, double)` 和 `f(double, int)` 都能把类型放对位置；优化器打乱首次使用顺序时仍可能把混合签名弄反。`--abi-debug` 打印逐函数投票明细，`Abi.capacity` 与带边界检查的 SSE 槽位查找保证不会冒出 `a7`/`a15`。

帧指针函数的栈传参从正 `rbp` 偏移恢复：Win64 从 `rbp+0x30` 开始（保存的 rbp、返回地址、32 字节 shadow space），所以第一个栈槽固定是 `a5`；SysV 从 `rbp+0x10` 开始，接在已恢复的寄存器参数之后。只有首次访问是读取的槽位才会升级为参数，局部变量和参数溢出槽不会被误判；类型按访问宽度输出。首次读取是 `movsd`/`movss` 或标量浮点运算时，槽位会记为 `double`/`float`，SSE 栈实参不会输出成同宽度的整数。

`-fomit-frame-pointer` 的叶子函数没有 `rbp` 基址，改用和 ABI 投票同一条入口相对规则：`rsp_rel + disp` 就是槽位相对函数入口栈指针的偏移。Win64 从 `0x28` 开始（返回地址 + 32 字节 shadow space），SysV 从 `0x08` 开始（只有返回地址）；编号规则、`stk:N` 命名空间和类型输出全部复用 `rbp` 路径。这条路径故意收得很窄：只信任函数前 16 条指令，且只信任入口/顺序执行链；跨分支到达的块、缺失 `rsp_rel`、帧差未知且非零时，槽位保留为局部变量。误判比漏判更糟。`lea rax, [rdi*2+2]` 这类只用寄存器做内存基址/索引的指令现在也算读取 `rdi`，优化后的叶子函数不会因此丢掉参数。

对拍不看近似：把反编译文本编成 DLL，用 ctypes 和原 DLL 在 344 组输入上比 float 的位模式
（`struct.pack` 逐字节比），覆盖 count ≤ 0、1 个元素、奇偶长度、score 正好 100/101、
全命中、全不命中、随机权重，0 处不一致。

这一版也改了语料形状：msvcrt 里七十多个数学函数（chgsign、copysign、j0、pow…）现在返回
`float`/`double`，参数里的 xmm 也能认出来；行数 138 633 → 138 626，`goto` 与结构完整度不动。

## 25. 同一个浮点参数，调试构建里的样子（2026-12）

同一个函数的 -O0 版本和 -O2 版本给出的签名不一样：明明上一节已经修过，-O0 又丢了第三个
参数。差别在参数住在哪里。-O2 时 `multiplier` 一直待在 xmm2，每次用都直接读寄存器；-O0 的
序言把它溢出一次（`movss [rbp+0x40], xmm2`），循环里再从栈上读回来。

问题就出在这个溢出。提升器要跑两遍：第一遍找合并点要用的寄存器，第二遍带着这些寄存器重新
提升。第一遍认出了参数，但第二遍从空的寄存器状态开始，先把所有待固化寄存器都塞了一个桶变量
——xmm2 也在里面。于是后面那次读拿到的是变量而不是参数，签名里就没有它，乘法读的是一个没
赋值的局部量。

修法是让第一遍的结论活到第二遍。`_fp_known` 记住哪个 xmm 寄存器里是第几个参数、多宽，跨
两遍保留，第二遍给这些寄存器直接塞参数而不是桶变量。`_write_fp` 本来就会把「往参数上写」重
定向回桶，所以循环里把同一个寄存器当暂存用依然正常。

塞参数还得多一道闸。一个寄存器只有在「最早碰到它的那条指令是读」时才算参数，暂存寄存器都是
先写（`xorps xmm0, xmm0`）。`_first_xmm_is_read` 就按指令表回答这件事：比较类指令
（comiss、comisd、ucomiss、ucomisd、ptest）算读，其余 SSE 指令算写自己的目的操作数。没有
这道闸，xmm0 和 xmm1 也会变成参数，签名会读成
`float calc_score(float a1, float a2, float a3)`。

两个版本现在签名一致，也都和原 DLL 一致：

| 构建 | 签名 | 对拍结果 |
|---|---|---|
| -O2 | `float calc_score(uint64_t a1, uint64_t a2, float a3)` | 344 组，0 处不一致 |
| -O0 | `float calc_score(uint64_t a1, uint64_t a2, float a3)` | 344 组，0 处不一致 |

-O0 的文本会调用调试辅助函数（`sub_1800450c0`）、读一些解析不到的全局量，所以对拍时先把它
们打成 0 桩再编译。算术不经过这些桩，0 处不一致就是证明。

## 26. 密集 switch：跟着跳转表走（2026-12）

九个字符的 `switch` 反编译成了
`return ((br_fn)(uintptr_t)(r11))(a1, rdx, r8, g_180029000);`，函数剩下的部分全没了。
分派是一次走表的间接跳转，函数发现看到没有静态目标就停在那里，提升器又把这条跳转当成了尾调用
——两处都错：它不是调用，而且每个 case 的函数体都没被发现。

clang 给这个样本生成的样子：

```
cmp   r11d, 0x4a          ; 最大 case
ja    default
movsxd r11, [r9 + r11*4]  ; 表里是 32 位偏移
add   r11, r9             ; 基址加偏移
jmp   r11
```

MSVC 在 `kernelbase!GetLocaleInfoHelper` 里是这个样子：

```
lea   r11, [rip - 0x17e44]         ; 模块基址
mov   eax, [r11 + rax*4 + 0x1aec0] ; 表在基址加位移处
add   rax, r11
jmp   rax
```

两处差别都要处理：基址可能是模块基址、表另有位移；读取可能是 32 位的 `mov eax`，而跳转用的是
64 位名字，所以寄存器按 64 位父名比较（`eax` 归到 `RAX`）。`switches.resolve` 从跳转往回
走：跳转寄存器的最后一次写是指令里的 `add`，两个寄存器之一来自 `mov`/`movsxd [base + idx*scale]`，
基址再往前的 `lea`/`mov` 给出。条目数是分派前那条 `cmp reg, imm`；如果索引先被搬进若干栈槽、
比较用了另一个寄存器，就按「连续两条表项都不指向代码」为界把表读完。

函数发现现在会把每个表目标排进队列，图里把这一块标成 `switch`，提升器输出以索引为值的
`switch`，并把取值和加法两条指令吃掉——它们只是在算目标地址，放出来会在 `switch` 读取之前
覆盖索引。case 值就是表下标，也就是机器真正比较的东西：样本里是 `c - '0'`，所以 `case 0x0`
对应 `'0'`，`case 0x31` 对应 `'a'`。

样本现在 49 条指令、157 行，表接上了；826 组对拍（每个单字符、case 字母拼出的串、随机字节）
哈希完全一致。真实二进制上，`kernelbase` 的 45 处间接跳转里认出 6 处（其余是通过寄存器的尾
调用），包括 `GetLocaleInfoHelper` 里的四个 switch，那个函数 3001 条指令、4567 行，编译干净。
`notepad`、`winmm`、`msvcrt` 没有变化：它们几乎没有密集 switch，`goto` 条数和结构百分比一模一样。

## 27. Rust 样本：状态要沿控制流边传，不能沿地址传（2026-12）

样本是一个 `#[no_mangle] extern "C"` 函数，两个 `i32` 进、一个 `i32` 出，中间是语言逼人写的
`Result` 加 `match`：

    let result = if a == 0 { Err("Zero not allowed") } else { Ok(a * b) };
    match result {
        Ok(val) => if val > 100 { val - 100 } else { val + 100 },
        Err(_) => -1,
    }

`rustc -O` 把枚举、分支和字符串字面量全擦掉，只剩十二条指令：`test ecx, ecx`、`je` 跳到
`mov eax, -1`；否则 `mov eax, edx`、`imul eax, ecx`、`cmp eax, 0x64`、`jle` 跳到
`add eax, 0x64`，直落路径是 `add eax, -0x64`。

第一版仍然错了：加一百那一支输出 `return rax + 0x64`，而 `rax` 被声明成
`uint32_t rax = 0`，两万组对拍有一半不一致。

问题不在算术，在块的遍历顺序。块按地址顺序提升，寄存器状态是线性往下带的：一个块如果正好是
前一个块的直落目标就继承当前状态，否则只保留参数寄存器与被物化的寄存器。`jle` 的目标
`0x1368` 排在直落块 `0x135e` 后面，轮到它时手里拿的是另一条路径的状态，`rax` 刚被过滤掉；
此时读 `eax` 只能退回一个新建的未初始化变量，`rax + 0x64` 就是这么来的。

修法是给每个块记一份出口状态：当某个块只有一个前驱时，直接采用那个前驱的出口状态，而不是
沿用线性遍历碰巧留下的东西。代价是表达式会在两支里各出现一次（`a * b` 算两遍），好处是
结果正确：九行，全定义域两万零一百九十一组对拍，零不一致。

同一个函数的调试构建还是毛糙：溢出检查带来 `jo` 和 panic 路径，`Result` 的判别位以一个字节
的形式留着，六十四条指令出七十二行，还有几个块只能靠跳转到达。

## 28. 不猜：格式错误、未知指令与 strict 模式（2026-12）

以前三种不同的失败长得一模一样：文件根本不是二进制、二进制里全是模型不认识的指令、
以及反编译器就是算错了。现在它们是三个不同的结果。

auto 模式下，文件头既不是 `MZ` 也不是 `\x7fELF` 就直接拒绝；裸二进制必须显式写
`--mode raw`，因为那是唯一一种调用方比文件本身知道得更多的情况。

提升器里所有不支持的指令都只经过 `_asm` 一个出口。它会记下 `(地址, 文本, 助记符)`，
于是一次运行可以在 stderr 上报一句 `n unmodeled instructions found (e.g., at 0x...)`，
而不是把警告撒得到处都是；同时每条仍然落在 C 里，形如
`// [WARN] Unmodeled instruction: ...`。

`--strict` 在第一条记录上抛异常，CLI 把它变成
`Error: Strict mode enabled. ... Aborting.`，退出码 4，这是放进构建流水线时唯一有用的行为。
`--interactive` 相反：默认关闭，且只有单个函数的未知指令达到十条以上才问一次，
所以 `--all` 和脚本运行永远不会卡在提问上。

AVX 样本最后出来的是一个带三个窟窿、连参数都没有的函数——参数只被未建模的 `vmovups`
读过，模型从头到尾没见过它们。警告就是为这种情况存在的。

## 29. 显示层语言适配（2026-12）

`lang.py` 把渲染器拆成 `BaseEmitter` 和三个语法适配器。`CEmitter` 直接调用
`emit.render()`，因此 v0.3.6 的 C 输出是冻结基线；Rust/Python 只覆盖类型名、
关键字和函数声明，表达式里的指针、内存访问和强制转换仍保持 C 形状。这样
`--lang` 不会进入 lift、structurize 或 opt，任何语言选择都不改变分析结果。
`Image.display_globals` 由加载后的只读字符串扫描构建，渲染器只替换
`g_<address>` 的显示名；内部 IR、优化器和交叉引用仍使用原始键。

`demangle.py` 只在显示层解码 `_Z`、`??`、`_R` 前缀。`Image.symbols` 仍是原始
符号名和内部键，新增的 `Image.display_symbols` 只供 `display_name_at()` 与
Rust/Python 签名使用；解码失败原样返回。

## 30. 数据交叉引用（2026-12）

`Decompiler.data_xrefs()` 在分析完成后遍历所有函数的语句树，收集 `Load` /
`Store` 中直接出现的全局地址，返回 `地址 -> {reads, writes}` 的反向索引。
只统计直接 `Global`，间接指针、指针偏移和计算地址一律不进入索引；`Global.is_code`
和未映射地址也会被过滤。索引第一次查询时构建并缓存，重复查询不重复反编译。

`xref <address>` 在目标不是可执行地址时自动输出数据读写列表；如果目标本身是可执行
代码，仍只做原有的指令级引用扫描，需要强制数据扫描时加 `--data`。这样字符串和全局
变量的查询不需要额外选项，代码地址也不会为一次查询反编译全部函数。notepad 的
全量数据索引实测约 4.55 秒，当前保持按需触发，不纳入默认 `xref` 快路径。

`DecompiledFunction.data_refs` 复用同一套语句树扫描，给单函数输出提供地址、显示名、
读写方向和字符串内容；`dec --func` 在伪代码末尾打印这份列表，批量模式和 `--out`
文件不附加，避免改变既有 C 基线。只读字符串的内容由 `Image.display_strings` 提供，
与 `display_globals` 来自同一次只读段扫描。

## 31. switch case 内联：只吃单块、单汇合、无穿透（2026-12）

`lift._handle_switch` 已经产出带 case 值和目标标签的 `Switch` 节点，目标块随后由
structurer 的 `_append_leftovers` 以 `Label + goto loc_<addr>` 的形式落到函数末尾。
`_inline_switch_cases` 只在这个语句树上做重排，不重新识别跳转表，也不改 CFG 或
lift 结果。

内联条件全部满足才执行，否则整个 switch 保持原样：每个 case 目标都存在且属于当前
函数；每个目标都是单个基本块，块内只有赋值、调用、注释或 return；没有嵌套 if、
while、switch、for、break、continue；没有块内标签；所有非 return 分支都跳到同一个
汇合块；没有 case 穿透；目标标签没有被其他 goto 引用。满足后把 case 目标切片从
顶层移入 `Switch.cases`，去掉尾部的 `goto 汇合块`，并清掉空的 leftover 注释。

第一版对 `-O0` 的 dense_pick 不生效是预期行为：它的 case 0 从 `loc_...038` 经过
`loc_...04d` 到 `loc_...066`，跨了三个基本块，还带条件分支。严格单块规则宁可保留
`goto`，也不把多块 case 拼成看似漂亮的错误结构。`single_block_switch` 里的
单块 store、非零 case 起点和 call 三种形态会真正内联，生成的 C 已通过编译检查。
