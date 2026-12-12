# 保守版常量传播 / 复制传播 Pass

状态：已实现，默认关闭（0.4.0 交付）。第 12 节记录实际边界与实测效果。

## 1. 目标与边界

目标：在不改变语义的前提下，消除只用于一次中转的局部变量，并把可以在
同一段直线代码中确定的常量提前折叠到使用点。

这个 Pass 只做两件事：

- 复制传播：`t = x; ... use(t) ...`，且 `t` 只赋值一次、`x` 在中间未被改写，
  把 `use(t)` 替换为 `x`。
- 常量传播：`t = <整型常量>; ... use(t) ...`，把 `use(t)` 替换为常量。

第一版严格限定：

- 只处理局部 `Var`，不处理 `Global`、`Load`、`AddrOf`。
- 只处理单赋值目标：目标在整函数中恰有一次 `Assign(dst=Var)`。
- 目标不能是参数，目标地址不能以任何形式逃逸。
- 源只能是原子表达式：`Const`、`Var`，或宽度等于目标宽度的单层
  `Cast(Var|Const)`。
- 源比目标宽时按目标宽度截断，用无符号 `Cast` 表示；源比目标窄时跳过。
- 函数内有 `Call` / `CallStmt` 时，寄存器槽和浮点槽既不能当目标也不能当
  源；未逃逸的栈槽可以继续传播。
- 函数内不能有 `Goto` / `Label`。
- 替换只能发生在同一个直线语句列表中，不跨越 `If`、`While`、`For`、
  `Switch`、`Goto`、`Label` 或内存写。
- 不折叠二元/一元常量表达式，不做浮点常量，不做跨基本块数据流。
- 不删除有副作用或含调用的赋值；只在替换后目标不再被读取时删除该赋值。

不纳入第一版：

- 跨分支、跨循环、跨基本块的传播。
- 参数提升、全局常量、字符串常量、浮点常量。
- 多赋值、SSA 构造、phi 节点。
- 副作用分析、别名分析、指针分析。
- 交换律重排、强度削减、公共子表达式消除。

## 2. 为什么先做这个子集

现有 `opt.py` 已经有可复用的安全基础设施：

- `_escaped_keys()` 能找出所有 `AddrOf(Var)` 的目标。
- `_all_reads()` / `_reads()` 能按表达式收集变量读取。
- `_goto_labels()` 能判断函数是否含 goto 标签。
- `prune_dead_stores()` 已经证明“保守裁剪 + 基线复核”的流程可行。

第一版不引入新的 CFG 或支配关系分析，只利用语句树的线性顺序。这样即使
源码中有复杂的汇合路径，也不会因为错误的支配假设改变语义。

## 3. 前置扫描

在改写前先做一次全函数扫描，任何一项不满足就整体跳过。

扫描内容：

- 是否存在 `Call` 或 `CallStmt`。
- 是否存在 `Goto` 或 `Label`。
- 每个 `Var.key` 的写入次数；只统计 `Assign.dst` 为裸 `Var` 的写入。
- 每个 `Var.key` 的读取位置；用于判断目标是否还有剩余使用。
- `_escaped_keys()`；目标或源命中即跳过。
- 每个候选目标的赋值语句；必须恰好一条。
- 候选源是 `Const` 还是 `Var`。
- 源为 `Var` 时，源的写入次数必须为 0，宽度与目标一致。
- 目标不能是参数；源可以是参数，但参数不能有写入。

目标入选条件：

```text
write_count[target] == 1
target not in escaped
target.is_param == False
source is Const or Var
if source is Var:
    write_count[source] == 0
    source.width == target.width
    source.key != target.key
    source not in escaped
if source is Const:
    value fits target.width
```

常量额外限制：

- 只接受非负整数常量，或目标宽度内可精确表示的负整数。
- 值必须能放进目标宽度；超出就跳过，不用截断去猜。
- 不把 `Const` 转成浮点，也不处理 `Load(fp=True)`。

## 4. 直线列表算法

对每个 `List[Stmt]` 独立处理，环境 `env` 只在当前列表内有效。

伪代码：

```text
process_list(stmts):
    env = {}
    for stmt in stmts:
        if stmt is Assign:
            if dst is Var:
                if dst.key in env:
                    drop mapping for dst.key
                if dst.key in dependencies_of_any(env):
                    drop all dependent mappings
                substitute env into src
                if dst is candidate and src is atomic:
                    env[dst.key] = clone(src)
                else:
                    drop mapping for dst.key
            else:
                env.clear()          # 内存写，停止本段传播
        elif stmt is CallStmt:
            env.clear()
        elif stmt is Return:
            substitute env into value
            env.clear()
        elif stmt is If / While / For / Switch:
            env.clear()
            recurse into each child list with a fresh env
        elif stmt is Goto / Label:
            env.clear()
        elif stmt is Comment / AsmHint:
            pass
        else:
            env.clear()
```

关键点：

- 赋值语句先处理“目标是否在依赖集合中”，再记录新映射。这样可以处理
  `t = x; x = 1; use(t)` 这一类情况：`x` 被写时，依赖 `x` 的映射立即失效。
- `If`、循环和 `Switch` 的条件不做替换，直接从空环境进入子列表。这样做会
  少优化一些本来安全的场景，但不会把赋值前的值带进分支。
- 子列表可以独立发现自己的 `t = const; use(t)`，但不继承父列表环境。
- 内存写直接清空环境，避免把局部值传播到可能被别名修改的表达式里。
- 只替换 `Var` 读取，不替换赋值左侧的裸 `Var`；左侧是写入，不是读取。
- 替换时克隆原子表达式，避免多个使用点共享可变 dataclass 实例。

## 5. 替换与删除

替换函数只处理原子源：

```text
subst(expr, env):
    if expr is Var and expr.key in env:
        return clone(env[expr.key])
    if expr is AddrOf:
        return expr unchanged
    recurse into children, but do not descend into AddrOf target
```

这里的“不进入 `AddrOf`”是双保险：候选目标本来就不允许地址逃逸，但保留
这条规则可以防止未来扩展时误改地址。

删除规则：

- 只有目标在整函数中不再被读取时，才删除它的唯一赋值。
- 读取统计不把 `Assign(dst=Var)` 左侧算作读取。
- 如果目标仍出现在 `dst` 的地址表达式、`Load` 地址、`Call` 参数或任何
  其他表达式中，保留赋值。
- 删除只针对本次记录过映射的赋值；不碰其他语句。
- 删除后不改变语句顺序，不合并相邻语句。

统计返回值建议：

```python
@dataclass
class CopyPropStats:
    candidates: int
    replaced: int
    removed: int
    skipped: str
```

`skipped` 只用于 `--opt-debug` 或测试，不进入默认输出。

## 6. 流水线顺序

现有顺序：

```text
rename_locals
prune_dead_stores
fix_unsigned_guards
simplify_casts
annotate_undefined_reads
```

建议顺序：

```text
rename_locals
prune_dead_stores
fix_unsigned_guards
const_copy_prop
simplify_casts
annotate_undefined_reads
```

原因：

- `fix_unsigned_guards` 需要看到原始的 `t = x - k; if (t > 0)` 形态。如果先
  传播，`t` 可能被替换，守卫修复会失效。
- `prune_dead_stores` 先清掉与本次候选无关的死存储，减少扫描量。
- 本 Pass 自己删除被完全替换的中转赋值，不依赖第二次死存储裁剪。
- `simplify_casts` 放在后面，继续处理原有的嵌套 Cast。
- `annotate_undefined_reads` 最后运行，看到的是最终语句树。

默认关闭时，流水线行为与 0.3.0mt11 完全一致。

## 7. 接入方式

### 7.1 `Decompiler`

```python
def decompile(
    self,
    fn: Function,
    annotate_asm: bool = False,
    timeout: float | None = None,
    strict: bool = False,
    opt_copy_prop: bool = False,
) -> DecompiledFunction:
```

在 `fix_unsigned_guards(body)` 之后、`simplify_casts(body)` 之前：

```python
if opt_copy_prop:
    const_copy_prop(body)
```

`decompile_all()` 增加同名关键字参数并逐函数传入。这样
`--all --opt-copy-prop` 会统一生效，符合优化开关的预期。

### 7.2 CLI

```python
sp.add_argument(
    "--opt-copy-prop",
    action="store_true",
    help="enable conservative local constant/copy propagation (default: off)",
)
```

单函数和批量分支都传入该值。默认 `False`，所以：

- `dec file --func f` 输出不变。
- `dec file --all` 输出不变。
- 只有显式加 `--opt-copy-prop` 才改变输出。

### 7.3 命名

对外名称建议用 `--opt-copy-prop`：

- 短，和 `--opt` 命名空间一致。
- 同时涵盖常量传播和复制传播，不承诺完整常量折叠。
- 避免 `--opt-const` 被误解为会处理所有常量表达式。

## 8. 正确性论证

在满足前置条件时，替换保持值不变：

- 目标只赋值一次，因此不存在“另一个路径写入不同值”的情况。
- 源是原子 `Const` 或 `Var`，没有调用、内存读或副作用。
- 源 `Var` 在整函数中零写入，因此替换点读到的源值就是赋值点的源值。
- 替换只发生在同一线性列表中，且赋值语句在替换点之前，执行顺序不变。
- 同一个列表中出现对源或依赖的写入时，环境立即失效，后续不再替换。
- 目标地址没有逃逸，函数内没有调用，因此不存在通过指针或调用修改目标的路径。
- 同宽度复制避免整型提升、截断和符号扩展差异。
- 常量范围检查避免 C 字面量类型与目标类型不一致。
- 删除赋值只在目标不再被读取时发生，且赋值本身无副作用。

这套条件比“全函数单赋值 + 支配分析”更窄，但不需要新增 CFG 证明，适合作为
第一版。

## 9. 测试用例

### 9.1 正向

- `t = a1; return t + 1;` 应变为 `return a1 + 1;`。
- `t = 5; x = t; return x;` 应折叠为 `return 5;`，并删除中转赋值。
- `t = 0; p = t; return p;` 应折叠为 `return 0;`。
- 同一列表中两次使用 `t`，应替换两次并删除赋值。
- 目标宽度 32、常量 7，应保留 32 位语义。
- 目标宽度 64、源参数宽度 64，应正常复制。

### 9.2 反向

- 目标地址被 `&t` 取过，必须完全不动。
- 函数内任意位置有 `CallStmt` 或 `Call`，必须跳过。
- 目标被赋值两次，必须跳过。
- 源 `Var` 在函数内被赋值，必须跳过。
- 目标是参数，必须跳过。
- 源和目标宽度不同，必须跳过。
- 源是 `Load`、`Global`、`Cast` 或 `AddrOf`，必须跳过。
- 目标在赋值前被读取，必须跳过或至少不替换该读取。
- `t = 1; if (c) { use(t); }` 中不跨分支传播，输出保留 `t`。
- 循环体内外不传播，避免把循环携带值当成常量。
- 含 `goto` / `Label` 的函数整体跳过。
- 内存写之后的环境必须清空，后续不传播。
- 目标仍有地址使用或 `Call` 参数使用时，不能删除赋值。

### 9.3 集成

新增 `scripts/verify_opt_copy.py`：

1. 用 zig cc 构建 `samples/verify/opt_copy.c`。
2. 默认反编译输出与未加开关时逐字节一致。
3. 加 `--opt-copy-prop` 后检查目标函数中不再出现中转变量，且返回表达式正确。
4. 对导出的整数函数跑 `differ`，64 轮/函数，要求 exact。
5. 对生成 C 跑编译门。
6. 对负向函数检查输出中仍保留原变量和赋值。
7. 用 `--all --opt-copy-prop` 跑 notepad，统计变化文件数并全部过编译门。
8. 记录优化前后语句数，确认删除的只是本次候选赋值，没有吞掉其他语句。

### 9.4 回归

- `selftest` 37/37。
- `verify_abi` 10/10。
- `verify_data_xref` 8/8。
- `verify_demangle` 11/11。
- `verify_display_globals` 9/9。
- `verify_lang` 5/5。
- `verify_recovery` 12/12。
- `verify_stack` 48/48。
- `verify_switch` 12/12。
- `smoke --portable` 10/10。
- 默认 notepad 293 条基线逐字节不变。
- 压力 DLL 编译门 26 个文件，0 failed。
- 整数差分 15/15 exact；浮点/SSE 175 组采样 0 mismatch。
- 加 `--opt-copy-prop` 的 notepad 输出全部过编译门；对发生变化的函数抽样
  差分，至少覆盖整数、循环、分支和 switch 四类。

## 10. 风险与控制

- 支配关系误判：第一版不做跨控制流传播，直接消除这类风险。
- 源变量被改写：环境按依赖集合失效，同一列表内源被改写即丢弃映射。
- 地址别名：目标/源地址逃逸即跳过；函数有调用时寄存器槽与浮点槽跳过；
  内存写清空环境。
- 宽度语义：同宽度直接复制，更宽的源按目标宽度截断；常量范围检查；
  不做浮点。
- 删除过度：只在目标不再被读取时删除，且只删除记录过的赋值。
- 输出可读性：只传播原子表达式，不把长表达式复制到多个使用点。
- 性能：线性扫描 + 小型环境，单函数开销可忽略；批量路径只在开关打开时运行。
- 基线变化：默认关闭，0.4.0 不刷新默认基线；开关打开后的变化单独记录。

## 11. 分阶段启用

第一阶段，0.4.0：

- 以 `--opt-copy-prop` 交付，默认关闭。
- 完成单元、集成、编译门和差分验证。
- 不更新默认 notepad 基线。

第二阶段，0.4.x 或 0.5.0：

- 统计开关打开后的输出缩减、编译通过率和差分 exact 率。
- 若连续多个版本 0 mismatch，再评估是否默认开启。
- 默认开启必须单独提交基线刷新，并在 CHANGELOG 的 Compatibility 中说明。

第三阶段，后续版本：

- 在拥有真实 CFG 支配关系后再考虑跨基本块传播。
- 再评估常量表达式折叠、浮点常量和全局常量。
- 不在本 Pass 中混入别名分析或间接调用解析。

## 12. 实现状态

代码位置：`src/binrestore/opt.py` 的 `CopyPropStats` 与 `const_copy_prop`；
`pipeline.decompile` / `decompile_all` 的 `opt_copy_prop` 参数；
`cli.py` 的 `dec` 与 `differ`；`diffexec.collect` 透传。流水线顺序在
`fix_unsigned_guards` 之后、`simplify_casts` 之前。默认全部关闭。

与第 1 节原始边界相比，实现做了四处放宽，原因都来自真实语料的形态：

- 允许函数内存在 `Call`，代价是寄存器槽和浮点槽一律跳过。`-O0` 代码里
  `int f(int)` 就带溢出检查调用，按"零调用"限制会让整个 Pass 空转。
  未逃逸的栈槽对被调者不可见，跨调用保留是安全的。
- 允许源为同宽单层 `Cast(Var|Const)`。lifter 把 `t = u` 写成
  `t = (uint32_t)u`，不认这一层就没有任何候选。
- 源比目标宽时按目标宽度截断，用无符号 `Cast` 表示。`uint32_t t = a;`
  这种 64 位实参存进 32 位栈槽是 `-O0` 最常见的形态。
- 去掉"源 `Var` 零写入"的静态要求，改为同一列表内的依赖失效：源被改写时
  丢弃映射，这比整函数计数更精确，也让只写一次的中间变量能继续传播。

另外 `Cast(Const)` 在替换后就地折叠，避免输出 `(uint32_t)5` 这种噪音。

实测：

- notepad（MSVC `-O2` 语料）291 个函数：候选 5，replaced 0，removed 1，
  只有 `sub_140023ea0.c` 少一条死赋值。默认基线 293 条逐字节不变。
  原因是优化后的代码值几乎全走寄存器且反复写入，`If` 结构又会清空环境。
- `samples/verify/opt_copy.c`（zig `-O0`）：`copy_chain` 从 3 条赋值降到
  1 条；`const_chain` 整函数折叠成 `return (uint32_t)(5 + (uint32_t)a1);`；
  `twice_use` 折叠成 `return (uint32_t)((uint32_t)(7 * (uint32_t)a1) + 7);`。
- 差分：`differ --opt-copy-prop --rounds 64` 8 个函数 8 exact，0 mismatch；
  关闭开关同样是 8 exact。
- `scripts/verify_opt_copy.py` 30/30；`selftest` 37/37；`verify_switch`
  12/12、`verify_display_globals` 9/9、`verify_data_xref` 8/8、
  `verify_recovery` 13/13、`verify_abi` 10/10、`verify_stack` 48/48、
  `verify_lang` 5/5、`verify_demangle` 11/11、`verify_string_comments` 27/27。
- 开关打开后的 notepad 输出全部过编译门；唯一变化的文件单独用
  `-Wall -Wextra -Werror` 复验通过。

结论：这个 Pass 对 `-O0` / 调试构建有效，对优化后的 PE 几乎不动。0.4.0 保持
默认关闭，是否默认开启留到第二阶段用更多语料判断。
