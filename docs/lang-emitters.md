# 语言渲染层与显示名解码

这一层只改文本输出，不改分析结果。输入始终是同一份 `LiftedFunction` 和
`body: List[Stmt]`，流水线仍然是：

```
loader -> funcs -> cfg -> lift -> structurize -> opt -> naming -> render
```

## 1. 模块边界

`src/binrestore/lang.py`：

- `BaseEmitter`：持有 `LiftedFunction`，负责表达式优先级、局部变量遍历、
  参数类型决策、函数体拼装和返回收尾。它不关心目标语言关键字。
- `CEmitter`：C 语法。为避免任何回归，`render()` 直接调用冻结的
  `emit.render()`；`display_globals` 非空时，C 路径也只替换只读字符串的
  显示名，v0.3.6 的其余 C 输出仍是兼容基线。
- `RustEmitter`：覆盖 `type_name`、`signature`、`declare_locals`、
  `stmt` 和 `epilogue`，把类型换成 `u8/u16/u32/u64/f32/f64`，函数改成
  `fn name(args) -> ret {}`。
- `PythonEmitter`：覆盖同样的钩子，使用缩进、`def`、`if/while` 和
  `#` 注释。

`Image.display_globals` 由 `Decompiler` 在加载后构建，只收录 `.rdata` /
`.rodata` 中零结尾的可打印 ASCII 或 UTF-16LE 字符串。键始终是原始的
`g_<address>`，值只是 `str_<末四位>` 或 `wstr_<末四位>`。`Emitter` 和
`BaseEmitter` 的 `global_name()` 是唯一替换点；`used_globals`、优化器、
交叉引用和 `Global.name` 都不变。可写段、非字符串常量和未命中字符串表的
全局变量保持原名。生成的 `binrestore_globals.c` 从同一份显示名输出，因此
声明和使用不会出现 `str_...` / `g_...` 混用。

## 2. 关键接口

```python
from binrestore.lang import BaseEmitter, CEmitter, RustEmitter, PythonEmitter

class BaseEmitter:
    def expr(self, e, parent_prec=0): ...
    def stmts(self, items, indent=1, out=None): ...
    def function_text(self, body, params, ret_width=64, has_ret=True, ...): ...

class CEmitter(BaseEmitter):
    def render(self, body, params=0, annotate_asm=False): ...

class RustEmitter(BaseEmitter):
    def type_name(self, width, signed=False, fp=False): ...
    def signature(self, params, ret_width=64, has_ret=True, ...): ...

class PythonEmitter(BaseEmitter):
    def type_name(self, width, signed=False, fp=False): ...
    def signature(self, params, ret_width=64, has_ret=True, ...): ...
```

统一入口：

```python
from binrestore.lang import render

code = render(lifted, body, params=n, annotate_asm=args.asm,
              lang=args.lang, display_globals=image.display_globals)
```

`lang` 只允许 `c`、`rust`、`py`；其他值抛 `ValueError`。

## 3. 接入 decompile 流水线

`pipeline.Decompiler` 增加一个仅用于渲染的 `lang` 字段：

```python
class Decompiler:
    def __init__(self, path, ..., abi="auto", lang="c"):
        ...
        self.lang = lang

    def decompile(self, fn, ...):
        ...
        body = Structurer(lifted, deadline=deadline).run()
        rename_locals(lifted, body)
        prune_dead_stores(body)
        simplify_casts(body)
        annotate_undefined_reads(body)
        code = render(lifted, body, params=params,
                      annotate_asm=annotate_asm, lang=self.lang,
                      display_globals=self.image.display_globals)
```

CLI 的 `dec` 子命令只新增一个参数：

```python
sp.add_argument("--lang", default="c", choices=["c", "rust", "py"],
                help="output syntax: c (default), rust, or py")
```

C 路径的 `render()` 仍然调用 `emit.render()`；不传 `display_globals` 时与旧版
逐字节一致。传入映射后，唯一的 C 差异是只读字符串的 `g_<address>` 显示名，
其余语句、类型和声明顺序不变。

## 4. 显示名 demangle

`src/binrestore/demangle.py` 只有一个纯函数：

```python
def demangle(name: str) -> str:
    ...
```

支持三类：

- Itanium：`_ZN3Foo3barEv -> Foo::bar`，`_Z3fooi -> foo`，
  `_ZN3FooD1Ev -> Foo::~Foo`。
- MSVC：`??0Widget@@QAE@XZ -> Widget::Widget`，
  `?bar@Widget@@QEAAHXZ -> Widget::bar`。
- Rust v0：`_RNvCs1234_7mycrate4main -> mycrate::main`。

失败路径一律返回输入原值，包括空串、截断的 `_Z`/`??`/`_R`、未知编码。
`__imp_`/`imp_` 前缀会保留，只解码后面的部分。

Loader 的接入只有两行：

```python
image.display_symbols = {
    va: demangle(name) for va, name in image.symbols.items()
}
```

显示时用：

```python
display = image.display_name_at(va)
```

`image.symbols`、`exports`、`imports`、`symbol_sizes` 的键和值都不变；
`Function.name` 也保持原始符号名，只有 `Function.display_name` 和
Rust/Python 的签名使用解码后的名字。因此内部索引和交叉引用不受影响；
C 输出除只读字符串显示名外也不受影响。

## 5. 三个关键回归检查点

1. C 输出除字符串显示名外逐字节一致。
   在 v0.3.6 worktree 和当前树各跑一次
   `dec notepad.exe --all --min-size 0 --out DIR`，对 292 个 `.c` 文件做
   SHA-256 比较；把 `str_`/`wstr_` 还原为原始 `g_<address>` 后应完全一致。
   当前结果：48 个文件发生预期名称替换，归一化差异 `0`。
2. 语言选择不触碰分析层。
   `git diff` 中不应出现 `lift.py`、`structurize.py`、`opt.py`、
   `naming.py` 的语义改动；`Decompiler.decompile()` 在 `render()` 之前
   的语句保持原样。
3. 显示名不污染内部键。
   检查 `image.symbols` 的键集合与值在 demangle 前后完全一致；

字符串显示名的 notepad 全量基线保存在 `docs/notepad-baseline.sha256`，
覆盖 292 个 `.c` 文件和 `binrestore_prelude.h`。重新生成输出后可执行
`sha256sum -c docs/notepad-baseline.sha256`（在输出目录中运行，或按清单中的
文件名逐项比较）确认是否只有预期的显示名替换。
   `Function.name` 仍是原始符号，只有 `display_name` 变化。用
   `verify_demangle.py` 覆盖正例、反例和 `__imp_` 前缀。

## 6. 测试

```powershell
$env:PYTHONPATH = 'D:\2x_Projects\src'
& 'D:\2x\.venv\Scripts\python.exe' 'D:\2x_Projects\scripts\verify_demangle.py'
& 'D:\2x\.venv\Scripts\python.exe' 'D:\2x_Projects\scripts\verify_lang.py'
& 'D:\2x\.venv\Scripts\python.exe' -m binrestore selftest
& 'D:\2x\.venv\Scripts\python.exe' 'D:\2x_Projects\scripts\verify_abi.py'
& 'D:\2x\.venv\Scripts\python.exe' 'D:\2x_Projects\scripts\verify_stack.py'
& 'D:\2x\.venv\Scripts\python.exe' 'D:\2x_Projects\scripts\verify_recovery.py'
& 'D:\2x\.venv\Scripts\python.exe' 'D:\2x_Projects\scripts\smoke.py' --portable
```

五条 demangle 主用例：

| 用例 | 输入 | 期望 |
|------|------|------|
| Itanium 嵌套名 | `_ZN3Foo3barEv` | `Foo::bar` |
| Itanium 平坦名 | `_Z3fooi` | `foo` |
| MSVC 构造 | `??0Widget@@QAE@XZ` | `Widget::Widget` |
| Rust v0 | `_RNvCs1234_7mycrate4main` | `mycrate::main` |
| 普通 C 名 | `plain_c_function` | 原样返回 |

额外边界：`""`、`_Z`、`??`、`_R`、`__imp_?bar@Widget@@QEAAHXZ`。
