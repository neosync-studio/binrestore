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
  `emit.render()`；v0.3.6 的 C 输出就是兼容基线。
- `RustEmitter`：覆盖 `type_name`、`signature`、`declare_locals`、
  `stmt` 和 `epilogue`，把类型换成 `u8/u16/u32/u64/f32/f64`，函数改成
  `fn name(args) -> ret {}`。
- `PythonEmitter`：覆盖同样的钩子，使用缩进、`def`、`if/while` 和
  `#` 注释。

`BaseEmitter.expr()` 保留原有的 C 表达式形状。Rust/Python 里的
`*(u32*)(addr)`、`(u64)(uintptr_t)&x` 不是目标语言惯用写法，但这是有意的：
本层不把指针、内存访问和强制转换改写成目标语言特性，只换类型名和语句关键字。
因此 Rust/Python 输出是“可读的结构化伪代码”，不承诺直接编译。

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

code = render(lifted, body, params=n, annotate_asm=args.asm, lang=args.lang)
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
                      annotate_asm=annotate_asm, lang=self.lang)
```

CLI 的 `dec` 子命令只新增一个参数：

```python
sp.add_argument("--lang", default="c", choices=["c", "rust", "py"],
                help="output syntax: c (default), rust, or py")
```

C 路径的 `render()` 仍然调用 `emit.render()`，`cmd_dec` 的 `.c` 批量输出分支
没有改动，所以默认调用与旧版逐字节一致。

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
Rust/Python 的签名使用解码后的名字。因此 C 输出、内部索引和交叉引用不受影响。

## 5. 三个关键回归检查点

1. C 输出逐字节一致。
   在 v0.3.6 worktree 和当前树各跑一次
   `dec notepad.exe --all --min-size 0 --out DIR`，对 293 个文件做
   SHA-256 比较；任何差异都视为回归。当前结果：`diff=0`。
2. 语言选择不触碰分析层。
   `git diff` 中不应出现 `lift.py`、`structurize.py`、`opt.py`、
   `naming.py` 的语义改动；`Decompiler.decompile()` 在 `render()` 之前
   的语句保持原样。
3. 显示名不污染内部键。
   检查 `image.symbols` 的键集合与值在 demangle 前后完全一致；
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
