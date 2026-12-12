# `--string-comments` 设计

状态：已实现，默认关闭，只影响单函数标准输出；等 0.4.0 发版。

## 1. 目标与边界

目标：在反编译结果中直接看到只读字符串的内容，减少在函数体和
`referenced globals` 页脚之间来回对照。

纳入范围：

- 复用现有的 `Image.display_globals` 和 `Image.display_strings`。
- 只处理已经映射为 `str_<后缀>` / `wstr_<后缀>` 的只读字符串全局。
- 只处理渲染文本中真实出现的显示名，不重新扫描二进制。
- 支持 C、Rust、Python 三种 `--lang` 输出，注释前缀分别为 `//`、`//`、`#`。
- 默认关闭；只在单函数标准输出路径启用。

明确不做：

- 不重新提取字符串，不扩展 `.rdata` / `.rodata` 扫描。
- 不处理可写段、非字符串常量、间接字符串指针、运行时拼接的字符串。
- 不改变 `referenced globals` 页脚，不改变 `--no-refs` 语义。
- 不改变 `--all` 批量输出，不改变 `--out` 文件内容。
- 不修改 CFG、lift、IR、优化、命名或 `Emitter` 的现有渲染分支。

## 2. 复用的现有架构

`pipeline.Decompiler._build_display_globals()` 已经完成三件事：

- 扫描只读 `.rdata` / `.rodata`；
- 把 `g_<地址>` 映射为唯一的 `str_<末四位>` 或 `wstr_<末四位>`；
- 把地址到字符串文本写入 `Image.display_strings`。

`pipeline.Decompiler.decompile()` 已经能拿到这两张表。`emit.Emitter` 的
`global_name()` 是 C 路径唯一的显示名替换点；Rust/Python 在
`lang.BaseEmitter` 中复用同一张表。`cli._print_data_refs()` 已经有一套
字符串转义和截断规则。

因此不需要新增分析步骤。只需要在 `render()` 完成之后做一次纯文本注释
增强，把显示名当作唯一标识，反查字符串文本。

选择渲染后处理而不是改 `Emitter.stmt()` 的原因：

- C 渲染器是冻结基线，改 `stmt()` 需要触及大量分支，回归面大。
- Rust/Python 各自有独立的 `stmt()`，三套都要改。
- 显示名在函数体内是唯一的，按完整标识符匹配不会误伤普通变量。
- 文本后处理可以保证默认路径完全不变，只在开关打开时追加注释。

## 3. 接口与数据流

### 3.1 新增纯函数

位置：`src/binrestore/emit.py`，放在现有 `render()` 附近。

```python
def annotate_string_comments(
    code: str,
    display_globals: Mapping[str, str],
    display_strings: Mapping[int, str],
    comment: str = "//",
) -> str:
    ...
```

行为：

- 输入是已经渲染完成的函数文本。
- 用 `display_globals` 建立 `显示名 -> 地址`，再用 `display_strings` 建立
  `显示名 -> 文本`。
- 逐行查找完整显示名，命中后追加行尾注释。
- 没有命中、文本为空、映射冲突或地址不可解析时原样返回。
- 任何异常都不能向上抛，注释失败只意味着这一行没有注释。

### 3.2 反查表构建

对每个 `raw, shown`：

- `raw` 必须匹配 `g_<hex>`，否则跳过。
- `addr = int(raw[2:], 16)`。
- `text = display_strings.get(addr)`，为空则跳过。
- `shown` 为空或重复则跳过该显示名，避免把同一文本贴到错误行。
- 只保留 `str_` / `wstr_` 前缀，防止未来其他显示名误入。

### 3.3 行匹配

不使用简单的 `str_` 前缀正则，而是用转义后的完整显示名做标识符边界匹配：

- 允许的边界：行首、行尾、非 `[A-Za-z0-9_]` 字符。
- 长名优先，避免 `str_1234` 命中 `str_1234abcd` 的前缀。
- 同一行多次出现同一显示名只追加一次。
- 同一行出现多个不同字符串时按首次出现顺序连接，例如：

```c
p = str_1a2b;  // "hello from rdata"
q = str_1a2b; r = wstr_3c4d;  // "hello from rdata" | "wide hello"
```

- 单行最多列 3 个字符串，超过时追加 ` | ...`；完整列表仍在
  `referenced globals` 页脚中。
- 每个字符串最多 32 个字符，超过显示为前 29 个字符加 `...`，与页脚规则
  一致。

### 3.4 转义与截断

按以下顺序处理文本：

- `\` -> `\\`
- `"` -> `\"`
- `\r` -> `\\r`
- `\n` -> `\\n`
- `\t` -> `\\t`
- 其他不可打印控制字符替换为 `?`
- 保留可打印 Unicode 字符，文件统一按 UTF-8 写出。

这样 C 注释不会被字符串里的引号或反斜杠截断，Rust/Python 注释也不会
被换行拆开。

### 3.5 跳过规则

以下行不追加注释：

- 空行。
- 去掉前导空白后以 `//` 或 `#` 开头的纯注释行。
- 以 `extern ` 开头的声明行。
- 已经包含行尾注释的行，避免出现两个注释分隔符。
- 没有字符串显示名的行。

### 3.6 实现骨架

```python
def annotate_string_comments(code, display_globals, display_strings,
                             comment="//"):
    """Append decoded string contents to lines that reference a shown name."""
    shown_to_text = {}
    seen = set()
    for raw, shown in display_globals.items():
        if not raw.startswith("g_"):
            continue
        if not (shown.startswith("str_") or shown.startswith("wstr_")):
            continue
        try:
            addr = int(raw[2:], 16)
        except ValueError:
            continue
        text = display_strings.get(addr)
        if not text or shown in seen:
            shown_to_text.pop(shown, None)
            seen.add(shown)
            continue
        shown_to_text[shown] = text
        seen.add(shown)
    if not shown_to_text:
        return code
    names = sorted(shown_to_text, key=len, reverse=True)
    pattern = re.compile(
        r"(?<![A-Za-z0-9_])(?:"
        + "|".join(re.escape(name) for name in names)
        + r")(?![A-Za-z0-9_])"
    )
    out = []
    for line in code.split("\n"):
        stripped = line.lstrip()
        if (not stripped or stripped.startswith(("//", "#"))
                or stripped.startswith("extern ")):
            out.append(line)
            continue
        matches = []
        for match in pattern.finditer(line):
            name = match.group(0)
            if name not in matches:
                matches.append(name)
        if not matches:
            out.append(line)
            continue
        texts = []
        for name in matches[:3]:
            text = _escape_comment(shown_to_text[name])
            if len(text) > 32:
                text = text[:29] + "..."
            texts.append(f'"{text}"')
        if len(matches) > 3:
            texts.append("...")
        out.append(f"{line}  {comment} " + " | ".join(texts))
    return "\n".join(out)
```

`_escape_comment()` 单独实现，按 3.4 的顺序处理。骨架中的 `seen` 用于发现
重复显示名：第一次出现正常记录，第二次出现时删除该名字，后续不再匹配。
这个策略与“命名冲突时跳过”一致，宁可不注释，也不贴错文本。

## 4. 接入位置

### 4.1 `Decompiler`

`Decompiler.decompile()` 增加仅用于渲染的关键字参数：

```python
def decompile(
    self,
    fn: Function,
    annotate_asm: bool = False,
    timeout: float | None = None,
    strict: bool = False,
    string_comments: bool = False,
) -> DecompiledFunction:
```

在 `render()` 之后：

```python
code = render(...)
if string_comments:
    code = annotate_string_comments(
        code,
        self.image.display_globals,
        self.image.display_strings,
        "#" if self.lang == "py" else "//",
    )
```

`decompile_all()` 不增加该参数的公开入口，内部调用保持默认 `False`。
默认值保证现有 API 调用方不需要修改。

### 4.2 CLI

`dec` 子命令新增：

```python
sp.add_argument(
    "--string-comments",
    action="store_true",
    help="append string contents to single-function output (default: off)",
)
```

`cmd_dec()` 在单函数分支计算：

```python
inline_strings = (
    bool(getattr(args, "string_comments", False))
    and not args.all
    and not args.out
)
```

只把这个值传给单函数 `decompile()`。批量分支不传，`--out` 分支也不传，
因此批量文件和单函数文件都不会出现新注释。

行为约定：

- `dec file --func f --string-comments`：标准输出追加行尾注释。
- `dec file --all --string-comments`：开关被忽略，输出与不加开关完全一致。
- `dec file --func f --out dir --string-comments`：开关被忽略，文件与不加
  开关完全一致。
- `--no-refs` 只关闭页脚，不关闭行尾注释。
- `--lang rust` 和 `--lang py` 使用各自的注释前缀。

错误处理：

- 开关与 `--all` / `--out` 同时出现时不报错，按“批量路径不受影响”处理。
- 在帮助文本和 README 中写明这一点，避免用户以为批处理也会带注释。
- 如果后续希望提示，可在 stderr 打一行非致命提示；0.4.0 第一版建议不加，
  以免破坏脚本输出。

## 5. 基线更新策略

默认关闭是这条特性的核心约束。

- `docs/notepad-baseline.sha256` 不更新。293 条默认输出必须逐字节不变。
- `--all --min-size 0` 生成的 293 个文件，与不加 `--string-comments` 的
  结果逐文件哈希一致。
- `--func ... --out` 生成的文件，与不加开关的结果逐字节一致。
- 只有单函数标准输出在显式打开开关时允许变化。
- 不为这条特性新增仓库级 golden 文件；验证脚本在 `out/` 下生成临时结果。
- 0.4.0 不把 `--string-comments` 改成默认开启。若未来要默认开启，必须单独
  提交基线刷新，并在 CHANGELOG 中单列兼容性变化。

## 6. 测试要点

### 6.1 纯函数单测

用合成映射直接调用 `annotate_string_comments()`，覆盖：

- ASCII 字符串命中。
- UTF-16 宽字符串命中。
- 一行一个字符串、一行多个字符串。
- 同一显示名重复出现只追加一次。
- 超过 32 字符的截断。
- 引号、反斜杠、换行、制表符、控制字符转义。
- 未知显示名、空文本、重复显示名不追加。
- `extern` 行、纯注释行、已有行尾注释不追加。
- 标识符边界：`str_1234` 不应命中 `str_1234_extra`。
- Python 的 `#` 前缀和 Rust/C 的 `//` 前缀。

### 6.2 CLI 集成测试

新增 `scripts/verify_string_comments.py`，用
`samples/verify/display_strings.c` 和 zig cc 构建 DLL，检查：

1. 默认 `dec --func strings_demo` 不出现行尾字符串注释。
2. `--string-comments` 输出的 `str_...` 行包含
   `"hello from rdata"`，`wstr_...` 行包含 `"wide hello"`。
3. 去掉追加注释后，文本与默认输出逐行一致，证明只加注释，不改代码。
4. `--no-refs --string-comments` 中页脚消失，行尾注释仍在。
5. `--all --string-comments` 与 `--all` 的输出哈希集合一致。
6. `--func ... --out` 加开关与不加开关的文件哈希一致。
7. `--lang rust --string-comments` 使用 `//`，`--lang py --string-comments`
   使用 `#`。
8. 注释后的 C 能通过编译门。

### 6.3 回归测试

- `selftest`：37/37。
- `verify_display_globals`：9/9。
- `verify_data_xref`：8/8。
- `verify_lang`：5/5。
- `verify_recovery`：12/12。
- `verify_switch`：12/12。
- `verify_stack`：48/48。
- `verify_abi`：10/10。
- `smoke --portable`：10/10。
- notepad 293 条默认基线全部命中。
- 压力 DLL 编译门 26 个文件，0 failed。
- 差分执行 15 个整数函数 exact，浮点/SSE 175 组采样 0 mismatch。

### 6.4 文本格式检查

- 文档中不使用双星号加粗。
- Python 源码不新增 `#` 注释，只用 docstring。
- 生成代码中的注释只出现在 `code` 文本里，不进入 IR 的 `Comment` 节点。
- 帮助文本和 README 的示例命令与实际行为一致。

## 7. 风险与控制

- 显示名冲突：构建反查表时遇到重复显示名直接跳过；现有命名在冲突时会回退到
  完整地址，正常情况下不会重复。
- 误匹配：使用完整标识符和边界匹配，不用裸 `str_` 前缀。
- 注释破坏代码：只追加到行尾，先转义；纯注释行和声明行跳过；编译门兜底。
- 输出变长：单行最多 3 个字符串，每个最多 32 字符；只影响交互输出。
- 性能：单函数文本很小；批量路径不调用该函数，不存在全量扫描成本。
- 默认回归：所有入口默认 `False`，CLI 只在单函数标准输出显式传 `True`。

## 8. 验收标准

- 默认路径的 293 条 notepad 输出逐字节不变。
- `--string-comments` 在单函数 stdout 上正确显示 ASCII/UTF-16 文本。
- 批量和 `--out` 路径完全不受开关影响。
- 新增验证脚本和既有验证脚本全部通过。
- 文档写明默认关闭、单函数限定、批量忽略和已知边界。

## 9. 实现状态

- `emit.annotate_string_comments()` 和 `_escape_comment()` 已落地，纯函数，
  不改 IR、不改三套 `stmt()`。
- `Decompiler.decompile()` 增加 `string_comments=False`；`decompile_all()`
  不暴露该参数。
- `dec --string-comments`：只在单函数 stdout 生效，`--all` 和 `--out` 忽略。
- `scripts/verify_string_comments.py`：27 项检查全过（纯函数 16 项、CLI 集成
  10 项、编译门 1 项）。
- 回归：selftest 37/37；ABI 10、data-xref 8、demangle 11、display-globals 9、
  language 5、recovery 12、stack 48、switch 12；smoke --portable 10/10。
- notepad `--all --min-size 0`：293 条与基线逐字节一致；加
  `--string-comments` 的批量输出同样 293 条 diff=0。
