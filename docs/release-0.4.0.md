# binrestore 0.4.0 收口清单与发布说明

状态：规划稿，不是已发布版本。文中的 0.4.0 测试数字是收口目标；现有
0.3.0mt11 数字来自当前仓库和发布记录。

## 1. 版本定位

0.3.x 的主线是恢复正确性：switch 跳转表、单块 case 内联、无符号守卫、
含 goto 的死存储裁剪、浮点全局常量位级读取，以及 20 个压力用例暴露出的
修复。

0.4.0 建议定位为“默认输出零回归的可选可读性与优化基础”：

- `--string-comments`：显式开关，单函数标准输出追加字符串行尾注释。
- `--opt-copy-prop`：显式开关，保守局部常量/复制传播。
- 文档、测试、发布流程收口。

两个开关默认关闭。0.4.0 的默认 C 输出应继续与 0.3.0mt11 逐字节一致，
293 条 notepad 基线不刷新。

不建议把以下内容塞进 0.4.0：

- 多基本块 case 内联、fall-through 内联、嵌套 switch。
- 间接调用静态解析。
- AVX、packed SSE、x87、MMX、SEH、TLS。
- 结构体/数组/指针类型恢复。
- 默认开启优化 Pass 或默认刷新基线。

这些放到 0.5.0 或更后，避免一次版本同时改变控制流、优化和输出基线。

## 2. 0.3.0 到 0.3.0mt11 的核心内容

### 2.1 加载器与二进制格式

- PE 头部损坏时的手写 section table 解析、`SizeOfRawData` 截断、缺省段
  零填充、`.headers` / `.flat` 合成和 flat-image 兜底。
- ELF 的 `SHT_SYMTAB` / `SHT_DYNSYM`、`SHT_RELA` / `SHT_REL`、
  GOT-slot import、PLT stub 命名和 `PT_LOAD` 兜底。
- `Image.loader`、`Image.relocs`、`Image.warnings` 诊断字段；损坏头部返回
  明确错误码，而不是 traceback。
- 32 位或非 x86-64 ELF 在加载阶段拒绝，不再进入 x86-64 lifter。

### 2.2 ABI 与参数恢复

- Win64 / SysV 寄存器参数表，以及 `--abi {auto,win64,sysv}`。
- SysV 混合 `int/double` 参数按首次读取顺序编号，避免类型互换。
- `rbp` 帧的 Win64 `[rbp+0x30]` 和 SysV `[rbp+0x10]` 起始栈参数。
- `rsp`-only leaf 函数的入口相对栈参数，带前 16 条指令和线性路径限制。
- 标量浮点栈参数，`float/double` 与整数宽度分表保存。
- `--abi-debug` 输出原始模式投票明细；ABI 投票只看前 16 条指令。
- 参数检测把只作为内存基址/索引的寄存器也算读取，修复 `lea rax,[rdi*2+2]`
  丢失参数的问题。

### 2.3 控制流与 switch

- 跳转表保护条件跟踪不再要求比较和索引使用同一个寄存器。
- 支持 `mov` / `lea` / 简单 frame-slot 复制链。
- 相对表项支持有符号 32 位重试，覆盖 MSVC `-O0` 的负偏移。
- 跳转表基址必须在已映射、非可写段；可写数据段不当作 dispatch。
- 没有识别到 `cmp/sub` 守卫时不探测相对表，避免从尾部猜表。
- 单基本块 case 内联：所有 case 目标必须是单块、非 return 目标必须汇合到
  同一个 join、不能 fall-through、不能被其他 goto 引用。
- 0.3.0mt11 补回 case 到 join 的跳转，避免 case 落入 default。
- `-O0` 多块 `dense_switch` 仍保留 `goto`，作为未内联路径的固定样本。

### 2.4 优化、命名与渲染

- 死存储裁剪，以及含 goto 函数的保守版本：只删除目标从未被读取的赋值。
- 同宽度嵌套 Cast 折叠。
- `sub x,k; ja` 的无符号范围守卫恢复为减法前的比较。
- 浮点全局常量按位读取：`*(float*)&g_...`，不再做整数到浮点转换。
- 只读字符串显示名：`g_<地址>` 映射为 `str_<末四位>` / `wstr_<末四位>`；
  可写段不改名，原始 key 保持为优化器和交叉引用的键。
- 显示名解码：Itanium `_Z`、MSVC `?name@Class`、Rust `_R` 前缀的保守启发式。
- `lang.py` 的 `BaseEmitter` / `CEmitter` / `RustEmitter` / `PythonEmitter`
  和 `dec --lang {c,rust,py}`。
- 直接全局读写索引 `data_xrefs()`，`xref --data`，单函数
  `referenced globals` 页脚，`--no-refs`。

### 2.5 差分、回归与发布

- `binrestore differ` 对原始 DLL 和反编译产物做同输入对比。
- `verify_abi` 10、`verify_data_xref` 8、`verify_demangle` 11、
  `verify_display_globals` 9、`verify_lang` 5、`verify_recovery` 12、
  `verify_stack` 48、`verify_switch` 12。
- `selftest` 37/37，`smoke --portable` 10/10。
- 20 个 switch 压力函数：15 个整数函数 exact，5 个浮点/SSE 函数 35 组输入、
  共 175 组采样 0 mismatch；`sse_case_1` 仍有 36 条未建模指令。
- notepad 293 条基线在 0.3.0mt11 刷新，117 条变化，复核 0 mismatch。
- 公开版本 `v0.3.0mt11`，Python 包版本 `0.3.0+mt11`；wheel 已上传
  GitHub Release，CI 三项通过。

## 3. 0.4.0 CHANGELOG 草稿

以下内容适配 `CHANGELOG.md` 的 Keep a Changelog 结构。日期和测试数字在
实现完成后回填。

```markdown
## [0.4.0] - 2026-12-XX

### Added

- `dec --string-comments` appends decoded read-only string contents to lines
  that reference `str_*` / `wstr_*` globals. The flag is off by default and
  only affects single-function standard output; `--all` and `--out` outputs
  are unchanged.
- `dec --opt-copy-prop` enables a conservative local constant/copy
  propagation pass. It rewrites single-assignment locals in straight-line
  statement lists, accepts `Const`, `Var` and single-cast sources, truncates
  wider sources and keeps non-escaping stack slots across calls. The flag is
  off by default and barely changes optimized binaries.
- `scripts/verify_string_comments.py` covers comment placement, escaping,
  UTF-16 strings, `--no-refs`, batch/`--out` isolation and Rust/Python comment
  prefixes.
- `scripts/verify_opt_copy.py` covers positive rewrites, negative safety
  boundaries, compile gate and differential execution.
- `docs/string-comments.md`, `docs/opt-copy-prop.md`,
  `docs/sse-scalar.md` and `docs/release-0.4.0.md` document the new optional
  behavior and the 0.4.0 release gates.

### Changed

- `Decompiler.decompile()` accepts optional `string_comments` and
  `opt_copy_prop` keywords. Both default to `False`; existing API callers keep
  their previous output.
- `dec --lang rust|py` uses `//` and `#` for string comments respectively.

### Compatibility

- Both new flags are off by default. Default C output and the 293-file
  `notepad` baseline are byte-identical to `v0.3.0mt11`.
- `--all` ignores `--string-comments`; `--out` writes unchanged files even
  when the flag is present. `--opt-copy-prop` applies to both single and batch
  paths because it is an optimization switch.
- Switch inlining remains limited to the strict single-block case. Fall-through,
  multi-block bodies, nested switches and externally referenced case targets
  still fall back to `goto` / `Switch` output.
- `sse_case_1` still reports unmodeled instructions; the 175-sample floating
  check is not a full SSE correctness proof.

### Known limitations

- Only x86-64 C-style binaries are supported.
- AVX, x87, MMX, SEH/C++ EH and TLS are not modeled.
- No structural type recovery; structs, arrays, pointers and aggregates remain
  integer-shaped.
- SysV floating-point, aggregate and vector parameters are incomplete.
- Generated C still requires GCC/Clang; MSVC is not supported because the
  output uses `__int128`.
- The conservative propagation pass intentionally misses cross-block,
  loop-carried and expression-folding opportunities.
```

## 4. GitHub Release 说明草稿

标题：`binrestore 0.4.0`

````markdown
# binrestore 0.4.0

binrestore is a research-grade x86-64 binary-to-pseudo-C decompiler. 0.4.0 is
the first release after the switch-recovery and differential-execution work
landed in 0.3.x.

The default output is unchanged. 0.4.0 adds two explicit, opt-in switches:

- `--string-comments` for immediate string context in single-function output.
- `--opt-copy-prop` for a deliberately narrow constant/copy propagation pass.

## Install

Download the wheel from the assets below, then:

```text
python -m pip install binrestore-0.4.0-py3-none-any.whl
binrestore --version
```

Python 3.10 and 3.12 are tested in CI.

## What is new

### String comments

```text
binrestore dec sample.dll --func strings_demo --string-comments
```

Lines that reference a read-only string global get a trailing comment with the
decoded contents. The flag is limited to single-function standard output;
batch and `--out` files are unchanged, so existing scripts and baselines keep
working.

### Conservative constant/copy propagation

```text
binrestore dec sample.dll --func calc --opt-copy-prop
```

The pass rewrites a local that is assigned once, has no address escape and is
used later in the same straight-line statement list. A source can be an integer
constant, a variable, or a single `Cast` of either one. A wider source is
truncated through an unsigned cast, which is exactly what storing into the slot
does. When the function makes calls, register and floating-point slots are
refused while non-escaping stack slots keep propagating. Anything crossing
`if`, loop, `switch`, `goto` or a memory write is left untouched.

What it does to real output:

- zig `-O0` sample: `copy_chain` drops from 3 assignments to 1, and
  `const_chain` collapses to `return (uint32_t)(5 + (uint32_t)a1);`.
- notepad (`-O2`): 291 functions, 5 candidates, 0 replacements and 1 dead store
  removed. The 293-function baseline stays byte-identical.

So the pass is useful on debug builds and nearly inert on optimized PE files:
optimized code keeps its values in registers that are written many times, and
`if` structures clear the propagation environment. Shipping it off by default
is the intended 0.4.0 posture, and widening the envelope means real dominance
information in a later line.

## Since 0.3.0

The 0.3.x line added:

- hardened PE and ELF loading, including damaged headers, ELF symbols,
  relocations, PLT/GOT and `PT_LOAD` fallback;
- Win64/SysV argument recovery, stack arguments in `rbp` and `rsp` frames, and
  scalar floating-point stack arguments;
- guarded switch-table recovery with register-copy tracking, signed relative
  entries and writable-section rejection;
- strict single-block switch case inlining, with a join-edge fix in the
  measurement build;
- conservative dead-store pruning for functions with `goto`, unsigned range
  guard recovery, cast collapsing and bit-exact floating-point global loads;
- display-only string names, demangling, direct global cross-references, a
  single-function `referenced globals` footer and C/Rust/Python emitters;
- a differential execution engine, 20 adversarial switch samples, a compile
  gate and a 293-function notepad baseline.

See `CHANGELOG.md` for the complete history.

## Verification

The release gate is:

- `selftest`: 37/37.
- ABI 10, data-xref 8, demangle 11, display-globals 9, language 5,
  recovery 13, stack 48, switch 12.
- Portable smoke: 10/10.
- notepad `--all --min-size 0`: 293 files, baseline exact.
- Stress compile gate: 26 files, 0 failed.
- Integer differential: 15/15 exact, 64 rounds per function.
- Floating/SSE sampling: 5 functions, 35 inputs each, 175 samples, 0 mismatch.
- `--string-comments` checks: 27/27, batch and `--out` output identical.
- `--opt-copy-prop` checks: 30/30, differential 8/8 exact over 64 rounds with
  the flag on and off, default baseline unchanged.

## Known boundaries

- x86-64 C-style binaries only.
- No AVX, x87, MMX, SEH/C++ EH or TLS.
- No structural type recovery; aggregates and pointers remain integer-shaped.
- SysV floating-point, aggregate and vector parameters are incomplete.
- Switch inlining is still strict single-block only; fall-through, multi-block
  cases and nested switches remain `goto` / `Switch` output.
- `sse_case_1` still has unmodeled instructions. The 175-sample check is
  evidence, not a full SSE model.
- The propagation pass is intentionally narrow, off by default and nearly
  inert on optimized binaries.
- Read-only data is not re-materialized; rebuilt modules are code-equivalent,
  not data-equivalent.
- `differ` screens out functions with memory, calls or vectors, which mean
  `-O0` builds of simple exports rarely qualify; the differential corpus is
  therefore biased toward optimized code.

This is a pre-1.0 research build. Keep the GitHub pre-release flag until the
wheel has passed the clean-environment smoke test and the optional propagation
pass has broader corpus coverage.
````

## 5. 收口清单

### 5.1 冻结范围

- [x] 确认 0.4.0 只包含两个可选开关、文档和测试。
- [x] 确认不把多块 switch、fall-through、间接调用解析或 SSE 默认建模塞进
  0.4.0。
- [x] 确认两个开关的默认值都是 `False`。
- [x] 确认 `--string-comments` 只作用于单函数 stdout。
- [x] 确认 `--opt-copy-prop` 同时作用于单函数和批量路径，但默认关闭。

### 5.2 版本与文档

- [x] `src/binrestore/__init__.py`：`__version__ = "0.4.0"`。
- [x] `pyproject.toml`：`version = "0.4.0"`。
- [x] `README.md` 状态行从 `v0.3.0mt11` 改为 `v0.4.0`。
- [x] `README.zh-CN.md` 同步状态行和两个新开关的说明。
- [x] `CHANGELOG.md` 增加 0.4.0 条目，使用第 3 节草稿。
- [x] `docs/string-comments.md`、`docs/opt-copy-prop.md`、
  `docs/sse-scalar.md`、`docs/release-0.4.0.md` 已提交。
- [x] 所有 Markdown 文档不使用双星号加粗。
- [x] Python 源码不新增 `#` 注释，只用 docstring。
- [x] CLI `--help` 文案与实际行为一致。

### 5.3 功能门

- [x] `--string-comments` 默认关闭；单函数 stdout 命中 ASCII 和 UTF-16；
  批量、`--out` 完全不变。
- [x] `--string-comments` 的注释经过转义、截断，不破坏 C/Rust/Python 语法。
- [x] `--opt-copy-prop` 默认关闭；单函数和批量都能显式启用。
- [x] 优化 Pass 对调用、地址逃逸、多赋值、跨控制流、宽度不一致全部拒绝。
- [x] 优化 Pass 删除的赋值只来自本次候选，未吞掉其他语句。
- [x] `fix_unsigned_guards` 在本 Pass 之前运行，守卫修复未被破坏。

### 5.4 测试门

- [x] `python -m binrestore selftest`：37/37。
- [x] `verify_abi`：10/10。
- [x] `verify_data_xref`：8/8。
- [x] `verify_demangle`：11/11。
- [x] `verify_display_globals`：9/9。
- [x] `verify_lang`：5/5。
- [x] `verify_recovery`：13/13。
- [x] `verify_stack`：48/48。
- [x] `verify_switch`：12/12。
- [x] 新增 `verify_string_comments`：全部通过。
- [x] 新增 `verify_opt_copy`：全部通过。
- [x] `smoke --portable`：10/10。
- [x] notepad `--all --min-size 0`：293 条，默认基线逐字节一致。
- [x] 压力 DLL 编译门：26 个文件，0 failed。
- [x] 大样本编译门 `big_o0`：510 个文件，0 failed，252.8s。
- [x] switch 压力编译门：349 个文件，0 failed，153.5s。
- [x] `verify_simd_unpack`：3/3，`punpck*` 八个 lane helper 对照 intrinsic
  1600 组 0 mismatch。
- [x] `verify_cli_edges`：23/23，覆盖 `funcs -n 0`、负数上限、未映射
  `xref` 和容器错误文案。
- [x] 整数差分：15/15 exact，64 rounds/function。
- [x] 浮点/SSE 采样：5 个函数 × 35 输入，175 组，0 mismatch。
- [x] 加 `--opt-copy-prop` 的 notepad 输出全部过编译门。
- [x] 加 `--opt-copy-prop` 的差分：`opt_copy` 样本 8 个函数 × 64 轮 exact，
  0 mismatch，开关打开与关闭各跑一遍。notepad 变化函数只有
  `sub_140023ea0.c`，以编译门加行级复核代替差分，该函数读写全局，
  differ 无法构造隔离 harness。
- [x] 默认 `--string-comments` 关闭时的 notepad 哈希与 0.3.0mt11 一致。
- [x] 批量 `--string-comments` 与不加开关的哈希集合一致。
- [x] 单函数 `--out` 加 `--string-comments` 与不加开关的文件哈希一致。

### 5.5 构建与发布

- [x] `python -m build` 生成 sdist 和 wheel：
  `binrestore-0.4.0.tar.gz`、`binrestore-0.4.0-py3-none-any.whl`。
- [x] wheel 只装包模块，21 个 `.py` 加 dist-info；文档、脚本和样本经
  `MANIFEST.in` 进 sdist（8 个文档、17 个脚本、18 个样本、`binrestore.bat`
  共 86 项）。两个包里都没有 `out/`、`build/`、`dist/`、`.venv` 或本地路径。
- [x] 干净虚拟环境安装 wheel，`binrestore --version` 输出
  `binrestore 0.4.0 - binary to pseudo-C decompiler`。
- [x] 干净环境 `selftest` 37/37，`scripts/smoke.py --installed --portable`
  10/10，输出首行 `package : ...\site-packages\binrestore\__init__.py`。
- [x] 截断镜像默认 rc=1 拒载，`--ignore-truncated` 可放行；`--timeout`
  覆盖整个反编译过程，超时函数仍产出可编译的 C。`scripts/verify_limits.py`
  15/15。
- [x] 记录产物：wheel 142,645 字节，SHA256
  `fe3c6760f498400c73c10f42f8b63ab30201ca21eb1813ac791a86ec245a1112`；
  sdist 300,824 字节，SHA256
  `b462d4d50f0280bdeaec6310468cd0cbb7294549de4a22c5d4d6b317070dd00e`。
- [x] 提交并推送 `main`：远端 HEAD `e134bbc`。

`smoke.py --installed` 会先打印子进程实际导入的 `binrestore.__file__`；如果它仍
指向仓库 `src`，脚本直接拒绝运行，所以这个门不能被误用成自测。
- [ ] 创建 tag `v0.4.0` 并推送。
- [ ] 确认 CI 的 `test (3.10)`、`test (3.12)`、`differ-extra` 全部 success。
- [ ] 创建 GitHub Release，0.x 阶段建议勾选 pre-release。
- [ ] 上传 wheel，粘贴第 4 节 Release 说明，核对下载链接。
- [ ] 如需桌面源码包，单独生成 `v0.4.0` 目录；不要改动历史版本目录。
- [ ] Release 页面公开后，用匿名窗口复核资产可下载。

### 5.6 失败处理

- [ ] 任一测试门失败：不打 tag，不创建 Release。
- [ ] 语义差分出现 mismatch：先定位，不以“采样通过”替代修复。
- [ ] 默认基线变化：回退默认路径，或把变化拆到单独版本并单独刷新基线。
- [ ] 编译门失败：按文件记录失败函数和生成代码，不通过则不发 wheel。
- [ ] 发布后发现问题：保留 tag 历史，发布 0.4.1 修复；不静默覆盖资产。

## 6. 已知边界

- 仅支持 x86-64 C 风格二进制；不保证 C++ 异常、虚表、TLS、SEH。
- AVX、x87、MMX、packed SSE 的完整语义未建模。
- 结构体、数组、指针和按值聚合参数仍是整数/内存形态。
- SysV 浮点、聚合和向量参数不完整；未使用参数寄存器可能导致 `aN`
  编号偏移。
- switch 内联只接受严格单块 case；fall-through、多块 case、嵌套 switch
  仍输出 `goto` / `Switch`。
- `Switch.default` 仍为空；default 分支由 switch 前的 guard `If` 表达。
- `sse_case_1` 的未建模指令已降到 0：`punpck*` 八个变体走 lane helper，
  1600 组对照 0 mismatch。但这只是那八条指令的语义，AVX、x87、MMX 仍未建模。
- 优化 Pass 只覆盖直线列表中的原子常量/复制，跨块和循环携带值不处理。
- 生成 C 依赖 GCC/Clang；`__int128` 使 MSVC 不可用。
- notepad 是当前唯一全量基线，不能代表所有编译器、优化级别和二进制布局。

## 7. 发布决策建议

建议按以下顺序推进：

1. 先完成 `--string-comments`，默认关闭，验证 293 条基线零变化。
2. 再完成 `--opt-copy-prop`，默认关闭，完成编译门和差分复核。
3. 两个开关都稳定后，再更新版本号和 Release 文档。
4. 0.4.0 以 pre-release 发布，不默认开启优化 Pass。
5. 0.4.x 积累开关打开后的语料结果，再决定是否在后续版本默认开启。

这样 0.4.0 的卖点是“可立即使用的字符串上下文 + 可验证的优化基础”，而不是
一次同时改变控制流、优化和基线的风险版本。
