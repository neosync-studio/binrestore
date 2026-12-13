# binrestore 0.4.1 收口清单

状态：缺陷修复版。三个问题来自 0.4.0 验收，全部有复现样本和回归脚本。

## 1. 修复内容

| 问题 | 现象 | 提交 |
| --- | --- | --- |
| #1 | `minsd` / `maxsd` / `minss` / `maxss` 未建模，`--strict` 退出 4，非严格模式丢返回值 | `fix(lift): model scalar min/max SSE instructions` |
| #2 | 函数体内的 `int3` 被当成结束符，后续指令静默丢弃 | `fix(funcs): keep scanning past int3`、`fix(funcs): stop at int3 runs, not single traps` |
| #3 | 批量 `--out` 同名函数互相覆盖，写出数少于函数数 | `fix(cli): give batch outputs unique paths` |

`int3` 的判定改为“连续两个及以上填充字节才算函数间填充”，单个 `int3`
继续扫描。notepad 的函数边界与 0.4.0 完全一致。

## 2. 测试门

| 项目 | 结果 |
| --- | --- |
| `selftest` | 37/37 |
| `verify_abi` | 10/10 |
| `verify_cli_edges` | 23/23 |
| `verify_data_xref` | 8/8 |
| `verify_demangle` | 11/11 |
| `verify_display_globals` | 9/9 |
| `verify_emit_safety` | 10/10 |
| `verify_lang` | 5/5 |
| `verify_limits` | 15/15 |
| `verify_opt_copy` | 30/30 |
| `verify_recovery` | 13/13 |
| `verify_simd_unpack` | 3/3，`punpck*` 1600 组对照 0 mismatch |
| `verify_stack` | 48/48 |
| `verify_string_comments` | 27/27 |
| `verify_switch` | 12/12 |
| `verify_0_4_1` | 12/12，min/max 2304 组位级对照 0 mismatch |
| `smoke --portable` | 10/10 |

## 3. 压力、极限与边缘

| 项目 | 0.4.0 | 0.4.1 |
| --- | --- | --- |
| `big_o0` 编译门 | 509 文件，0 failed，252.8s | 521 文件，0 failed，251.9s |
| `switch_stress` 编译门 | 349 文件，0 failed，153.5s | 534 文件，0 failed，253.5s |
| 危险样本 `danger_c_O2` | — | 81 文件，0 failed，42.8s |
| 危险样本 `danger_simd_O2` | — | 81 文件，0 failed，45.1s |
| 整数差分（switch 语料） | 15/15 exact | 15/15 exact，64 轮/函数 |
| notepad 全量 | 293 条基线 | 292 个 `.c` 加头文件，7 处仅指令计数变化，函数体逐字节一致 |

文件数增加来自 #3：`big_o0` 的 582 个函数里 64 个是 thunk，518 个可反编译，
0.4.0 因重名只写出 509 个；`switch_stress` 由 349 增至 534，恢复的是此前被
覆盖的同名函数，不是新识别函数。

长输出：

- `big_o0!line_count`：20,001 条指令，输出 14,677 行 / 711,636 字节，24.56s，
  编译门通过。
- `big_o0!big_switch`：10,221 条指令，输出 13,229 行，12.41s。

边缘输入：

| 输入 | rc | 行为 |
| --- | --- | --- |
| 空文件 | 2 | `unsupported file format` |
| 单字节 | 2 | 同上 |
| 随机字节 | 2 | 同上 |
| 截断 PE | 1 | 拒载并给出段数据缺失告警 |
| 32 位 ELF | 2 | `only x86-64 binaries are supported` |
| 带空格路径 DLL | 0 | 正常识别 576 个函数 |

## 4. 保留风险

- `sse_case_1` 在 0.4.1 发布时记录为“仍有 36 条未建模指令”。0.5.0 复核证明
  这个数字来自 0.4.0 规划文档的旧统计：该函数实际 `unmodeled=0`，`--strict`
  返回 0。0.5.0 补齐的是 `big_o0` 中真实存在的 lane 指令族，见
  `docs/release-0.5.0.md`。
- `differ` 仍筛掉内存、调用和向量函数，switch 语料只有 15 个纯整数函数
  可差分。
- 同名函数现在保留，但文件名带数字后缀，不保证与符号名一一对应。

## 5. 构建

- `dist/binrestore-0.4.1-py3-none-any.whl`
- `dist/binrestore-0.4.1.tar.gz`
- 干净虚拟环境安装 wheel 后跑 `selftest` 与 `smoke --installed --portable`。
