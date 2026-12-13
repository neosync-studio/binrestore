# binrestore 0.5.0 收口清单

日期：2026-12-14

## 1. 主题

补齐 SSE lane 指令语义。0.4.1 之后重新统计 `big_o0` 的 818 条未建模指令，
发现剩余缺口集中在 `pinsrw`、`pmovmskb`、`pminsw` 这类 lane 操作，以及
`movapd` 被误当成未知指令。0.5.0 把这批指令全部建模，不新增开关。

## 2. 改动

| 指令 | 语义 | helper |
| --- | --- | --- |
| `pinsrw` | 只写目标字 `w[i & 7]`，其他 lane 保留 | `__v_pinsrw` |
| `pmovmskb` | 取 16 个字节的最高位，打包成 16 位 | `__v_pmovmskb` |
| `movmskps` | 取 4 个 dword 的符号位 | `__v_movmskps` |
| `movmskpd` | 取 2 个 qword 的符号位 | `__v_movmskpd` |
| `pcmpeqw` | 16 位 lane 相等比较 | `__v_pcmpeqw` |
| `pminub` | 无符号字节取小 | `__v_pminub` |
| `pminsw` | 有符号字取小 | `__v_pminsw` |
| `psubusw` | 无符号饱和减 | `__v_psubusw` |
| `packuswb` | 有符号字饱和到 0..255 后打包 | `__v_packuswb` |
| `andnps` | `~dst & src` | `__v_andnps` |
| `cmpunordss` | 任一 NaN 时 lane0 全 1，否则 0，高位保留 dst | `__v_cmpunordss` |
| `movapd` / `movupd` | 128 位整桶直通，参与 ABI 证据 | 无 |

`lift.py` 同时补了三处识别：

- `PACKED_BIN` 增加 7 个 packed 助记符。
- 新增 `PACKED_INSERT`，要求 `pinsrw` 第三个操作数是立即数。
- `_handle_compute` 增加 mask 提取分支，`pmovmskb` / `movmskps` /
  `movmskpd` 的结果按 32 位整数写回通用寄存器。
- `_first_xmm_read_pos` 把 `pinsrw` 排除出“只写不读”的 XMM 目标。

## 3. 语义对照

`scripts/verify_sse_lanes.py` 做三层检查：

1. helper 对照 intrinsic：11 个 helper，2007 组随机/边界 128 位模式 ×
   前 24 个第二操作数；`pinsrw` 另跑 300 × 6 × 8 组。逐位一致。
2. 汇编夹具：`lane_fixture.s` 强制产生 9 条 lane 指令，反编译后重编译，
   与原 DLL 用 12 × 12 参数网格逐一对拍。9/9 一致，并断言 9 个 `__v_*`
   都出现在生成代码里。
3. 压力函数：五个浮点/SSE 函数，4956 组输入，NaN 按“双方都是 NaN”
   放宽后 0 mismatch。

结果：22 passed / 0 failed。

## 4. 回归与门禁

- `selftest`：37/37。
- 16 个 `verify_*`：`verify_0_4_1` 12、ABI 10、CLI edges 23、data_xref 8、
  demangle 11、display_globals 9、emit_safety 10、lang 5、limits 15、
  opt_copy 30、recovery 13、simd_unpack 3、sse_lanes 22、stack 48、
  string_comments 27、switch 12，全部 0 failed。
- `smoke --portable`：10/10。
- `big_o0` 编译门：521 文件，0 failed，255.7s，未建模警告 465 条。
- `switch_stress` 编译门：534 文件，0 failed，235.0s。
- `big_o0` 未建模指令：818 → 472，SSE lane 一族清零；剩余以 x87
  （`fstp` 90、`fld` 79、`fxch` 23）和整数（`bsr` 85、`shld` 23、
  `shrd` 21、`tzcnt` 20、`ud2` 20）为主。

## 5. notepad 基线

- `dec notepad.exe --all --min-size 0` 重新生成 293 个文件。
- 292 个 `.c` 与 0.4.1 逐字节一致；唯一变化是 `binrestore_prelude.h`
  的哈希（新增 helper）。
- `docs/notepad-baseline.sha256` 已刷新，diff 只有一行。

## 6. 保留风险

- 本轮只补 SSE lane 与 `movapd` / `movupd` 直通。AVX、x87、MMX、FMA
  仍未建模，`big_o0` 还有 472 条未建模指令。
- `movapd` / `movupd` 按整桶直通处理，不模拟 16 字节对齐要求；若原始
  代码依赖未对齐访问触发异常，重建后的 C 不会复现该异常。
- 128 位常量全局仍声明为 `extern uint64_t`，只能初始化低 8 字节，
  高 8 字节为 0。夹具已避开这类常量，该限制未修。
- 五个压力函数的 4956 组对比是采样，不是任意输入等价证明。

## 7. 构建

- `dist/binrestore-0.5.0-py3-none-any.whl`
- `dist/binrestore-0.5.0.tar.gz`
- 干净虚拟环境安装 wheel 后跑 `selftest` 与 `smoke --installed --portable`。
