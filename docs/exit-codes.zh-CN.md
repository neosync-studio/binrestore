# 退出码与结果状态

脚本可以依赖 `binrestore` 及辅助脚本的进程退出码。本页列出所有工具会返回的
代码及触发原因。

## `binrestore` CLI

| 退出码 | 含义 | 触发原因 |
|---|---|---|
| 0 | 成功 | 命令正常结束。单个函数 `dec --timeout` 超时、某个函数反编译失败、`xref` 没有找到引用、`differ` 没有合格函数或只有跳过函数，都只打印警告或说明，退出码仍是 0。 |
| 1 | 运行失败 | 截断镜像且未加 `--ignore-truncated`；`--strict-pe` 拒绝不可用 PE 头（`StrictRejection`）；`dis` 或 `xref` 的地址未映射；`dec` / `graph` 找不到函数或没有函数匹配；函数发现 `--timeout`（`DiscoveryTimeout`）；`MemoryError`；未预期异常；`selftest` 有失败；`differ` 发现不一致或差分执行初始化失败。 |
| 2 | 用法、路径或格式错误 | argparse 参数解析错误；`--limit`、`--timeout`、`--max-len` 为负；`--llm` 未设 `BINRESTORE_ALLOW_REMOTE=1` 或缺少 API key；不支持的格式或非 x86-64 目标（`UnsupportedFormat`）；输入文件不存在（`FileNotFoundError`）。 |
| 3 | 镜像损坏或 LLM 失败 | 无法抢救的镜像头损坏（`BadImage`，典型是损坏的 ELF；PE 头不可用时默认会带警告平铺成单块 blob，加 `--strict-pe` 才变成退出码 1）；反编译后的 `--llm` 增强调用失败（`LLM enhancement failed`）。 |
| 4 | 严格模式遇到未建模指令 | `dec --strict` 遇到提升器未建模的指令，输出 `Error: Strict mode enabled... Aborting.` 并中止。 |
| 124 | 进度看门狗停机 | `dec --stall-timeout` 在限定时间内没有收到函数发现、提升、结构化或输出阶段的任何心跳；打印 `[STALL] ... stopping immediately`，可选写出 `--stall-report`，然后退出。 |
| 6 | 严格 code-map 失败 | 设置了 `--strict-code-map`，且函数发现报告仍包含至少一条 `data`、`overlapping_code`、`sharedtail` 或 `anchor`。不加该开关时同样内容只是警告，退出码仍为 0。 |
| 130 | 被中断 | 运行中按下 Ctrl-C（`KeyboardInterrupt`）。 |

说明：

- 有 `MZ` 签名但 PE 头不可用的文件默认不算致命错误：加载器把整个文件平铺成单块
  blob、打印警告，命令仍可能以 0 退出；加 `--strict-pe` 才拒绝这次抢救并以 1 退出。
- `--strict` 只作用于 `dec`，且只在真正遇到未建模指令时中止。不加 `--strict`
  时同一条指令只给警告，继续输出。
- 单函数 `dec --timeout` 会为该函数输出 `// time budget exhausted` 加一条
  `return` 并打印警告，进程仍以 0 退出；反编译之前的函数发现超时则以 1 退出。
- `binrestore differ` 没有不一致时返回 0，即使部分函数被跳过；至少一个函数结果
  不一致或初始化失败时返回 1。目标文件缺失/无效以及编译器或 harness 构建失败
  会打印错误并以 1 退出。

## `differ --json` 行状态

JSON 表格中的 `result.status` 不是进程退出码，取值如下：

| 状态 | 含义 |
|---|---|
| `ok` | 两侧都跑完并完成比较（`agree` 为 64、32、16 或 8 位）。 |
| `skip` | 该函数未参与比较。`reason` 给出原因：`original_unprobeable`（原函数在探测输入上崩溃）、`known_unmodeled`（函数读取 SSE/x87 状态字，提升器只保留占位值）、`undefined_return`（没有指令写 `rax`），或两侧都超时。 |
| `timeout` | worker 在启动或计算阶段超过 `--timeout`，被父进程看门狗杀掉。 |
| `error`、`crash` | harness 无法启动，或还原代码抛异常、崩溃；计入不一致。 |

## `scripts/watchdog.py`

| 退出码 | 含义 | 触发原因 |
|---|---|---|
| 子进程 rc | 被包装命令结束 | 原样透传子进程自己的退出码（0、1、2、124 等都保持子进程的含义）。 |
| 124 | 无输出超时或静默停机 | 整整一个 `--interval` 内子进程 stdout/stderr 没有增长（`"reason": "no_output"`），或 `--stall-timeout` 到期时子进程没有任何输出（`"reason": "stalled_no_output"`、`"stopped": true`）；两种情况都会杀掉整棵进程树。 |
| 130 | 被中断 | 监视期间按下 Ctrl-C。 |
| 2 | 用法错误 | 选项错误、`--interval` 不是正数、`--stall-timeout` 为负，或 `--` 后面没有命令（argparse）。 |

`--report PATH` 在正常退出时写入 `{"status": "ok", "returncode": ...}`，间隔超时时
写入 `{"status": "timeout", "reason": "no_output", "phase": "watch", ...}`；立即静默停机
写入 `{"status": "timeout", "reason": "stalled_no_output", "stopped": true, ...}`。

## 验证与编译门脚本

`scripts/verify_*.py` 和 `scripts/compile_gate.py` 遵循同一约定：

- 0：全部检查通过。
- 1：至少一项检查失败，或预期的失败报告发现不一致。
- 2：argparse 用法错误。
- 用 `watchdog.py` 包装时，额外可能出现 124（卡死）与 130（中断），含义同上。