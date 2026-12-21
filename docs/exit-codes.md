# Exit codes and result statuses

Scripts can rely on the process exit status of `binrestore` and of the helper
scripts. This page lists every code the tools return and what causes it.

## `binrestore` CLI

| code | meaning | causes |
|---|---|---|
| 0 | success | The command finished. A per-function `dec --timeout` overrun, an individual function that could not be decompiled, `xref` finding no reference, or `differ` with no eligible / only skipped functions is reported as a warning or message and still exits 0. |
| 1 | operation failed | A truncated image without `--ignore-truncated`; `--strict-pe` rejecting an unusable PE header (`StrictRejection`); an unmapped address in `dis` or `xref`; a function that is not found or no function matched in `dec` / `graph`; function-discovery `--timeout` (`DiscoveryTimeout`); `MemoryError`; an unexpected exception; a `selftest` failure; a `differ` mismatch or a differ setup failure. |
| 2 | usage, path or format error | Argument parsing errors from argparse; negative `--limit`, `--timeout` or `--max-len`; `--llm` without `BINRESTORE_ALLOW_REMOTE=1` or without an API key; an unsupported file format or a non-x86-64 target (`UnsupportedFormat`); an input file that does not exist (`FileNotFoundError`). |
| 3 | damaged image or failed LLM pass | A damaged image header that cannot be salvaged (`BadImage`, typically a broken ELF; a PE with unusable headers is mapped as a flat image with a warning by default, and `--strict-pe` turns that into exit 1); an error inside `--llm` enhancement after the code was lifted (`LLM enhancement failed`). |
| 4 | strict unmodeled instruction | `dec --strict` met an instruction the lifter does not model and aborted with `Error: Strict mode enabled... Aborting.` |
| 124 | progress watchdog stop | `dec --stall-timeout` saw no heartbeat from discovery, lifting, structuring or emission for the whole budget; it printed a `[STALL] ... stopping immediately` line, optionally wrote `--stall-report`, and exited. |
| 6 | strict code-map failure | `--strict-code-map` was set and the discovery report still contains at least one `data`, `overlapping_code`, `sharedtail` or `anchor` finding. Without that flag the same findings are warnings and the exit code stays 0. |
| 130 | interrupted | Ctrl-C (`KeyboardInterrupt`) during the run. |

Notes:

- A PE whose headers parse as `MZ` but are otherwise unusable is not a fatal
  error by default: the loader maps the file as one flat blob, prints a warning,
  and the command can still exit 0. `--strict-pe` refuses that salvage and
  exits 1.
- `--strict` only applies to `dec`, and it aborts only when an unmodeled
  instruction is actually reached. Without `--strict` the same instruction is a
  warning and output continues.
- A per-function `dec --timeout` writes `// time budget exhausted` plus a
  `return` for that function and prints a warning; the process still exits 0.
  A discovery timeout before decompilation exits 1.
- `binrestore differ` returns 0 when there is no mismatch, even if some
  functions were skipped; it returns 1 when at least one function disagrees or a
  setup error occurs. Missing or bad targets and compiler/harness failures are
  printed and exit 1.

## `differ --json` row statuses

The `result.status` field in the JSON table is not a process exit code. It is
one of:

| status | meaning |
|---|---|
| `ok` | Both sides ran and the result was compared (`agree` is 64, 32, 16 or 8 bits). |
| `skip` | The function was not compared. `reason` gives the cause: `original_unprobeable` (the original side crashed on the probe inputs), `known_unmodeled` (the function reads an SSE/x87 status word the lifter keeps as a placeholder), `undefined_return` (no instruction writes `rax`), or a timeout on both sides. |
| `timeout` | The worker exceeded `--timeout` during startup or computation and was killed by the parent watchdog. |
| `error`, `crash` | The harness could not start, or the lifted code raised or crashed; counted as a mismatch. |

## `scripts/watchdog.py`

| code | meaning | causes |
|---|---|---|
| child rc | wrapped command finished | The child's own exit code is passed through unchanged (so 0, 1, 2, 124, ... mean whatever the child means). |
| 124 | no-output timeout or stall | One full `--interval` passed with no growth on the child's stdout/stderr (`"reason": "no_output"`), or `--stall-timeout` expired while the child produced no output (`"reason": "stalled_no_output"`, `"stopped": true`). In both cases the whole process tree was killed. |
| 130 | interrupted | Ctrl-C while watching. |
| 2 | usage error | Bad options, `--interval` not a positive number, negative `--stall-timeout`, or no command after `--` (argparse). |

`--report PATH` writes `{"status": "ok", "returncode": ...}` on a normal exit
and `{"status": "timeout", "reason": "no_output", "phase": "watch", ...}` on an
interval timeout. An immediate `--stall-timeout` stop writes
`{"status": "timeout", "reason": "stalled_no_output", "stopped": true, ...}`.

## Verification and gate scripts

`scripts/verify_*.py` and `scripts/compile_gate.py` follow one convention:

- 0: all checks passed.
- 1: at least one check failed, or an expected-failure report found a mismatch.
- 2: argparse usage error.
- `watchdog.py` wrapped around one of them adds 124 (stuck) and 130
  (interrupted) as described above.