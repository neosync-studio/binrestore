# binrestore 0.5.1

0.5.1 is a correctness release for defects found by the Linux stress, edge and
dangerous-translation passes. No new instruction semantics; default output
changes only where the old output was wrong or failed `-Werror`.

## What changed

| Area | 0.5.0 | 0.5.1 |
| --- | --- | --- |
| Function scan cap | 20000 insn, silent truncation | 500000 insn, `truncated` flag, hard error |
| `unrolled` @ 0x10f9 | 3 lines, empty body | 99444 lines, 348930 insn |
| `d_div` O1 | `uint32_t rsi = 0` | both parameters, `a1 / a2` |
| Indirect `call [slot]` | target `(uintptr_t)(0)` | `(*(br_fn*)(...))(...)` |
| `--timeout` | no effect in lift | deadline in lift, comment body |
| Truncated ELF | warning, later `function not found` | refuse unless `--ignore-truncated` |
| `differ` on Linux | `__declspec`, `dlopen: invalid ELF header` | builds `.so`, 9 exact / 0 mismatch |
| libc `-Werror` | 110 / 2610 failed | 4 / 2610 failed |

## Verification

Windows, `D:\2x\.venv\Scripts\python.exe` (Python 3.14.8):

- `selftest`: 37 passed / 0 failed.
- 16 `scripts\verify_*.py`: all rc=0. Totals include 23/23 CLI edges,
  30/30 opt-copy, 27/27 string comments, 22/22 SSE lanes, 48/48 stack,
  13/13 recovery samples.
- `compile_gate.py out\stress\big_o0.dll ... -n 10000`: 521 files, 0 failed,
  280.9 s.
- `compile_gate.py out\stress\switch_stress_w.dll ... -n 10000`: 349 files,
  0 failed, 150.3 s.
- `notepad.exe --all --min-size 0`: 291 function `.c` + `binrestore_globals.c`
  + prelude; 11 of 293 file hashes change, all due to signed casts. Baseline
  refreshed.

Linux, `./.venv/bin/python` (Python 3.12.11, gcc 11.4):

- `selftest`: 37 / 37.
- `unrolled --timeout 0.2`: 15.5 s wall, comment body; full run 28.8 s,
  99444 lines.
- `differ danger_O0.so -n 30 --rounds 8 --cc gcc`: 10 eligible, 9 exact,
  0 mismatch.
- `truncated.so --all`: refused with `section data runs past the end of the
  file`.
- libc `gcc -std=gnu11 -Wall -Wextra -Werror -fsyntax-only`: 4 failed of 2610.

## Known limits

- `--timeout` starts at the lift, not at function discovery. `unrolled` still
  spends about 13 s in `analyze()` before the deadline applies.
- The remaining 4 libc failures: `sub_f4543` and `xdrrec_skiprecord`
  (`unused-but-set-parameter`), `ttyname_r` and `sub_52f33` (`type-limits`,
  narrow local compared with a wider literal).
- Indirect calls keep every argument register at the call site, so the call
  can carry extra arguments that the C ABI ignores.
- `differ` refuses cross-format input by design; run PE on Windows and ELF on
  Linux.
