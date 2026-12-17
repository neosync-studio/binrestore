# binrestore 0.5.3

0.5.3 is a preview build dated 2026-12-17. It closes the defects found by the
post-0.5.2 test pass and the engineering gaps tracked since then: process-tree
timeouts, differ classification, register-base jump tables, 64-bit and x87
read-only folding, a heartbeat watchdog, and exit-code documentation.
Research code, not a product; every known gap below is still a gap.

## What changed

| Area | 0.5.2 | 0.5.3 |
| --- | --- | --- |
| `differ` hang | worker deadline only; a ctypes loop could hang for 58 minutes | parent kills the whole process tree (`taskkill /PID <pid> /T /F` on Windows, `killpg(SIGKILL)` on POSIX) and returns a structured timeout row with `where=start\|compute` |
| `differ` skips | original-side crash, status-word placeholder and stale `rax` counted as mismatch | skipped as `original_unprobeable`, `known_unmodeled`, `undefined_return`; a fault on our side still fails |
| `differ` eligibility | `--min-size 16` rejected every `-O2` pure integer function | default `--min-size 0`; the eight-function probe went from 0 eligible to 6 eligible, 6 exact, 0 mismatch |
| Jump tables | `MAX_CASES` 4096, register-base tables unresolved | register-base and guard-matched tables, index masks, `MAX_CASES` 65536; a 20000-case gcc switch emits 20000 `case` lines in about 7 s at 144 MB peak on Linux |
| Read-only data | 8/16/32-bit loads only, XMM merge buckets started at zero | 64-bit scalar loads and 80-bit x87 constants fold (`br_f80_bits`); XMM buckets seed from their float parameter |
| x87 | stack and status word mostly unmodeled | register stack survives block boundaries; status-word compare (`fcom`/`fnstsw`/`sahf` and masked `C0/C2/C3`) is modeled; NaN-safe condition negation |
| Names and codegen | reserved builtin collisions, `setjmp` clobbers, narrowed cast drops 64-bit type | 513 measured GCC builtin names reserved, `volatile` after `returns_twice`, casts widen after truncation, duplicate globals removed |
| Discovery | misaligned walks swallowed functions silently | two-pass discovery with byte ranges, code-map report (`data`/`overlapping_code`/`sharedtail`/`anchor`), `--strict-code-map` exits 6, `.init_array` seeded |
| Watchdog and docs | no long-run heartbeat or exit-code reference | `scripts/watchdog.py` kills tree after one silent interval (124), scripts exit-code tables in `docs/exit-codes.md` and `docs/exit-codes.zh-CN.md` |

### Instructions and lifting

- Modeled `bsr` and `tzcnt`; `bsr` returns zero on a zero source (the only value
  the model can state without inventing one), `tzcnt` is exact.
- Modeled `bsf`, `shld` / `shrd` with `cl`, `bswap` as a read-modify-write,
  `ah`/`bh`/`ch`/`dh` high-byte semantics, `notrack` branch prefixes, `imul`
  overflow flags for `jo`/`jno`, and `hlt` as `br_fastfail(0xd)`.
- `sar` goes through width-specific helpers that preserve the sign bit, and
  `__mulhi_s*` returns unsigned so a later `shr` does not shift the sign in.
- x87 stack survives block boundaries; `fnstsw %ax` reads the status word, not
  the control word; `fcom`/`fcomp`/`fucom`/`fucomp` populate `C0/C2/C3`, and the
  `fnstsw`+`sahf` triple folds into one flag-setting compare.
- `switch (x & 7)` recovers its eight cases; an unresolved indirect jump is
  reported as unmodeled instead of becoming a fabricated call.
- Read-only 8/16/32/64-bit integer loads, 32/64/80-bit floating operands and
  128-bit bitwise masks fold to image bytes or `br_f32_bits` / `br_f64_bits` /
  `br_f80_bits`; imported slots, writable/executable sections and relocated
  ranges are refused.

### Differ, discovery and CLI

- `differ` runs each job in a fresh worker, classifies start-phase vs
  compute-phase timeouts, and uses `--min-size 0` by default. On `msvcrt.dll
  -n 3000 --min-size 0` the summary moved from `19 eligible, 15 exact,
  3 mismatch` (exit 1) to `17 eligible, 15 exact, 0 mismatch, 1 skipped`
  (exit 0), with the remaining two functions counted under static skips.
- `differ` skips `atol` (the original faults on the probe pointer), `_statusfp`
  (reads an unmodeled status word) and `_CrtSetDbgBlockType` (a bare `ret` with
  no write to `rax`); these no longer appear as red mismatches.
- Function discovery records claimed byte ranges, drops `skipdata` bytes from
  instructions and call graphs, and keeps shared tails separate. `--strict-code-map`
  turns any `data`, `overlapping_code`, `sharedtail` or `anchor` finding into
  exit code 6. `--no-prologue-scan` disables the heuristic fallback.
- Decompilation failures and truncated functions are reported as warnings, not
  counted as recovered files; `compile_gate.py` counts a placeholder or an empty
  output folder as a failure.
- `scripts/watchdog.py` checks liveness and stdout/stderr growth every
  `--interval` seconds (600 default), prints the English popup
  `Still running, please do not close.` when output grows, kills the process
  tree when a full interval is silent (exit 124), and writes a JSON report with
  `--report`. `scripts/verify_watchdog.py` pins 20 checks.

## Verification

Windows release regression, 2026-12-17, Python 3.14.8, `D:\2x\.venv\Scripts\python.exe`,
zig cc. Every log lives under `out/qa_final/release_0.5.3/`:

- `selftest`: 38 passed / 0 failed (9.3 s).
- 35 `scripts/verify_*.py` scripts: all rc=0, no failures. The suite was wrapped
  in `scripts/watchdog.py --no-popup --interval 600`; the report is
  `{"status": "ok", "returncode": 0, "elapsed": 1824.1, "interval": 600.0}` and
  the watchdog printed the `still running` heartbeat at 600 s, 1200 s and
  1800 s without killing the run.
  `verify_suite.log` SHA256
  `085E4D608C61C536267C878035A808FE29A581891AC91FC8EDFB0DA9F340FF14`.
- `verify_expected_failures.py`: 10 passed / 0 failed (414.3 s inside the suite).
- `verify_differ_timeout.py`: rc=0 inside the suite (18.7 s); the earlier
  full-load 16/1 did not reproduce.
- `compile_gate.py C:\Windows\System32\msvcrt.dll -n 3000`:
  `msvcrt 1599 files 0 failed 514.9s`, `OK: 1599 file(s), 0 failed, 0 expected`.
  `compile_gate_msvcrt.log` SHA256
  `ABEB01E0706D18FE819C301E42C58855469516D88F091EA7D0376E45F3BCE626`.
- `scripts/smoke.py`: `ALL OK (10/10)`. `smoke.log` SHA256
  `EA2A053A1327269D1D7DDA00E6D60C6970061C7374EBBFA799B6F50C48DB3ABC`.
- Real DLL scan, `msvcrt.dll`: 1859 functions in 11.9 s, 0 structurer timeouts,
  0 decompile errors, 1 unmodeled instruction in 1 mnemonic (`je`).
  `scan_msvcrt_053.txt` SHA256
  `8BB5732AF434CF90AE46D815AB23F53407E5DF9DB53A38C28B168205AD611893`.
- Real DLL scan, `ucrtbase.dll`: 4294 functions, 0 structurer timeouts,
  0 decompile errors, 1108 unmodeled instructions across 106 mnemonics (top:
  `vmulsd` 120, `vfmadd213sd` 98, `vmovsd` 82, `vaddsd` 64, `vsubsd` 63,
  `vmovdqa` 62, `vmovq` 60, `vmovapd` 49, `vmovd` 47, `vfmadd231sd` 32).
  `scan_ucrtbase_053.txt` SHA256
  `92C00F2A041B936984F0273E18BE7037D0FF0416D196311F54DD8BDB6BD10A7A`.

Linux results recorded earlier in the 0.5.3 fix cycle (code unchanged since,
apart from the version string and documentation): `selftest` 38/38;
`verify_codegen_diff.py` 24 checks / 0 failures / 21 shapes with gcc 11.4;
`verify_watchdog.py` 20 checks / 0 failures on both Windows and Linux. A full
Linux rerun was not repeated after the Windows-only release preparation.

## Known limits

- 4 compile-gate expected failures remain whitelisted in
  `docs/expected-failures.md` (issue #8): `sub_f4543.c`, `xdrrec_skiprecord.c`,
  `ttyname_r.c`, `sub_52f33.c`. They are tolerated only when both the file name
  and the recorded diagnostic match.
- `ucrtbase.dll` still leaves 1108 unmodeled instructions across 106 mnemonics,
  mostly VEX/AVX (`vmulsd`, `vfmadd213sd`, `vmovsd`, `vaddsd`, `vsubsd`,
  `vmovdqa`, `vmovq`, `vcomisd` and related forms); `msvcrt.dll` still leaves
  one (`mbsrtowcs` at `0x1101060eb`, `je`).
- Known unmodeled semantic gaps not closed in this build: a second `jcc` in the
  same block (`ucrtbase sub_18007b8f4` and neighbours), `bsr` does not set ZF
  (`ucrtbase sub_180005b5c` at `0x1800060fa`), `vcomisd; je` (`ucrtbase x_tan`
  at `0x180030ac9`, plus the `x_expf` / `x_log` / `x_log10` / `x_pow` /
  `x_tan` family), and a second-level jump table (`ucrtbase sub_18000f070` at
  `0x18000f0ec`).
- Constant arrays, string tables, relocation pointers and writable globals are
  still zero placeholders. `fistp` assumes round-toward-zero. `bsr` on a zero
  source returns 0. 32-bit PE, MMX, SEH, TLS, AVX and AVX-512 are unmodeled.
  `--lang rust` and `--lang py` have no 80-bit x87 type.
- `differ` still covers pure integer functions only; functions that dereference
  pointers have no memory model in the harness and are screened out.
- Several `scripts/verify_*.py` fixtures build Windows DLLs with
  `__declspec(dllexport)` and do not run on Linux as-is; making them portable is
  separate work.
- Exit code 3 is shared by two unrelated causes: an unsalvageable damaged image
  header (`BadImage`) and a failed `--llm` enhancement pass. Both are listed in
  `docs/exit-codes.md`; scripts that distinguish them must inspect stderr.