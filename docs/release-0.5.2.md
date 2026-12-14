# binrestore 0.5.2

0.5.2 closes the five defects the 0.5.1 test report left open, one GitHub issue
each. No new instruction semantics. Default `dec` output is byte-identical:
the two behaviour changes are a PE that used to be salvaged silently and a
`--timeout` that now also bounds discovery.

## What changed

| Issue | Area | 0.5.1 | 0.5.2 |
| --- | --- | --- | --- |
| #4 | `MemoryError` | `error: MemoryError:` and nothing else | names the stage and the knob to turn |
| #5 | `differ` timeout | one-sided timeout counted as mismatch, rc=1 | original also timed out ⇒ `[SKIP]`, rc=0 |
| #6 | Damaged PE header | flat fallback, rc=0, one warning | unchanged by default, refused under `--strict-pe` |
| #7 | `--timeout` | lift only; scan unguarded | deadline armed in `analyze()`, scan aborts |
| #8 | libc `-Werror` | 4 / 2610 red on every run | whitelisted by file and diagnostic |

### #4 `MemoryError` carries no message

`MemoryError` has an empty `str()`, so the generic handler printed a bare
`error: MemoryError:`. It is caught separately now:

```
error: MemoryError: out of memory during decompilation. Try reducing --max-funcs or processing smaller files.
```

Exit code stays 1, and a `MemoryError` raised deep inside a handler reaches the
same place.

### #5 two-sided timeouts are not mismatches

`d_rec` at O2 becomes a loop; a random 64-bit argument makes it run about 2^64
iterations, and the original and the recovered code are equally stuck. `differ`
counted that as a mismatch and exited 1 even though every comparable input
agreed.

The original is now run alone over the same inputs first. If it also overruns
the budget:

```
[SKIP] function d_rec timeout on both sides (0x13a0)
```

The function lands under `skipped` and does not touch the exit code. Only
one-sided slowness still fails, with the message naming which side was slow.
The instruction screen also stopped treating `nop` alignment padding as a memory
access, which had been excluding every padded loop.

### #6 `--strict-pe`

Default behaviour is unchanged: an `MZ` file whose NT header cannot be read is
mapped as one flat blob at `0x400000` with the existing loader warning. With
`--strict-pe` the loader raises instead, the CLI prints `error: ...` naming the
reason and the flag, and exits 1 without writing output. A PE that parses is
loaded the same way with or without the flag.

### #7 `--timeout` now covers discovery

On the 348930-instruction `unrolled` sample, 13 of 14.9 seconds were spent
scanning, all of it before the budget was consulted once. `FunctionFinder` now
ticks a deadline every 64 recorded instructions and every discovery pass, and
`Decompiler.analyze(timeout=)` arms it. An overrun stops the run:

```
error: timeout exceeded during function discovery
```

Exit code 1, no partial output. A scan that gives up drops its half-claimed
finder, so a retry on the same instance matches a fresh one function for
function. The per-function budget keeps working independently.

### #8 compile-gate whitelist

`scripts/expected_failures.json` lists four libc files with the diagnostic that
is tolerated and the reason it is tolerated. The gate matches on file name and
diagnostic both, prints `EXPECT <file> (<diagnostic>)`, and counts them on the
`expected` line. Anything unlisted still fails; `--no-expected` ignores the file
entirely. Reasoning per entry is in `docs/expected-failures.md`.

## Verification

Windows, `D:\2x\.venv\Scripts\python.exe` (Python 3.14.8, zig cc):

- `selftest`: 38 passed / 0 failed.
- 21 `scripts\verify_*.py`: all rc=0, 319 checks. New: `verify_memory_error` 6,
  `verify_differ_timeout` 11, `verify_strict_pe` 17, `verify_timeout_discovery`
  13, `verify_expected_failures` 15.
- `verify_limits` was updated: a 1e-9 s budget now stops in discovery
  (rc=1) instead of producing a comment body (rc=0), so its budget checks moved
  to the new stop point and the write case uses a budget with room.

Linux, `./.venv/bin/python` (Python 3.12.11, gcc 11.4):

- `selftest`: 38 / 38.
- 7 platform-independent scripts: 78 checks, all pass (`demangle` 11,
  `differ_timeout` 11, `expected_failures` 15, `lang` 5, `memory_error` 6,
  `strict_pe` 17, `timeout_discovery` 13). The other 14 scripts build samples
  from `__declspec(dllexport)` sources and are Windows-only, unchanged from
  0.5.1.
- `differ danger_O2.so -n 30 --rounds 8 --cc gcc --timeout 5`: 7 eligible,
  5 exact, 0 mismatch, 2 skipped, rc=0. Before this release the same command
  reported `1 mismatch(es)` and rc=1.

## Known limits

- The Windows-only verify scripts still fail to build their samples on Linux;
  making them portable is separate work.
- `differ` refuses cross-format input by design: run PE on Windows, ELF on
  Linux.
- `MemoryError` is reported, not recovered from: a run that exhausts the
  address space still ends, it just says why now.
- `--strict-pe` only covers a PE whose headers cannot be parsed. A truncated
  section is still governed by `--ignore-truncated`.