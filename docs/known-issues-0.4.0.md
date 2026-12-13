# Known issues in 0.4.0

Status: recorded during the 0.4.0 acceptance pass. All three are fixed in
0.4.1; the reproduction steps below are kept as the historical record.

## 1. SSE scalar min/max are unmodeled

`minsd`, `maxsd`, `minss`, `maxss` have no lifter handler.

    zig cc -target x86_64-windows-gnu -O2 -shared -o min.dll min.c
    binrestore dec min.dll --func min_sd --strict

gives

    Error: Strict mode enabled. Unmodeled instruction 'minsd' encountered at 0x180001004. Aborting.
    exit code 4

Without `--strict` the same function is recovered as `void min_sd()` with the
instruction left as a comment, so the double return value disappears. Tracked
in #1.

## 2. `int3` truncates a function without a warning

`funcs.py` ends the scan on `int3` even when the byte is not padding. A function
built as `int3` followed by `lea / add / pop / ret` is reported as three
instructions; the four after the trap are dropped and stderr stays empty.

    binrestore dis out\bugcheck_int3\int3.dll --addr 0x180001000 --count 8
    binrestore dec out\bugcheck_int3\int3.dll --func trap_mid --asm

Tracked in #2.

## 3. Batch output has no filename uniqueness check

`dec --all --out` builds each path from the function name and a substring test
for the start address. Nothing tracks already-used paths and the write uses
mode `"w"`, so a repeated path silently replaces the earlier file. A run that
reported 298 functions left 289 `.c` files, with `entry.c` missing and two
`o_exit` addresses sharing one file.

The naming logic alone does not collide on `msvcrt.dll` (1734 functions,
1734 unique names) or `ucrtbase.dll` (3937 / 3937), so the exact trigger is not
isolated yet. Tracked in #3.

## Scope

None of these change the default output of the documented gates: the 293-file
`notepad` baseline still matches, and the 20 switch fixtures are unaffected.
They matter for binaries that use scalar min/max, traps inside a body, or many
same-named symbols, which is exactly the kind of input an acceptance pass is
supposed to find.

## Resolution in 0.4.1

One commit per issue, with a regression sample each:

- scalar min/max: `fix(lift): model scalar min/max SSE instructions` adds the
  four helpers and a handler that keeps both operands alive. `--strict` now
  exits 0, the signature keeps `double` / `float`, and
  `scripts/verify_0_4_1.py` compares 2304 operand pairs against the intrinsics,
  including NaN, signed zero and equal operands.
- `int3`: `fix(funcs): keep scanning past int3` drops it from the terminator
  list, and `fix(funcs): stop at int3 runs, not single traps` keeps the
  alignment case working by requiring two adjacent padding bytes. A trap inside
  a body no longer truncates, while an `int3` run between functions still ends
  the scan and is no longer counted as an instruction.
- batch output: `fix(cli): give batch outputs unique paths` adds a shared path
  helper with a numeric suffix on collision and prints the number of files
  actually written. The same script drives colliding labels directly and checks
  the reported count against the files on disk.

