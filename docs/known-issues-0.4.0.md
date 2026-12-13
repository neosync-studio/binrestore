# Known issues in 0.4.0

Status: recorded during the 0.4.0 acceptance pass, not fixed. Two of the three
reproduce on the tagged tree; the third is reported with its observed symptoms
and a code-level explanation, not a minimal reproducer.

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

Fixes are planned for 0.4.1, one commit per issue, with a regression sample
each:

- scalar min/max: a prelude helper plus a differential check against the
  intrinsics, including the NaN operands;
- `int3`: keep scanning past a non-padding trap, warn with the dropped range,
  and make `--strict` treat it as a defect;
- batch output: unique paths by construction and a written-file count that is
  compared with the result count.
