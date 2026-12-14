# Expected failures in the compile gate

`scripts/compile_gate.py` compiles every emitted `.c` with `-Wall -Wextra -Werror`. On a real corpus a handful of files trip a diagnostic that is not a parsing defect, and without a whitelist every run of the gate ends red, which trains you to ignore it.

`scripts/expected_failures.json` lists those files. A failure is tolerated only when both the file name and the recorded diagnostic match; the gate prints `EXPECT <file> (<diagnostic>)` and counts it on the `expected` line of the summary.

```
python scripts/compile_gate.py libc.so.6 -n 3000
python scripts/compile_gate.py libc.so.6 -n 3000 --no-expected
```

## Current entries

Corpus: `libc.so.6`, glibc 2.35, x86-64 Linux, 2,611 emitted files.

| file | diagnostic | issue | why it is tolerated |
| --- | --- | --- | --- |
| `sub_f4543.c` | `unused-but-set-parameter` | #8 | The parameter is written once and never read again. The write stays because the register is still live for the caller under the SysV ABI; dropping it would change observable machine state. |
| `xdrrec_skiprecord.c` | `unused-but-set-parameter` | #8 | Same shape. The parameter takes a loaded field and only the load's side effect matters, exactly as in the original. |
| `ttyname_r.c` | `type-limits` | #8 | A 32-bit compare against a constant the recovered expression cannot reach, because the original sign-extends first. The compare is faithful; the warning is about a branch our casts made provably dead. |
| `sub_52f33.c` | `type-limits` | #8 | An unsigned compare against zero, produced by an original `test`/`jns` pair. The emitted condition matches the flags the original inspects. |

## Rules

* An entry must name a diagnostic. Without it the gate would tolerate any failure in that file, including a real syntax break.
* Removing an entry is the goal, not adding one. When the emit fix lands, delete the row in the same commit that fixes it.
* Every entry points at the GitHub issue that tracks the underlying behaviour.
