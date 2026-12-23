binrestore 0.5.3.5 Pro Preview

0.5.3.5 is a Pro Preview patch release dated 2026-12-24. It is research code,
not a stable product or finished release. This preview closes the remaining
Linux ELF SysV long double ABI and stack-frame defects found by adversarial
differential testing, hardens low-memory error handling, and adds the
corresponding platform regressions.

What changed

SysV long double and indirect-call ABI
Long double arguments and return values now keep 80-bit width through stack
slot analysis, x87 loads/stores, arithmetic, comparisons and negation.
Function-pointer calls returning long double in ST0 are recognized, including
tail forwarders, two consecutive calls, forwarding through two function
pointers and calls through global function-pointer tables. The decoder no
longer marks closed x87 live values as dead before an indirect call, and the
table-target probe uses relocation addends to recover a consistent signature
and return type from executable pointer tables.

Stack frames and ELF call arguments
Frame recovery now accounts for extra callee-saved pushes, caller stack slots
that overlap live locals, frameless push rbp layouts, red-zone locals and
incoming stack slots whose first observable use is in a later basic block.
Stack-slot scanning stops at the current basic block boundary, so a tail jump
cannot inspect bytes from the next function. PLT-local GOT symbols resolve to
local definitions, exported tail thunks are no longer discarded as import
thunks, and stack-protector epilogues do not steal RAX from an XMM0 float or
double return.

Emitter, optimizer and safety fixes
Scalar SSE moves and min/max helpers preserve bit patterns; mixed integer and
floating-point argument order, 32-bit compare/setcc/cmov predicates, partial
width stack stores, signed division, narrow shifts and loop structuring keep
their operand widths. Single-use temporaries without calls are folded into
the following statement to reduce generated temporaries. Emitted C avoids
float bitwise operators, constant division by zero and returning a local
frame address under -Werror. MemoryError now keeps its diagnostic and exits
with code 1 instead of falling through a generic handler and spinning.

Watchdog and verification
The in-process progress watchdog uses a POSIX interval signal on the main
thread, avoiding a second background thread and allocator arena under tight
memory limits. New Linux regression scripts cover long double arguments and
indirect calls, SysV ABI and stack layout, exported indirect tail thunks,
stack-canary returns, adversarial rounds two through four, emitter safety and
memory-error reporting.

Verification

Linux x86-64 with GCC and Python 3.12. The release candidate tree ran 56
scripts/verify_*.py scripts with rc=0, selftest reported 38 passed / 0 failed
and scripts/smoke.py reported ALL OK (10/10). Logs live under
out/verify/release_0.5.3.5/. The three zig-dependent scripts verify_abi.py,
verify_recovery.py and verify_stack.py hang in this cloud host environment and
were not part of this run.

Final-tree log files (size in bytes, SHA256):
1599  6CBB21F4D4A81EB67833446EB51ABF1192332CB0F6815AC2AB7FDE7D373206A8  summary.txt
6937  BA428EDF401B0425BA9925A959E674F5C4027042ED9D937569168703980EE9E3  selftest.log
717   E736198591A57D68DCD0993A6FBBDC42B96C4DAA267E6A85474E889F951860FD  smoke.log
1050  8637419FE96E396BE223AC841BD839F220D2CD4E65934965CD0912958CC9A35B  verify_progress_watchdog.log
1154  ED506AEB2EFC51D87EEFABC15A8EC9E4D7AD830362DDF295063AAF4CF30463D2  verify_watchdog.log
51    98CBC5BBD5B41C2880DA720F2D17C4813F4CD79529CB0F3E9177DC3F06B574B2  verify_elf_long_double_indirect.log

Release status

Version bumped to 0.5.3.5 in pyproject.toml and src/binrestore/__init__.py;
README status lines and CHANGELOG were updated. Source commit 5510371 is
tagged v0.5.3.5.

Release artifacts

- binrestore-0.5.3.5-py3-none-any.whl, 228194 bytes, SHA256
  1E659A3360E798F3FE4761DF4B9F610B5F611D2F3B3A0A80C0581577231C3C11;
  installed into an isolated target directory, reports binrestore 0.5.3.5,
  contains progress.py, METADATA Version 0.5.3.5, and selftest reports
  38 passed / 0 failed.
- binrestore-0.5.3.5.tar.gz, 520884 bytes, SHA256
  F87C4032F6A832D92E3EE16DE2C46C955452AF9DA75C3867EB9A654A1A096915;
  144 entries, includes the final source, docs and verify scripts including
  the new long double regressions, with no out, dist, build, __pycache__ or
  egg-info entries.

Both artifacts were built from source commit 5510371, the commit tagged
v0.5.3.5. The release is published as a GitHub pre-release named binrestore
0.5.3.5 Pro Preview with these two assets. This artifact and verification
addendum was appended afterward on main and does not change the tagged code;
the sdist carries the earlier copy of this document.

Known limits

- Runtime verification was Linux ELF with GCC; Windows PE runtime verification
  and the Windows compile gate were not rerun for this candidate tree.
- Pure tail-forwarding functions with no local x87 use still rely on the
  machine-level ST0 pass-through and heuristic signature recovery.
- Rust and Python backends remain experimental and are not part of the native
  C runtime verification claim.
- AVX/MMX, SEH/C++ EH and TLS are not modeled; there is no struct, array or
  pointer type recovery; unmodeled instructions still require --strict or
  manual review.

[End of file.]
