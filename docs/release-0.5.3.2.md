binrestore 0.5.3.2 Pro Preview

0.5.3.2 is a Pro Preview patch release dated 2026-12-17. It is research code,
not a stable product or finished release. This preview fixes a silent x87
stack-slot aliasing defect reported after 0.5.3.1 and adds regression coverage
for the two-argument long double cases.

What changed

x87 stack-slot aliasing at -O1
At -O1 with two integer arguments converted to long double, gcc can reuse one
stack slot for two fild operations. The lifter kept deferred Load(AddrOf(slot))
expressions in the x87 stack and in other pending state; overwriting the slot
made both operands read the new value. fdiv2 was emitted as v1 / v1, fmul2 as
v1 * v1, and fsub2 as return 0, while -O0 was correct. The lifter now snapshots
any pending expression that mentions a stack slot before that slot is stored
or x87-stored again: affected registers, x87 stack entries, compare operands
and status-word expressions are materialized into fresh temporaries first.

Regression coverage
scripts/verify_x87_long_double.py now includes two-argument long long fixtures
fdiv2, fmul2 and fsub2 compiled at -O1, with --strict lifting, -Werror
compilation and ctypes runtime comparisons against the original library.

Verification

Windows source tree D:\2x_Projects, Python 3.14.8, zig cc. Logs live under
out/qa_final/release_0.5.3.2/.

- selftest: 38 passed / 0 failed.
- 36 scripts/verify_*.py scripts plus smoke.py: all exit code 0, no failures.
  smoke.py reports ALL OK (10/10). The complete run took about 27.1 minutes
  (suite start 03:17:43, end 03:44:49 local); verify_suite.log SHA256
  C5723F3DD13A5961650BD5CDA883E4667B8B0463EFDE615A2643575C69532302.
- verify_x87_long_double.py on Windows: 49 checks, 0 failures (compile-only
  path for the Linux ELF fixture; runtime comparison skipped on Windows).
- verify_differ_timeout.py: 17 passed / 0 failed.
- verify_x87.py: 348 runtime checks, 0 failures. verify_x87_status_word.py:
  33 checks, 0 failures. verify_x87_sw_compare.py: 11 checks, 0 failures.

Linux VM checks used the patched source tree on the pro branch with gcc 11.4
and the repository virtualenv. Results: verify_x87_long_double.py 127 checks /
0 failures, including 78 ctypes runtime comparison checks; recovered code
passed -Werror and --strict returned 0. fdiv2(7, 2) returned 3.5, fmul2(7, 2)
returned 14 and fsub2(7, 2) returned 5, matching the original library. Extra
-O0/-O1/-O2 probes of fdiv2, fmul2, fsub2, poly, chain, sum4, conv and ld_mix
ran 14 ctypes comparisons each with 0 mismatches. selftest 38/0, smoke 10/10,
and all 21 verify scripts runnable on Linux returned 0; the other 15 need
Windows PE fixtures or the Windows zig toolchain and were covered by the
Windows suite above.

- compile gate: scripts/compile_gate.py C:\Windows\System32\msvcrt.dll -n 3000
  completed with 1599 file(s), 0 failed, 0 expected in 684.2 s. Log:
  out/qa_final/release_0.5.3.2/compile_gate_msvcrt.log, 232 bytes, SHA256
  293CF5F8F391A1EEE59F3BF8212C8F408415111998329923BBD1E41B96E9E296.

Release artifacts

- binrestore-0.5.3.2-py3-none-any.whl, 175072 bytes, SHA256
  0D9F750B16C902D9652A00E9070E69A257DFD74596C4113D5719AA2C7A11D49B;
  installed into an isolated target directory, reports binrestore 0.5.3.2,
  27 wheel files with no docs or verify scripts, METADATA Version 0.5.3.2, and
  selftest 38 passed / 0 failed.
- binrestore-0.5.3.2.tar.gz, 428838 bytes, SHA256
  6AD4F7203E4E79764B8CD6E6A47E915BE90D2FC4DA3FFFBA386353DF88025A98.

Both artifacts were built from source commit 4ea073f, the commit tagged
v0.5.3.2. This artifact and verification addendum was appended afterward on
main and does not change the tagged code; the sdist carries the earlier copy
of this document. The release is marked as a pre-release and is named
binrestore 0.5.3.2 Pro Preview.

Known limits

The following items were reported as unchanged and are not fixed by 0.5.3.2:

- differ on ELF: 0 eligible, 12 skipped.
- d_isnan still folds to the constant parity expression.
- .rodata is still not materialized.
- zig -O1 ld_abs emits fcmovnbe st(0), st(1); fcmov remains unmodeled, while
  the gcc -O1 branch form lifts under --strict.
- All 0.5.3 known limits still apply: VEX/AVX and other unmodeled instructions,
  constant arrays and writable globals as zero placeholders, fistp rounding
  toward zero, and rust/py backends without an 80-bit type.