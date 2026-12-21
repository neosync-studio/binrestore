binrestore 0.5.3.4 Pro Preview

0.5.3.4 is a Pro Preview patch release dated 2026-12-22. It is research code,
not a stable product or finished release. This preview adds progress and
silence watchdogs for hung runs, fixes stack-frame, XMM, call-ordering,
floating-point comparison and 128-bit helper defects found by Linux ELF
adversarial testing, and makes the verify suite runnable on both Linux ELF and
Windows PE.

What changed

Progress watchdog and immediate stall handling
The dec command has a new --stall-timeout SECONDS option (default 120, 0
disables). Function discovery, lifting, structuring, naming and emission feed
a lightweight heartbeat. When no heartbeat arrives for the whole budget, a
background monitor prints a [STALL] no progress for ... during <phase>;
stopping immediately line, optionally writes JSON diagnostics with
--stall-report PATH, and exits 124. This stops a silent hung stage instead of
waiting forever.

scripts/watchdog.py also gained --stall-timeout SECONDS. Unlike --interval,
which checks at heartbeat ticks, this limit polls continuously and kills the
whole process tree immediately once the child has produced no output for the
configured time. It writes reason stalled_no_output and stopped true in its
report and exits 124.

Lifter and emitter fixes
- ELF PIC global load-modify-store snapshots the pointer-base load before the
  store instead of re-reading the updated slot; bump_g returns 100, not 101.
- 128-bit unsigned division helpers forward all four argument registers to
  __udivti3 and return the combined RAX/RDX pair instead of return
  __udivti3(); with missing arguments.
- x87 fld1/fldz keep the floating-point conversion when simplifying a
  constant Cast, fixing x87_loop returning 0 after a raw bit pattern was
  written into the long-double slot.
- Call results are materialised when RAX is reused or is not consumed
  immediately, preventing duplicate calls and late argument evaluation.
- Scalar XMM copies preserve 32/64-bit width, so float return copies are no
  longer widened to 128 bits and dropped.
- Stack frame fixes: br_frame no longer collides with a local array name,
  rsp_rel carries across blocks for red-zone locals, and rbp = rsp after
  sub rsp,N gets a frame large enough for the real local layout.
- Floating-point comparisons preserve unordered/NaN semantics through
  simplification and logical negation.
- Adversarial lifting and emitter fixes: 32-bit compare/setcc/cmov predicates
  ignore high argument bits; narrow partial-register stores evaluate old
  expressions once; recursive snapshots keep other registers' deferred
  values; indexed local arrays use a real frame object; extra callee-saved
  pushes shift stack argument offsets; loop structuring, signed division and
  narrow shift widths keep their operand widths.

Linux ELF regression portability
Existing sample fixtures and verify scripts were updated with platform export
macros, host-compatible compiler flags and ELF assembly directives. Two
sample/script sets that assumed Windows-only syntax now build and run on
Linux. New regression scripts cover adversarial lift and stack-frame cases,
128-bit division, loop structuring and signed division, partial-width shifts,
ELF edge semantics (five fixtures at -O0, -O1 and -O2) and the progress
watchdog. The tight worker budget in verify_differ_timeout was raised from
0.2s to 0.5s so host scheduling jitter does not turn a skip into a one-sided
timeout mismatch.

Regression coverage
- scripts/verify_progress_watchdog.py: 19 checks, 0 failed.
- scripts/verify_watchdog.py: 26 checks, 0 failed.
- scripts/verify_div128.py: 8 passed, 0 failed.
- scripts/verify_adv_regressions.py: ALL OK (adversarial lift and stack-frame
  regressions).
- scripts/verify_loop_structuring.py: 17 functions, 17 exact, 0 mismatches.
- scripts/verify_shift_widths.py: 4 functions, 4 exact, 0 mismatches.
- scripts/verify_elf_edge_semantics.py: five fixtures at -O0/-O1/-O2, PASS.
- scripts/verify_globals_materialize.py: 32 passed, 0 failed (including ELF).
- scripts/verify_x87.py: 348 runtime checks, 0 failures.
- scripts/verify_x87_long_double.py: 127 checks, 0 failures.
- scripts/verify_x87_fcmov.py: 120 checks, 0 failures.
- scripts/verify_stack.py: ALL OK (48/48).
- scripts/verify_sse_lanes.py: 22 passed, 0 failed.

Verification

Linux x86-64 (Ubuntu 22.04, GCC 11.4.0, Python 3.12.11). The final candidate
tree ran all 49 scripts/verify_*.py scripts with rc=0, selftest reported
38 passed / 0 failed and scripts/smoke.py reported ALL OK (10/10). Logs live
under out/verify/release_0.5.3.4/. Key regression totals: progress watchdog
19 checks / 0 failed, watchdog 26 / 0, div128 8 / 0, x87 348 / 0,
x87_long_double 127 / 0, x87_fcmov 120 / 0, stack 48 / 48, sse_lanes 22 / 0,
globals_materialize 32 / 0, adv_regressions ALL OK, loop_structuring 17 exact /
0 mismatch, shift_widths 4 exact / 0 mismatch, elf_edge_semantics five
fixtures at -O0/-O1/-O2 PASS and differ_timeout 17 / 0.

Final-tree log files (size in bytes, SHA256):
1196  66267B4602A89D87C4093802ADFCF2C401F3E7F6B0331D3779336FF9FC040F48  summary.txt
7019  A9F5DB640E0C2411CED3F9CE5F4F2B0C4DCA4B0CE4FE9CE8F86DB2725E888490  selftest.log
717   9D6C93AE7B982D58AC60337420E410288002C5FBE8217537432CA9D521BC979C  smoke.log
1000  BF77840B1C43B43C80F41FD19E6B7A8EB7B53001DEBF9271FE881A3D5673CF0D  verify_progress_watchdog.log
1154  ED506AEB2EFC51D87EEFABC15A8EC9E4D7AD830362DDF295063AAF4CF30463D2  verify_watchdog.log
549   76918C5F37BE25A5A075F2C2ED12D304368576DD4731131781A0A925BD0FFA2C  verify_differ_timeout.log

Windows PE runtime verification and the Windows compile gate were not rerun
for this candidate tree; this release's verification claim is Linux ELF plus
cross-platform fixture portability.

Release status

Version was bumped to 0.5.3.4 in pyproject.toml and src/binrestore/__init__.py;
README status lines, CHANGELOG and exit-code documentation were updated.
Source commit 2379949 is tagged v0.5.3.4.

Release artifacts

- binrestore-0.5.3.4-py3-none-any.whl, 201951 bytes, SHA256
  EC9D9C000DF3ED60B5F65273AA7BE33B9D35C1F09020C4AFE5E621E05EE431C1;
  installed into an isolated target directory, reports binrestore 0.5.3.4,
  contains progress.py, METADATA Version 0.5.3.4, and selftest reports
  38 passed / 0 failed.
- binrestore-0.5.3.4.tar.gz, 492280 bytes, SHA256
  DABA8FC1CED473C339478FB64BD2BCB144E73B016D6A135FB8A088AB5111D291;
  140 entries, includes the final source, docs, verify scripts including
  verify_progress_watchdog.py, and no out, dist, build or __pycache__ files.

Both artifacts were built from source commit 2379949, the commit tagged
v0.5.3.4. The release is published as a GitHub pre-release named binrestore
0.5.3.4 Pro Preview with these two assets. This artifact and verification
addendum was appended afterward on main and does not change the tagged code;
the sdist carries the earlier copy of this document.

Known limits

- This round's runtime verification was on Linux ELF with GCC; Windows PE
  verification was not rerun for this candidate tree.
- Rust and Python backends remain experimental and are not part of the native
  C runtime verification claim.
- AVX/MMX, SEH/C++ EH and TLS are not modeled; there is no struct, array or
  pointer type recovery; unmodeled instructions still require --strict or
  manual review.

[End of file.]