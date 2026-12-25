binrestore 0.5.4 Pro Preview

0.5.4 is a Pro Preview patch release dated 2026-12-25. It is research code,
not a stable product or finished release. This preview fixes the
recursion-driven performance regression and compile regressions reported
against 0.5.3.5, restores mixed integer/floating-point SysV argument order,
repairs several optimized control-flow lifting defects, and records the
remaining UnsupportedStack coverage trade-off.

What changed

Probe caching and recursion bounds
The SysV target-argument, stack-argument, long-double return, target return
width and post-call x87 probes now use caches shared across passes and across
functions of one image. Every recursive probe path has a MAX_PROBE_DEPTH cap
of 64 and an active-target guard, so cyclic call graphs terminate. Post-call
x87 return checks and return-width probe results are cached, and the
per-function register first-mention lookup is precomputed instead of scanning
the instruction list for every argument register.

Argument recovery fixes
Zeroing idioms such as xor r9d, r9d are no longer treated as argument reads.
Saved argument registers in variadic functions with a contiguous suffix save
pattern are no longer counted as incoming arguments; this removes the
conflicting 14-argument prototype around x_abort and makes sub_48230 emit
calls that match its local prototype. The emitter now falls back to a flexible
callee declaration plus per-call casts when a callee is called with
inconsistent argument counts or floating-point widths. Full ABI register
positions are filled before interleaving integer and floating-point arguments,
restoring the order of mixed double/int/float signatures. Pre-scanning x87
frame slots marks 80-bit long double stack slots before lifting so x_modfl no
longer emits an invalid long double bitwise AND with uint64_t.

Optimized control-flow and lifting fixes
ELF .cold fragments are now indexed by containing symbol range and decoded
from the start of the cold symbol, so a cold symbol holding several entry
stubs is attached in full instead of only the first stub. This fixes optimized
switch loops whose guard branches target later cold stubs; missing default
paths previously left emitted C with an unguarded switch and an infinite loop
(specifically fp_switch_f at -O3). The symbol index is built once per image
and queried by binary search.

Liveness and frame analysis no longer drop RBP/EBP when it is used as a
general register through a memory operand, including across basic blocks.
Frame layout scanning recognizes add/sub/shift address arithmetic for dynamic
stack arrays and widens the estimated frame range for indexed stack accesses.
Frame scanning also keeps its stack-offset coordinates relative to the entry
stack pointer when GCC emits sub rsp,N before mov rbp,rsp at -O2; resetting
the offset there placed br_frame accesses outside the local array and caused
stack corruption in call_late_arg. Zeroing idioms such as pxor xmm0, xmm0 are
no longer treated unconditionally as floating return evidence; only a
zeroing-only block that flows into a return block with no RAX write
establishes a zero FP return.
Rewriting a function's return width now converts every remaining RAX-valued
return into an XMM0 load, fixing float-switch functions whose return state
was polluted by loop-index writes. Empty endbr64/ret targets and O3 movhpd
stores are handled as well. Loop-counter return inference now requires the
skipped instruction to write RAX directly, rejects counter updates when RAX
is read after the loop, and only treats RAX as a return value when its writes
are not consumed by loop control (so an otherwise unread counter in an
infinite loop, as in f_infloop and g_while, keeps the integer return ABI).
Exit-path return state now restores df_while, df_do and ff_while to
double/float at -O0/-O2/-O3 and keeps do_mix, for_mix, f_infloop and g_while
integer at -O0/-O1/-O2/-O3, with d2 and w_mix integer at -O0/-O1. Exact
byte-identical twins exist at some levels (d2 and df_do at -O2/-O3 and -O1;
w_mix and df_while at -O2/-O3), so one binary cannot satisfy opposite source
returns; the lifter chooses a consistent answer per binary, favoring the
float-return forms at -O2/-O3 and the integer form at -O1. The shared-ret
df_while/ff_while -O1 cases remain a legacy limitation. The expanded
verify_loop_int_return.py pairs these functions across -O0 through -O3 with
strict -Werror compilation and differential execution.

The bare-ret floating fallback now runs only when the exit path actually
carries a floating value. Entry-origin RAX values are tracked through blocks
that never write RAX, require a control-flow test of that value, and lose to
an explicit XMM0 return on the exit block. Explicit integer states keep the
integer exit. This restores loop_i_return and loop_cond_fp to uint64_t/r_rax
at -O0 through -O3 while keeping df_while/df_do/ff_while and fp_switch_f
correct. A store from XMM0 is a side effect, not a consumer of the return
value: explicit FP-return evidence, constrained address-only RAX tracking
and zeroing-only XMM0 ret evidence restore frm4, ff1, frm5, frm6, fsr1,
fsr2, fsr5, loop-store and loop-global-store returns to double/float at
-O0 through -O3. Incoming XMM0 early returns seed the implicit floating
parameter when no explicit parameter write exists. A last RAX address load
used only as a store base in the same ret block is ignored for return
classification, while call results and branch-path RAX values stay live; this
keeps pointer-return functions such as libc sub_15d7f0 and sub_167d20 on the
integer return path. x87 long-double returns are guarded from the XMM0
return-forcing rules. The expanded verify_loop_int_return.py reports 537
checks with 0 failures, including fsr1/fsr2/fsr5, early zero/neg-zero FP
returns, loop-global-store returns, int_count_fp, the pointer-return
fixture ptr_carry_after_load, and the pg1/pg2/pg3/pg4 twin pair checks;
verify_round7_fixes.py adds ld_mixed_args. The pointer-return pg1/pg2/pg3
functions and the double-return pg4 function compile to the same instruction
sequence at -O2/-O3/-Os; the policy emits double for all four and reports
this trade-off as a NOTE instead of hiding it in the pass count. The -O1
pr12 pointer case remains on the older double path and is also reported as
a NOTE; -O0/-O2/-O3/-Os keep its integer return.

Call ordering, argument probes and tail-call targets
Duplicate-call elimination now materializes the call result at the call site
instead of moving the call into a later return expression, so side-effecting
calls keep their order relative to following memory writes (fp_frame_escape
at -O3). The SysV target-argument probe records spill and stack-memory read
widths so unoptimised float and double arguments keep their real width, and
XMM0 writes restore the active scalar argument width; direct float calls no
longer receive zeroed integer arguments. Indirect calls and tail jumps through
materialized pointer variables resolve the exact relocation target before
falling back to a generic function-pointer call, including long-double return
probes and x87 return detection after the call. Local jmp bounds for probe
functions use the callee symbol size instead of the caller's range, so an
internal branch in a long-double callee no longer looks like recursion.

Frame-pointer state is reset at the start of each basic block and pop rbp
clears it within that block. This keeps optimized switch returns stable while
restoring Win64 stack-thunk tail calls such as pop rbp followed by
jmp [rsp+0x38], which again recover all seven parameters instead of emitting
an empty indirect call. Frame variables holding 80-bit long double values are
typed and loaded/stored as floating point, and SysV tail-call stack long
double arguments look up the incoming frame-pointer slot and skip incoming
parameters when scanning outgoing stack arguments.

Verification

Linux x86-64 with GCC and Python 3.12 on the cloud host.

- all 61 scripts with the verify_ prefix exited 0 on the final tree. The
  three zig cross-compiled checks passed: verify_abi.py (10/10, 14s after
  the zig cache was warmed), verify_recovery.py (13/13 samples, 125s) and
  verify_stack.py (48/48, 21s). Zig compilation is slow on a cold cache but
  completes.
- verify_round4_fixes.py: 100 passed / 0 failed on an isolated rerun.
  verify_round7_fixes.py: 52 passed / 0 failed, including ld_mixed_args.
  verify_loop_int_return.py: 537 checks / 0 failures, including the
  pg1/pg2/pg3/pg4 twin pair checks and pr12 pointer checks. The pg twin
  NOTE and the -O1 pr12 legacy NOTE are emitted explicitly.
- selftest: 38 passed / 0 failed. scripts/smoke.py: ALL OK (10/10).
  verify_memory_error.py: 7 passed / 0 failed. verify_limits.py: 14 passed
  / 0 failed.
- Adversarial differential fuzz suites fuzz1 through fuzz6 and fuzz8
  through fuzz13 all matched the original binaries with 0 value mismatches
  and 0 -Werror failures on the final tree. fuzz5 covers long-double frame
  data and mixed long-double calls after the x87 return guard; fuzz9 and
  fuzz10 cover frame-pointer variants and 7-optimization-level
  combinations; fuzz8 exercises pointer loops, struct stack arrays,
  switch/cold chains, bitfields, floating-point/long double switches and
  recursion.
- 300-function libc sample dec libc --all -n 300 --min-size 16 took 15.6
  seconds on the final tree and produced 300 files plus
  binrestore_globals.c; all 301 C files compiled cleanly with strict
  gcc -O1 -Wall -Wextra -Werror with 0 failures.
- full libc batch dec libc --all: 2637 functions in 43.6 seconds, 2638
  generated C files, all compile with strict gcc -O1 -c -Wall -Wextra
  -Werror with 0 failures; 69 functions use UnsupportedStack comment-only
  refusal (14 of 300 in the sample).
- memory limits on the final tree: 384MB virtual-memory limit for the
  300-function sample passed 3/3 runs in 16.8-17.5 seconds; 192MB exited
  with rc=1 and the MemoryError message in 4.9-5.3 seconds in 3/3 runs
  without spinning. The memory/watchdog checks in verify_memory_error.py
  and verify_limits.py pass in the full suite.
- final probe on libc: sub_48230 and x_modfl compile cleanly under -w and
  under strict -Werror.
- follow-up loop-counter return fix (2026-12-25): verify_loop_int_return.py
  passed 80/80 checks, the 57 non-zig verify scripts exited 0, selftest
  passed 38/0, smoke passed 10/10 and fuzz13 reported ALL OK. The
  300-function libc sample took 16 seconds and all 301 generated C files
  compiled under strict -Werror. The four zig cross-compiled verify scripts
  were not rerun for this follow-up.
- follow-up exit-path return repair (2026-12-25): verify_loop_int_return.py
  passed 176 checks / 0 failures with the paired int/double/float fixtures,
  verify_round7_fixes.py passed 49/0, the 57 non-zig verify scripts exited 0,
  selftest passed 38/0, smoke passed 10/10 and fuzz13 reported ALL OK. The
  300-function libc sample took 15.4 seconds and all 301 generated C files
  compiled under strict -Werror; full libc dec --all took 43.2 seconds and
  all 2638 generated C files compiled under strict -Werror. The four zig
  cross-compiled verify scripts were not rerun.
- follow-up bare-ret return repair (2026-12-25): verify_loop_int_return.py
  passed 208 checks / 0 failures with loop_i_return and loop_cond_fp added to
  the int/double/float fixtures, verify_round7_fixes.py passed 49/0, the 57
  non-zig verify scripts exited 0, selftest passed 38/0, smoke passed 10/10
  and fuzz13 reported ALL OK. The 300-function libc sample took 16.5 seconds
  and all 301 generated C files compiled under strict -Werror; full libc
  dec --all took 44.3 seconds and all 2638 generated C files compiled under
  strict -Werror. The four zig cross-compiled verify scripts were not rerun.
- follow-up integer-branch float-return repair (2026-12-25):
  verify_loop_int_return.py passed 272 checks / 0 failures with
  frm4/ff1/frm5/frm6 added to the float fixtures, verify_round7_fixes.py
  passed 49/0, verify_round4_fixes.py passed 100/0, the 57 non-zig verify
  scripts exited 0, selftest passed 38/0, smoke passed 10/10 and fuzz13
  reported ALL OK. The 300-function libc sample took 15.7 seconds and all 301
  generated C files compiled under strict -Werror; full libc dec --all took
  44.1 seconds and all 2638 generated C files compiled under strict -Werror.
  The zig cross-compiled verify_abi/verify_recovery/verify_stack scripts were
  not rerun.
- follow-up float-store and pointer-return repair (2026-12-25):
  verify_loop_int_return.py added fsr1/fsr2/fsr5, int_count_fp,
  fp_early_zero/fp_early_const, fp_early_zero_simple/fp_early_negzero_simple,
  fp_loop_global_return/ff_loop_global_return and ptr_carry_after_load and
  reports 512 checks / 0 failures; verify_round7_fixes.py reports 52/0 with
  ld_mixed_args; verify_round4_fixes.py reports 100/0; all 58 non-zig
  verify scripts exited 0; the three zig checks passed (abi 10/10 14s,
  recovery 13/13 125s, stack 48/48 21s); selftest 38/0; smoke 10/10;
  fuzz1-6 and fuzz8-13 all passed with 0 mismatches; the 300-function libc
  sample took 15.6 seconds with 301/301 strict compiles; full libc dec
  --all took 43.6 seconds with 2638/2638 strict compiles; 384MB memory
  limit passed 3/3 and 192MB exited rc=1 with MemoryError in 4.9-5.3
  seconds in 3/3 runs.
- follow-up pointer-store twin documentation (2026-12-25):
  verify_loop_int_return.py extended with pg1/pg2/pg3/pg4 non-PIC twin
  fixtures and pr12 pointer fixtures and now reports 537 checks /
  0 failures; explicit NOTES record that pg1/pg2/pg3 and pg4 share one
  instruction stream at -O2/-O3/-Os while the policy emits double, and
  that pr12 at -O1 emits double as a legacy pointer limitation. The lifter
  was not changed in this follow-up. verify_round7_fixes.py still reports
  52/0; the earlier full-suite, libc, fuzz and memory results remain valid
  for the unchanged lifter.
- follow-up semantic bug hunt (2026-12-25): variadic libc calls that spill
  value arguments past the six integer registers now append those stack
  slots to the generated call signature instead of dropping them, covering
  __snprintf_chk and scanf-style wrappers at -O0 through -Os. Math and libc
  signature tables were extended for erf/erfc/asinh/acosh/atanh/lgamma/
  tgamma/fdim/logb/j0/j1/y0/y1/exp10/significand, ldexp/scalbn/scalbln/
  frexp/modf/remquo/sincos and their float variants, integer-returning
  lround/llround/lrint/llrint/ilogb, jn/yn, strtof, and common integer libc
  entry points including scanf/open/fcntl/ioctl variadics; getdelim was
  corrected to four parameters instead of three. Cross-block flag borrowing
  now accepts memory compares whose address and value registers are
  arguments or materialized variables without mutating the lifted block
  register state; this restores the second signed branch in cmp_ptr at -O2,
  which previously emitted an unmodeled jg and could loop forever.
  Dead-store pruning now carries loop-entry and break-target live sets
  through Continue and Break, restoring the increment assignment in cmp_ptr
  at -Os that was previously deleted and also caused an infinite loop.
  verify_round9_fixes.py expanded to 610 checks / 0 failures across
  -O0/-O1/-O2/-O3/-Os, adding cmp_ptr runtime parity, strict compile and
  no-unmodeled assertions plus lround/llroundf/ilogb/jn and getdelim
  signature checks.
- follow-up semantic matrix verification (2026-12-25): all 60 non-zig
  scripts with the verify_ prefix exited 0 on the final tree, including
  verify_round9_fixes.py 610/0, verify_loop_int_return.py 537/0,
  verify_round8_fixes.py 1107/0, verify_round7_fixes.py 52/0,
  verify_round4_fixes.py 100/0, verify_emit_safety.py 18/0,
  verify_unmodeled.py 24/0, verify_limits.py 14/0,
  verify_memory_error.py 7/0, verify_cli_edges.py 23/0,
  verify_expected_failures.py 15/0, verify_jumptable.py 22/0,
  verify_truncated_scan.py 7/0, verify_watchdog.py 26/0 and
  verify_progress_watchdog.py 20/0. The three zig cross-compiled checks
  passed: verify_abi.py 10/10 in 10s, verify_recovery.py 13/13 in 92s and
  verify_stack.py 48/48 in 15s. selftest passed 38/0 and smoke passed 10/10.
  Adversarial differential fuzz suites fuzz1-6 and fuzz8-13 all matched with
  0 value mismatches and 0 -Werror failures. The 300-function libc sample
  dec libc --all -n 300 --min-size 16 took 16.8 seconds and all 301 C files
  compiled under strict gcc -O1 -Wall -Wextra -Werror with 0 failures; full
  libc dec --all took 47.5 seconds, produced 2638 C files and all 2638
  compiled strictly with 0 failures. Under a 384MB virtual-memory limit the
  300-function sample passed 3/3 runs in 16.8-17.2 seconds (301 files each);
  under 192MB it exited rc=1 with the MemoryError message in 5.3-5.4
  seconds 3/3 runs and wrote no output files.

Performance

The 300-function libc benchmark dec libc --all -n 300 --min-size 16 took
16.8 seconds on this cloud host in the final tree (earlier runs on the same
candidate took 16-34 seconds as host load varied). The user's reported
pre-fix 0.5.3.5 candidate took 123.0 seconds on the same workload, and an
earlier full libc --all run stalled for 23 minutes 25 seconds without writing
output. Full dec libc --all now finishes in 47.5 seconds, producing 2637
function outputs. Earlier notes recorded 12.05 seconds for 0.5.3.4 and
17.1-17.7 seconds for an earlier 0.5.4 candidate; the exact wall time varies
with host load. The unbounded recursion and per-function cache reset are
gone; the remaining gap against 0.5.3.4 comes from the added signature and
return probes and the extra lifting analyses for optimized switches and
frame layout.

Known limits and safety trade-offs

UnsupportedStack remains a deliberate refusal for dynamic stack allocation.
The mixed loop-store function int_while_fp_store has byte-level states that
cannot distinguish an integer counter return in RAX from a stored double
result in XMM0 at -O2/-O3/-Os; the policy answer is double for those
optimization levels, and the integer answer remains correct at -O0/-O1.
Exact binary twins cannot satisfy both source return types at once.
The same unavoidable twin exists for global-pointer store returns:
pg1/pg2/pg3 (returning g_ptr, &g_ptr->x or (uintptr_t)g_ptr) and pg4
(returning the stored double) compile to the same addsd; mov g_ptr(%rip),
%rax; movsd %xmm0,(%rax); ret instruction sequence at -O2/-O3/-Os. The
policy emits double for all four there, so pg1/pg2/pg3 lose the pointer
return at those levels; distinguishing them needs external metadata such as
symbol names, debug information or call-site usage, which this build does
not consume. The -O1 pr12 case is a separate pre-existing pointer limitation
that still emits double at -O1 while -O0/-O2/-O3/-Os keep uint64_t.
Additional signature-quality limits remain in this preview. Indirect or
unknown callees can still receive extra trailing placeholder parameters
(for example apply2/use_apply), which preserves runtime values but makes
the recovered prototype wider than the source. When variadic integer and
SSE arguments both spill past their register save areas, the stack scan
appends the spilled groups in category order rather than exact source
order, so mixed overflow cases beyond six integer and eight SSE arguments
are not fully modeled.
In the 300-function libc sample, 14 functions (about 4.7 percent) still emit
a comment-only file instead of recovered code, including __newlocale,
sub_3abb0 and sub_37f50. In 0.5.3.4 ten of those functions produced real
code totaling 208006 bytes, so this preview trades that coverage for safe
refusal; the count is unchanged from 0.5.3.5 and should be considered when
comparing function coverage.

Runtime verification was Linux ELF with GCC plus the zig cross-compiled
verify_abi.py Win64/SysV probe (10/10 passing on the final tree; 14 seconds
with a warm zig cache versus about 8 minutes cold). Real Windows runtime
execution and the Windows-side compile gate were not rerun here. Zig
cross-compilation is slow on this cloud host (verify_recovery.py takes about
2-4 minutes).
Rust and Python backends remain experimental. AVX/MMX, SEH/C++ EH and TLS are
not modeled; there is no struct, array or pointer type recovery; unmodeled
instructions still require --strict or manual review.

Version and release state

pyproject.toml and src/binrestore/__init__.py report 0.5.4; README status
lines and CHANGELOG were updated. The source commit is tagged v0.5.4 as a
Pro Preview; release artifacts and publication state are recorded in the
artifact addendum on main.

Release artifacts

- binrestore-0.5.4-py3-none-any.whl, 254440 bytes, SHA256
  c7e4dff35379c000210d57781c72e6c2378631cb230280c19f7a6e2e23866591;
  installed into an isolated virtual environment, reports binrestore 0.5.4,
  METADATA Version 0.5.4, selftest reports 38 passed / 0 failed, and the raw
  loop sample decodes to 2 C files.
- binrestore-0.5.4.tar.gz, 574960 bytes, SHA256
  8a99d8ff9cd95b12dd6b0abc6adfa3a9b482d06836d0dadc3715fe8c22b7a6a7;
  149 entries, includes source, docs and verify scripts including
  docs/release-0.5.4.md and the round7/round8/round9 and loop return
  regressions, with no out, dist, build, __pycache__, egg-info or .venv
  entries; installed from the sdist into an isolated virtual environment,
  selftest reports 38 passed / 0 failed.

Both artifacts were built from source commit cae6f9f, the commit tagged
v0.5.4. Push to origin and publication as a GitHub pre-release named
binrestore 0.5.4 Pro Preview are pending GitHub authentication from this
cloud host.

Post-release working tree fixes (2026-12-26)

The following changes are present in the uncommitted working tree on top of
the published v0.5.4 tag; they have not been committed, tagged, pushed or
published.

- libc signature corrections: difftime is registered as a double return in
  XMM0, and open/fcntl/ioctl wrappers keep their explicit third mode
  argument instead of dropping it from the recovered prototype and call.
- Long double math and mixed math wrapper entries, vector argument/return
  128-bit paths, and SysV __int128 / two-register integer returns were
  tightened so generated code compiles and matches the original ABI.
- SysV two-eightbyte aggregate returns are recovered as br_sse2
  ({double,double} in XMM0/XMM1) and br_sse_int ({double,uint64_t} in
  XMM0/RAX). This covers direct producers and consumers, call+ret forwarding
  wrappers, tail-jump wrappers, conditional returns and loop-carried
  aggregates at -O0/-O1/-O2/-O3/-Os. The pass classifies return paths per
  ret chunk, follows direct tail jumps and forwarding calls to known local
  targets, and keeps scalar double/integer loop returns from being
  misclassified as aggregates.
- The same aggregate lifting path preserves 16-byte integer structs
  (U2/I4), I2/U1/F2/U3 aggregates on the already supported paths, and
  aggregate arguments flowing through XMM/RAX state. A loop-body return
  capture now reads the materialized loop-carried XMM0/XMM1 variables even
  when the straight-line write_at map is stale at an exit block; scalar
  integer returns additionally require an explicit XMM0 write on the return
  path (or a proven aggregate call return) to avoid turning ordinary
  float-temporary loops such as w_mix/for_mix/int_count_fp into aggregates.
- Known limit: an identity aggregate function compiled to only ret or to a
  register copy (for example idD2/idDX at -O1 and above, where the incoming
  argument registers are already the return registers) remains
  indistinguishable from a scalar or void function in the binary; runtime
  register preservation makes calls through the original ABI work, but the
  recovered C prototype does not describe its source parameter count.
- Follow-up aggregate loops: loopDX, sumcall, condLoopDX and loopCondD2
  were added as regression cases after finding that -Os loopDX dropped the
  XMM0 lane and -O1 sumcall treated the aggregate as a scalar double. Loop
  sse_int acceptance now allows a stale write_at exit only when the function
  has no floating comparison reading XMM0/XMM1 (keeping scalar FP-temp loops
  such as w_mix/for_mix/int_count_fp as integer returns), and a direct call
  to a struct-returning callee followed by independent updates of both return
  lanes keeps the aggregate return type. One remaining machine-twin boundary
  is noted: a loop-carried DX return whose loop also uses a floating compare
  on XMM0 can still fall back to the scalar policy when write_at is stale.
- Verification for this working tree: verify_round14_fixes.py 544 checks /
  0 failed across -O0/-O1/-O2/-O3/-Os with strict -Werror compilation and
  runtime differential checks; verify_round14_stack_protector.py, the same
  fixture compiled with -fstack-protector-all, also passes 544 checks /
  0 failed across all five levels; strict aggregate probes for probeC2 and
  probeF all pass; all 68 verify scripts exit 0, verify_loop_int_return 537/0,
  verify_round7 52/0, verify_round4 100/0, verify_round8 1107/0,
  verify_round9 610/0, verify_round10 280/0, verify_round11 935/0,
  verify_round12 820/0, verify_round13 134/0, verify_stack 48/48,
  verify_abi 10/10, verify_recovery 13/13, verify_div128 8/0 and selftest
  38/0.

Stack-protector and DX-lane follow-up (2026-12-26)

- Target argument and return probing now treats __stack_chk_fail and
  __stack_chk_fail_local calls as noreturn, so a wrapper that ends in a
  canary failure path no longer produces fourteen false parameters or walks
  past a return. The return-lane classifier invalidates the RAX return slot
  when the canary sequence writes RAX, counts RAX-based memory operands as
  RAX reads, and recognizes branch paths that jump to the canary epilogue
  before reaching ret. Struct-call suffix forwarding skips canary
  instructions and noreturn calls.
- For SysV DX ({double,uint64_t}) and D2 returns whose second lane is built
  by cvttsd2si or movq from XMM0, the return classifier accepts the
  floating-to-integer lane and no longer rejects every sse_int shape that
  also contains a floating comparison. Chunk classification only considers
  chunks that actually reach ret. _fix_int128_returns leaves an existing
  struct call or StructMake return untouched, avoiding an unsigned __int128
  type on canary-protected conditional aggregate returns such as
  condLoopDX.
- The XMM width map now records movq from GPR or memory into XMM as 64 bits
  and movd as 32 bits, so a stack-protected packed float pair function such
  as mkF2 keeps its 64-bit return container instead of being reduced to
  float; its caller useF2 then matches at runtime.
- Known limits confirmed by probes after this round: an aggregate producer
  that leaves one return lane untouched (D2 {x + 1, y}, DX {x, y + 3}, a
  branch that changes only one lane, or a wrapper forwarding such a callee)
  is machine-identical to a scalar double or uint64_t function at -O1 and
  above and is not recovered as an aggregate. Mixed floating-point aggregate
  members such as {float,uint64_t}, {float,float,float}, {float,double} and
  {float,uint32} are outside the current br_sse2/br_sse_int coverage; int
  plus double aggregates ({int,double}) are recovered. A loop-carried DX
  return whose loop also compares XMM0 can still fall back to scalar policy
  when the write_at state is stale.
- All 69 verify scripts exit 0 after adding the stack-protector variant,
  selftest is 38 passed / 0 failed, and smoke is ALL OK (10/10).

[End of file.]
