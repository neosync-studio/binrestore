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
- Verification for this working tree: verify_round14_fixes.py 604 checks /
  0 failed across -O0/-O1/-O2/-O3/-Os with strict -Werror compilation and
  runtime differential checks; verify_round14_stack_protector.py, the same
  fixture compiled with -fstack-protector-all, also passes 604 checks /
  0 failed across all five levels; strict aggregate probes for probeC2 and
  probeF all pass; all 69 verify scripts exit 0, verify_loop_int_return 537/0,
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

Stack alignment push and SSE stack-slot follow-up (2026-12-26)

- GCC -Os stack-alignment push/pop pairs are recognized by matching the
  pushed slot with a later pop before the first ret. Such a push no longer
  counts as a read of an incoming argument register, removing the three
  false integer parameters on wsin_cond and wdiff_cond at -Os. A push that
  passes a stack argument is cleaned with add rsp rather than pop and still
  counts as a real argument read (verified with a seven-argument wrapper).
- The x87 stack-slot prescan now marks only slots touched by real x87
  memory mnemonics (fld/fst/fild/fist and x87 arithmetic/comparison).
  Capstone reports 16 bytes for comisd -0x8(%rbp),%xmm0, which previously
  marked a plain SSE double stack slot as an 80-bit long double and made
  -O0 conditional double returns read zero; comisd/ucomisd and SSE scalar
  operands are excluded while the prescan still tracks push/sub/lea stack
  offsets so long-double stack arguments remain intact.
- Canary detection now also marks a RAX canary-save load that precedes a
  fs:0x28 check across a basic block boundary, so -Os -fstack-protector-all
  conditional double returns are recovered as double instead of returning
  the canary difference. Noreturn calls are ignored by the float-return
  scratch write tracking and return-slot classifier, and a stack temp
  holding a canary expression no longer blocks rewriting a proven float
  return to XMM0.
- Added wsin_cond, wsinf_cond and wdiff_cond to verify_round14_fixes.py and
  verify_round14_stack_protector.py across -O0/-O1/-O2/-O3/-Os.
- Verification after this round: verify_round14_fixes.py 604 checks /
  0 failed, verify_round14_stack_protector.py 604 checks / 0 failed,
  verify_loop_int_return.py 537/0, verify_elf_canary_return.py PASS, all 69
  verify scripts exit 0, selftest 38 passed / 0 failed, smoke ALL OK (10/10).

Mixed aggregate, vector and complex ABI follow-up (2026-12-26)

- Mixed SysV aggregate returns and arguments are now recovered across
  {double,int}, {int,double}, {int,float}, {float,int}, {float,float,float},
  {double,long,double}, {double,double,double} and {long,long,long}, including
  structs passed on the stack together with extra register arguments and
  hidden sret pointers. The O3 12-byte F3 return probe no longer rejects a
  struct because a low-lane write was mistaken for a scalar float return.
- 128-bit vector arguments and returns (v2d/v4f/v2l/v4i) are recovered through
  direct calls, tail jumps and forwarding wrappers. The XMM width scan records
  scalar fallbacks while continuing to look for high-lane vector evidence,
  probes packed operand reads and copy sources, keeps scalar bit masks out of
  the vector classification, and treats direct vector call results as vector
  returns. Scalar values packed into a vector call no longer become an
  unrelated vector reinterpretation.
- Complex float and double helpers now carry correct return widths and libgcc
  __mulsc3/__divsc3 signatures, fixing complex wrappers at -Os and above.
- Overlapping 128-bit stack slots used by mixed aggregate locals no longer
  alias the wrong stack variable at -O3 (wtakeD3).
- The string movsd mnemonic (rep movsd) is routed to string lifting before the
  SSE movsd/move handling, so a rep copy emits memcpy instead of a single
  4-byte scalar copy. SysV stack-argument probing now forwards integer and
  float stack categories across direct tail jumps, and outgoing stack argument
  slots filled by memcpy or other memory writes are reloaded from frame slots
  instead of being passed as zero. This fixes tail-thunk wrappers such as
  wtakeL5 and wtakeD3 at -Os.
- Added verify_round15_fixes.py covering mixed aggregates, vectors, complex
  wrappers, 128-bit stack overlap, rep movsd tail-thunk forwarding and strict
  -Werror compilation with runtime differential checks: 234 checks / 0 failed
  at each of -O0/-O1/-O2/-O3/-Os (1170 checks total).
- Verification after this round: all 70 verify scripts exit 0 (the timing
  sensitive verify_differ_timeout.py 17/0 and verify_watchdog.py 26/0 pass when
  run without parallel load), verify_round14_fixes.py 604/0 and
  verify_round14_stack_protector.py 604/0, verify_round15_fixes.py 234/0 per
  optimization level, selftest 38/0, smoke ALL OK (10/10), and the temporary
  hunt16/hunt17/hunt18 harnesses pass across all five optimization levels.

Stack-protector-all hardening follow-up (2026-12-26)

- Under -fstack-protector-all, fs:0x28 canary setup and checks now mark
  every general-purpose register used to hold, store and compare the canary,
  not only RAX. Canary scratch writes no longer look like incoming argument
  reads or high halves of 128-bit returns, including across blocks.
- The x87 stack-slot prescan no longer treats a comisd/ucomisd stack operand
  as an 80-bit slot; SSE scalar stack slots keep their double/float width at
  -O0.
- -Os stack-alignment push/pop epilogues are ignored when classifying return
  registers, so conditional double returns after calls keep XMM0.
- Cross-block XMM argument liveness is carried along CFG edges through
  stack-protector cold blocks, and structure returns are classified before
  scalar float-return fixing.
- A stack-allocated aggregate argument copied by rep movsd from the incoming
  argument area is detected by the SysV stack-argument probe and lifted as a
  stack parameter instead of a zeroed local frame slot. This fixes takeL5 and
  wtakeL5 at -Os with -fstack-protector-all. Three-operand imul no longer
  marks its destination register as an incoming argument read.
- verify_round15_fixes.py also runs the full fixture with
  BR_STACK_PROTECTOR=all; all five optimization levels report 234 checks /
  0 failed (1170 checks total) with -fstack-protector-all.

Stack-canary float target probe follow-up (2026-12-26)

- Cross-function float-return probing now ignores stack-canary bookkeeping
  instructions identified by _canary_set_from_insns. Previously a canary
  reload and compare through RAX after the real XMM0 result made the target
  probe classify a stack-protected double or float function as returning an
  integer, so callers emitted extern uint64_t declarations and dropped call
  results or used wrong types in secondary wrappers at -O1 through -Os with
  -fstack-protector-all.
- Added verify_round16_fixes.py covering canary-protected float and double
  target probes, secondary wrappers that do arithmetic on the recovered
  result, register-exhausted SysV aggregate arguments, and nine-float stack
  spills. It passes with and without -fstack-protector-all across
  -O0/-O1/-O2/-O3/-Os: 45 checks per variant and level (450 total), 0 failed.

Indirect aggregate-return call and global pointer slot follow-up (2026-12-26)

- Indirect calls through local or global function pointers that return a
  16-byte SysV aggregate ({double,double} in XMM0/XMM1, or the INTEGER+SSE
  pair in XMM0/RAX for both field orders) now emit a typed function pointer
  cast instead of assigning a uint64_t call result to a br_sse2 or
  br_sse_int temporary. Indirect callees with a known aggregate return type
  select matching br_fn_sse2 and br_fn_sse_int slot typedefs so strict
  -Werror compilation no longer rejects the call with -Wcast-function-type.
- Indirect call resolution follows a loaded GOT slot through relocated data
  pointer variables to the executable relocation target. Calls through
  global function pointers such as gsd/gis/gfp now recover the real callee
  signature and aggregate return lanes instead of falling back to scalar
  return inference and register-wide parameter guessing; the previous
  fourteen-parameter prototypes and dropped second return lane are gone.
- Added verify_round17_fixes.py covering local and global pointer calls for
  D2, {double,long}, {long,double} and scalar double returns under strict
  -Werror compilation and runtime differential checks. With and without
  -fstack-protector-all across -O0/-O1/-O2/-O3/-Os it reports 56 checks per
  variant and level (560 total), 0 failed.

Indirect slot, function-pointer parameter and tail aggregate follow-up (2026-12-26)

- Function-pointer table resolution now follows a GOT slot whose relocation
  points to a relocated data table and then scans that table for executable
  entries. Calls through indexed global tables such as garr[i] recover the
  target signature and aggregate return lanes instead of falling back to a
  scalar return and register-wide parameter guessing. Table scans are bounded
  by symbol_sizes when available, so a GOT slot pointing at a single pointer
  variable is not misread as a multi-entry table of neighboring globals.
- Tail-jump indirect calls whose recovered call expression already carries an
  aggregate ABI kind now set the enclosing function aggregate return type at
  -O2/-O3/-Os, so a D2-returning tail wrapper emits br_sse2 instead of double
  and strict compilation succeeds.
- Unknown indirect calls through function-pointer parameters now recover
  aggregate returns from post-call register use: reading XMM1 before writing
  it selects sse2, while scalar XMM0 plus live RAX selects sse_int. The RAX
  reuse check follows successor blocks, so a scalar-style wrapper whose
  INTEGER lane is consumed only after a conditional branch is still
  classified as sse_int instead of returning a stale pointer value.
- A call memory operand with a constant field offset through a loaded global
  pointer now resolves the exact relocation slot. A struct with two distinct
  function-pointer fields chooses mkSD for field zero and mkIS for field
  eight, instead of treating the whole struct as an ambiguous table or
  dropping to scalar double plus register-wide argument seeding.
- The ABI cast argument type for br_v16_from_bits is now br_v16 instead of
  uint64_t. At -O3 a local function-pointer array can build its address with
  punpcklqdq and pass the packed XMM slot as br_v16; the previous cast emitted
  a uint64_t parameter and failed strict compilation.
- Unknown indirect sse2 detection now follows XMM1 reads into successor
  blocks, matching the CFG-wide RAX check for sse_int. Struct pointers loaded
  through a global pointer variable or returned by a helper keep the second
  aggregate lane when consumed only after a conditional branch.
- Field-slot resolution now replays straight-line materialized register
  assignments and follows nested relocation pointer chains, covering a global
  struct pointer that points to another global struct before the field call.
- Added verify_round18_fixes.py covering struct-field calls, indexed global
  and local function-pointer arrays, function-pointer parameter calls with
  direct and tail returns, local struct calls with conditional lane use,
  global struct-pointer chains and helper-returned struct pointers, and
  strict -Werror compilation plus runtime differential checks. With and
  without -fstack-protector-all across -O0/-O1/-O2/-O3/-Os it reports 96
  checks per variant and level (960 total), 0 failed.

[End of file.]

Round nineteen fixes conditional tail dispatch, stripped table bounds and
stripped helper discovery. In a conditional table selection such as choosing
one of two function-pointer arrays before an indexed tail call, -Os moves the
table base into a merge-block register; predecessor source tracing now
resolves the indirect jump and call targets from each incoming definition
instead of emitting an unmodeled void wrapper. Stripped ELF pointer tables
that start at a constant offset from a section base, or that are reached
through nested relocation pointers, now preserve every offset when locating
slots. When symbol_sizes is absent, table scans stop at the first entry whose
probed SysV return ABI differs from the starting entry, so contiguous tables
with different function-pointer signatures no longer contaminate each other's
candidate sets and aggregate return types stay intact. Stripped ELF binaries
now parse .eh_frame CIE/FDE records to seed function starts and ranges, and
PE x64 binaries read .pdata runtime function entries into the same unwind
range list. Direct tail jumps to lower static helper addresses and forward
direct tail jumps past the next known entry anchor also seed call targets,
covering binaries built without unwind tables whose helper would otherwise be
cut short at an anchor boundary and lose its body. This makes stripped shared
libraries emit definitions for their sub_<addr> helpers and startup init_array
thunks, so strict -Werror compilation and shared linking without unresolved
symbols both succeed. New regression script verify_round19_fixes.py covers 225
runtime differential checks across stripped and unstripped builds, with and
without -fstack-protector-all, at -O0/-O1/-O2/-O3/-Os, plus 8 checks per level
for stripped binaries built without unwind tables (4540 checks total, 0
failed).

Round twenty fixes complex libc ABI, 128-bit indirect returns, conditional
function pointer recovery and stripped helper metadata. Complex libc entry
points such as cexp, cexpf, clog, csqrt, cpow, cabs and their siblings were
previously absent from the libc signature table, so they were emitted as
scalar double calls and their imaginary lane was lost. Double complex calls
now use two SSE arguments and the br_sse2 XMM0/XMM1 return pair; float complex
calls keep the packed 64-bit SSE slot as a raw floating value so both halves
survive; scalar complex functions such as cabs/carg/creal/cimag carry their
real return widths. Indirect calls returning unsigned __int128 now select the
new br_fn_u128 typedef and cast through an unsigned __int128 function pointer,
preserving the RDX high half instead of truncating to uint64_t. Two-operand
imul is included in target argument probing as a read-modify-write operation,
so umul and uadd probe signatures match and table/conditional 128-bit calls
resolve. Conditional function pointer selections built with cmov or if/else
merge stores are followed through materialized variables and predecessor
blocks, and table bases stored into registers before an indexed load are
inlined into the address expression; this restores target addresses for both
calls and tail jumps, including at -O0 with stack protector. Stripped code
globals now receive discovered sub_<addr> names instead of undeclared g_<addr>
references, and discovered function sizes are recorded in symbol_sizes so ABI
probes on stripped static helpers no longer stop at the first ret and misread
complex results such as cdmul/__muldc3. XMM parameter width probing now checks
whether the incoming register was already written before probing a call
argument width, fixing complex float spill paths at -Os where __mulsc3 had
made the second packed float argument look like a 32-bit scalar. Finally,
80-bit x87 stores into pending outgoing stack slots update both push halves,
so long double wrapper arguments under -fstack-protector-all at -Os no longer
pass zero in place of the first long double. A trailing fstp st(0) in an
unreachable canary-failure path is now modeled as a pop instead of an
unmodeled warning. New regression script verify_round20_fixes.py covers 108
runtime differential checks per variant across stripped and unstripped
libraries, with and without -fstack-protector-all, at -O0/-O1/-O2/-O3/-Os
(2160 checks total, 0 failed), with strict -Werror compilation and shared
linking without unresolved symbols.

Verification after this round: all 75 verify scripts exit 0, including
verify_round20_fixes.py (2160 checks / 0 failed), verify_round19_fixes.py
(4540 checks / 0 failed), verify_round14_fixes.py (604 checks / 0 failed),
verify_round14_stack_protector.py (604 checks / 0 failed),
verify_round15_fixes.py (234 checks / 0 failed per optimization level),
verify_abi.py (10/10), verify_recovery.py (13/13 samples),
verify_stack.py (48/48) and verify_elf_sysv_abi.py / verify_elf_sysv_stack.py
(both PASS); selftest reports 38 passed / 0 failed and smoke reports
ALL OK (10/10).

Round twenty-one fixes complex return shuffles, thunk and GOT dispatch,
stack-protector scalar masks and weak ELF imports. At -O0 a complex return is
copied through XMM0/XMM1 and RAX/RDX with register aliasing; freezing exact
variable aliases before a register is overwritten and protecting the written
value in XMM writes keeps both lanes intact for lc_clog and mixed complex
wrappers. Function discovery now resolves chains of local tail-jump thunks to
their final target, and calls, function-pointer tables and conditional selects
use that resolved target for signature probes, extern declarations and data
pointers. GOT slots for imported functions are modeled as code globals rather
than zero-filled data arrays, and indirect-call target expressions register
their aggregate, floating and 128-bit return types so strict compilation no
longer rejects thunk table calls. External SysV target probes read libc
signatures from GOT/PLT imports, fixing a conditional choose between an inline
fabs thunk and the GOT address of fabs, where integer-versus-SSE read ordering
previously made the two probes compare unequal. Candidate signatures also
require matching return ABI, so a conditional struct-field table mixing D2 and
SD return shapes no longer picks the wrong aggregate cast. Scalar bitwise XMM
masks keep
32/64-bit width instead of widening to 128 bits, so the stack-protector inline
fabs epilogue returns the masked XMM0 double rather than the canary delta.
Weak undefined ELF imports such as __gmon_start__ are declared with
__attribute__((weak)), letting stripped shared libraries link under
--no-undefined without inventing a definition. New regression script
verify_round21_fixes.py covers complex libc calls, mixed complex and long
double arguments, stack-passed 128-bit values, nested thunks, GOT function
pointers and conditional dispatch: 192 checks per variant across stripped and
unstripped libraries, with and without -fstack-protector-all, at
-O0/-O1/-O2/-O3/-Os (3840 total, 0 failed), with strict -Werror compilation
and shared linking without unresolved symbols.

Verification after this round: all 76 verify scripts exit 0, including
verify_round21_fixes.py (192 checks per variant and level, 3840 total, 0
failed), verify_round19_fixes.py (4540 total, 0 failed), verify_round20_fixes.py
(2160 total, 0 failed), verify_round14_fixes.py and
verify_round14_stack_protector.py (604 each, 0 failed),
verify_round15_fixes.py (234 per optimization level, 0 failed), verify_abi.py
(10/10), verify_recovery.py (13/13 samples), verify_stack.py (48/48) and
verify_elf_sysv_abi.py / verify_elf_sysv_stack.py (both PASS). selftest
reports 38 passed / 0 failed and smoke reports ALL OK (10/10).
Round twenty-two fixes SSE compare predicates and stack-protected floating returns. GCC emits dedicated mnemonics such as cmpltsd, cmpeqps and cmpnless for SSE compare immediate predicates, and the lifter previously treated every name outside cmpunordss/cmpnless/cmpnlesd as unmodeled. At -Os a conditional double function such as nan_cmp therefore emitted a warning comment in place of cmpltsd and always returned zero for the x > y branch. All 32 ss/sd/ps/pd compare mnemonics now lower to shared predicate helpers, with scalar compares preserving their 32/64-bit lane width and packed compares writing all lanes. Conditional double and float returns compiled with -fstack-protector-all could also return the canary difference temporary instead of XMM0 after the epilogue movapd copied the result: when the canary check made RAX hold a stack temporary, the float-return rewrite only recognised the plain RAX variable and left the stale integer return in place. The rewrite now also replaces non-parameter return variables once the floating return ABI is proven, so the success path returns the XMM0 double or float. New regression script verify_round22_fixes.py covers all 32 compare mnemonics over NaN, infinity and finite inputs plus stack-protected conditional float and double returns: 1259 checks per variant with and without -fstack-protector-all at -O0/-O1/-O2/-O3/-Os (12590 total, 0 failed), with strict -Werror compilation and runtime differential checks.

Verification after this round: all 77 verify scripts exit 0, including verify_round22_fixes.py (1259 checks per variant and level, 12590 total, 0 failed), verify_round21_fixes.py (3840 total, 0 failed), verify_round19_fixes.py (4540 total, 0 failed), verify_round20_fixes.py (2160 total, 0 failed), verify_round14_fixes.py and verify_round14_stack_protector.py (604 each, 0 failed), verify_round15_fixes.py (234 per optimization level, 0 failed), verify_abi.py (10/10), verify_recovery.py (13/13 samples), verify_stack.py (48/48) and verify_elf_sysv_abi.py / verify_elf_sysv_stack.py (both PASS). selftest reports 38 passed / 0 failed and smoke reports ALL OK (10/10).

Round twenty-three models fourteen missing SSE2 packed integer instructions and fixes SysV long double stack argument handling. packssdw, paddsb, paddsw, paddusb, paddusw, psubsb, psubsw, psubusb, pmulhw, pmulhuw, pmaddwd, psadbw, pmaxsw and pmaxub now lower to shared packed-lane helpers instead of falling through as unmodeled instructions, so wrappers that rely on the real hardware instructions produce the same 128-bit results. Stack layout scanning now tracks push and pop stack adjustments and scans memory operands across pushes, preventing br_frame under-allocation for functions whose vector or long double stack accesses sit around outgoing pushes. Sixteen-byte movdqa/movdqu/movaps/movapd/movups/movupd copies and rep movs dword block copies are followed from incoming stack argument slots into local copies, so fld TBYTE reads of those copies keep long double stack parameter types; newly recovered long double starts are registered as stack arguments even when the arguments are only copied as bytes. x87 memory-read instructions such as fiadd no longer count as writes during SysV stack argument probing, keeping trailing integer stack parameters, and loop-carried x87 returns now track provenance across pinned merges: a computed ST(0) remains the return value even when a later add rax updates the integer write timestamp, while leftover compare operands keep integer returns such as sw_gt as uint64_t. mov rsp, rbp epilogues, leave and rbp-frame tail jumps now preserve the shifted stack argument coordinates, including stack-protected -Os wrappers that forward three long doubles through rep movs; overlapping long double start offsets no longer generate chained br_f80_hi alias stores, and rbp-frame tail-call probing uses the correct entry-relative stack offset. New regression script verify_round23_fixes.py covers the packed instructions and the long double and aggregate stack paths: 1458 checks per variant across twenty stripped and unstripped, stack-protector and -O0/-O1/-O2/-O3/-Os variants plus two -fno-omit-frame-pointer variants (32076 total, 0 failed), with strict -Werror compilation and runtime differential checks.

Verification after this round: all 78 verify scripts exit 0, including verify_round23_fixes.py (1458 checks per variant, 32076 total, 0 failed), verify_round22_fixes.py (1259 checks per variant and level, 12590 total, 0 failed), verify_round21_fixes.py (3840 total, 0 failed), verify_round19_fixes.py (4540 total, 0 failed), verify_round20_fixes.py (2160 total, 0 failed), verify_round14_fixes.py and verify_round14_stack_protector.py (604 each, 0 failed), verify_round15_fixes.py (234 per optimization level, 0 failed), verify_abi.py (10/10), verify_recovery.py (13/13 samples), verify_stack.py (48/48) and verify_elf_sysv_abi.py / verify_elf_sysv_stack.py (both PASS). selftest reports 38 passed / 0 failed and smoke reports ALL OK (10/10).


Round twenty-four fixes floating-point argument discovery and loop return
classification. Inherited XMM0 return paths such as conditional select
wrappers now seed the missing incoming floating parameter instead of
dropping it from the recovered signature. SysV long double stack arguments
now reserve sixteen-byte placeholders for unused middle long doubles, so
long double selects at -O1 through -Os keep trailing arguments at the right
stack offsets. Loop-carried floating accumulation and conditional
absolute-value accumulation stay double returns at every optimization level
including -fstack-protector-all, while CFG-based argument discovery stops
inventing XMM scratch parameters and still recognizes read-modify-write SSE
instructions such as andpd as incoming XMM reads. Scalar XMM0 arguments
copied before an unrelated packed 128-bit reuse at -O3 remain scalar double
arguments, and tail-call wrappers do not gain phantom incoming floating
parameters. New regression script verify_round24_fixes.py covers these paths:
447 checks per variant across ten optimization and stack-protector
combinations (4470 total, 0 failed), with strict -Werror compilation and
runtime differential checks.

Verification after this round: all 79 verify scripts exit 0, including
verify_round24_fixes.py (447 checks per variant and level, 4470 total, 0
failed), verify_round23_fixes.py (1458 checks per variant, 32076 total, 0
failed), verify_round22_fixes.py (1259 checks per variant and level, 12590
total, 0 failed), verify_round21_fixes.py (3840 total, 0 failed),
verify_round19_fixes.py (4540 total, 0 failed), verify_round20_fixes.py
(2160 total, 0 failed), verify_round14_fixes.py and
verify_round14_stack_protector.py (604 each, 0 failed),
verify_round15_fixes.py (234 per optimization level, 0 failed), verify_abi.py
(10/10), verify_recovery.py (13/13 samples), verify_stack.py (48/48) and
verify_elf_sysv_abi.py / verify_elf_sysv_stack.py (both PASS). selftest
reports 38 passed / 0 failed and smoke reports ALL OK (10/10).

Round twenty-five models packed floating-point, SSE3 and SSSE3 instructions
that previously fell through as unmodeled warnings and produced wrong runtime
results. Under -O3 -ffast-math GCC vectorizes conditional positive sums with
maxpd and maxps, and vectorized sqrtf loops start from rsqrtps followed by
Newton refinement; because maxpd, maxps, sqrtps and sqrtpd were absent from
the packed dispatch, sum_pos_d and sum_pos_f returned stale values and
sqrtf_arr lost its result. minps/minpd, maxps/maxpd, sqrtps/sqrtpd,
addsubps/addsubpd, hsubps/hsubpd, rcpps/rsqrtps, rcpss/rsqrtss,
movsldup/movshdup/movddup, pabsb/pabsw/pabsd, psignb/psignw/psignd,
phaddw/phaddd/phaddsw, phsubw/phsubd/phsubsw, pshufb, pmaddubsw, pmulhrsw
and lddqu now lower to shared lane helpers. The rcp and rsqrt helpers use
the matching x86 instruction on x86 targets (with a portable fallback), so
fast-math Newton steps see the same initial approximation and remain
bit-exact with the original binary. Horizontal packed add/sub place all
destination results in the low half and all source results in the high half,
matching Intel's lane ordering, and the SSSE3 saturating and wrapping forms
were checked against hardware across edge values and 130 deterministic
random cases. New regression script verify_round25_fixes.py covers these
paths: 2906 checks per variant across seven optimization and fast-math
combinations at -O0/-O1/-O2/-O3/-Os plus -O3 -ffast-math and -O3 -ffast-math
-mrecip (20342 total, 0 failed), with strict -Werror compilation, shared
linking without unresolved symbols, no unmodeled instructions, and runtime
differential checks.

Verification after this round: all 80 verify scripts exit 0, including
verify_round25_fixes.py (2906 checks per variant, 20342 total, 0 failed),
verify_round24_fixes.py (447 checks per variant, 4470 total, 0 failed),
verify_round23_fixes.py (1458 checks per variant, 32076 total, 0 failed),
verify_round22_fixes.py (1259 checks per variant and level, 12590 total, 0
failed), verify_round21_fixes.py (3840 total, 0 failed),
verify_round19_fixes.py (4540 total, 0 failed), verify_round20_fixes.py
(2160 total, 0 failed), verify_round14_fixes.py and
verify_round14_stack_protector.py (604 each, 0 failed),
verify_round15_fixes.py (234 per optimization level, 0 failed), verify_abi.py
(10/10), verify_recovery.py (13/13 samples), verify_stack.py (48/48) and
verify_elf_sysv_abi.py / verify_elf_sysv_stack.py (both PASS). The prelude
intrinsic check reports 3013 checks with 0 mismatches. selftest reports 38
passed / 0 failed and smoke reports ALL OK (10/10).

Round twenty-six completes SSE4.1 and SSE4.2 instruction modeling for the
paths GCC emits from the corresponding intrinsics. Missing packed integer
min/max instructions (signed byte, signed dword, unsigned word and unsigned
dword), pmulld, pmuldq, packusdw, pcmpeqq, pcmpgtq, phminposuw, all twelve
pmovsx and pmovzx extensions, blendps/blendpd, blendvps/blendvpd/pblendvb,
insertps, pinsrb/pinsrd/pinsrq, roundps/roundpd, scalar roundss/roundsd,
dpps/dppd, mpsadbw, ptest, crc32 and popcnt previously fell through as
unmodeled instructions and produced stale results. The packed forms now use
shared lane helpers; dpps and dppd dispatch to the original x86 instruction
for each constant immediate so NaN payloads and rounding match hardware
bit-for-bit, while the portable C fallback keeps the same finite-value
semantics. ptest now models both the zero flag from (dest & src) == 0 and
the carry flag from ((~dest) & src) == 0 so setz/setb/seta and the matching
branches work; crc32 computes CRC-32C updates for 8/16/32/64-bit sources and
popcnt counts bits with the result zero-extended to the destination width.
New regression script verify_round26_fixes.py covers register and memory
operand forms, NaN and signed-zero fields, ptest flag branches and cast
helpers: 5765 runtime checks per variant across seven optimization and
fast-math combinations at -O0/-O1/-O2/-O3/-Os plus -O3 -ffast-math and
-O3 -ffast-math -mrecip (40355 total, 0 failed), plus 59392 direct
helper-oracle checks covering all 256 immediate values against the hardware
intrinsics (0 failed), with strict -Werror compilation, shared linking
without unresolved symbols, and zero unmodeled instructions.

Verification after this round: all 81 verify scripts exit 0, including
verify_round26_fixes.py (5765 checks per variant, 40355 total, 0 failed;
helper oracle 59392 checks, 0 failed), verify_round25_fixes.py (2906 checks
per variant, 20342 total, 0 failed), verify_round24_fixes.py (447 checks per
variant, 4470 total, 0 failed), verify_round23_fixes.py (1458 checks per
variant, 32076 total, 0 failed), verify_round22_fixes.py (1259 checks per
variant and level, 12590 total, 0 failed), verify_round21_fixes.py (3840
total, 0 failed), verify_round19_fixes.py (4540 total, 0 failed),
verify_round20_fixes.py (2160 total, 0 failed), verify_round14_fixes.py and
verify_round14_stack_protector.py (604 each, 0 failed),
verify_round15_fixes.py (234 per optimization level, 0 failed), verify_abi.py
(10/10), verify_recovery.py (13/13 samples), verify_stack.py (48/48) and
verify_elf_sysv_abi.py / verify_elf_sysv_stack.py (both PASS). The prelude
intrinsic check reports 3013 checks with 0 mismatches. selftest reports 38
passed / 0 failed and smoke reports ALL OK (10/10).

Round forty fixes integer flag and condition-code modeling uncovered by a
full-width pressure fixture. Memory-destination add/sub/inc/dec/neg now
retain OF and logical memory operations clear stale OF; cmp/sub setcc SF is
computed from the subtraction result sign bit; signed l/g/le/ge conditions
use SF^OF plus ZF for setcc, cmov and jcc; narrow zero tests truncate their
operands; 64-bit cmp followed by sbb is no longer forced into a 128-bit
compare; constant boolean NOT and (x | nonzero) == 0 folding are corrected;
and generated code no longer triggers tautological-compare or unsigned
less-than-zero -Werror diagnostics. New regression script
verify_round40_fixes.py covers all sixteen setcc conditions in two output
batches, conditional branches after register and memory arithmetic,
xadd/cmpxchg values and flags, and bt/bts/btr/btc memory bit offsets
including negative indices: 81896 checks per variant at
-O0/-O1/-O2/-Os/-O3 (409480 total, 0 failed), with strict -Werror
compilation, no unmodeled instructions and runtime differential checks.

Final 0.5.4 verification snapshot after round forty (2026-12-27): all 95
scripts/verify_*.py exit 0 on the final source state, including
verify_round40_fixes.py with 409480 checks and 0 failures across five
optimization variants; selftest reports 38 passed / 0 failed; smoke reports
ALL OK (10/10); out/fuzz fuzz1-6 and fuzz8-13 all exit 0 with 0 mismatches
and 0 -Werror failures. This snapshot is still a preview and has not been
committed, tagged, pushed or released.

Round forty-one fixes SysV scalar/vector parameter and vector-return type
conflicts found by a strict compile sweep of the complete libc. Incoming
XMM slots now keep one consistent representation when scalar double and
128-bit vector views collide; indirect cast calls and direct self-recursive
calls convert br_v16 and scalar arguments bit-exactly; vector-return
rewriting now handles plain ret blocks beside probed vector tail calls,
skips functions with non-ret Return paths instead of rewriting only part of
them, and wraps non-vector tail expressions for noreturn abort stubs.
verify_round41_fixes.py covers five optimization variants and reports 90
checks with 65 generated C files strict-compiled and linked, 0 failures.
A full libc.so.6 decompilation generated 3304 C files (73 dynamic-stack
comment stubs) with 0 strict -Werror compile failures, compared with 24
failures before the fix. Final 0.5.4 verification snapshot after round
forty-one: all 96 scripts/verify_*.py exit 0 on the final source state,
including verify_round40_fixes.py (409480 checks, 0 failed) and
verify_round41_fixes.py (90 checks, 0 failed); selftest reports 38 passed
and 0 failed; smoke reports ALL OK (10/10); all 12 out/fuzz/fuzz1-13
scripts exit 0. This snapshot is still a preview and has not been
committed, tagged, pushed or released.

Round forty-two fixes a self-call argument conversion regression found by
re-running the full libc strict compile sweep on top of the complex,
variadic, atomic and aggregate return ABI update. Direct self calls now
convert non-variable vector expressions (br_v16_from_bits calls) to the
declared scalar or integer parameter type bit-exactly, and already vector
expressions are passed directly instead of being wrapped twice. The sweep
previously failed on sub_dd620.c and sub_fcbc0.c and now compiles all 3304
generated C files with 0 strict -Werror failures; verify_round42_fixes.py
reports 7 checks and 0 failures, verify_round41_fixes.py reports 90 checks
and 0 failures, selftest reports 38 passed and 0 failed, and smoke reports
ALL OK (10/10). This work is uncommitted in the cloud working tree and has
not been pushed or released.

Round forty-three closes the regressions and strict-compile failures found
by re-running the complete libc sweep during the fix-test loop. Frame byte
loads and stores in generated code now use br_frame_load and
br_frame_store byte-wise helpers instead of type-punned pointer casts,
avoiding strict-aliasing and alignment undefined behavior; the prelude also
wraps br_frame_store in a local -Wstringop-overflow diagnostic suppression
for unreachable null stores. CFG linking no longer adds a false fallthrough
edge after indirect tail jumps, treats a noreturn call followed by
alignment padding as noreturn, and recognizes __chk_fail, longjmp family,
exit_group and C++ throw/unwind helpers as noreturn. Win64 lea-rbp frames
without real rbp memory use are no longer mistaken for frame pointers;
indirect struct-field call targets resolve predecessor raw mov [rip+slot]
sources; aggregate passthrough returns rebuild br_sse_int values across
split fast and canary-failure return blocks; and padded direct self calls
fill missing br_v16 parameters with typed vector zeros (fixes sub_3dd00.c
and sub_f95b0.c). Stack-clash probe functions are refused as comment-only
stubs rather than emitted with invalid frame offsets. New
verify_round43_fixes.py reports 27 checks and 0 failures, including
unaligned byte-helper runtime checks, strict -Werror compilation of O1 and
O2 -fstack-protector-all indirect dispatch fixtures with runtime
differential results, __chk_fail CFG recovery and stack-probe refusal. The
latest full libc --all --min-size 0 decompilation produced 3607 function
files (96 dynamic-stack comment stubs) plus globals and prelude; all 3608
generated C files compile with 0 failures under
gcc -std=gnu11 -O1/-O2 -Wall -Wextra -Werror
-Wno-builtin-declaration-mismatch. All 97 pre-existing verify scripts exit
0, selftest reports 38 passed and 0 failed, smoke reports ALL OK (10/10),
all 12 out/fuzz scripts exit 0, and the CFG and stack scripts
(verify_round18/19/20/21_fixes.py, verify_stack.py,
verify_round14_stack_protector.py, verify_round41/42/43_fixes.py) were
re-run after the final noreturn-padding CFG fix and passed. This work
remains uncommitted in the cloud working tree and has not been pushed,
tagged or released.
