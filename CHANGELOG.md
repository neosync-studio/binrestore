# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.4.4] - 2027-01-02

Pro Preview patch release. Research code, not a stable product.

### Fixed
- Round forty-seven Select and traversal fixes: Select now has the lowest C
  emitter precedence, so ternary expressions are parenthesised as operands of
  `||`, `&&` and struct-field bases; `diffexec.screen()` now reports IR-level
  division guards through `avoid_zero`; For/Switch nodes are traversed by the
  shared statement flatteners, local renaming, call collection and pipeline
  scans; delayed annotations for `Sequence` in emit.py and `Tuple` in cfg.py
  are fixed.
- Round forty-eight arithmetic width fixes: byte `mul`/`imul` now writes only
  AX and preserves RAX bits 16-63 plus all of RDX, while word forms write
  AX/DX partially and dword forms zero-extend EAX/EDX into RAX/RDX. Byte and
  word `div`/`idiv` preserve untouched upper bits; 16/32-bit forms truncate
  both halves of DX:AX / EDX:EAX / RDX:RAX to the operand width before
  dividing, and 8-bit division no longer consumes or defines RDX. Call-site
  argument inference, implicit-definition scans and 128-bit return probes
  follow the same width rules. 16/32-bit `shld`/`shrd` operands are narrowed
  to their operand width for immediate and CL counts, including carry and
  overflow calculations.

### Verification
- `scripts/verify_round47_fixes.py`: 34 checks, 0 failures.
- `scripts/verify_round48_fixes.py`: 210 checks, 0 failures.
- All 101 `scripts/verify_*.py` scripts pass on the release tree (three long
  compile sweeps need more than 180 seconds on the Linux cloud host).
- Packaging and installed-artifact checks are recorded in
  `docs/release-0.5.4.4.md`.

## [0.5.4.3] - 2026-12-30

Pro Preview patch release. Research code, not a stable product.

### Fixed
- Select condition parenthesisation: the C emitter (src/binrestore/emit.py)
  and the shared language emitter (src/binrestore/lang.py) now wrap composite
  ternary conditions in parentheses, so a bitwise condition is emitted as
  `(A | B) ? X : Y` rather than `A | B ? X : Y`. This prevents Clang 22
  `-Wbitwise-conditional-parentheses` from failing strict `-Werror` builds
  (reported on sub_180003790.c from the diff_corpus.dll compile gate). It
  also parenthesises nested ternary conditions, which C requires for correct
  grouping.
- Source distribution completeness: MANIFEST.in now also includes .gitignore,
  .github/workflows/ci.yml and docs/notepad-baseline.sha256. The 0.5.4.2
  report overstated the archive as 224 files; tar listing is 200 entries
  (190 files and 10 directories). The 0.5.4.3 archive contains 207 entries
  (195 files and 12 directories), including every tracked repository file
  present at the tagged release commit.

### Verification
- New scripts/verify_round46_fixes.py covers bitwise or/and/xor, logical and,
  comparison and nested Select conditions through emit.py and lang.py (C and
  Rust), and compiles the bitwise cases with gcc -Wall -Wextra -Werror:
  21 checks, 0 failures.
- Rebuilt sdist contains every tracked repository file except the release
  note added after the tag, including install.ps1, requirements.txt,
  test_run.py, examples/*.c, scripts/*.c, scripts/expected_failures.json,
  docs/notepad-baseline.sha256 and .github/workflows/ci.yml.
- All packaging checks from 0.5.4.2 remain passing:
  verify_expected_failures.py 15 passed / 0 failed, build_corpus.py OK,
  compile_gate.py small corpus 4 files / 0 failed, isolated sdist and wheel
  selftest 38 passed / 0 failed.
- On a Windows host with ziglang 0.17.1 (Clang 22), build_corpus.py produces
  the 218624-byte diff_corpus.dll; compile_gate.py with its default 300
  function limit reports 301 files, 0 failed (previously 1 failed at
  sub_180003790.c). The generated condition now reads
  `((...) | (...)) ? ... : ...`.

## [0.5.4.2] - 2026-12-30

Pro Preview patch release. Research code, not a stable product.

### Fixed
- Source distribution completeness: MANIFEST.in now includes install.ps1,
  requirements.txt, test_run.py, examples/*.c and the non-Python script
  assets scripts/expected_failures.json, scripts/diff_corpus.c and
  scripts/prelude_check.c alongside the Python verify scripts. The
  0.5.4.1 sdist omitted these repository files, which made
  verify_expected_failures.py fail with FileNotFoundError, broke
  build_corpus.py, silently dropped the compile_gate.py whitelist and left
  Windows users without install.ps1. The wheel was unaffected.

### Verification
- Rebuilt sdist from the fixed tree contains every tracked example, script
  asset and top-level install file; verify_expected_failures.py passes
  15 passed / 0 failed from the installed sdist tree, and build_corpus.py,
  compile_gate.py, install.ps1, requirements.txt, test_run.py,
  scripts/diff_corpus.c, scripts/prelude_check.c and examples/*.c are all
  present. The wheel contents and selftest remain unchanged (38 passed /
  0 failed), and all 98 scripts/verify_*.py plus libc strict O1/O2 compile
  checks remain passing.

## [0.5.4.1] - 2026-12-30

Pro Preview patch release. Research code, not a stable product.

### Fixed
- Round forty-three strict-aliasing, CFG, aggregate-return, prelude and
  self-call padding fixes uncovered by the follow-up full libc sweep:
  generated frame accesses now go through byte-safe br_frame_load /
  br_frame_store helpers instead of type-punned pointer casts; indirect
  tail jmp instructions no longer synthesize a fallthrough edge into the
  canary failure block; a noreturn call followed by alignment padding inside
  the same block is still treated as noreturn, and common noreturn imports
  such as __chk_fail, longjmp and C++ throw helpers are recognized;
  _has_rbp_frame now rejects Win64 lea-rbp frames unless rbp is really used
  as a memory base; indirect struct-field call targets and aggregate
  passthrough returns resolve predecessors and raw mov [rip+slot] sources;
  br_frame_store suppresses GCC's -Wstringop-overflow around unreachable
  null stores; and self calls with fewer arguments than declared parameters
  pad omitted br_v16 parameters with typed vector zeros instead of int
  literals (fixes sub_3dd00.c and sub_f95b0.c). verify_round43_fixes.py
  covers these paths with 27 checks and 0 failures, including strict
  -Werror compilation, runtime differential dispatch at -O1/-O2
  -fstack-protector-all, byte-helper unaligned access, __chk_fail CFG
  recovery and stack-probe refusal. Full libc --all --min-size 0 now yields
  3607 function files (96 dynamic-stack comment stubs) plus globals and
  prelude, all 3608 C files compile with 0 failures under strict -Werror at
  both -O1 and -O2.
- Round forty-two self-call argument conversion fix: non-variable vector
  expressions such as br_v16_from_bits(xmmN) passed to scalar or integer
  parameters in a direct self call are now converted bit-exactly to double,
  float or integer argument types, and an already vector-typed expression is
  no longer double-wrapped for a br_v16 parameter. This restores strict
  -Werror compilation for sub_dd620.c and sub_fcbc0.c in the full libc
  sweep. verify_round42_fixes.py checks scalar, vector, integer and float
  self-call argument conversions with strict compilation (7 checks, 0
  failed).
- Round forty-one SysV scalar/vector and vector-return ABI fixes uncovered
  by a strict compile sweep of the full libc: incoming XMM slots now keep a
  single consistent parameter representation when scalar double and 128-bit
  vector views collide (keeping an existing scalar parameter or reading a
  scalar lane from the vector bucket), instead of declaring the same slot
  as both double and br_v16. Indirect cast calls and direct self-recursive
  calls now convert arguments to the declared br_v16 or scalar parameter
  type with bit-exact bridges. Vector-return inference now rewrites plain
  ret blocks even when a tail call already probed a 128-bit return, abandons
  vector-return rewriting when a Return path has no ret instruction, and
  wraps non-vector tail expressions in br_v16_from_bits so noreturn abort
  stubs compile. verify_round41_fixes.py covers scalar and vector mixing,
  variadic calls, cast function pointers, vector returns with tail paths and
  mixed-register recursion across -O0/-O1/-O2/-O3/-Os with strict -Werror
  compilation and linking plus runtime differential checks for the scalar
  path (90 checks, 65 generated C files, 0 failed). A full libc.so.6
  decompilation produced 3304 C files (73 dynamic-stack comment stubs) with
  0 strict -Werror compile failures, down from 24 before the fix.
- Missing SSE4.1/SSE4.2 instructions now lower to shared helpers instead of
  falling through as unmodeled instructions: packed integer lane min/max
  (pminsb/pminsd/pminuw/pminud and pmaxsb/pmaxsd/pmaxuw/pmaxud), pmulld,
  pmuldq, packusdw, pcmpeqq, pcmpgtq, phminposuw, all twelve pmovsx/pmovzx
  extensions, blendps/blendpd, blendvps/blendvpd/pblendvb, insertps,
  pinsrb/pinsrd/pinsrq (register and memory sources), roundps/roundpd and
  scalar roundss/roundsd, dpps/dppd, mpsadbw, ptest, crc32 (8/16/32/64-bit
  sources) and popcnt. dpps and dppd use the matching x86 instruction under a
  constant immediate dispatch so NaN payload and rounding behavior stay
  bit-exact; ptest feeds both ZF and CF into branch and setcc conditions.
  verify_round26_fixes.py covers these paths with 5765 runtime checks per
  variant across seven optimization and fast-math combinations (40355 total)
  plus 59392 direct helper-oracle checks across all 256 immediates, 0 failed.
- Missing packed floating-point, SSE3 and SSSE3 instructions now lower to
  shared lane helpers instead of falling through as unmodeled instructions:
  minps/minpd, maxps/maxpd, sqrtps/sqrtpd, addsubps/addsubpd, hsubps/hsubpd,
  rcpps/rsqrtps, rcpss/rsqrtss,
  movsldup/movshdup/movddup, pabsb/pabsw/pabsd, psignb/psignw/psignd,
  phaddw/phaddd/phaddsw, phsubw/phsubd/phsubsw, pshufb, pmaddubsw, pmulhrsw
  and lddqu. The approximate rcp and rsqrt helpers execute the same x86
  instruction as the original, so -O3 -ffast-math vector loops that refine
  the estimate with Newton steps stay bit-exact. verify_round25_fixes.py
  covers these paths with 2906 runtime checks per variant across seven
  optimization and fast-math combinations (20342 total), 0 failed.
- Inherited XMM0 return paths now seed the missing incoming floating
  parameter, so single-double conditional select wrappers keep their double
  argument instead of dropping it. SysV long double stack argument gaps now
  reserve sixteen-byte long double placeholders for unused middle long
  doubles, keeping trailing long double arguments at the correct stack
  offsets. Loop-carried floating accumulation and conditional absolute-value
  loops stay double returns at every optimization level including
  -fstack-protector-all; CFG-based argument discovery no longer invents XMM
  scratch parameters and still records read-modify-write SSE instructions
  such as andpd as incoming XMM reads. Scalar XMM0 arguments copied before
  unrelated packed 128-bit reuse at -O3 remain scalar, and tail-call wrappers
  do not gain phantom incoming floating parameters. verify_round24_fixes.py
  covers these paths with 447 runtime checks per variant across ten
  optimization and stack-protector combinations (4470 total), 0 failed.
- Fourteen missing SSE2 packed integer instructions (packssdw, paddsb,
  paddsw, paddusb, paddusw, psubsb, psubsw, psubusb, pmulhw, pmulhuw,
  pmaddwd, psadbw, pmaxsw and pmaxub) are now modeled with shared packed-lane
  helpers. SysV long double stack arguments now survive push/pop frame layout
  scanning, sixteen-byte movdqa/movdqu copies and rep movs block copies, x87
  read-only memory operands, loop-carried x87 returns (computed x87 results
  stay distinct from leftover x87 compare operands across pinned merges), mov
  rsp, rbp and leave epilogues, and rbp-frame tail jumps; overlapping long
  double starts no
  longer emit chained alias stores. verify_round23_fixes.py covers these paths
  with 1458 runtime checks per variant across 22 stripped/unstripped,
  stack-protector and -fno-omit-frame-pointer variants (32076 total), 0 failed.
- Every scalar and packed SSE compare predicate emitted by GCC as its own
  mnemonic (cmpeq, cmplt, cmple, cmpunord, cmpneq, cmpnlt, cmpnle and cmpord
  for ss, sd, ps and pd) is now modeled instead of falling through as an
  unmodeled instruction and leaving a zero mask; this fixes -Os conditional
  floating code that uses cmpltsd. Scalar compares keep their 32/64-bit lane
  width while packed compares update all lanes. Conditional double and float
  returns under -fstack-protector-all now return the XMM0 result even when
  the canary comparison leaves its difference in a stack temporary, instead
  of returning the canary bookkeeping value. verify_round22_fixes.py covers
  all 32 compare mnemonics and stack-protected floating returns with 1259
  runtime checks per variant across ten optimization and stack-protector
  combinations (12590 total), 0 failed.
- Complex calls and wrappers no longer lose their real or imaginary lane at
  -O0: freezing register aliases before overwriting a register and protecting
  the old value in XMM writes keeps RDX/RAX snapshots alive across the
  movq/movapd shuffle around complex results. Nested local tail-jump thunks,
  PLT thunks and GOT-loaded external function pointers are resolved through
  thunk targets for calls, data tables and conditional selects; code GOT slots
  are treated as code globals instead of zero data, and indirect-call targets
  inherit their complex, float-width or 128-bit return type. External SysV
  signature probes read libc signatures from GOT/PLT imports, and signature
  equality ignores integer-versus-SSE read-order differences so conditional
  dispatch keeps the common prototype; merged candidates must also agree on
  their return ABI, so tables mixing D2 and SD returns keep the correct cast.
  Scalar bitwise XMM masks preserve the
  incoming 32/64-bit width so stack-protector inline fabs returns XMM0 instead
  of the canary difference; weak undefined ELF imports are emitted with
  __attribute__((weak)) so stripped binaries link without a __gmon_start__
  definition. verify_round21_fixes.py covers 192 runtime checks across 20
  stripped/unstripped, stack-protector and -O0/-O1/-O2/-O3/-Os variants
  (3840 total), 0 failed.
- libc difftime now returns double in XMM0 instead of being declared as an
  integer return, and open/fcntl/ioctl calls keep their explicit third mode
  argument in recovered prototypes and calls.
- SysV aggregate returns are recovered for {double,double} in XMM0/XMM1 and
  {double,uint64_t} in XMM0/RAX, including direct calls, call+ret and
  tail-jump forwarding wrappers, conditional returns and loop-carried
  aggregates at -O0 through -Os. Scalar float-temporary loop returns keep
  their integer return policy. 16-byte integer structs and F2/U3/I2/U1
  aggregate paths are covered as well.
- Verify script verify_round14_fixes.py covers aggregate wrappers, branches,
  loops, callers, 128-bit integer structs and strict -Werror compilation
  with 604 checks / 0 failed across five optimization levels, covering
  aggregate loops and direct-call suffix updates (loopDX/sumcall/
  condLoopDX/loopCondD2) plus call+ret/tail-jump wrappers. The same fixture
  passes with -fstack-protector-all for every optimization level through
  verify_round14_stack_protector.py (604 checks / 0 failed). Canary epilogues
  no longer confuse return-lane classification, __stack_chk_fail calls are
  treated as noreturn during target probing, DX lanes produced by
  cvttsd2si/movq are recovered, and movq/movd moves from GPR or memory into
  XMM registers keep their 64/32-bit return width.
- Mixed SysV aggregate returns and arguments ({double,int}, {int,double},
  {int,float}, {float,int}, {float,float,float}, {double,long,double},
  {double,double,double}, {long,long,long}), 128-bit vector arguments and
  returns through direct/tail/wrapper calls, complex float/double wrappers and
  overlapping 128-bit stack slots are recovered at -O0 through -Os. The string
  movsd mnemonic is lifted as a string operation (rep movsd uses memcpy),
  tail-jump stack argument probes propagate integer and float stack categories,
  and outgoing stack slots filled by memory writes are reloaded from the frame.
  verify_round15_fixes.py covers these paths with 234 checks / 0 failed per
  optimization level (1170 checks total) under strict -Werror compilation and
  runtime differential checks.
- Cross-function float-return probing skips stack-canary bookkeeping
  instructions, so a stack-protected target returning double or float in
  XMM0 is no longer declared as an integer-returning function by its callers.
  This prevents dropped call results and wrong types in secondary wrappers
  at -O1 through -Os. verify_round16_fixes.py covers the canary probes and
  register-exhausted aggregate arguments: 45 checks per variant and level
  (450 total), 0 failed with and without -fstack-protector-all.
- Indirect calls that return 16-byte SysV aggregates now cast the callee
  through the matching br_sse2/br_sse_int function-pointer type, and indirect
  slot expressions use br_fn_sse2/br_fn_sse_int typedefs; this fixes strict
  -Werror compilation at -O0 with local function pointers. GOT slots that
  point to relocated global function-pointer variables are followed to the
  executable target, recovering exact argument counts and aggregate return
  lanes for calls through global pointers instead of generating fourteen
  spurious parameters and dropping the RAX/INTEGER return lane.
  verify_round17_fixes.py covers these paths with 56 checks per variant and
  optimization level (560 total), 0 failed with and without
  -fstack-protector-all.
- Indirect calls through indexed global function-pointer arrays and struct
  fields resolve their relocated target table, recovering aggregate return
  lanes and exact argument signatures. Unknown indirect calls through
  function-pointer parameters infer sse2/sse_int aggregate returns from
  post-call XMM1 or RAX lane use, and tail-jump aggregate call wrappers keep
  their br_sse2/br_sse_int return type at -O2/-O3/-Os. Table scans are bounded
  by symbol_sizes when present. Constant field offsets
  through loaded global struct pointers resolve the matching relocation slot,
  and unknown indirect sse_int detection follows RAX reads into successor
  blocks, and unknown indirect sse2 detection follows XMM1 reads into
  successor blocks. Field-slot resolution replays materialized assignments
  and nested relocation pointer chains. ABI cast arguments carrying
  br_v16_from_bits now use the br_v16 parameter type, fixing strict
  compilation for -O3 vector-packed local function-pointer slots.
  verify_round18_fixes.py covers these paths with 96 checks per variant and
  optimization level (960 total), 0 failed with and without
  -fstack-protector-all.
- Conditional function-pointer tables selected with ternary expressions no
  longer drop their indirect tail jump at -Os: materialized register values
  are resolved across predecessor blocks for jmp and call table targets.
  Stripped ELF pointer tables with constant base offsets and multiple
  relocation dereference levels keep their exact slot addresses, and scans
  without symbol sizes stop when the probed call signature changes instead of
  merging neighboring tables with different aggregate return types.
  Stripped ELF tail-called static helpers are discovered from .eh_frame FDE
  starts and ranges, backward direct tail jumps and forward direct tail jumps
  past the next anchor seed missing function starts even when unwind tables
  are absent, and PE x64 .pdata unwind ranges feed the same unwind range
  table, so generated C files define their sub_<addr> and init_array targets
  instead of emitting unresolved extern calls or truncating helpers at an
  anchor boundary. verify_round19_fixes.py covers these paths with 225 checks
  per variant and optimization level across stripped and unstripped libraries
  plus 8 checks per level for stripped binaries built without unwind tables
  (4540 total), 0 failed with and without -fstack-protector-all.
- Complex libc entry points (cexp, cexpf and the C99 complex families)
  now carry their SysV complex ABI: double complex calls pass and return
  XMM0/XMM1 through br_sse2, while float complex calls preserve the packed
  64-bit SSE slot as a raw FP value. Indirect calls returning unsigned
  __int128 now cast through the new br_fn_u128 function-pointer typedef so
  both RAX and RDX survive; two-operand imul reads are included in target
  argument probes, fixing table and conditional u128 dispatch. Conditional
  function pointer selects and stored table bases are resolved through
  cmov/if-else merge variables and same-block assignments, stripped code
  globals use discovered sub_<addr> names, and discovered function sizes feed
  ABI probes so stripped complex helpers keep their sse2 return lanes. XMM
  parameter width probing now ignores call instructions after the incoming
  register was already overwritten, fixing complex float spill helpers at
  -Os. 80-bit x87 stores into pending outgoing stack slots update both pushed
  halves, fixing long double wrapper arguments at -Os with stack protector.
  verify_round20_fixes.py covers 108 checks per variant across stripped and
  unstripped libraries, with and without -fstack-protector-all, at
  -O0/-O1/-O2/-O3/-Os (2160 total), 0 failed.
- With -fstack-protector-all, canary setup and checks are tracked for all
  argument registers, -Os stack-alignment epilogues preserve XMM0 returns,
  cross-block XMM argument state survives cold canary blocks, rep movsd
  copies from the incoming stack argument area become stack parameters, and
  three-operand imul no longer marks its destination as an incoming argument.
  verify_round15_fixes.py with BR_STACK_PROTECTOR=all passes 234 checks at
  each of -O0/-O1/-O2/-O3/-Os (1170 total, 0 failed).
- Integer flag and condition-code modeling is fixed for memory-destination
  arithmetic: ADD/SUB/INC/DEC/NEG keep OF, logical memory operations clear
  stale OF, CMP/SUB setcc SF uses the subtraction result sign bit, signed
  l/g/le/ge conditions use SF^OF and ZF for setcc/cmov/jcc, narrow zero tests
  truncate operands before comparison, 64-bit CMP+SBB no longer folds into a
  128-bit compare, and constant boolean NOT plus (x | nonzero) == 0 folding
  are corrected without tautological-compare or unsigned-less-than-zero
  warnings. verify_round40_fixes.py covers all sixteen setcc conditions,
  conditional branches after register/memory arithmetic, XADD/CMPXCHG values
  and flags, and BT/BTS/BTR/BTC negative memory offsets: 81896 checks per
  variant at -O0/-O1/-O2/-Os/-O3 (409480 total), 0 failed.
- Final pre-release ABI and stack-layout hardening: SysV stack parameters whose
  recovered width is 128 bits now use an align-8 two-word br_stk128 struct
  in generated signatures instead of unsigned __int128, whose 16-byte
  alignment inserted an extra 8-byte pad before following stack arguments
  and broke -fstack-protector-all sa_sb_mix; the body reconstructs a local
  128-bit value from the incoming slot and counts the slot as 16 bytes.
  Floating-return recovery keeps a normal XMM0 floating return when the
  int-return loop candidate skips an XMM0-writing exit block, instead of
  clearing the return width and misclassifying the function as a 128-bit
  integer return (verify_elf_edge_semantics -O1 ret_float_copy). Register
  read-before-write tracking now checks read sets before marking writes, so
  read-modify-write SSE instructions such as addss xmm1,xmm0 count as reads
  during loop return classification (round24/round25 regressions).
  Shadowing incoming stack parameters into the inline br_frame array now
  extends the frame size to cover every copied slot, preventing
  out-of-bounds br_frame writes and stack-smashing failures in
  -Os -fstack-protector-all aggregate-parameter functions
  (round23 sum3/w3/fwds).

### Verification
- Round forty full-suite verification (2026-12-27):
  verify_round40_fixes.py passed 409480 checks / 0 failures across
  -O0/-O1/-O2/-Os/-O3; all 94 other scripts/verify_*.py exited 0 on the
  final source state (95 verify scripts total); selftest 38/0; smoke
  ALL OK (10/10); out/fuzz fuzz1-6 and fuzz8-13 all exited 0 with 0
  mismatches and 0 -Werror failures.
- Final 0.5.4.1 verification (2026-12-30): all 98 scripts/verify_*.py
  passed with 0 failures (ALL_DONE, no FAIL_RC); selftest 38 passed / 0
  failed; stress_round45 passed all 7 compiler variants (1120 checks,
  bad=0); full libc --all --min-size 0 produced 3607 function files
  (96 dynamic-stack comment stubs) plus globals and prelude, and all 3608
  C files compiled with 0 failures under strict
  gcc -std=gnu11 -O1/-O2 -Wall -Wextra -Werror
  -Wno-builtin-declaration-mismatch; the clean Windows environment passed
  31 compatible verify scripts, smoke ALL OK (10/10) and selftest
  38 passed / 0 failed.

## [0.5.4] - 2026-12-25

Pro Preview release. Research code, not a stable product.

### Fixed
- SysV target argument, x87 return and mixed float/integer probes are cached
  across passes and across functions of one image. Recursive probing now has
  a 64-level depth cap and active-target guards; the 300-function libc sample
  drops from 123-138 seconds to about 32-34 seconds on this host, and full libc
  batch decompilation finishes in 83 seconds for 2637 functions instead of
  stalling for 23 minutes with no output.
- Zeroing idioms such as xor r9d, r9d are no longer counted as argument
  reads, and suffix-saved argument registers in variadic functions no longer
  inflate target signatures; x_abort and sub_48230 now emit consistent
  prototypes and calls. The emitter falls back to a flexible declaration with
  per-call casts when a callee is called with inconsistent argument counts or
  floating-point widths.
- Pre-scanning x87 frame slots marks 80-bit long double slots before lifting,
  so x_modfl low-half loads no longer produce invalid uint64_t bitwise
  operations.
- SysV mixed integer and floating-point parameter positions are filled from
  full ABI register ranges before interleaving, restoring double/int/float
  order in recovered signatures.
- Post-call x87 return tests and return-width probes are memoized, and
  per-function register first-mention lookup avoids repeated scans.
- ELF .cold fragments are indexed by containing symbol range and decoded as a
  whole cold symbol, so multi-entry .cold symbols keep every stub instead of
  only the first. This fixes optimized switch loops whose guard jumps to later
  cold stubs; missing default paths previously left unguarded switches and
  infinite loops in emitted C (fp_switch_f at -O3).
- RBP/EBP liveness is preserved when it is read through memory operands, and
  frame-layout scanning understands add/sub/shift stack-array address
  arithmetic and indexed stack accesses. Frame scanning keeps entry-RSP
  offset coordinates when GCC emits sub rsp,N before mov rbp,rsp, fixing
  out-of-bounds br_frame accesses at -O2 (call_late_arg). Zeroing idioms such
  as pxor xmm0, xmm0 no longer imply an XMM0 floating return, all remaining
  RAX-valued returns are rewritten to XMM0 after a floating return width is
  recovered, and empty endbr64/ret targets plus O3 movhpd stores are handled.
- Duplicate-call elimination materializes call results at the call site so
  side-effecting calls keep their order relative to later memory writes
  (fp_frame_escape at -O3). SysV argument probes record spill and memory read
  widths and restore XMM0 argument activation on register writes; unoptimised
  float/double direct calls no longer receive zeroed integer arguments.
- Indirect calls and tail jumps through materialized pointer variables resolve
  exact relocation targets, including long-double return probes and x87
  post-call detection. Local jmp bounds in return probes use the callee symbol
  size so internal branches no longer look like recursion. Frame variables
  holding 80-bit long double values are typed and loaded/stored as floating
  point, and SysV tail-call stack long double arguments resolve the incoming
  frame-pointer slot and skip incoming parameters in the outgoing scan.
- Frame-pointer state is reset at the start of each basic block and pop rbp
  clears it within that block, keeping optimized switch returns stable while
  restoring Win64 stack-thunk tail calls such as pop rbp; jmp [rsp+0x38] with
  all seven recovered arguments.
- Loop-counter return inference now requires the skipped instruction to write
  RAX directly, checks that RAX is not read after the loop, and keeps the
  integer return only when RAX writes are loop bookkeeping rather than an
  unconsumed value that must leave through RAX. Exit-path return states also
  restore floating returns for df_while, df_do and ff_while at -O0/-O2/-O3 and
  integer returns for do_mix, for_mix, f_infloop and g_while at -O0/-O1/-O2/-O3
  (plus d2 and w_mix at -O0/-O1). Exact byte-identical twins at -O2/-O3
  (d2/df_do and w_mix/df_while) and d2/df_do at -O1 are inherently ambiguous
  from machine code alone; the lifter keeps one consistent answer per binary,
  favoring the float-return forms at -O2/-O3 and the integer-return form at
  -O1. The shared-ret df_while/ff_while -O1 cases remain a legacy limitation.
- Bare-ret floating fallback now separates a live FP return value from RAX
  loop bookkeeping. Entry-origin RAX values propagate only through blocks
  that never write RAX, must be control-flow tested, and lose to an explicit
  XMM0 return on the exit path; explicit integer exit states keep the
  integer return. A store from XMM0 is an observable side effect, not a
  consumer of the return value: explicit FP-return evidence and constrained
  address-only RAX tracking restore frm4/ff1/frm5/frm6, fsr1/fsr2/fsr5,
  loop-store and loop-global-store return functions to double/float, while
  zeroing-only XMM0 ret paths and incoming-XMM0 early returns infer the
  implicit float parameter. A last RAX address load used only as a store base
  in the same ret block is ignored for return classification, but call
  results and branch-path RAX values stay live; this fixes pointer-return
  functions that load through RAX and return it, including libc callrpc
  fragments sub_15d7f0 and sub_167d20. x87 long-double returns are protected
  from the XMM0 return-forcing rules. verify_loop_int_return.py reports 537
  checks / 0 failures, and verify_round7_fixes.py adds ld_mixed_args
  long-double mixed-argument checks. The pg1/pg2/pg3 global-pointer store
  returns and the pg4 double return are exact machine twins at -O2/-O3/-Os:
  the policy emits double for all four, reports the trade-off as a NOTE in
  verify_loop_int_return.py, and documents it in docs/release-0.5.4.md;
  -O1 pr12 remains on the older double pointer path and is also noted.

### Verification
- Linux x86-64 GCC Python 3.12: all 60 scripts/verify_*.py exited 0,
  including zig cross-compiled verify_abi.py (10/10, 144s),
  verify_recovery.py (13/13 samples, 257s) and verify_stack.py (74s).
  verify_round4_fixes.py passed 100/100 checks. selftest 38 passed / 0
  failed, smoke ALL OK (10/10). Adversarial fuzz suites fuzz1-4, fuzz8,
  fuzz9 and fuzz10 all matched with 0 value mismatches and 0 -Werror
  failures; fuzz9/fuzz10 cover frame-pointer, long-double indirect tail call
  and 6-7 optimization-level variants.
- The 300-function sample (dec libc --all -n 300 --min-size 16) took 26
  seconds on the final run and produced 301 C files, all compiling under
  strict -O1 -Wall -Wextra -Werror with 0 failures. The full libc batch
  finished in 83 seconds and generated 2638 C files, all compiling with 0
  failures under both -w and -Wall -Wextra -Werror. Earlier memory checks
  passed 3/3 at 384MB; 192MB exits rc=1 with MemoryError in 6.3-6.7 seconds
  without spinning. Dynamic stack allocation still emits comment-only files
  for 69 of 2637 full-libc functions (14 of 300 in the sample).
- Follow-up loop-counter return fix (2026-12-25): verify_loop_int_return.py
  passed 80/80 checks; local rerun of the 57 non-zig verify scripts exited 0;
  selftest 38/0; smoke 10/10; fuzz13 ALL OK; the 300-function libc sample
  took 16 seconds and all 301 files compiled with strict -Werror. The four
  zig cross-compiled scripts were not rerun for this follow-up.
- Follow-up exit-path return repair (2026-12-25): verify_loop_int_return.py
  expanded to paired int/double/float loops and reports 176 checks / 0
  failures; verify_round7_fixes.py 49/0; all 57 non-zig verify scripts exited
  0; selftest 38/0; smoke 10/10; fuzz13 ALL OK; the 300-function libc sample
  took 15.4 seconds and all 301 files compiled under strict -Werror; full
  libc dec --all took 43.2 seconds and all 2638 C files compiled under strict
  -Werror. The four zig cross-compiled scripts were not rerun.
- Follow-up bare-ret return repair (2026-12-25): verify_loop_int_return.py
  extended with loop_i_return and loop_cond_fp and reports 208 checks / 0
  failures; verify_round7_fixes.py 49/0; all 57 non-zig verify scripts exited
  0; selftest 38/0; smoke 10/10; fuzz13 ALL OK; the 300-function libc sample
  took 16.5 seconds and all 301 C files compiled under strict -Werror; full
  libc dec --all took 44.3 seconds and all 2638 C files compiled under strict
  -Werror. The four zig cross-compiled scripts were not rerun.
- Follow-up integer-branch float-return repair (2026-12-25):
  verify_loop_int_return.py extended with frm4/ff1/frm5/frm6 and reports 272
  checks / 0 failures; verify_round7_fixes.py 49/0;
  verify_round4_fixes.py 100/0; all 57 non-zig verify scripts exited 0;
  selftest 38/0; smoke 10/10; fuzz13 ALL OK; the 300-function libc sample
  took 15.7 seconds and all 301 C files compiled under strict -Werror; full
  libc dec --all took 44.1 seconds and all 2638 C files compiled under strict
  -Werror. The four zig cross-compiled scripts were not rerun.
- Follow-up float-store and pointer-return repair (2026-12-25):
  verify_loop_int_return.py extended with fsr1/fsr2/fsr5, int_count_fp,
  fp_early_zero/fp_early_const, fp_early_zero_simple/fp_early_negzero_simple,
  fp_loop_global_return/ff_loop_global_return and ptr_carry_after_load and
  reports 512 checks / 0 failures; verify_round7_fixes.py extended with
  ld_mixed_args and reports 52/0; verify_round4_fixes.py 100/0; all 58
  non-zig verify scripts exited 0; the three zig checks passed (verify_abi
  10/10 14s, verify_recovery 13/13 125s, verify_stack 48/48 21s); selftest
  38/0; smoke 10/10; fuzz1-6 and fuzz8-13 all passed with 0 mismatches and
  0 -Werror failures; the 300-function libc sample took 15.6 seconds and all
  301 C files compiled under strict -Werror; full libc dec --all took 43.6
  seconds and all 2638 C files compiled under strict -Werror; 384MB memory
  limit passed 3/3 and 192MB exited rc=1 with MemoryError in 4.9-5.3 seconds
  in 3/3 runs.
- Follow-up pointer-store twin documentation (2026-12-25):
  verify_loop_int_return.py extended with pg1/pg2/pg3/pg4 non-PIC twin
  fixtures and pr12 pointer fixtures and reports 537 checks / 0 failures.
  Explicit NOTEs record the exact instruction-sequence twin between the
  pg1/pg2/pg3 pointer returns and pg4 double return at -O2/-O3/-Os under
  the current double policy, and the legacy -O1 pr12 double limitation.
  The lifter is unchanged in this follow-up; verify_round7_fixes.py remains
  52/0 and earlier full-suite, libc, fuzz and memory results remain valid.
- Variadic libc calls that spill value arguments past the six integer
  registers now forward those stack slots; fixed integer-argument, math,
  mixed SSE/integer and variadic libc signature tables were extended for
  common math, integer-returning math (lround/llround/lrint/llrint/ilogb),
  jn/yn, scanf/open/fcntl/ioctl and related entry points; getdelim now takes
  four parameters instead of three.
- Cross-block flag borrowing now rebuilds memory compares whose address and
  value registers are arguments or materialized variables without mutating
  the current block register state, restoring cmp_ptr at -O2 (previously an
  unmodeled jg with a possible infinite loop). Dead-store pruning now passes
  loop-entry and break-target live sets through Continue and Break, keeping
  the cmp_ptr increment at -Os instead of deleting it.
- Follow-up semantic bug hunt verification (2026-12-25):
  verify_round9_fixes.py expanded to 610 checks / 0 failures across
  -O0/-O1/-O2/-O3/-Os; all 60 non-zig verify scripts exited 0;
  verify_abi.py 10/10 (10s), verify_recovery.py 13/13 (92s),
  verify_stack.py 48/48 (15s); selftest 38/0; smoke 10/10; fuzz1-6 and
  fuzz8-13 all matched with 0 mismatches; the 300-function libc sample took
  16.8 seconds with 301/301 strict compiles; full libc dec --all took 47.5
  seconds with 2638/2638 strict compiles; 384MB limit passed 3/3 in
  16.8-17.2 seconds and 192MB exited rc=1 with MemoryError in 5.3-5.4
  seconds in 3/3 runs.

## [0.5.3.5] - 2026-12-24

Pro Preview release. Research code, not a stable product.

### Added
- Linux ELF SysV ABI regressions for 80-bit long double arguments and
  returns, indirect function-pointer calls, tail forwarding, multiple calls,
  negation, comparison branches, passing through two function pointers and
  global function-pointer tables (`verify_elf_long_double_args.py`,
  `verify_elf_long_double_indirect.py`).
- Linux ELF SysV ABI regressions for stack arguments, mixed integer/SSE
  calls, PLT-local symbols, GOT materialization, canonical register seeding,
  exported tail thunks and stack-protector epilogue returns
  (`verify_elf_sysv_abi.py`, `verify_elf_sysv_stack.py`,
  `verify_elf_sysv_round5.py`, `verify_elf_indirect_tail.py`,
  `verify_elf_canary_return.py`).
- Adversarial differential regressions for stack-pointer escape, shld/shrd,
  stale block joins, duplicate call side effects, XMM/scalar mixes, 32-bit
  predicates, partial-width stores, dynamic-stack refusal and Win64
  stack/return paths (`verify_round2_fixes.py`, `verify_round3_fixes.py`,
  `verify_round4_fixes.py`).
- Emitter-safety and low-memory regression checks
  (`verify_emit_safety.py`, `verify_memory_error.py`).

### Fixed
- SysV long double parameters and return values retain 80-bit width across
  stack slots, x87 arithmetic and comparisons, indirect calls, tail calls and
  function-pointer table dispatch.
- Stack frame and call-argument recovery handles extra callee-saved pushes,
  overlapping caller slots and live locals, frameless push rbp, red-zone
  slots and stack slots that are only read in a later basic block.
- ELF PIC and GOT paths resolve PLT-local symbols and materialize globals
  without re-reading updated slots; exported tail thunks are kept.
- Stack-protector epilogues no longer steal the return register from XMM0
  float/double returns.
- Scalar SSE moves, min/max helpers, 32-bit compare/setcc/cmov predicates,
  signed division, narrow shifts, loop structuring and partial-width stores
  preserve their operand widths and evaluation order.
- Emitted C avoids float bitwise operations, constant division by zero and
  returning addresses of local frames under -Werror.
- MemoryError keeps its message and is re-raised before broad fallback
  handlers so low-memory runs stop with exit code 1 instead of spinning.
- Single-use non-call temporaries fold into the following statement, keeping
  generated functions shorter and easier to compile.

### Changed
- The in-process progress watchdog uses a POSIX interval signal on the main
  thread instead of a background thread, avoiding a second allocator arena
  under tight memory limits.

### Verification
- Linux x86-64 (GCC, Python 3.12): 56 runnable `scripts/verify_*.py`
  scripts exited 0, `selftest` reported 38 passed / 0 failed, and
  `scripts/smoke.py` reported ALL OK (10/10). Logs are under
  `out/verify/release_0.5.3.5/`.
- `verify_abi.py`, `verify_recovery.py` and `verify_stack.py` depend on zig
  cross-compilation, which hangs in this cloud host environment and were not
  included in this run.

## [0.5.3.4] - 2026-12-22

Pro Preview release. Research code, not a stable product.

### Added
- `dec --stall-timeout SECONDS` (default 120, `0` disables) is an in-process
  progress watchdog fed by discovery, lifting, structuring, naming and emit.
  When no heartbeat arrives for the whole budget it prints
  `[STALL] no progress for ... during <phase>; stopping immediately`, writes
  optional JSON diagnostics via `--stall-report PATH`, and exits 124.
  `scripts/verify_progress_watchdog.py` covers the direct API and a real CLI
  stall with 19 checks.
- `scripts/watchdog.py --stall-timeout SECONDS` stops immediately when the
  child has produced no output for that long, without waiting for the next
  `--interval` heartbeat. It prints `[WATCHDOG] stalled: ... stopping
  immediately`, kills the process tree, writes `reason: stalled_no_output`
  and `stopped: true` in the report, and exits 124. `scripts/verify_watchdog.py`
  now has 26 checks covering this path.
- New differential regressions: `scripts/verify_adv_regressions.py`,
  `scripts/verify_div128.py`, `scripts/verify_loop_structuring.py`,
  `scripts/verify_shift_widths.py` and
  `scripts/verify_elf_edge_semantics.py` (five fixtures at `-O0`, `-O1` and
  `-O2`). Existing verify fixtures gained Linux ELF-compatible exports,
  compiler flags and assembly directives so the same scripts run on both
  platforms.

### Fixed
- ELF PIC global load-modify-store now snapshots the pointer-base load before
  the store instead of re-reading the updated slot; the `bump_g` fixture
  returns 100 rather than 101 and `verify_globals_materialize.py` passes on
  Linux.
- 128-bit division helpers now forward all four argument registers to
  `__udivti3` and return the combined RAX/RDX pair; `d_div128` no longer emits
  `return __udivti3();` with missing arguments.
- x87 `fld1`/`fldz` keep the floating-point conversion when simplifying a
  constant `Cast`; the old fold emitted the integer bit pattern into the
  long-double slot and made `x87_loop` return 0.
- Call results are materialised when RAX is reused or not consumed
  immediately, preventing duplicate `strlen` calls and late `memcmp` argument
  evaluation at `-O2`.
- Scalar XMM register copies preserve their 32/64-bit width, so float return
  copies no longer widen to 128 bits and disappear.
- Stack frame recovery fixes: `br_frame` no longer collides with a local array
  name, `rsp_rel` carries across blocks for red-zone slots, and `rbp = rsp`
  after `sub rsp,N` gets a frame large enough for the actual local layout.
- Floating-point comparisons keep unordered/NaN semantics through
  simplification and boolean negation.
- Adversarial lifting and emitter fixes covered by the new regressions:
  32-bit compare/setcc/cmov predicates ignore high argument bits; narrow
  partial-register stores evaluate old expressions once; recursive snapshots
  keep other registers' deferred values; indexed local arrays use a real
  frame; extra callee-saved pushes shift stack argument offsets; loop
  structuring, signed division and narrow shift widths keep their operand
  widths.

### Changed
- `scripts/verify_differ_timeout.py` raises the tight worker budget from
  0.2s to 0.5s so Python/compiler startup jitter on a busy host no longer
  turns a legitimate skip into a one-sided timeout mismatch.

### Verification
- Linux x86-64 (Ubuntu, GCC 11.4.0, Python 3.12.11): all 49
  `scripts/verify_*.py` scripts exited 0 and `selftest` reported 38 passed /
  0 failed; `scripts/smoke.py` reported ALL OK (10/10). Logs are under
  `out/verify/release_0.5.3.4/`.
- Adversarial probe corpora: two sets of 23 fixtures each at `-O0`, `-O1` and
  `-O2` (138 runs) all matched their original libraries.

## [0.5.3.3] - 2026-12-20

Pro Preview release. Research code, not a stable product.

### Added
- `scripts/verify_global_pointers.py` covers 29 cases for global pointer
  materialization, shorter-than-word strings, internal pointers into arrays and
  objects, and two internal aliases to one base object (PE).
- `scripts/verify_elf_global_pointers.py` covers the same pointer paths on ELF
  (6 checks).
- `scripts/verify_merge_mem.py` covers 11 memory-read cases through base
  registers at block merges.
- `scripts/verify_div_neg.py` covers 10 signed/unsigned division cases at `-O0`
  and `-O1`, 32-bit and 64-bit, including negative constant divisors.

### Fixed
- x87 `fcmovb`/`fcmove`/`fcmovbe`/`fcmovu` and their `nb`/`ne`/`nbe`/`nu`
  forms are now lifted as a conditional `Select` over ST(0) and ST(i), using
  the integer flags left by the previous `fcomi`/`fucomi`. If no flags are
  modeled the instruction still stays unmodeled instead of guessing. Added
  `scripts/verify_x87_fcmov.py` covering all eight forms with strict lifting,
  `-Werror` recompilation and 120 runtime comparisons against the original
  library.
- Scalar SSE compares (`ucomiss`/`ucomisd`/`comiss`/`comisd`) now set the
  floating-point compare state, so `setp`/`setnp` and `jp`/`jnp` emit an
  unordered check instead of an integer parity of `a - b`. This fixes `x != x`
  and `x == x` folds that had collapsed to the constant parity of zero. Added
  `scripts/verify_fp_parity.py` with 60 strict-lift, `-Werror` and runtime
  checks for single and double precision, `setcc` and branch forms.
- Global references in emitted C now use real storage instead of `uint64_t`
  zero placeholders. `binrestore_globals.c` writes aligned byte arrays filled
  from the image (exact string bytes, section slices up to the next symbol or
  a cap, zero-filled BSS); `lea` emits `&name`, loads/stores use width-specific
  pointer views, and stores to globals snapshot deferred register expressions
  so `add [g], a; mov [g], eax; ret` no longer re-reads the updated global.
  Added `scripts/verify_globals_materialize.py` covering strings, constant
  arrays, writable scalar, BSS, double and uint64 globals with `-Werror`
  recompilation and 32 ctypes comparisons.
- Global and internal pointer materialization now uses the new `storage.py`
  range helper: objects reachable only through an internal pointer, short
  string literals and pointers into arrays/objects resolve to the base symbol
  plus a byte offset instead of keeping raw image addresses, with a data-region
  fallback when no symbol covers the target. This fixes crashes when the base
  object itself is never referenced by code. ELF data-symbol relocations use
  the same path.
- Block-merge memory reads now materialize the base address register before
  emitting the dereference, instead of leaving a stale register expression.
- A stack-slot pointer value is no longer mistaken for a direct stack slot, so
  dereferencing it emits `*p` rather than collapsing to `p`.
- 64-bit signed `cqo` + `idiv` sequences stay in native 64-bit division instead
  of being widened to `__int128`, which previously produced `__divti3` /
  `__modti3` calls that failed to link.
- Negative constant divisors are interpreted at the operand width, so
  `(int64_t)a / 0xfffffff9` is emitted as a signed negative divisor rather than
  a positive 4294967289; fixes the `sdiv_negconst` `-O0` mismatch.
- Indirect calls through a global after alias rewriting now render the base
  object plus offset (`(*(br_fn*)((uintptr_t)&g_base + off))`) instead of the
  old symbol name, which had become undeclared after the extern was renamed.
- Data-symbol anchors used by the global alias map now pass through `c_ident`,
  so data symbols with C++ mangling (for example
  `??_7__non_rtti_object@@6B@` in `msvcrt.dll`) no longer produce invalid C
  identifiers when only interior references are lifted.
  `scripts/verify_compile_names.py` adds two checks for the sanitized anchor
  and its interior alias.

### Changed
- Markdown-style prose markers were removed from source comments, docstrings,
  emitted prelude comments and descriptive strings. The only remaining
  triple-backtick occurrence is the LLM reply parser regex in `naming.py`; the
  cleanup changed text only.

### Verification
- `selftest`: 38 passed / 0 failed. `scripts/smoke.py`: ALL OK (10/10).
- All 43 `scripts/verify_*.py` scripts exited 0 in the final-tree run; logs
  are under `out/verify/final_clean/`. Key totals:
  `verify_global_pointers` 29/0,
  `verify_elf_global_pointers` 6/0, `verify_merge_mem` 11/0, `verify_div_neg`
  10/0, `verify_opt_copy` 30/0, `verify_stack` 48/48,
  `verify_expected_failures` 15/0, `verify_x87_long_double` 49/0 (Windows path
  is compile-only; runtime comparison is skipped there).
- Windows compile gate with `-Wall -Wextra -Werror -n 300` was rerun on the
  final tagged tree `f400fc5`: `notepad.exe`, `msvcrt.dll`, `kernel32.dll` and
  `advapi32.dll` each reported 301 files, 0 failed, 0 expected. Logs are under
  `out/verify/release_0.5.3.3/`.

### Packaging
- Release artifacts built from commit `f400fc5` (tag `v0.5.3.3`):
  `binrestore-0.5.3.3-py3-none-any.whl` (182767 bytes, SHA256
  `2bce3e354a5d96edec340c9faef66b3d2031a4f312083d66c1d59bb4fad4b95e`) and
  `binrestore-0.5.3.3.tar.gz` (451691 bytes, SHA256
  `18bef70f85d9e4b4d2e59c02c03aadb3501090ddd95ac5505bb5db4446c0daef`).
- Published as GitHub pre-release `binrestore 0.5.3.3 Pro Preview` with both
  assets. Full verification details and log hashes are in
  `docs/release-0.5.3.3.md`.

## [0.5.3.2] - 2026-12-17

Pro Preview release. Research code, not a stable product.

### Fixed
- Stack-slot aliasing across x87 loads is now pinned before a stack slot is
  overwritten. A deferred `Load(AddrOf(slot))` held in an x87 stack entry,
  register, flag expression or compare operand is materialized into a fresh
  temporary before the slot is stored again, so two `fild` operations reusing
  one `-O1` stack slot no longer collapse to the same variable. This restores
  `fdiv2`, `fmul2`, `fsub2`, `poly`, `chain`, `sum4`, `conv` and `ld_mix` at
  `-O1`, including `fdiv2(7, 2) = 3.5` instead of `v1 / v1`.

### Added
- `scripts/verify_x87_long_double.py` now covers `long long` two-argument
  `fdiv2`, `fmul2` and `fsub2` fixtures under gcc `-O1`, with runtime ctypes
  comparisons against the original library.

### Packaging
- Release artifacts built from commit `4ea073f` (tag `v0.5.3.2`):
  `binrestore-0.5.3.2-py3-none-any.whl` (175072 bytes, SHA256
  `0d9f750b16c902d9652a00e9070e69a257dfd74596c4113d5719aa2c7a11d49b`) and
  `binrestore-0.5.3.2.tar.gz` (428838 bytes, SHA256
  `6ad4f7203e4e79764b8cd6e6a47e915be90d2fc4da3fffba386353df88025a98`).
- Windows compile gate on msvcrt.dll: 1599 files, 0 failed, 0 expected
  (684.2 s). Full verification details and log hashes are in
  `docs/release-0.5.3.2.md`.

## [0.5.3.1] - 2026-12-17

Known regression / yanked: superseded by 0.5.3.2, which fixes the -O1 x87
stack-slot aliasing miscompilation.

### Fixed
- `funcs` no longer caches every instruction during the direct-call prescan.
  A streaming `scan_direct_calls` walk in 16 KiB windows keeps memory flat:
  `/usr/bin/node` dropped from the 0.5.3 out-of-memory failure to 22.4 s /
  390 MB, libLLVM-15 to 29.9 s / 542 MB, and `dec libc.so.6 --all
  --min-size 0` to 34.4 s / 428 MB on Linux.
- SysV `long double` parameters passed on the stack are recognised by `fld
  xword [rsp/rbp+...]`; x87 ST(0) returns are emitted as `long double` instead
  of empty `void` stubs, fixing `lx`, `ld_neg`, `from_i`, `to_i` and `cmp_ld`
  under `--strict`.
- `dec --report PATH` now writes the code-map JSON when `--out` is omitted,
  and `--strict-code-map` returns exit code 6 on findings in that path too.
- Added `scripts/verify_x87_long_double.py` covering gcc/zig long-double
  fixtures, strict lifting, `-Werror` compilation and ctypes runtime checks.

### Packaging
- Release artifacts built from commit `b843b97` (tag `v0.5.3.1`):
  `binrestore-0.5.3.1-py3-none-any.whl` (174422 bytes, SHA256
  `ecb850e6cb9c0f5aae294bfd9a5dcac91c1a4dd072bd808ebfb589de2cfcb966`) and
  `binrestore-0.5.3.1.tar.gz` (425306 bytes, SHA256
  `cd57e39e025fe6a8371299fe5d64365331aa4fbbe2e76f08eba0a87774d35472`).
- Windows compile gate on msvcrt.dll: 1599 files, 0 failed, 0 expected
  (667.0 s). Full verification details and log hashes are in
  `docs/release-0.5.3.1.md`.

## [0.5.3] - 2026-12-17

### Added
- `bsr` and `tzcnt` are modelled (`__bsr16/32/64`, `__ctz16/32/64` in the
  prelude). `bsr` is what `__builtin_clzll` compiles to, so a popcount written
  as the SWAR bit-twiddle plus `bsr`/`tzcnt` -- every `__builtin_popcountll`
  on a target without the `popcnt` instruction -- was an unmodelled
  instruction. For a zero source `bsr` leaves the destination untouched on
  hardware; the model returns zero, which is the only value it can state
  without inventing one. `tzcnt` is defined at zero (it yields the operand
  width) and is modelled exactly.
- x87 is modelled. `ST(i)` becomes a `long double` variable, which on x86-64 is
  the same 80-bit format the hardware uses, so `fld` / `fstp` move values
  unchanged and `fadd` / `fmul` round exactly once. Covered: `fld`, `fild`,
  `fst`, `fstp`, `fist`, `fistp`, `fxch`, the arithmetic family with its
  reversed (`fsubr` / `fdivr`) and popping (`faddp` / `fmulp` / ...) forms,
  `fcomi` / `fcomip` / `fucomi` / `fucomip` (and Capstone's `fcompi` /
  `fucompi` spelling), `fabs`, `fchs`, `fsqrt`, `fld1`, `fldz`, `fldpi`.
  `fcomi` sets the integer flags, so `ja` / `jb` / `jae` / `jbe` / `je` / `jne`
  after an x87 compare are predicates rather than comments; `jp` becomes an
  unordered check.
- The register stack survives block boundaries. A forward data flow computes the
  depth at every block entry and refuses to trust a merge whose paths disagree;
  a merge with one agreed depth gets named slots (`st0`..`st7`) that every
  predecessor writes before it jumps. A predecessor that cannot write them
  demotes that merge to "unknown stack", which is re-run in a second walk, so a
  value from the wrong path never reaches the output. On `/bin/ls` this took the
  x87 backlog from 108 instructions across 2 of 176 functions to none.
- `scripts/verify_x87.py`: eleven inline-assembly fixtures are lifted under
  `--strict`, recompiled with `-Werror`, and executed against the original
  library over 348 argument sets, plus two fixtures that must stay unmodeled
  (the status-word compare).
- The C backend only. `--lang rust` and `--lang py` have no 80-bit type, so
  those backends keep their comments; `Lifter(x87=...)` is off for them.
- Function discovery keeps a map of what it could not turn into code, and says
  so: `dec --report PATH` writes it as JSON (with a `schema_version`, so the
  counts can be compared between runs) and the same four counts are printed as
  warnings. `data` is a range that decoded as data (`skipdata`, a failed
  decode, or a prologue candidate with nothing pointing at it), `sharedtail` is
  an entry point that lies inside a range already claimed, `anchor` is a walk
  that stopped at the next known entry point, and `overlapping_code` is a
  branch whose target is inside an instruction. `--strict-code-map` exits with
  status 6 when any of them is non-zero, which is what makes a new misalignment
  a test failure instead of a warning nobody reads.
- `--no-prologue-scan` turns off the heuristic that finds functions nothing
  refers to. It is on by default, and a candidate now has to look like a
  prologue over the following instructions and fall outside every claimed
  range, so the switch exists to fall back rather than to be the only guard.
- `.init_array` is read from ELF images and seeded like an entry point, so a
  function that is only reachable through the table the loader walks is no
  longer found by luck.
- `bsf` is modelled, and `shld` / `shrd` take a `cl` count. Both forms existed
  in the corpus and neither was lifted: discovery only failed to reach them
  before, so the gap stayed invisible. `bsf` reads as `__ctz` guarded by a
  non-zero source, because hardware leaves the destination untouched when the
  source is zero and a bare `__ctz` would answer with the width; `shld` /
  `shrd` with a register count read `cl`, mask it to the operand width and keep
  the destination when the count is zero, which is why the value cannot be a
  plain shift expression. Its immediate form is unchanged. With these, the
  corpus unmodelled count falls from 129 to 37 -- below the 69 it had before
  discovery started seeing these functions at all.
- `scripts/watchdog.py` wraps a long command with a heartbeat timeout. Every
  interval (600 s by default) it checks the child is alive and whether its
  stdout/stderr grew since the previous check: new output prints
  `[WATCHDOG] still running ...` and raises the English popup `Still running,
  please do not close.`; no output for a whole interval kills the process tree
  and exits 124. `--no-popup` keeps CI silent and `--report PATH` writes JSON.
  `scripts/verify_watchdog.py` pins 20 checks (chatty, silent,
  output-then-silent, process-tree kill, early exit, zero interval, 600 s
  default).
- `docs/exit-codes.md` and `docs/exit-codes.zh-CN.md` list every CLI exit code
  (0, 1, 2, 3, 4, 6, 130), the `differ --json` row statuses (`ok`, `skip`,
  `timeout`, `error`, `crash`) and the watchdog / verify script conventions
  (124 for a no-output timeout, 130 for Ctrl-C, 2 for usage errors). Both
  READMEs link the new page.

### Fixed
- A walk that decoded from the wrong offset reported data as code, and the
  functions it swallowed went missing. `/bin/ls` is the specimen: `0x154c8` is
  `mov $0x20,%esi`, the walk continues at `0x154ca` -- the third byte of that
  instruction -- reads `add byte ptr [rax],al`, then a `jle` whose second byte
  becomes `.byte 0xfe` at `0x154d0`. `sub_98f0` claimed 54 489 bytes where the
  next entry point is 653 bytes away, `0x154d0` reached stack analysis and the
  call graph as a function of its own, and 25 real functions behind it were
  rejected for overlapping a range a misaligned walk had already taken. Three
  things were missing. Only instruction starts were recorded, never the byte
  ranges they cover, so nothing could tell "already claimed" from "in the
  middle of an instruction". A `skipdata` pseudo instruction joined
  `fn.insns` like any other. And a branch into the middle of an instruction was
  dropped by the CFG builder without a word.
  Discovery now works in two passes: every `call` target is collected first,
  then seeds are descended from entry points, exports, `.init_array` and those
  references only. A range claimed twice yields to the higher-confidence claim
  in a fixed order (symbol, reference, prologue -- ties by address, never by
  dict order), and the walk stops at the next known entry point instead of
  running through it. A decoded-then-skipped byte is data: it does not enter
  the instruction stream, the stack analysis or the call graph. On `/bin/ls`
  this leaves `0x154d0` in no function, `sub_98f0` at 130 bytes, three shared
  tails and no overlapping branch, and the compile gate at 195 files with no
  failure (from 176 files and 5). `scripts/verify_code_map.py` holds the line:
  a hand-written blob whose `jmp` lands inside the `sub` before it must be
  reported, and the counts above must not grow.
- `-Wunused-but-set-parameter` failed one file. Clang names it separately from
  `-Wunused-but-set-variable`, which the prelude already silenced, and the shape
  it reports is the same mechanical one: a stack slot that the ABI says holds a
  parameter and that the analysis only ever assigns. `sub_110130d08` in
  `msvcrt.dll` writes `a12` three times and never reads it. The prelude now
  silences the clang spelling under `__clang__` beside the others.
- `ah`, `bh`, `ch` and `dh` were read and written as if they were the low byte
  of the register. They address bits 8..15: `xor $0xff, %ah` is
  `a2 ^ 0xff00`, and it lifted as `a2 ^ 0xff`. A register operand now carries
  the high-byte flag, the read shifts down before masking, and the store keeps
  the rest of the register. `switch_dense` (case 2 is `b ^ 0xFF00`) disagreed on
  18 of 336 inputs and agrees now.
- `bswap` is a read-modify-write but was missing from `READ_MODIFY`, so a
  parameter whose only mention is `bswap %rdi` was never seen as read: the
  function came out with a local `rdi = 0` in place of the argument and
  `bswap_rot` returned zero on 317 of 336 inputs. An argument register that has
  to be read before anything wrote it now binds to the parameter the ABI puts
  there instead of to a fresh uninitialised local.
- A binary built with `-fcf-protection` spells an indirect branch
  `notrack jmp`, and Capstone keeps the prefix in the mnemonic, so the branch was
  neither a block terminator nor a jump table: the switch fell through into its
  first case. The prefix is folded away where the instruction is decoded. On
  `/bin/ls --all` this took the unmodelled backlog from 113 instructions to 3 and
  the compile gate from 5 failures in 176 files to 0 in 177.
- An external symbol had its underscores rewritten. `c_ident` collapsed runs of
  underscores and stripped the ones at either end, so `__popcountdi2` became
  `popcountdi2`: legal C, names nothing, and the generated file failed to link
  with `undefined symbol`. Only the characters a C compiler cannot accept are
  replaced now.
- A reserved name with underscores in front of it went unrecognised: `_exit`
  passed the reserved-name test, and the compiler answered
  `incompatible redeclaration of library function '_exit'` instead of compiling
  it (`_exit`, `_assert`, `_wassert` in `msvcrt.dll`, 7 files under
  `-Werror`). The leading underscores do not make a builtin's name free, so the
  test now also looks at the name with them removed.
- `fnstcw` / `stmxcsr` to a stack slot dereferenced the slot's *value* instead
  of its address (`*(uint16_t*)((uintptr_t)v3) = fpucw`), which crashed at
  address zero in any function that saved the control word. They now emit
  `*(uint16_t*)&v3`. This is what made `fistp` under a "round toward zero"
  control word -- the shape compilers emit for a C cast -- liftable at all.
- A stack slot that receives an 80-bit float store is declared `long double`
  (16 bytes), so a later integer read or write of the same slot now goes
  through `*(uint64_t*)&slot` instead of `slot | mask`, which did not compile.
  Found by `scripts/verify_expected_failures.py`: the clean-corpus gate had two
  files that no longer compiled.
- A function whose symbol name is also a compiler builtin did not compile.
  `uint64_t mempcpy()` is not a legal redeclaration, and gcc answers
  `-Wbuiltin-declaration-mismatch`, which `-Werror` turns into a hard failure.
  The reserved-name table was a hand-written shortlist (20-odd libc names), so
  `naming.py` now carries `GCC_BUILTIN_NAMES`: every symbol of glibc's `libc`,
  `libm` and `pthread` was declared as `unsigned long long NAME()` and the ones
  gcc calls a builtin were kept -- 513 measured. `/bin/ls --all` went from 5
  failures in 177 files to 0, `/bin/cat --all` from 2 in 60 to 0.
- A function that calls `setjmp` failed `-Wclobbered` on a local written after
  the call and read after the matching `longjmp` (`sub_de60` in `/bin/ls`).
  Locals are now declared `volatile` when the rendered body calls a
  `returns_twice` function: that is the storage class which makes the reload
  real rather than a register the longjmp path never stored.
- A conditional jump whose flags were set in another block was dropped. The
  lifter restores the pending comparison from the predecessor's flags, but only
  for a block it did not take to be a fallthrough -- and "fallthrough" was
  decided by layout adjacency alone (`prev.end == blk.start`), even when the
  block above ended in an unconditional `jmp` and control could never arrive
  that way. Compilers emit exactly this shape:
  `sub rcx, rdx; jle L; add eax, 10; jmp M; L: jns M`. At `L` the pending
  comparison belonged to the arm above it, so `jns` printed as
  `// [WARN] Unmodeled instruction:` and the jump was dropped -- a wrong answer,
  not a missing nicety. Fallthrough now needs a terminator that falls through
  (`jcc`/`fall`), and the adopted flags carry their width: a 64-bit `sub` in the
  predecessor was being read at the 32-bit width of an earlier compare. On
  `msvcrt.dll --all` these were the last three unmodeled instructions -- the two
  jumps, and an `sbb eax, eax` that only needed the carry the dropped block was
  supposed to bring along -- and the count is 0 now.
- `scripts/verify_cross_block_flags.py` pins it in assembly, with nothing
  adjacent: `sub; jle; ...; jns`, lifted under `--strict` and executed against
  the original over the three arms. Before the fix `xbf(5, 5)` returned 101
  instead of 1.
- `sar` was lifted as `>>` on a value typed `uint64_t`, so it filled with zeros
  where the instruction fills with the sign bit. Signed division by a constant is
  the shape that exposes it: `movabs $M,%rdx; imul %rdx; sar %rdx; sar $0x3f,%rdi;
  sub %rdi,%rax` came out as `(__mulhi_s64(a, M) >> 1) - (a >> 63)`, and the
  correction then had the wrong sign for every negative input -- `-1 / 7` lifted
  to `-2`, off by two, exactly what `differ` on a fixture reported. `sar` now goes
  through `__sar8`..`__sar64`, one helper per width that sign-extends without
  giving the expression a signed C type, and a shift count is masked with the
  hardware mask (0x1f, or 0x3f for a 64-bit operand) instead of `width - 1`,
  which was wrong for the sub-word forms.
- The other half of the same shape: `__mulhi_s8`..`__mulhi_s64` returned a signed
  type, so `shr` of the high half shifted the sign in. LLVM's `/ 7` reads
  `shr $63` on the high half and adds it, and with the signed return the result
  was `-2` again -- the opposite direction from the bug above, on the other
  compiler. The high half of a multiply has no signedness, so those helpers now
  return the unsigned type of their width; `_mul_overflow` already cast it.
- `binrestore_globals.c` repeated a global once per function that mentioned it
  (`uint64_t g_4020;` three times). Repeated tentative definitions are legal C,
  but the file is meant to be read.
- `scripts/verify_sar.py` pins all of it: signed divide, signed modulo, an
  arithmetic shift, a 32-bit `sar`, `shl` and `shr`, each lifted under `--strict`,
  compiled with `-Werror` and executed through ctypes against the original
  library on inputs that include `-1`, `-7`, `INT64_MIN` and `INT32_MIN`.
- An x87 comparison that reports through the status word was dropped entirely.
  `fcom`/`fcomp` write C0/C2/C3 in the x87 status word, `fnstsw %ax` copies the
  word into AX and `sahf` lands its high half in the integer flags -- SW bit 8 is
  CF, bit 10 is PF, bit 14 is ZF. Only `fcomi` was modelled, so a function built
  the older way lifted with `// [WARN] Unmodeled instruction:` on the `fcom`, no
  comparison at all, and a `ja` that tested whatever flags happened to be
  pending. The triple is folded into one flag-setting compare now, and only when
  `fnstsw %ax` and `sahf` are the next two instructions: a status word read any
  other way is left to the status-word model below rather than guessed at.
- `fnstsw %ax` wrote the *control* word. The x87 control word holds the rounding
  and precision settings; the status word holds the condition codes a compare
  produced, and `fnstsw` copies the status word. Compilers ask "is this
  unordered?" without going through `sahf`:

      fcomp %st(1)
      fnstsw %ax
      and $0x400, %ax
      jnz  unordered

  Here the whole comparison sat in C2 (SW bit 10), so AX received a rounding
  setting and `0x400` was tested against it -- a concrete branch, not an unknown
  one. The status word is now an expression over the two compared values, with
  C0 = below-or-unordered (bit 8), C2 = unordered (bit 10) and C3 =
  equal-or-unordered (bit 14), recorded by `fcom`, `fcomp`, `fucom`, `fucomp`
  and by `fcomi`/`fucomi`, and `fnstsw`/`fstsw` write it to the register or the
  memory slot they point at. With no compare pending they stay unmodeled instead
  of handing out a value, and any other x87 instruction or a block boundary that
  is not a layout fallthrough clears it, so a stale word is never read.
- `fcomp`/`fucomp` also popped the x87 stack in the model without removing a
  slot when the status-word path was taken, and `sw=True` ignored the pop
  entirely. Both are per-mnemonic now (`fcom` and `fucom` compare without
  popping), which matters because the next compare reads `st(1)` of whatever is
  left.
- `scripts/verify_x87_status_word.py` pins all of it: three assembly fixtures --
  the `and $0x400` shape, all three condition codes masked at once (`and
  $0x4700`), and two compares in sequence that only agree if `fcomp` popped --
  each lifted under `--strict`, recompiled with `-Werror` and executed through
  ctypes against the original over less, greater, equal, negative and three NaN
  combinations. A fourth reads the word through `fstsw`, and a fifth stores it
  with `fnstsww` and loads it back. The bit-pattern fixture returns the exact
  word, so the three codes are checked one by one. 33 checks, 0 failures.
- `switch (x & 7)` recovered nothing. The dispatch guard was read off a
  `cmp idx, n`, which is what an unoptimised switch emits, but a masked index
  needs no compare at all -- clang and gcc emit `and ecx, 7` and index straight
  into an eight-entry table. With no count the table was never recognised, and
  the text came out as `return ((br_fn)(uintptr_t)(...))(a1, g_180029000)`: a
  call through `*(uint32_t*)(g_180029000 + idx * 4) + g_180029000`, where
  `g_180029000` is a tentative zero, so the rebuilt function took an access
  violation at address zero. `_case_count` now also reads `and reg, 2^k - 1` as
  the bound (any other mask describes a sparse index, and guessing its size
  would invent cases), and the same eight-case switch is recovered.
- An indirect jump the lifter could not resolve became a call. `jmp *rax` where
  `rax` came from a table read printed as a tail call to a computed address, and
  an indexed `jmp [base + idx*8]` whose table was not recognised printed as
  `(*?)`. Both read image data that the emitted C declares as zero, so both
  produced code that compiles and dereferences null. They now report as
  unmodeled: visible in the warning count, fatal under `--strict`.
- A cast to a narrower width dropped the value's 64-bit type. `mov eax, ecx` was
  printed as `(uint32_t)x`, so `(uint32_t)a + (uint32_t)b` was arithmetic in 32
  bits -- the carry was discarded before it reached the 64-bit destination.
  `widening(a, b)` returned `0xffffffff` where the original returns
  `0x1ffffffff`, on 110 of 336 inputs. Every cast narrower than 64 bits now
  prints as a truncation wrapped in a widening (`(uint64_t)(uint32_t)x`), which
  is what the register model already assumed.
- `scripts/verify_codegen_diff.py` is the first test here that was not written
  after a defect. Twenty compiler-output shapes -- narrowing, sign extension,
  mixed-width compares, `cmov`, `bt`, rotate, byte swap, a masked jump table, a
  counted loop, a 128-bit multiply, a variable shift, `bsr`/`tzcnt`, both float
  conversions that need no constants -- are compiled at `-O2`, lifted function
  by function under `--strict`, compiled back with `-Werror`, and called on both
  sides over 336 integer input pairs and 7 float pairs. It found three of the
  four defects above (`switch_dense`, the fabricated dispatch call, `widening`)
  and two coverage gaps (`bsr`, `tzcnt`) in its first run. A shape that does not
  lift is reported on a coverage line rather than counted as a failure, so the
  test stays usable while coverage is incomplete: today 19 of 20 shapes execute
  identically, and `cmpltsd` (the mask-compare form clang emits for a float
  comparison) is the one still unmodelled.
- Floating-point conditions were negated as if the operands could not be NaN.
  `structurize.negate` turned `!(a > b)` into `a <= b`, which is not the same
  condition when either side is a NaN -- the hardware takes the branch on
  unordered, and the rewritten comparison does not. Comparison nodes that came
  from a floating-point compare now carry `fp` and are left as `!(...)`.
  `jb`/`jbe` are emitted as the negation of `>=`/`>` for the same reason, since
  a plain `<` on a NaN is false where the hardware says below-or-unordered.
- `scripts/verify_x87_sw_compare.py` pins both: a hand-written `fcomp %st(1);
  fnstsw %ax; sahf; ja` comparing two doubles, lifted under `--strict`,
  recompiled and executed against the original over greater, less, equal and
  three NaN combinations.
- A function that hit the discovery ceiling (`MAX_INSNS`) or failed to lift was
  written as `/* decompilation failed: ... */` and counted as a recovered file.
  `Function.truncated` was set in three places in `funcs.py` and read nowhere, so
  a body cut off at 500k instructions looked exactly like a complete one; the
  placeholder is a comment, it compiles, and the run ended with `wrote 3 file(s)`
  and nothing on stderr. `decompile_all` records the reason, the CLI warns
  `N of M function(s) could not be decompiled: <reason>` and says the file holds
  a comment rather than code, and `compile_gate.py` counts a placeholder as a
  failure instead of a pass.
- `scripts/verify_truncated_scan.py` pins it with the limit lowered to 40
  instructions: the scan flags the function, `decompile` refuses it, the CLI
  warns, and the same function still lifts whole at the real limit.
- `scripts/verify_compile_names.py` pins both. The fixture defines `mempcpy`,
  `stpcpy` and `stpncpy` in inline assembly -- a C compiler refuses to define
  them -- plus a `setjmp`/`longjmp` function; it is lifted, the emitted names
  are asserted to be `x_`-prefixed, and every generated file is compiled with
  `-Wall -Wextra -Werror`. 27 checks, 0 failures on Windows and on Linux.
- `scripts/compile_gate.py` reported `OK: 0 file(s), 0 failed` on a target it
  had just refused. Two ways to be refused -- a 32-bit image, a truncated
  section, a file that is not an executable -- both end with an empty output
  folder, and the gate counted that as nothing to fail. It now reads the CLI
  status (raised `SystemExit` or returned code) and treats an empty folder as a
  failure in its own right: `FAIL: 0 file(s), 1 failed`, exit 1. It is the tool
  the release numbers are taken with, so a green line there has to mean the
  files were compiled. `scripts/verify_gate_status.py` pins it from both sides.
- `differ` could hang for good. The worker checks a deadline between rounds,
  but a `ctypes` call into a loop that never returns cannot be interrupted from
  Python, so that check is a courtesy. The parent now spawns each worker in its
  own process group, waits with `Popen.communicate(timeout=...)`, and on expiry
  kills the whole tree (`taskkill /PID <pid> /T /F` on Windows, `killpg` with
  `SIGKILL` elsewhere) before closing both pipes. `verify_differ_timeout.py`
  hung for 58 minutes on a 0.2s budget before this.
- A timeout is now a structured row, not a silent absence:
  `{"status": "timeout", "phase": "differ", "where": "start"|"compute",
  "elapsed": 0.21}`. `where` separates a budget so small the worker never
  reached its first round from one it ran past, so `--timeout 0.2` on a slow
  machine is reported as "worker did not start inside 0.20s" and skipped
  instead of being read as a hang or as our code being at fault. The classifier
  only blames the recovered function when the original side finished and ours
  did not.
- `differ` found nothing at all in a `-O2` shared library: its `--min-size`
  defaulted to 16, and the pure integer functions `-O2` emits are 5 to 14
  bytes, so the screen rejected every one of them before the comparison. The
  default is now 0. On an eight-function probe library this moved the count
  from 0 eligible to 6 eligible, 6 exact, 0 mismatch.
- Three things `differ` cannot honestly compare were reported as mismatches or
  never surfaced at all. (1) An export that raises on a random argument -- in
  `msvcrt.dll`, `atol` takes a string pointer and faults on
  `0xFFFFFFFFFFFFFFFF`; the screen cannot see the read because it happens past
  a tail jump -- used to come back as `error agree=0`. It is now a skip with
  reason `original_unprobeable`, the original's message kept in `detail`, and
  a fault on our side still counts as an error. (2) A function that reads a
  system word the lifter keeps at a zero placeholder (`stmxcsr`, `fnstcw`) is
  skipped as `known_unmodeled`; `_statusfp` returned `0x1` against our `0x0`
  because of it. (3) A function with no instruction that writes rax -- a bare
  `ret` such as `_CrtSetDbgBlockType` -- hands back the caller's stale
  register, not a result, and is skipped as `undefined_return`. On
  `msvcrt.dll -n 3000 --min-size 0` this changed `19 eligible, 15 exact,
  3 mismatch` (exit 1) into `17 eligible, 15 exact, 0 mismatch, 1 skipped`
  (exit 0), with the two static skips counted under their own reasons and
  nothing else leaving the eligible set. `scripts/verify_differ_skip.py`
  pins all three: 15 checks on Windows, the three direct classifier checks
  and the two static skips on Linux too.
- Dense switch tables that index through a register base were not recognised,
  which is the shape gcc -O0 -fPIC emits: `lea rdx, [rax*4]; lea rax,
  [rip+table]; mov eax, [rdx+rax]; cdqe; lea rdx, [rip+table]; add rax, rdx;
  jmp rax`. The load has scale 1 and the last write to the index register is
  `cdqe`, so the table lookup found nothing. The resolver now reads the index
  through `cdqe` / `cwde` / `movsxd` / `movsx` copies, takes the scale from
  the separate `lea` (`shl`) that produced it, and matches the guard compare
  against frame slots, globals (`cmp dword ptr [rip+x], 4`) and byte
  registers, following `movzx` / `movsx` copies. `JumpTable` gains `signed`,
  `index_addr` and `confidence` (besides `site`, `index`, `entry_size`,
  `cases`) and `MAX_CASES` rises from 4096 to 65536. On `/bin/ls` `0x6c9b`
  (73 cases) and `0x1186f` (5 cases) resolve; a 20000-case gcc switch
  decompiles to 20000 `case` lines in about 7 s at 144 MB peak on the Linux
  VM (previously out of memory at 56 s). That needed three quadratic paths
  gone: dominators are computed by the Cooper algorithm over reverse
  postorder, and the switch inliner no longer scans labels and blocks
  linearly. `scripts/verify_jumptable.py`: 22 checks.
- Fixed-address loads from read-only data lost their values, and a
  materialised XMM argument started at zero on the path that skipped its
  defining instruction. `movsx eax, byte ptr [rip+str]` (`long_str`) and
  `movzx eax, word ptr [rip+wstr]` (`wide_str`) used to collapse to the
  placeholder global and returned 0 instead of 0x41 / 0x42; 8/16/32-bit reads
  from `.rdata` / `.rodata` with no relocation in range now fold to the image
  bytes, and 128-bit bitwise operands (`xorpd xmm, [rip+mask]`) fold to their
  literal. The cast simplifier masked instead of sign-extending, so a negative
  byte `movsx` folded unsigned. An XMM bucket materialised at a merge is now
  seeded from its floating-point parameter (`*(double*)&xmm1 = a2;`), and
  32/64-bit floating constants materialise through `br_f32_bits` /
  `br_f64_bits` in the prelude. On Linux, gcc -O2 `dfold` now agrees with the
  original for all 7 input pairs (23 checks, 0 failures, 20 shapes covered);
  on Windows `verify_big.py` reports 0 mismatches and selftest 38/38.
- 64-bit fixed-address scalar loads and 80-bit x87 read-only constants were
  still left as zero globals: `mov rax, qword ptr [rip+ro64]` lifted to
  `return ro64;`, and an `fld tbyte ptr [rip+const]` read the placeholder.
  `_read_only_scalar` now accepts 64-bit widths, `_x87_mem` folds read-only
  16/32/64-bit integer and 32/64/80-bit floating operands, and the prelude
  adds `br_f80_bits(uint64_t lo, uint16_t hi)` for bit-exact 80-bit
  constants. `scripts/verify_codegen_diff.py` now builds a hidden `const`
  symbol in a second translation unit and decompiles `ro64_load` through it:
  Windows reports 23 checks, 0 failures, 20 shapes covered; Linux reports 24
  checks, 0 failures, 21 shapes covered.

### Fixed
- `jo` / `jno` after a multiply fell out as unmodeled instructions. CF and OF
  for `imul` now come from the high half of the product, compared against the
  sign extension of the truncated result (`imul r64, r/m64`, the one-operand
  `imul r/m64` form and the three-operand form all set them). When the
  destination is a materialised register the lifter now copies it into a
  `pre_*` temporary first, so the predicate cannot end up multiplying the
  product a second time; flags also survive the non-flag-writing instructions
  (`mov` and friends) that used to shield the branch from the multiply.
- `hlt` printed as `// [WARN] Unmodeled instruction: hlt`. It is a trap, so it
  now lifts to `br_fastfail(0xd)` and terminates the function body.
- `scripts/verify_unmodeled.py` pins both: six assembly fixtures are lifted
  under `--strict`, compiled with `-Werror`, and the multiply ones are executed
  against the original code over 669 edge and random inputs each.

### Documentation
- `docs/release-0.5.3.md`, the release notes and the verification log hashes.
- The `notepad` counts in the 0.5.1 entries mixed two different numbers. 298 is
  what discovery finds on `notepad.exe` with `--min-size 0`, including thunks and
  bodies under 16 bytes; `--all` writes 289 function files at the default
  minimum, 291 at `--min-size 0`, plus `binrestore_globals.c`, plus
  `binrestore_prelude.h`. The entries now say which one they mean.
- The "0 lines kept only as comments" column in `README.md` is a PE result. The
  same command on a glibc ELF binary leaves instructions the lifter has no model
  for: `/bin/ls --all` reported 108 across 2 of 176 functions, all of them x87,
  and `/bin/cat --all` none across 59. Both READMEs now say so, next to the
  table and in the limits list, and record that x87 is modelled now: the same
  two binaries report no unmodeled instructions, with the status-word compare
  and the `fistp` rounding assumption named as the parts that stay out.

## [0.5.2] - 2026-12-14

The five defects the 0.5.1 test report listed, one GitHub issue each. No
default output of `dec` changes: the two behaviour changes are a PE that used
to be salvaged quietly and a `--timeout` that now also covers discovery.

### Fixed
- A `MemoryError` carries no message, so the generic handler printed
  `error: MemoryError:` and stopped at the colon. It is caught separately now:
  `error: MemoryError: out of memory during decompilation. Try reducing
  --max-funcs or processing smaller files.` (#4)
- `differ` counted a function that ran past the budget on both sides as a
  mismatch and exited 1, even though every comparable input agreed. The
  original is now run alone over the same inputs first: when it also times out
  the function prints `[SKIP] function NAME timeout on both sides`, lands under
  `skipped`, and leaves the exit code alone. Only one-sided slowness still
  fails. The instruction screen also stops reading `nop` alignment padding as
  a memory access, which used to exclude every padded loop. (#5)
- A PE whose NT header cannot be read was mapped as one flat blob at 0x400000
  with a loader warning and a successful exit. Default behaviour is unchanged,
  but `--strict-pe` now refuses it: `error: ...` on stderr, exit code 1, and no
  output directory. (#6)
- `--timeout` never covered function discovery. On the 348930-instruction
  sample, 13 of 14.9 seconds were spent scanning before the budget was
  consulted once. The clock now starts at `analyze()`, `FunctionFinder` ticks a
  deadline every 64 recorded instructions and every discovery pass, and an
  overrun stops the run with
  `error: timeout exceeded during function discovery` and exit code 1. A scan
  that gives up also drops its half-claimed finder, so a retry on the same
  `Decompiler` matches a fresh one function for function. (#7)
- The `-Werror` compile gate treated four libc files as fresh regressions on
  every run. `scripts/expected_failures.json` lists them together with the
  tolerated diagnostic; the gate prints `EXPECT <file> (<diagnostic>)` and
  reports them on the `expected` line of the summary. Anything unlisted still
  fails, and `--no-expected` ignores the file entirely. (#8)

### Changed
- `--timeout` now bounds discovery as well, so a budget smaller than the scan
  aborts the run instead of producing a comment body.
  `scripts/verify_limits.py` was updated for the new stop point.
- `scripts/compile_gate.py` gains `--no-emit` (compile what is already in
  `gate_out`) and no longer deletes `gate_out` when it emits nothing.

### Added
- `scripts/verify_memory_error.py` (6 checks),
  `scripts/verify_differ_timeout.py` (11),
  `scripts/verify_strict_pe.py` (17),
  `scripts/verify_timeout_discovery.py` (13),
  `scripts/verify_expected_failures.py` (15).
- `docs/expected-failures.md`, the reasoning behind each whitelisted file.
- `docs/release-0.5.2.md`, the release notes and the verification log.

## [0.5.1] - 2026-12-14

Correctness fixes found by the Linux stress, edge and dangerous-translation
passes. Default C output changes for 11 of the 291 `notepad` function files;
those changes are signedness casts that keep `gcc -Wall -Wextra -Werror` quiet.

### Fixed
- A function larger than the discovery cap was silently cut at 20000
  instructions and emitted as an empty body. The cap is now 500000 and a
  function that still hits it is marked `truncated`; decompiling it fails with
  `function scan truncated after N instructions without a terminator`.
  The 74235-byte `unrolled` sample now emits 99444 lines instead of 3.
- `movsxd rsi, esi` and `div`/`idiv`/`mul` with an aliased first operand were
  treated as pure writes, so the incoming parameter was dropped (`d_div`
  emitted `rsi = 0`). Same-register reads are now kept and the implicit
  dividend is seeded; `d_div` has both parameters again.
- An indirect call through a computed slot emitted the target as `0`. The
  address expression is preserved, yielding
  `(*(br_fn*)(uintptr_t)(a1 + (int64_t)(int32_t)a2 * 8))(...)`.
- `--timeout` only checked the structurizer every 8 regions. The lifter now
  checks a monotonic deadline every 64 instructions and converts expiry into
  a comment body. The 99444-line `unrolled` case drops from 28.8 s to 15.5 s
  at `--timeout 0.2`; discovery is still outside the budget.
- An ELF whose section or `PT_LOAD` data ran past EOF only produced a warning
  and later failed with `function not found`. Such images are now loaded as
  truncated and refused unless `--ignore-truncated` is passed.
- `binrestore differ` could not run on Linux: the harness used
  `__declspec(dllexport)` and tried to `dlopen` the PE input. The harness now
  exports with `__attribute__((visibility("default")))`, builds `diff_harness.so`
  with `-fPIC`, and refuses a PE input on an ELF host (and the reverse).
  `danger_O0.so -n 30 --rounds 8 --cc gcc`: 10 eligible, 9 exact, 0 mismatch.
- The `-Werror` gate failed on 110 of 2610 libc files. Builtin collisions
  (`dcgettext`, `putchar_unlocked`, `signbit`, `execv`, ...), missing
  parentheses under `&`, unsigned `< 0` checks and signed/unsigned
  comparisons in ternaries and comparisons have been fixed. The same gate now
  fails on 4 files (0.15%): two `unused-but-set-parameter` and two
  `type-limits` cases where a 16/8-bit local is compared with a wider literal.

### Added
- `Function.truncated`, `Image.truncated` for ELF, and `Lifter.deadline`.
- `docs/release-0.5.1.md`.

## [0.5.0] - 2026-12-14

SSE lane coverage. Default C output changes only for functions that use the
newly modelled instructions. The `notepad` baseline keeps all 292 `.c` files
byte-identical; only `binrestore_prelude.h` changes.

### Added
- Lane helpers and lift rules for `pinsrw`, `pmovmskb`, `movmskps`,
  `movmskpd`, `pcmpeqw`, `pminub`, `pminsw`, `psubusw`, `packuswb`,
  `andnps` and `cmpunordss`. `movapd` and `movupd` are modelled as full
  128-bit pass-through, including ABI evidence.
- `scripts/verify_sse_lanes.py`: 22 checks covering helper-vs-intrinsic
  bit equality, an assembly fixture that forces all nine lane instructions
  through the pipeline, and 4956 differential pairs over the five
  float/SSE stress functions. 22 passed / 0 failed.

### Changed
- `big_o0` unmodelled instruction count drops from 818 to 472; every SSE
  lane mnemonic in that corpus is now modelled. Remaining top groups are
  x87 (`fstp`, `fld`, `fxch`) and integer (`bsr`, `shld`, `shrd`, `tzcnt`,
  `ud2`).
- `sse_case_1` was recorded as having 36 unmodelled instructions in the
  0.4.0 planning note. Re-measurement in 0.5.0 shows `unmodeled=0` and
  `--strict` rc=0 for all five float/SSE stress functions; the old number
  was stale.

## [0.4.1] - 2026-12-13

Defect release for the three issues found during the 0.4.0 acceptance pass.
Default output stays byte-identical for the 293-file `notepad` baseline.

### Fixed
- `minsd`, `maxsd`, `minss` and `maxss` are modelled as lane helpers, so
  `--strict` no longer aborts on them and the floating-point return value is
  preserved. `scripts/verify_0_4_1.py` compares 2304 operand pairs against the
  intrinsics, including NaN, signed zero and equal operands (#1).
- A non-padding `int3` no longer ends a function scan; the instructions after
  the trap are lifted instead of being dropped silently (#2).
- Batch `--out` names are unique by construction and the run prints the number
  of files actually written, so a duplicate name can no longer replace an
  earlier file (#3).

### Added
- `scripts/verify_0_4_1.py` covers the three defects end to end.

## [0.4.0] - 2026-12-12

Optional readability and optimization baseline. Both new switches are off by
default, so default C output and the 293-file `notepad` baseline stay
byte-identical to `v0.3.0mt11`.

### Added
- `dec --string-comments` appends decoded read-only string contents to lines
  that reference `str_*` / `wstr_*` globals. The flag only affects
  single-function standard output; `--all` and `--out` outputs are unchanged.
- `dec --opt-copy-prop` enables a conservative local constant/copy propagation
  pass. It rewrites single-assignment locals in straight-line statement lists,
  accepts `Const`, `Var` and single-cast sources, truncates wider sources and
  keeps non-escaping stack slots across calls. The flag is off by default and
  barely changes optimized binaries.
- `scripts/verify_string_comments.py` covers comment placement, escaping,
  UTF-16 strings, `--no-refs`, batch/`--out` isolation and Rust/Python comment
  prefixes.
- `scripts/verify_opt_copy.py` covers positive rewrites, negative safety
  boundaries, compile gate and differential execution.
- `docs/string-comments.md`, `docs/opt-copy-prop.md`, `docs/sse-scalar.md`,
  `docs/switch-inline.md` and `docs/release-0.4.0.md` document the optional
  behavior, the 0.4.x switch inlining plan and the 0.4.0 release gates.
- `differ --explain` lists every function the screen dropped, one row per
  function with all reasons that applied. It answers why a corpus produced few
  eligible functions without changing the screen itself.
- `scripts/verify_cli_edges.py` covers empty and unmapped `dis` addresses,
  `strings --max-len` truncation, a batch limit of zero, a negative limit, the
  lower-case unsupported-container message and the `differ --explain` output.
- `scripts/verify_simd_unpack.py` compares the eight `__v_punpck*` helpers with
  the matching intrinsics and checks that the lifter reaches for them.
- `punpcklbw`, `punpckhbw`, `punpcklwd`, `punpckhwd`, `punpckldq`, `punpckhdq`,
  `punpcklqdq` and `punpckhqdq` are modelled as lane helpers, so integer
  interleaves no longer fall back to an asm comment. `sse_case_1` drops from 36
  unmodeled instructions to none.
- `scripts/verify_limits.py` covers the truncation refusal, the override, and a
  timeout that really stops the structurer.
- `scripts/smoke.py --installed` runs the same matrix against the installed
  package instead of the checkout, and prints the module path it actually
  imported so a mis-resolved environment cannot pass silently.

### Changed
- `funcs -n 0` lists no function instead of every function, and a negative
  limit is rejected with exit code 2.
- `xref` on an address outside the image reports
  `address is not mapped in this image` and exits 1.
- A container binrestore cannot parse reports `error: unsupported file format`
  in the same lower-case style as the other messages.
- `Decompiler.decompile()` accepts optional `string_comments` and
  `opt_copy_prop` keywords. Both default to `False`; existing API callers keep
  their previous output.
- `dec --lang rust|py` uses `//` and `#` for string comments respectively.
- `--opt-copy-prop` folds `Cast(Const)` produced by substitution, so a
  propagated literal does not leave a redundant cast behind.
- `strings` caps each listed string at 200 characters by default and marks the
  cut as `...  (len=N)`; `--max-len 0` restores the full text and
  `--max-len N` sets another cap.
- `dis` on an address that is not mapped now reports
  `no instructions at 0x...: address is not mapped in this image` on stderr and
  exits 1, instead of printing nothing and exiting 0.
- `binrestore.bat` no longer assumes `%~dp0.venv\Scripts\binrestore.exe` exists.
  It prefers a local `.venv` executable, then a local `.venv` interpreter, then
  `python -m binrestore`, and prints an install hint when none of them can
  import the package.
- An image whose section data runs past the end of the file is refused with
  exit status 1 instead of being decompiled from zero-filled bytes.
  `--ignore-truncated` restores the old salvage behavior.
- `--timeout` now covers the whole decompilation of a function, lifting
  included, and is checked every eight blocks plus inside the label-merge,
  fall-through and switch-inlining passes. A function that overruns is emitted
  as a comment plus a return, so the file still compiles, and the CLI warns on
  stderr.

### Fixed
- Recovered C compiles again for three shapes that failed under `-Werror`: a
  float parameter consumed by an integer bitwise op, a function returning the
  address of its own stack slot, and a division by a constant zero. The prelude
  grows `br_addr` and `br_zero` for the last two.
- Stack parameters are capped at 32 slots. A large frame offset used to be
  modelled as tens of thousands of arguments, which emitted a 563 KB body that
  no compiler accepted.
- A constant expression that overflows signed 64-bit is folded in the
  destination width, so `abs(INT64_MIN)`-style code no longer prints
  `0x7fffffffffffffff + 1`.
- `dec --timeout` rejects a negative value instead of truncating output under a
  negative budget.
- A 64-bit signed division by a 32-bit constant in `0x80000000..0xffffffff` now
  keeps a `divisor sign unverified` comment, because the literal may have been
  zero-extended from a negative value such as -1.

### Compatibility
- Both new flags are off by default. Default C output stays byte-identical:
  the 291 function files plus `binrestore_globals.c` of the `notepad` baseline
  match `v0.3.0mt11`, and only `binrestore_prelude.h` changes because of the two
  new inline helpers.
- `--all` ignores `--string-comments`; `--out` writes unchanged files even when
  the flag is present. `--opt-copy-prop` applies to both single and batch paths
  because it is an optimization switch.
- Truncated inputs now fail by default; scripts that intentionally fed damaged
  files to the decompiler need `--ignore-truncated`.
- A timed-out function keeps only a comment and a return, so its C no longer
  matches the partial body an earlier version might have printed.
- Switch inlining remains limited to the strict single-block case. Fall-through,
  multi-block bodies, nested switches and externally referenced case targets
  still fall back to `goto` / `Switch` output.
- `sse_case_1` still reports unmodeled instructions; the 175-sample floating
  check is not a full SSE correctness proof.

### Known limitations
- Only x86-64 C-style binaries are supported.
- AVX, x87, MMX, SEH/C++ EH and TLS are not modeled.
- No structural type recovery; structs, arrays, pointers and aggregates remain
  integer-shaped.
- SysV floating-point, aggregate and vector parameters are incomplete.
- Generated C still requires GCC/Clang; MSVC is not supported because the output
  uses `__int128`.
- Read-only data is not re-materialized. `binrestore_globals.c` holds tentative
  definitions, so a rebuilt module is code-equivalent, not data-equivalent:
  functions that read `.rdata` / `.rodata` see zeros until the bytes are
  supplied.
- The conservative propagation pass intentionally misses cross-block,
  loop-carried and expression-folding opportunities, and is nearly inert on
  optimized PE files.

### Known issues
- `minsd` / `maxsd` / `minss` / `maxss` are not modeled, so `--strict` aborts
  and non-strict output loses the floating-point return value.
- `int3` ends a function scan even when it is not padding, and the dropped
  instructions are not reported.
- `dec --all --out` does not enforce unique file names, so same-named functions
  can overwrite each other.

See `docs/known-issues-0.4.0.md` and issues #1, #2, #3. Fixes are planned for
0.4.1.

## [0.3.0mt11] - 2026-12-12

Measurement-times build 11. The public tag is `v0.3.0mt11`; the Python
distribution uses the PEP 440 local version `0.3.0+mt11`.

### Fixed
- Switch case inlining now keeps the jump to the join block. A case body can no
  longer fall through into the default block when the join label is not directly
  after the switch.
- Unsigned range guards lowered from `sub` followed by `ja/jae/jb/jbe` are
  reconstructed from the value before the subtraction. Inputs below a non-zero
  case base no longer take the default branch by accident.
- Dead-store pruning is conservative in functions containing goto labels. A
  value written on one branch and read after a merge is no longer removed just
  because another predecessor looked like a kill.
- Floating-point loads from global constants are emitted as bit
  reinterpretation (`*(float*)&g_...`) instead of integer-to-float conversion.

### Added
- `samples/stress/switch_stress.c` contains 20 adversarial case bodies:
  shadowed locals, fall-through chains, mixed return/goto, and floating-point or
  SSE statements.
- Regression coverage was extended through the existing verifiers: ABI 10,
  data-xref 8, demangle 11, display-globals 9, language 5, recovery 12, stack
  48, switch 12; selftest 37 and portable smoke 10.

### Compatibility
- Fall-through, multi-block case bodies, nested switches, and cases referenced
  by external gotos still fall back to `goto`/`Switch` output.
- `sse_case_1` still reports 36 unmodeled instructions. The five floating/SSE
  functions passed 35 sampled inputs each; that is not proof of full SSE
  coverage.
- The notepad baseline was refreshed after the fixes: 117 of 293 hashes changed,
  and the changes restore previously dropped stores or correct unsigned guards.

## [0.3.12] - 2026-12-12

### Added
- The structurer now inlines a switch case when every case target is one basic
  block, all non-return targets converge on one join block, no case falls
  through, and the target is not referenced by another goto. The existing
  `Switch` node and its case values are reused; no CFG or lift change.
- `samples/verify/single_block_switch.c` covers dense single-block stores,
  non-zero case bases and calls. `verify_switch` is now 12 checks.

### Compatibility
- The existing `-O0` dense sample still keeps `goto` case bodies: each case
  spans several basic blocks, so the single-block rule deliberately declines
  the whole switch. `dense_switch` continues to exercise the un-inlined path.
- notepad's 293-file C baseline was unchanged in this build; the later
  0.3.0mt11 fixes required a refresh.

## [0.3.11] - 2026-12-12

### Added
- A single-function `dec` now appends a `referenced globals` list after the
  pseudo-code. Entries are labelled `read`, `write` or `read/write`, and
  read-only strings include their truncated contents. Use `--no-refs` to
  suppress the footer; batch mode and `--out` files are unchanged.
- `DecompiledFunction.data_refs` exposes the same list to API users.
- `Image.display_strings` stores the decoded text for addresses already in
  `display_globals`; it is only used for presentation.
- `verify_data_xref` now also checks the single-function list and the `dec`
  footer, 8 checks; `verify_display_globals` checks the string contents in the
  footer, 9 checks.

## [0.3.10] - 2026-12-12

### Added
- `Decompiler.data_xrefs()` builds a direct global read/write index from the
  structured IR after analysis. `xref` scans data automatically when the target
  is not executable; `--data` forces the same scan for a code address.
  `Global.is_code` nodes and addresses outside the mapped image are ignored.
- `samples/verify/global_xref.c` and `scripts/verify_data_xref.py` cover a
  read-only global, a written global, a read/write global, mapped-address
  filtering and the CLI path, 6 checks.

### Compatibility
- The existing `xref` instruction scan is unchanged and still runs first.
  A data scan decompiles every discovered function once and is therefore only
  triggered for non-executable targets unless `--data` is explicit.

### Tests
- `switch_negatives.c` adds a sparse case switch and a read-only data table;
  `verify_switch` now requires neither to become a `Switch` node, 8 checks.

## [0.3.9] - 2026-12-12

### Added
- Display names for read-only strings. `Image.display_globals` maps the raw
  `g_<address>` key to `str_<last-4-hex>` for zero-terminated printable ASCII
  and `wstr_...` for UTF-16LE. Only `.rdata` / `.rodata` are scanned; writable
  sections are never renamed.
- `emit.Emitter`, `BaseEmitter`, `CEmitter`, `RustEmitter` and
  `PythonEmitter` accept the display map. The raw global name remains the IR
  key, the optimiser key and the cross-reference key; only emitted identifiers
  change.
- Generated `binrestore_globals.c` declarations use the same display names as
  the function bodies.

### Compatibility
- The only intended C output difference is `g_<address>` becoming
  `str_<last-4-hex>` or `wstr_<last-4-hex>` for read-only strings. The
  declaration order is kept in raw-name order, so the diff is a pure name
  substitution.
- Rust and Python output use the same display names; their C-shaped memory
  expressions are unchanged.

### Tests
- `scripts/verify_display_globals.py` compiles `samples/verify/display_strings.c`
  and checks the internal raw key, ASCII and UTF-16 rendering, the writable
  global boundary, and globals-file declaration consistency, 8 checks.

## [0.3.8] - 2026-12-12

### Fixed
- `switch` guard tracking no longer requires the comparison and the table
  index to use the same register. `_case_count` now follows linear `mov`/`lea`
  copies and simple frame-slot copies, so the common `cmp rax, N` / `mov rcx,
  [rbp-...]` / `jmp [table+rcx*8]` shape resolves correctly.
- `_entries` retries table entries as signed 32-bit relative displacements when
  the unsigned interpretation points outside executable code. This covers the
  MSVC-style negative offsets emitted for `-O0` dense switches.
- Jump-table bases are accepted only in a mapped, non-writable section. A table
  in a writable data section is ignored instead of being mistaken for dispatch.
- A relative table is no longer probed without a recognised `cmp`/`sub` guard.
  If the linear copy-graph cannot bound the table, the indirect jump is left
  unresolved rather than guessed from trailing entries.

### Compatibility
- No IR, lifting, structuring, optimisation or naming code changed. The fix is
  confined to `switches.py`; functions without a recognised table keep their
  previous output.
- `selftest` 37/37 and `smoke --portable` 10/10 remain green.

### Tests
- `scripts/verify_switch.py` compiles `samples/verify/dense_switch.c` and
  `dense_switch_offset.c` at `-O0` and checks structured `switch` output,
  cases 0 through 9, a non-zero case base, and the absence of a raw indirect
  dispatch, 6 checks.
- The existing three-case `switch_case.dll` still renders as an if chain and is
  not promoted to a `switch`.
- `verify_recovery` now covers eight samples, including both dense-switch
  sources, and passes 8/8 at the source/assembly comparison level.

## [0.3.7] - 2026-12-11

### Added
- Display-only symbol demangling in `demangle.py`. `_Z` Itanium, `??`/`?name@Class`
  MSVC and `_R` Rust prefixes are decoded with a deliberately small heuristic;
  malformed or unknown input is returned unchanged. Loader fills
  `Image.display_symbols` without touching the raw `symbols` keys.
- `lang.py` with `BaseEmitter`, `CEmitter`, `RustEmitter` and `PythonEmitter`.
  The base owns traversal and expression precedence; subclasses only change
  type names, keywords and function syntax.
- `dec --lang {c,rust,py}`. The default remains `c`; `--out` writes `.rs` or
  `.py` files for the other two modes.

### Compatibility
- C output is unchanged. A full `notepad.exe --all --min-size 0` run produced
  293 files in both the v0.3.6 worktree and this tree; every SHA-256 matched.
- No IR, lifting, structuring, optimisation or naming code was changed for
  language selection. Rust and Python output is readable pseudo-code: pointer
  arithmetic, memory accesses and casts deliberately keep their C-shaped
  expressions instead of being rewritten into target-language idioms.

### Tests
- `scripts/verify_demangle.py`: five primary cases plus malformed/`__imp_`
  guards, 11 checks.
- `scripts/verify_lang.py`: C equals the frozen renderer, and both new
  adapters accept the same lifted sample, 5 checks.
- Existing `selftest` 37/37, `verify_abi` 10/10, `verify_stack` 48/48,
  `verify_recovery` 6/6 and `smoke --portable` 10/10 remain green.

## [0.3.6] - 2026-12-11

### Added
- Scalar floating-point stack arguments. A stack slot whose first read is a
  `movsd`/`movss` or scalar FP arithmetic is emitted as `double`/`float`
  instead of an integer of the same width. The rbp-frame and rsp-only leaf
  paths share the same first-read promotion, offset alignment and
  `stk:N`/`aN` numbering.
- `LiftedFunction.stack_param_fp` and the emitter's `param_fp` map keep the
  floating-point kind separate from the integer width table.
- `scripts/verify_stack.py` gains `nine_double`, `nine_float`, `mixed7` and
  `local_double`: 48 checks now cover double/float stack slots, mixed
  integer/SSE signatures and a floating-point local that must stay local.
- `_first_xmm_read_pos` treats scalar FP arithmetic on an accumulator as a
  read, so an optimized leaf whose first argument is also the accumulator
  (for example `addsd xmm0, xmm1`) keeps `a1` as a `double` parameter.

### Known limitations
- Vector, structure-by-value and stack arguments wider than eight bytes are
  still left as raw stack slots.
- SysV numbering starts after the recovered register arguments; unused
  argument registers can shift the visible `aN` names, as the note says.

## [0.3.5] - 2026-12-11

### Added
- Stack arguments in `rsp`-only leaf functions. A function without an `rbp`
  frame now uses the entry-relative `rsp_rel` plus the memory displacement to
  recover incoming slots: Win64 starts at `0x28` (return address plus 32-byte
  shadow space), SysV at `0x08` (return address only). The existing
  first-read promotion, `stk:N` namespace and width-based types are reused.
- `Abi.stack_arg_start_rsp` keeps the `rsp` layout next to the `rbp` constants.
- The `rsp` path only trusts the first 16 instructions and only while the
  instruction stream is entry/fallthrough linear. A block reached across a
  branch, a non-zero unknown frame delta, or a missing `rsp_rel` leaves the
  slot as a local instead of guessing.
- `scripts/verify_stack.py` now compiles the probe twice per ABI: `-O0`
  (rbp frame) and `-O2 -fomit-frame-pointer -fno-inline` (rsp-only leaf), and
  requires identical signatures. New `leaf_local` and `leaf_branch` cases pin
  the local-variable and multi-block false-positive boundaries; 32 checks.

### Fixed
- Parameter detection now counts a register used only as a memory base or
  index as a read. An optimized leaf such as `lea rax, [rdi*2+2]` previously
  lost its `rdi` argument because the register never appeared as a standalone
  operand.
- Function discovery stops at a known symbol start instead of decoding a cold
  block into the next function. A stack-protector `call __stack_chk_fail`
  after `ret` could make the preceding symbol own its neighbour and hide the
  neighbour from `funcs`/`dec`.

### Known limitations
- `rsp` stack arguments are recovered only for linear entry blocks and only in
  the first 16 instructions. A leaf that reads a stack argument after a branch
  deliberately keeps it as a local slot.
- Stack `double`, structure-by-value and arguments wider than eight bytes are
  still left as raw stack slots.
- SysV numbering starts after the recovered register arguments; unused
  argument registers can shift the visible `aN` names, as the note says.

## [0.3.4] - 2026-12-11

### Added
- Incoming stack arguments in `rbp` frames. Win64 promotes `[rbp+0x30]` and
  later 8-byte slots to `a5`, `a6`, ...; SysV promotes `[rbp+0x10]` and later
  slots after the recovered register arguments. A slot is promoted only when
  its first access is a read, so a local written first stays a local. The
  parameter type follows the access width (`uint8_t`/`uint16_t`/`uint32_t`/
  `uint64_t`).
- `Abi.stack_arg_start_rbp` and `Abi.stack_slot_size` describe the frame
  layout instead of hard-coding it in the lifter.
- `scripts/verify_stack.py` and `samples/verify/stack_probe.c`: compile the
  same source for SysV and Win64, then check register-only functions, the
  fifth Win64 / seventh SysV stack slot, byte/word stack slots, and a local
  frame that must not become an argument.
- `Var` stack arguments use the `stk:N` key namespace, separate from register
  `arg:N`, so later liveness passes cannot confuse the two.
- SysV functions with a stack argument carry a one-line
  `note: stack argument numbering is heuristic; some register args may be
  unused` comment above the body.

### Known limitations
- `rsp`-only leaf functions are not promoted yet; their frame base needs the
  `rsp_delta` path rather than `rbp`.
- Stack `double`, structure-by-value and arguments wider than eight bytes are
  still left as raw stack slots.
- SysV numbering starts after the recovered register arguments; unused
  argument registers can shift the visible `aN` names, as the note says.

## [0.3.3] - 2026-12-11

### Fixed
- SysV mixed signatures no longer swap types. Parameter slots are assigned by
  the order the callee first reads the incoming registers, so `f(int, double)`
  recovers `(uint64_t a1, double a2)` and `f(double, int)` recovers
  `(double a1, uint64_t a2)`. Starting the SysV float index at zero would have
  fixed the second case but broken the first; the old
  `len(int_used) + len(float_params)` formula only handled integer-first order.
- ABI voting now looks at the first 16 instructions when deciding whether a
  register is an incoming argument. A read in the middle of a function is a
  temporary, not prologue evidence, and no longer adds points.
- Stack-argument evidence follows `sub rsp, N`: `rsp`-relative reads are
  compared against the entry stack pointer, and every `rbp` slot above the
  return address counts, instead of only `rbp+0x10` / `rbp+0x30` / `rsp+0x28`.
- Undefined-read warnings walk the statement tree in order instead of
  pre-scanning the whole function, so a loop tested before the only assignment
  is reported. `do`/`while` checks its body first, so an assignment there is
  not a false positive.
- Dead-store liveness processes each `if`/`switch` branch from its own exit
  set and merges the branch entry sets, instead of seeding every branch with
  the union of all reads in all branches. More dead stores are removed without
  dropping a store that a branch actually observes.
- A 32-bit PE/ELF, or a non-x86-64 ELF, is rejected at load time with
  `only x86-64 binaries are supported` instead of failing inside the x86-64
  lifter.

### Added
- `--abi-debug` prints the raw-mode vote breakdown per function: SysV/Win64
  totals, the first-read positions, and the stack evidence counts.
- `abi.DetectWeights` centralises the vote weights; `abi.score` exposes the
  totals that `detect` uses.
- `Abi.capacity` and bounds-checked SSE slot lookup keep invented `a7`/`a15`
  parameters out of the signature.
- `samples/verify/abi_probe.c` gains `flip(double, int)`; `verify_abi.py` now
  checks ten signatures (five per ABI), and the selftest covers a loop whose
  assignment appears after the condition (36 checks total).

## [0.3.2] - 2026-12-11

### Added
- `src/binrestore/abi.py`: register tables for Win64 (`rcx, rdx, r8, r9`,
  `xmm0-3`) and SysV (`rdi, rsi, rdx, rcx, r8, r9`, `xmm0-7`), plus
  `--abi {auto,win64,sysv}` on `dec` for blobs the container cannot classify.
- ELF float arguments: an `xmm` register read before any write becomes a typed
  parameter, so `double half(double x)` recovers as `double half(double a1)`
  instead of an uninitialised `xmm0` local. Mixed `f(int, double)` recovers both
  slots; a float that precedes an integer argument stays the documented limit.
- Raw blobs vote per function instead of trusting one register: `rdi`/`rsi`
  reads weigh toward SysV, `rcx`/`r8`/`r9` reads, Win64 home-space stores
  (`[rsp+8..0x20]`), `sub rsp, 0x20..0x80` shadow space and `[rbp+0x30]` stack
  arguments weigh toward Win64. A tie stays Win64, and `--abi` overrides both.
- `scripts/verify_abi.py` plus `samples/verify/abi_probe.c`: build the same
  source for `x86_64-linux-gnu` and `x86_64-windows-gnu`, then check all eight
  recovered signatures.
- The `dec` header now names the convention it used (`8 insn  [sysv]  -> 14
  lines`), so a wrong `--abi` is visible without reading the signature.

### Fixed
- `xor r, r` and `movq rsi, xmm0` no longer count as reads of their
  destination. The old check advertised a cleared register as argument (a
  three-instruction raw loop claimed four parameters) and missed real
  writes spelled with a mnemonic outside `WRITES_FIRST`.

### Changed
- The selftest now covers a Win64-shaped raw prologue and an argument register
  that is written before it is read (35 checks total).

### Known limitations
- Only register arguments are recovered; the fifth Win64 argument and the
  seventh SysV argument, which travel on the stack, still read as a stack slot.
- Raw voting is a heuristic: a Win64 function that reads `rdi` without writing
  it and leaves no home-space or shadow-space trace can still be classified
  SysV. `--abi win64` is the escape hatch.

## [0.3.1] - 2026-12-11

### Added
- Dead-store pruning: a backward liveness walk over the structured tree drops
  assignments no later statement can read, so `x = a1; x = 0;` keeps one line
  and locals that are never consumed disappear from the output.
- Cast collapsing for casts nested inside casts of the same width.
- PE import thunks are recognised even with an `endbr64` prefix or a
  rip-relative `jmp [rip + iat]`, and the stub takes the import's name, so a
  caller prints `imp_puts(...)` instead of `sub_1800289e0(...)`.
- `scripts/verify_recovery.py` plus `samples/verify/*.c`: compile each sample
  to a PE DLL, decompile it, and compare export count, libc calls, loop
  recovery and dead-local ratio.
- Loop conditions that read a variable the function never assigns now carry a
  `// [WARN] ... never assigned in this function` comment, so an unresolved
  register read is visible instead of silently defaulting to zero.

### Changed
- The selftest gained a dead-store regression sample and a defined-bound loop
  counter-example (33 checks total).

## [0.3.0] - 2026-12-11

### Added
- PE loader hardening: hand-written 40-byte section table parsing when `pefile`
  gives up, `SizeOfRawData` clamped to the file, missing section data zero-filled
  up to a cap, `.headers`/`.flat` synthesis, and a flat-image fallback when the
  NT header itself is unusable.
- ELF symbol support: every `SHT_SYMTAB`/`SHT_DYNSYM` parsed into names and
  sizes, `SHT_RELA`/`SHT_REL` relocations read, type 6/7 entries turned into
  GOT-slot imports, `.plt` stubs named after the slot they jump through.
- `PT_LOAD` fallback for ELF images whose section headers were stripped.
- Loader diagnostics: `Image.loader` (`pefile`, `pe-manual`, `pe-flat`,
  `elf-shdr`, `elf-phdr`, `raw`), `Image.relocs`, `Image.warnings`, and a
  `[Warning] loader: ...` line on stderr for each degradation.
- Regression cases for damaged PE headers and a synthetic ELF with `.dynsym`,
  `.rela.plt`, `.got.plt` and a PLT stub (31 selftest checks total).

### Changed
- A damaged header now reports `Error: damaged image header: ...` with exit
  code 3 instead of a traceback.

### Known Limitations
- Only x86-64 C-style binaries are supported.
- AVX, x87, MMX, SEH/C++ EH, and TLS are not modeled.
- No structural type recovery (structs, arrays, pointers are `uint64_t`).
- SysV floating-point arguments (ELF) are not recognized.
- ELF images without section headers keep their code but lose symbol names.
- Generated code requires GCC/Clang (no MSVC support due to `__int128`).

## [0.2.0-preview.1] - 2026-12-10

### Added
- First public preview release of `binrestore`.
- Full decompilation pipeline: `loader -> disasm -> lift -> cfg -> structurize -> emit`.
- Differential execution engine (`binrestore differ`) for bit-exact semantic verification at 64/32/16/8-bit widths.
- Support for dense `switch` jump tables (MSVC and Clang forms).
- Strict mode (`--strict`) and interactive mode for unmodeled instructions.
- Double-gated optional LLM pass (requires `BINRESTORE_ALLOW_REMOTE=1`).
- Packed SSE and scalar floating-point instruction lifting.
- Full CI pipeline (GitHub Actions) with Python 3.10 and 3.12.

### Known Limitations
- Only x86-64 C-style binaries are supported.
- AVX, x87, MMX, SEH/C++ EH, and TLS are not modeled.
- No structural type recovery (structs, arrays, pointers are `uint64_t`).
- SysV floating-point arguments (ELF) are not recognized (fixed in 0.3.2).
- Generated code requires GCC/Clang (no MSVC support due to `__int128`).

[0.3.2]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.3.2
[0.3.1]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.3.1
[0.3.0]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.3.0
[0.2.0-preview.1]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.2.0-preview.1
