binrestore 0.5.4.1 Pro Preview

0.5.4.1 is a Pro Preview patch release dated 2026-12-30. It is research
code, not a stable product or finished release. This patch collects the
post-0.5.4 ABI, SSE/SSSE3/SSE4 lowering, stack-protector, frame-layout and
return-inference fixes, and the verification performed on the final tree.

What changed

SSE and packed-integer lowering
Missing SSE2, SSE3, SSSE3 and SSE4.1/SSE4.2 instructions are lowered to
shared lane helpers instead of falling through as unmodeled instructions.
This covers the scalar and packed compare predicates, pack/psadbw/pmaddwd
and saturating arithmetic families, min/max/sqrt/addsub/hsub, pshufb,
pmaddubsw, pmulhrsw, pabs/psign/phadd/phsub, pmovsx/pmovzx, blend/insert/
extract and round families, dpps/dppd, mpsadbw, ptest, crc32 and popcnt.
Approximate rcp/rsqrt and dot-product helpers execute the matching x86
instruction under constant dispatch so bit-exact results and NaN payloads
survive -O3 -ffast-math.

SysV ABI and aggregate returns
SysV scalar/vector parameter slots keep one consistent representation when
double and 128-bit vector views collide; direct self calls, indirect cast
calls and variadic calls convert arguments bit-exactly. Two-eightbyte
aggregate returns ({double,double} in XMM0/XMM1 and {double,uint64_t} in
XMM0/RAX), 16-byte integer structs and complex call wrappers are recovered
across -O0 through -Os. libc prototype tables were corrected (for example
difftime returns double and open/fcntl/ioctl keep the third mode argument).
Final hardening adds an align-8 two-word br_stk128 struct for 128-bit
SysV stack parameters so an unsigned __int128 parameter no longer inserts
an extra 8-byte pad before subsequent stack arguments under
-fstack-protector-all, reconstructs the 128-bit local from the incoming
slot, and counts the slot as 16 bytes.

Stack frames, return inference and control flow
Stack canary setup and checks are tracked for -fstack-protector-all;
incoming stack parameters shadowed into inline br_frame storage extend the
frame array to cover every copied slot, preventing out-of-bounds writes and
stack-smashing failures at -Os with aggregate parameters. Floating-return
recovery keeps a normal XMM0 floating return when an int-return loop
candidate skips an XMM0-writing exit block instead of misclassifying the
function as a 128-bit integer return. Register read-before-write tracking
checks read sets before marking writes, so read-modify-write SSE
instructions such as addss xmm1,xmm0 count as reads during loop return
classification. Indirect tail-jump CFG links, noreturn calls followed by
alignment padding, __chk_fail/longjmp/throw helpers, Win64 lea-rbp frame
detection, indirect struct-field call targets, aggregate passthrough
returns and padded self calls with omitted br_v16 arguments were also
fixed. Frame accesses use byte-safe br_frame_load/br_frame_store helpers.

Verification

Linux x86-64, GCC 11.4.0, Python 3.12.

- All 98 scripts/verify_*.py passed on the final tree (ALL_DONE, no
  FAIL_RC). The suite includes verify_round10_fixes.py through
  verify_round43_fixes.py, verify_elf_edge_semantics.py and the earlier
  ABI, stack, x87, SSE and code-map regressions.
- selftest: 38 passed / 0 failed. scripts/smoke.py: ALL OK (10/10).
- stress_round45 passed all 7 compiler variants (-O0, -O1, -O2,
  -O2 -fno-omit-frame-pointer, -O2 -fstack-protector-all, -O3, -Os):
  7 x 1120 checks, 0 bad.
- Full libc --all --min-size 0 decompilation produced 3607 function files
  (96 dynamic-stack comment stubs) plus binrestore_globals.c and
  binrestore_prelude.h. All 3608 C files compiled with 0 failures under
  strict gcc -std=gnu11 -O1 and -O2 -Wall -Wextra -Werror
  -Wno-builtin-declaration-mismatch.
- Clean Windows environment (Python 3.13, ziglang 0.17.1 cc, no system
  gcc): 31 compatible verify scripts passed, smoke ALL OK (10/10) and
  selftest 38 passed / 0 failed.

Known limitations

- 96 of 3607 libc functions use dynamic stack allocation or stack-clash
  probing and are emitted as safe comment-only refusal stubs rather than
  recovered code.
- The release remains a Pro Preview: recovered C is compilable and
  differentially tested on the covered fixtures, but it is not a complete
  or formally verified decompiler.

Release artifacts

Built from source commit dac4862, tagged v0.5.4.1, and published as a
GitHub pre-release named binrestore 0.5.4.1 Pro Preview
(https://github.com/neosync-studio/binrestore/releases/tag/v0.5.4.1).

- binrestore-0.5.4.1-py3-none-any.whl, 327699 bytes, SHA256
  6a332e7e5fe9ca6c6866abacced6def920664db10d1bf3f922b1b23449e5d7cd;
  installed into an isolated virtual environment, reports binrestore
  0.5.4.1 and selftest reports 38 passed / 0 failed.
- binrestore-0.5.4.1.tar.gz, 760914 bytes, SHA256
  144a976fe5253697044a3de59d28924e30fd1a65e978523519c13500fb18de3f;
  installed from the sdist into an isolated virtual environment, reports
  binrestore 0.5.4.1 and selftest reports 38 passed / 0 failed.

Both artifacts were uploaded to the v0.5.4.1 GitHub pre-release together
with this verification record.
