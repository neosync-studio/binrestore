binrestore 0.5.3.3 Pro Preview

0.5.3.3 is a Pro Preview patch release dated 2026-12-20. It is research code,
not a stable product or finished release. This preview closes the global
pointer, merged-memory, signed-division and negative-divisor defects found in
the post-0.5.3.2 audit, and adds regression coverage for each path.

What changed

Global and internal pointer materialization
A new storage.py helper computes data byte ranges and resolves pointers that
land inside a global object. Objects reachable only through an internal pointer
now emit the base symbol plus an offset instead of a raw image address, so a
base object that no code references directly no longer crashes at runtime.
Short strings, array-interior pointers, two aliases into one object and the
data-region fallback are covered on PE; ELF data-symbol relocations use the
same materialization path. The global emitter now writes real storage arrays
filled from the image instead of uint64_t zero placeholders, keeps deferred
global store expressions from being re-read after a later store, and renders
indirect calls through a renamed global alias as
(*(br_fn*)((uintptr_t)&g_base + offset)) rather than the old undeclared symbol.

Lifter fixes
Memory reads through a register at a block merge now materialize the base
address register before emitting the dereference. A stack-slot pointer value is
no longer confused with a direct stack slot, so dereferencing p emits *p
instead of collapsing to p. A 64-bit signed cqo + idiv sequence is kept as
native 64-bit division instead of being widened to __int128, avoiding
__divti3 / __modti3 linker failures. The earlier x87 fcmov and SSE compare
parity fixes remain in this release.

Emitter fixes
Negative constant divisors are interpreted at the operand width, so a divisor
such as 0xfffffff9 is emitted as a signed negative value rather than the
positive 4294967289. This fixes the sdiv_negconst -O0 mismatch.

- Data-symbol anchors in the global alias map are sanitized with c_ident, so
  mangled data symbols such as ??_7__non_rtti_object@@6B@ in msvcrt.dll no
  longer emit invalid C identifiers. scripts/verify_compile_names.py covers
  this with two new checks.
- Markdown-style prose markers were stripped from source comments, docstrings,
  emitted prelude comments and descriptive strings. Text only; no logic change.

Regression coverage
- scripts/verify_global_pointers.py: 29 passed / 0 failed (PE).
- scripts/verify_elf_global_pointers.py: 6 passed / 0 failed (ELF).
- scripts/verify_merge_mem.py: 11 passed / 0 failed.
- scripts/verify_div_neg.py: 10 passed / 0 failed.
- scripts/verify_opt_copy.py: 30 passed / 0 failed.
- scripts/verify_globals_materialize.py, verify_x87_fcmov.py and
  verify_fp_parity.py pass with the new storage and emitter paths.

Verification

Windows source tree, zig cc. The 43 scripts/verify_*.py scripts all exited 0
in the final-tree run; logs live under out/verify/final_clean/ (summary.txt
1052 bytes, SHA256
C6DDD3C93414E1AC2287F4D0CD7DA1D5C84500CB1EA43B7A363684E1E126381D).
selftest reported 38 passed / 0 failed (log
out/verify/release_0.5.3.3/selftest.log, 7765 bytes, SHA256
65E352C203183A03EAF43F2D5DCB91665749824A87D687C77332E2ACF3315493), and
scripts/smoke.py reported ALL OK (10/10) (log
out/verify/release_0.5.3.3/smoke.log, 737 bytes, SHA256
9877484F2B8AF028F75EB3286F37D44F76DE61D3551FDE5323354ECA4EEBEEBD).
Key totals: verify_stack 48/48, verify_expected_failures 15/0,
verify_x87_long_double 49/0 (Windows path is compile-only; runtime comparison
is skipped there), verify_global_pointers 29/0, verify_elf_global_pointers
6/0, verify_merge_mem 11/0 and verify_div_neg 10/0.

Windows compile gate with -Wall -Wextra -Werror -n 300 was rerun on the
final tagged tree f400fc5 and reported 301 files, 0 failed, 0 expected for
each of notepad.exe, msvcrt.dll, kernel32.dll and advapi32.dll. Logs live
under out/verify/release_0.5.3.3/.

Final-tree log hashes (SHA256):
65E352C203183A03EAF43F2D5DCB91665749824A87D687C77332E2ACF3315493  selftest.log
9877484F2B8AF028F75EB3286F37D44F76DE61D3551FDE5323354ECA4EEBEEBD  smoke.log
37C18714844752427494C9193483817A2D2026D017786F89E1B14812B84892CC  compile_gate_notepad.log
2A0818A71CDACFF583E57E711BC9C1425C06FBE834AB5DC2428724D2FBBBB0E2  compile_gate_msvcrt.log
708A6D2CC48FD315CBFF21A14909CEA0882506426E3479D8E8D95ADED3F7EAC2  compile_gate_kernel32.log
22E1C6F0663540FF7A2750FD177180450A111BB53048ECA7E430D25062E4958B  compile_gate_advapi32.log

Release artifacts

- binrestore-0.5.3.3-py3-none-any.whl, 182767 bytes, SHA256
  2BCE3E354A5D96EDEC340C9FAEF66B3D2031A4F312083D66C1D59BB4FAD4B95E;
  installed into an isolated target directory, reports binrestore 0.5.3.3,
  28 wheel files with no docs or verify scripts, METADATA Version 0.5.3.3, and
  selftest 38 passed / 0 failed. Contains the sanitized data-anchor fix.
- binrestore-0.5.3.3.tar.gz, 451691 bytes, SHA256
  18BEF70F85D9E4B4D2E59C02C03AADB3501090DDD95AC5505BB5DB4446C0DAEF;
  132 entries, includes the final source, docs and verify scripts, and the
  sanitized data-anchor fix.

Both artifacts were built from source commit f400fc5, the commit tagged
v0.5.3.3. The release is published as a GitHub pre-release named
binrestore 0.5.3.3 Pro Preview with these two assets. This artifact and
verification addendum was appended afterward on main and does not change the
tagged code; the sdist carries the earlier copy of this document.

Known limits

- Runtime verification for this round was on Windows PE. ELF pointer coverage
  is exercised by the ELF verify fixture; a fresh Linux runtime comparison was
  not rerun here.
- An indirect function-pointer call with a mixed signature such as
  call_arg(int (*f)(int), int x) can still carry one stale extra argument
  register. Results often match by accident, but the emitted ABI shape is not
  fixed.
- verify_codegen_diff still reports one unmodeled dfold (cmpltsd) shape.
- Rust and Python backends remain experimental and are not part of the
  x87/global runtime verification claim; the Windows long-double runtime
  comparison is skipped, with compile checks only.
- All earlier boundaries remain: AVX/MMX, SEH/C++ EH and TLS are not modeled;
  no struct/array/pointer type recovery; a real glibc ELF is not as clean as a
  PE; and unmodeled instructions still require --strict or manual review.

[End of file.]