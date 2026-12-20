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

Windows source tree, zig cc. Logs live under out/verify/release_gate/.
The 43 scripts/verify_*.py scripts all exited 0 in the release-gate run.
After the final one-line _call_target global-alias fix, the affected scripts
(verify_global_pointers, verify_emit_safety, verify_globals_materialize,
verify_lang and verify_div_neg) and selftest were rerun and passed, and all
four compile gates were rerun on the final tree. After the prose cleanup and
data-anchor sanitization, the full 43-script suite was rerun on the final tree
(all exited 0; logs in out/verify/final_clean/), and compile gates on
notepad.exe and msvcrt.dll with -n 100 each reported 101 files, 0 failed, 0
expected. scripts/smoke.py reported ALL OK (10/10); binrestore selftest
reported 38 passed / 0 failed. Key totals:
verify_stack 48/48, verify_expected_failures 15/0, verify_x87_long_double 49/0
(Windows path is compile-only; runtime comparison is skipped there),
verify_global_pointers 29/0, verify_elf_global_pointers 6/0,
verify_merge_mem 11/0 and verify_div_neg 10/0.

Windows compile gate with -Wall -Wextra -Werror -n 300 reported 301 files,
0 failed, 0 expected for each of notepad.exe, msvcrt.dll, kernel32.dll and
advapi32.dll. The earlier 31 notepad.exe failures caused by indirect global
calls bypassing the alias map were fixed before this run.

Log hashes (SHA256):
44A013E080D125BE526DCD16F53867904D470C32A13EAE45E348C1F5EBBB3F53  selftest.log
456448D2F55823532CED181F990ED2AAFE07D026D98082CF2633D4001DEEF107  smoke.log
88EAA50145D7F5BE30DECD828E0E33D4DF0D917CCF14B210FC54415E56C385CB  compile_gate_notepad.log
93D98A8538DDA8D77A8E75BCB7D3FF62417A115EF6F6EBF43195E5BFE446FDFA  compile_gate_msvcrt.log
D4B4887DD275EDB989400EAD47436EDBC2899A77CE8B209BB0522B64AFE9AD79  compile_gate_kernel32.log
7F7C774A51EACE347D585849A31E0DFD7541FEC292779CB29215A70A9FC0B2F6  compile_gate_advapi32.log

Release status

Version bumped to 0.5.3.3 in pyproject.toml and src/binrestore/__init__.py;
README.md and README.zh-CN.md updated to match the current x87 status and new
files. This is a local release-prep commit only: no push, no tag, no GitHub
release and no wheel/sdist artifacts have been created yet.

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