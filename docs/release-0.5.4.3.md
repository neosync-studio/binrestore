binrestore 0.5.4.3 Pro Preview

0.5.4.3 is a Pro Preview patch release dated 2026-12-30. It is research
code, not a stable product or finished release. This patch fixes ternary
condition parenthesisation for bitwise expressions so strict Clang 22
builds pass, and completes the remaining tracked files in the source
distribution.

What changed

Select condition parenthesisation
The C emitter (src/binrestore/emit.py) and the shared language emitter
(src/binrestore/lang.py) now parenthesise composite Select conditions.
A bitwise condition is emitted as `(A | B) ? X : Y` instead of
`A | B ? X : Y`, avoiding Clang 22
-Wbitwise-conditional-parentheses failing under -Werror. Nested Select
conditions are parenthesised as well. Simple variable and call conditions
are unchanged. This defect existed in 0.5.4.1 and 0.5.4.2; it only
affected strict compilation, not runtime behaviour or existing selftest
and smoke checks.

Source distribution completeness
MANIFEST.in now also includes .gitignore, docs/notepad-baseline.sha256 and
.github/workflows/ci.yml. The 0.5.4.3 sdist contains 207 tar entries:
195 files and 12 directories. It includes every tracked repository file
present at the tagged release commit, and every file matches the release
commit byte for byte. The earlier 0.5.4.2 report stated 224 files; the
actual 0.5.4.2 tar listing was 200 entries (190 files and 10 directories).

Verification

Linux x86-64, GCC 11.4.0, Python 3.12.

- scripts/verify_round46_fixes.py covers bitwise or/and/xor, logical and,
  comparison and nested Select conditions through emit.py and lang.py
  (C and Rust), and compiles the bitwise cases with gcc
  -Wall -Wextra -Werror: 21 checks, 0 failures.
- All 99 scripts/verify_*.py pass on the release tree.
- Built binrestore-0.5.4.3.tar.gz and the wheel from source commit
  df76f27 (tagged v0.5.4.3). The extracted sdist contains the tracked
  installation, example, script and documentation files, including
  install.ps1, requirements.txt, test_run.py, examples/*.c, scripts/*.c,
  scripts/expected_failures.json, docs/notepad-baseline.sha256 and
  .github/workflows/ci.yml.
- From the extracted sdist tree, scripts/verify_expected_failures.py
  reports 15 passed / 0 failed; scripts/build_corpus.py compiles
  diff_corpus.c successfully; scripts/compile_gate.py against a small ELF
  fixture reports OK: 4 file(s), 0 failed, 0 expected.
- Isolated installations of both the wheel and sdist report binrestore
  0.5.4.3 and selftest 38 passed / 0 failed.

Windows host with Python 3.13.16 and ziglang 0.17.1 (Clang 22).

- scripts/build_corpus.py produces diff_corpus.dll (218624 bytes).
  scripts/compile_gate.py with its default 300 function limit reports
  OK: 301 file(s), 0 failed, 0 expected (about 114 seconds). Previously
  sub_180003790.c line 32 failed; that line now emits the parenthesised
  condition `( ... | ... ) ? ... : ...`.
- The 0.5.4.2 packaging checks remain passing: wheel and sdist selftest
  38 passed / 0 failed, smoke 10/10, verify_expected_failures.py
  15 passed / 0 failed, and compile_gate.py on the expected-failures
  corpus OK: 4 file(s), 0 failed.

Known limitations

- Extending compile_gate.py beyond its default 300-function limit (for
  example -n 400) still exposes two pre-existing Clang errors about
  br_v16 vector types in sub_1800265e0.c and sub_180026780.c. Those
  errors are unrelated to Select parenthesisation and are not changed in
  this release.
- The release remains a Pro Preview: recovered C is compilable and
  differentially tested on the covered fixtures, but it is not a complete
  or formally verified decompiler.
- The already published 0.5.4.1 and 0.5.4.2 tags and GitHub Releases are
  left unchanged for immutability; 0.5.4.3 supersedes them.

Release artifacts

Built from source commit df76f27, tagged v0.5.4.3, and published as a
GitHub pre-release named binrestore 0.5.4.3 Pro Preview
(https://github.com/neosync-studio/binrestore/releases/tag/v0.5.4.3).

- binrestore-0.5.4.3-py3-none-any.whl, 327742 bytes, SHA256
  f8de7a0258789c8502af3ab8077bc3b61ab5dc81cead3aef546a184c8c00958a.
- binrestore-0.5.4.3.tar.gz, 787731 bytes, SHA256
  45051cf2871da4eb22a920ff2f0159d34b28018d0824bd86b2af7eb3fcc9540b.

Both artifacts were uploaded to the v0.5.4.3 GitHub pre-release together
with this verification record.