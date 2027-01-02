binrestore 0.5.4.4 Pro Preview

0.5.4.4 is a Pro Preview patch release dated 2027-01-02. It is research
code, not a stable product or finished release. This patch fixes Select
precedence and statement traversal gaps uncovered in round 47, and corrects
x86-64 byte/word/dword multiply and divide width semantics plus 16/32-bit
shld/shrd operand narrowing from round 48. It also includes the round 47
commit `2bb5158` that was still ahead of the published 0.5.4.3 tag.

What changed

Round 47: Select precedence and traversal coverage
- Select is emitted with the lowest precedence, so ternary expressions are
  parenthesised when used as operands of `||`, `&&` or a struct-field base
  instead of being misgrouped by C precedence.
- `diffexec.screen()` now reports IR-level division guards through
  `avoid_zero`.
- For statements are traversed by the shared statement flatteners, local
  renaming and call collection; Switch cases/defaults are traversed by local
  renaming, call collection and pipeline scans.
- Delayed annotations for Sequence in emit.py and Tuple in cfg.py are fixed.

Round 48: arithmetic width and implicit-register semantics
- Byte `mul`/`imul` writes only AX, preserves RAX bits 16-63 and leaves RDX
  untouched; word forms write AX/DX partially; dword forms zero-extend
  EAX/EDX into RAX/RDX. Call-site argument inference, implicit-definition
  scans and 128-bit return probes follow the same width rules.
- Byte and word `div`/`idiv` preserve untouched upper bits. 16/32-bit forms
  truncate both halves of DX:AX / EDX:EAX / RDX:RAX to the operand width
  before dividing, and 8-bit division neither consumes nor defines RDX.
- 16/32-bit `shld`/`shrd` narrow both destination and source to their operand
  width for immediate and CL counts, including carry and overflow flags.

Verification

Linux x86-64, GCC 11.4.0, Python 3.12.11.

- scripts/verify_round47_fixes.py: 34 checks, 0 failures.
- scripts/verify_round48_fixes.py: 210 checks, 0 failures.
- All 101 scripts/verify_*.py pass on the release tree. Three long compile
  sweeps were rerun with a longer cap after hitting a 180-second per-script
  harness cap: verify_abi.py 10/10, verify_recovery.py 13/13 samples, and
  verify_round40_fixes.py 409480 checks / 0 failures.
- scripts/verify_expected_failures.py: 15 passed / 0 failed.
- selftest: 38 passed / 0 failed. scripts/smoke.py: 10/10.
- scripts/build_corpus.py builds the differential corpus (15 KB).
- scripts/compile_gate.py on the expected-failures ELF fixture reports
  OK: 7 file(s), 0 failed, 0 expected.
- Built binrestore-0.5.4.4.tar.gz and the wheel from source commit 5fcaef9
  (tagged v0.5.4.4). The sdist has 210 tar entries (198 files and 12
  directories) and contains every tracked file present at the release
  commit plus PKG-INFO, setup.cfg and src/binrestore.egg-info/SOURCES.txt.
  The wheel contains 29 files.
- Isolated wheel and sdist installations report binrestore 0.5.4.4 and
  selftest 38 passed / 0 failed. From the extracted sdist tree,
  verify_expected_failures.py reports 15 passed / 0 failed,
  verify_round47_fixes.py 34 checks / 0 failures,
  verify_round48_fixes.py 210 checks / 0 failures, build_corpus.py succeeds,
  and compile_gate.py reports OK: 7 file(s), 0 failed, 0 expected.

Known limitations

- The release remains a Pro Preview: recovered C is compilable and
  differentially tested on the covered fixtures, but it is not a complete
  or formally verified decompiler.
- Windows compile-gate checks were not rerun for this release; verification
  was performed on the Linux cloud host with GCC 11.4.0.
- The already published 0.5.4.1, 0.5.4.2 and 0.5.4.3 tags and GitHub
  Releases are left unchanged for immutability; 0.5.4.4 supersedes them.

Release artifacts

Built from source commit 5fcaef9, tagged v0.5.4.4, and published as a
GitHub pre-release named binrestore 0.5.4.4 Pro Preview
(https://github.com/neosync-studio/binrestore/releases/tag/v0.5.4.4).

- binrestore-0.5.4.4-py3-none-any.whl, 329300 bytes, SHA256
  dbc221ea41278655d070b50a16f0885b3610bb866b79013ddba83bb282cca573.
- binrestore-0.5.4.4.tar.gz, 800138 bytes, SHA256
  45b509f490fea6bf98f1d40f92c374fbb9da19cce307d729bfe6f73486d06282.

Both artifacts are uploaded to the v0.5.4.4 GitHub pre-release together
with this verification record.
