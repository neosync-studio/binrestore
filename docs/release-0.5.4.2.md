binrestore 0.5.4.2 Pro Preview

0.5.4.2 is a Pro Preview patch release dated 2026-12-30. It is research
code, not a stable product or finished release. This patch fixes the
0.5.4.1 source distribution so it contains the repository assets needed
by the verification scripts, examples and Windows installer. No runtime
decompiler code changed from 0.5.4.1.

What changed

Complete source distribution
MANIFEST.in now includes the files that were present in the repository but
omitted from the 0.5.4.1 sdist:

- install.ps1, requirements.txt and test_run.py;
- examples/notepad_cpuid.c, examples/notepad_guard.c,
  examples/notepad_lazy_init.c, examples/notepad_refcount.c,
  examples/winmm_loop.c and examples/winmm_thunk.c;
- scripts/expected_failures.json, scripts/diff_corpus.c and
  scripts/prelude_check.c.

Previously the missing expected_failures.json made
scripts/verify_expected_failures.py stop with FileNotFoundError and made
scripts/compile_gate.py silently run without its whitelist; the missing
diff_corpus.c broke scripts/build_corpus.py, and the missing install.ps1
left Windows users without the installer script. The wheel was unaffected.

Verification

Linux x86-64, GCC 11.4.0, Python 3.12.

- Built binrestore-0.5.4.2.tar.gz and the wheel from source commit a12ed67
  (tagged v0.5.4.2). Extracted sdist contains 224 files, including every
  item listed above plus all tracked examples/*.c and top-level install
  files.
- From the extracted sdist tree, scripts/verify_expected_failures.py
  reports 15 passed / 0 failed; scripts/build_corpus.py compiles
  diff_corpus.c successfully; scripts/compile_gate.py against a small ELF
  fixture reports OK: 4 file(s), 0 failed; scripts/verify_abi.py reports
  ALL OK (10/10).
- Isolated installations of both the wheel and sdist report binrestore
  0.5.4.2 and selftest 38 passed / 0 failed.
- Runtime source is unchanged from the 0.5.4.1 verification baseline
  (all 98 scripts/verify_*.py, stress_round45 7 x 1120 checks bad=0,
  full libc 3608 C files strict O1/O2 0 failures, clean Windows 31
  compatible verify scripts, smoke ALL OK 10/10 and selftest 38/0).

Known limitations

- 96 of 3607 libc functions use dynamic stack allocation or stack-clash
  probing and are emitted as safe comment-only refusal stubs rather than
  recovered code.
- The release remains a Pro Preview: recovered C is compilable and
  differentially tested on the covered fixtures, but it is not a complete
  or formally verified decompiler.
- The already published 0.5.4.1 tag and GitHub Release are left unchanged
  for immutability; 0.5.4.2 supersedes its incomplete sdist.

Release artifacts

Built from source commit a12ed67, tagged v0.5.4.2, and published as a
GitHub pre-release named binrestore 0.5.4.2 Pro Preview
(https://github.com/neosync-studio/binrestore/releases/tag/v0.5.4.2).

- binrestore-0.5.4.2-py3-none-any.whl, 327700 bytes, SHA256
  60cbee89c96ea14dd0eac24b10e7927e272cb9939741d6554518f06a1db20f95.
- binrestore-0.5.4.2.tar.gz, 769781 bytes, SHA256
  122a22876d9058e18cf7000512d05f9c4e89dec87525dd92500ccf1cab52bac2.

Both artifacts were uploaded to the v0.5.4.2 GitHub pre-release together
with this verification record.
