binrestore 0.5.3.1

0.5.3.1 is a preview patch release dated 2026-12-17. It fixes the three
defects reported after 0.5.3: the funcs memory blow-up on large ELF files, the
silent x87 long double miscompilation, and the --report flag failing to write
when --out is omitted. Research code, not a product; the known gaps from 0.5.3
are still open.

Known regression: 0.5.3.1 was later found to miscompile two-argument long
double functions at -O1 when gcc reuses one stack slot for two fild
operations. It is superseded by 0.5.3.2 and should be treated as yanked.

What changed

funcs memory use
The direct-call prescan used to call decode_one for every instruction and kept
every Insn object in the disassembler cache. Large images such as node and
libLLVM-15 therefore grew to several gigabytes and were killed by the kernel.
disasm.py now provides Disassembler.scan_direct_calls(), which streams 16 KiB
windows through the no-detail disassembler, resumes at the end of the last
complete instruction at each window boundary, and reads direct E8 calls from
the raw bytes. funcs.py uses this scan and passes its deadline tick only when a
timeout is configured. The prescan now leaves zero entries in the instruction
cache.

Measured on the Linux VM with the latest source:

- funcs /usr/bin/node: 22.4 s, 399736 KB peak RSS, prescan 5.65 s, 32390 targets
- funcs libLLVM-15.so.1: 29.9 s, 554424 KB peak RSS
- funcs libc.so.6: 10.1 s, 267420 KB peak RSS
- dec libc.so.6 --all --min-size 0: 34.4 s, 438168 KB peak RSS, 2851 files

x87 long double
fld xword [rsp/rbp+...] reads a SysV stack argument but was not classified as a
memory read, so the stack slot became an uninitialized local and functions such
as lx, ld_neg and from_i were emitted as empty void stubs under --strict. The
lifter now treats x87 load, arithmetic and compare operands as memory reads and
fst/fist/fstp/fnst* stores as memory writes. An ST(0) value written after the
last integer RAX write is returned as a long double and the emitter widens the
return type and stack floating parameters with type_of(..., fp=True). A write
timestamp prevents a stale x87 stack top from being mistaken for a return value
in status-word fixtures. xor/sub reg,reg zeroing now produces a constant zero
instead of marking the register as an incoming argument.

Added scripts/verify_x87_long_double.py with gcc/zig fixtures covering lx,
ld_neg, from_i, to_i, cmp_ld, lx_mul and to_i_round. On Windows it runs 34
checks (compile only for the cross-compiled ELF fixture). On the Linux VM it
runs 97 checks with 0 failures, including 63 ctypes runtime comparisons against
the original library; --strict returns 0 and the recovered C compiles with
-Werror.

--report without --out
cmd_dec printed the text disassembly and returned 0 without calling
_finish_code_map, so --report PATH created no file and --strict-code-map never
ran. Both text and directory output paths now call _finish_code_map. Verified
on Windows and the Linux VM: --report with no --out exits 0 and writes a valid
JSON report containing schema_version, functions, overlapping_code, data,
sharedtail and anchor.

Verification

Windows source tree, Python 3.14.8, zig cc. Logs live under
out/qa_final/release_0.5.3.1/.

- selftest: 38 passed / 0 failed.
- 36 scripts/verify_*.py scripts plus smoke.py: all exit code 0, no failures.
  smoke.py reports ALL OK (10/10). The complete run took about 25.8 minutes
  (suite start 20:28:58, end 20:54:46 local); verify_suite.log SHA256
  74BF62CF48E58FBF9A7EEE3A1475DD42379F1A2729B2C45626C89A93DC808270.
- Targeted regression subset run before the full suite: verify_x87.py,
  verify_x87_status_word.py 33/33, verify_x87_sw_compare.py 11/11,
  verify_stack.py 48/48, verify_abi.py 10/10, verify_cli_edges.py 23/23,
  verify_code_map.py 5/5, verify_differ_timeout.py 17/17,
  verify_timeout_discovery.py 13/13.
- verify_differ_timeout.py re-run alone on Windows: 17 passed / 0 failed,
  exit code 0. The python.exe process count was unchanged before and after
  the run, with no residual worker PIDs.
- compile gate: scripts/compile_gate.py C:\Windows\System32\msvcrt.dll -n 3000
  completed with 1599 file(s), 0 failed, 0 expected in 667.0 s. Log:
  out/qa_final/release_0.5.3.1/compile_gate_msvcrt.log, 319 bytes, SHA256
  9CBA300C8234A584652CFD32766DD64B821A5FFBD188D69A606D650AB46B430D.

Linux VM checks used the v0.5.3.1 tag source unpacked at /tmp/br_0531 with
gcc 11.4 and the repository virtualenv. Results: verify_x87_long_double.py 97
checks / 0 failures, including 63 ctypes runtime comparisons, --strict exit
code 0 and -Werror compile success; verify_differ_timeout.py 17 passed;
verify_timeout_discovery.py 13 passed.

The latest RSS acceptance run polled /proc/<pid>/status and killed the process
at the 384 MB (393216 KB) cap:

- funcs /usr/bin/node: exit 0, 22.50 s, peak 398972 KB (no OOM)
- funcs libLLVM-15.so.1: exit 0, 30.63 s, peak 554672 KB (no OOM)
- funcs libc.so.6 under the 384 MB cap: exit 0, killed=False, 10.17 s,
  peak 266944 KB
- dec ld.so --all --min-size 0 under the 384 MB cap: exit 0, killed=False,
  0.35 s, peak 23172 KB
- dec libc.so.6 --all --min-size 0 without a cap: exit 0, 32.50 s,
  peak 438144 KB (about 428 MB)

The 384 MB acceptance check therefore passes for funcs libc.so.6 and the
equivalent dec ld.so --min-size 0 blast-guard case. Full dec libc.so.6 --all
still peaks at about 428 MB, close to 0.5.2 and well below 0.5.3, but is not
claimed to fit under 384 MB.

Release artifacts

- binrestore-0.5.3.1-py3-none-any.whl, 174422 bytes, SHA256
  ECB850E6CB9C0F5AAE294BFD9A5DCAC91C1A4DD072BD808EBFB589DE2CFCB966;
  clean-environment wheel install reports binrestore 0.5.3.1, 27 wheel
  files with no docs or verify scripts, METADATA Version 0.5.3.1, selftest 38
  passed / 0 failed.
- binrestore-0.5.3.1.tar.gz, 425306 bytes, SHA256
  CD57E39E025FE6A8371299FE5D64365331AA4FBBE2E76F08EBA0A87774D35472.

Both artifacts were built from source commit b843b97, the commit tagged
v0.5.3.1. This artifact and verification addendum was appended afterward on
main and does not change the tagged code; the sdist carries the earlier copy
of this document.

Known limits

The following items were reported as unchanged and are not fixed by 0.5.3.1:

- differ on ELF: 0 eligible, 12 skipped.
- d_isnan still folds to the constant parity expression.
- .rodata is still not materialized.
- zig -O1 ld_abs emits fcmovnbe st(0), st(1); fcmov remains unmodeled, while
  the gcc -O1 branch form lifts under --strict.
- All 0.5.3 known limits still apply: VEX/AVX and other unmodeled instructions,
  constant arrays and writable globals as zero placeholders, fistp rounding
  toward zero, and rust/py backends without an 80-bit type.