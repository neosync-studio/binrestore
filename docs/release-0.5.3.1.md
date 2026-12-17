binrestore 0.5.3.1

0.5.3.1 is a preview patch release dated 2026-12-17. It fixes the three
defects reported after 0.5.3: the funcs memory blow-up on large ELF files, the
silent x87 long double miscompilation, and the --report flag failing to write
when --out is omitted. Research code, not a product; the known gaps from 0.5.3
are still open.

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

Windows source tree D:\2x_Projects, Python 3.14.8, zig cc. Logs live under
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

Linux VM checks used the same source tree unpacked at /tmp/br_test/repo with
gcc 11.4 and the repository virtualenv. Results: verify_x87_long_double.py 97
checks / 0 failures; verify_differ_timeout.py 17 passed; verify_timeout_discovery.py
13 passed; the funcs and dec benchmarks above.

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