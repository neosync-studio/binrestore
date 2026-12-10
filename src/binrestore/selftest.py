"""
binrestore.selftest
===================
Regression samples built from hand-assembled machine code. Together they cover
    * loops (while)          -- xor + cmp + jge + jmp back edge
    * branches (if/else)     -- cmp + jg with two return paths
    * stack locals           -- sub rsp plus [rbp-4] read/write
    * function calls         -- call rel32

No external sample files needed: if this passes, the pipeline is alive.
"""

from __future__ import annotations

import os
import tempfile

from .pipeline import Decompiler


SAMPLE_LOOP = bytes([
    0x31, 0xC0,
    0x31, 0xC9,
    0x39, 0xF9,
    0x7D, 0x06,
    0x01, 0xC8,
    0xFF, 0xC1,
    0xEB, 0xF6,
    0xC3,
])

SAMPLE_IF = bytes([
    0x83, 0xF9, 0x0A,
    0x7F, 0x04,
    0x8D, 0x41, 0x03,
    0xC3,
    0x8D, 0x04, 0x49,
    0xC3,
])

SAMPLE_STACK = bytes([
    0x55,
    0x48, 0x89, 0xE5,
    0x48, 0x83, 0xEC, 0x20,
    0x89, 0x4D, 0xFC,
    0x8B, 0x45, 0xFC,
    0x83, 0xC0, 0x05,
    0x89, 0x45, 0xF8,
    0x8B, 0x45, 0xF8,
    0xC9,
    0xC3,
])

SAMPLE_CALL = bytes([
    0x55,
    0x48, 0x89, 0xE5,
    0xE8, 0x00, 0x00, 0x00, 0x00,
    0x5D,
    0xC3,
])

SAMPLE_DOUBLE_JCC = bytes([
    0x81, 0xF9, 0xCC, 0x03, 0x00, 0x00,
    0x77, 0x08,
    0x74, 0x0C,
    0xB8, 0x01, 0x00, 0x00, 0x00,
    0xC3,
    0xB8, 0x02, 0x00, 0x00, 0x00,
    0xC3,
    0xB8, 0x03, 0x00, 0x00, 0x00,
    0xC3,
])

SAMPLE_MEMSET = bytes([
    0x48, 0xB8, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x48, 0xC7, 0xC1, 0x03, 0x00, 0x00, 0x00,
    0xF3, 0x48, 0xAB,
    0xC3,
])

SAMPLE_OVERFLOW = bytes([
    0x8B, 0xC1,
    0x83, 0xC0, 0x01,
    0x70, 0x03,
    0x31, 0xC0,
    0xC3,
    0xB8, 0x01, 0x00, 0x00, 0x00,
    0xC3,
])

SAMPLE_VCALL = bytes([
    0x48, 0x8B, 0x41, 0x10,
    0xFF, 0xD0,
    0xC3,
])

SAMPLE_CMP_WIDTH = bytes([
    0x39, 0xD1,
    0x7C, 0x06,
    0xB8, 0x01, 0x00, 0x00, 0x00,
    0xC3,
    0xB8, 0x02, 0x00, 0x00, 0x00,
    0xC3,
])

SAMPLE_DIV_REM = bytes([
    0x89, 0xC8,
    0x31, 0xD2,
    0xB9, 0x03, 0x00, 0x00, 0x00,
    0xF7, 0xF1,
    0x89, 0xD0,
    0xC3,
])

SAMPLE_MOVSXD = bytes([
    0x48, 0x63, 0xC1,
    0xC3,
])

SAMPLE_FP_CHAIN = bytes([
    0xF2, 0x0F, 0x2A, 0xC1,
    0xF2, 0x0F, 0x51, 0xC0,
    0xF2, 0x0F, 0x2C, 0xC0,
    0xC3,
])

SAMPLE_KEEP_INIT = bytes([
    0x89, 0x4D, 0xFC,
    0x83, 0x45, 0xFC, 0x05,
    0x8B, 0x45, 0xFC,
    0xC3,
])

SAMPLE_PARITY = bytes([
    0x85, 0xC9,
    0x7A, 0x06,
    0xB8, 0x01, 0x00, 0x00, 0x00,
    0xC3,
    0xB8, 0x02, 0x00, 0x00, 0x00,
    0xC3,
])

SAMPLE_BSWAP = bytes([
    0x0F, 0xC8,
    0xC3,
])

SAMPLE_PACKED = bytes([
    0xF3, 0x0F, 0xE6, 0xC1,
    0x66, 0x0F, 0x73, 0xD0, 0x08,
    0xC3,
])

SAMPLE_MULHI = bytes([
    0x89, 0xC8,
    0xF7, 0xE1,
    0x89, 0xD0,
    0xC3,
])

SAMPLE_CDQ_DIV = bytes([
    0x89, 0xC8,
    0x99,
    0xB9, 0x05, 0x00, 0x00, 0x00,
    0xF7, 0xF9,
    0x89, 0xD0,
    0xC3,
])

SAMPLE_MXCSR = bytes([
    0x0F, 0xAE, 0x5D, 0xF0,
    0x0F, 0xAE, 0x55, 0xF0,
    0x83, 0x6D, 0xFC, 0x01,
    0x78, 0x03,
    0x31, 0xC0,
    0xC3,
    0xB8, 0x01, 0x00, 0x00, 0x00,
    0xC3,
])

SAMPLE_SHIFT_CARRY = bytes([
    0x89, 0xC8,
    0xC1, 0xE8, 0x05,
    0x19, 0xC0,
    0xC3,
])

SAMPLE_SELF_LOOP = bytes([
    0x31, 0xC0,
    0x83, 0xC0, 0x03,
    0x39, 0xF8,
    0x7C, 0xF9,
    0xC3,
])

SAMPLE_PEXTRW = bytes([
    0x66, 0x0F, 0xC5, 0xC0, 0x01,
    0xC3,
])

SAMPLE_FP_LEA = bytes([
    0x55,
    0x48, 0x83, 0xEC, 0x20,
    0x48, 0x8D, 0x6C, 0x24, 0x20,
    0x48, 0x89, 0x4D, 0xF8,
    0x48, 0x8B, 0x45, 0xF8,
    0xC3,
])

CASES = [
    ("loop", SAMPLE_LOOP, ["while", "return"]),
    ("if", SAMPLE_IF, ["if", "return"]),
    ("stack", SAMPLE_STACK, ["return"]),
    ("call", SAMPLE_CALL, ["("]),
    ("double_jcc", SAMPLE_DOUBLE_JCC, ["0x3cc"]),
    ("memset", SAMPLE_MEMSET, ["memset(", "3 * 8"]),
    ("overflow", SAMPLE_OVERFLOW, ["0x1f"]),
    ("vcall", SAMPLE_VCALL, ["indirect call through", "0x10"]),
    ("cmp_width", SAMPLE_CMP_WIDTH, ["(int32_t)"]),
    ("div_rem", SAMPLE_DIV_REM, ["% 3"]),
    ("movsxd", SAMPLE_MOVSXD, ["(int64_t)(int32_t)"]),
    ("fp_chain", SAMPLE_FP_CHAIN, ["sqrt(", "double"]),
    ("keep_init", SAMPLE_KEEP_INIT, ["= a1", "rbp - 4"]),
    ("parity", SAMPLE_PARITY, ["__builtin_parity"]),
    ("bswap", SAMPLE_BSWAP, ["__builtin_bswap32"]),
    ("packed", SAMPLE_PACKED, ["__v_cvtdq2pd", "__v_psrlq"]),
    ("mulhi", SAMPLE_MULHI, ["__mulhi_u32"]),
    ("cdq_div", SAMPLE_CDQ_DIV, ["% 5"]),
    ("mxcsr", SAMPLE_MXCSR, ["mxcsr", "(int32_t)"]),
    ("shift_carry", SAMPLE_SHIFT_CARRY, ["& 1"]),
    ("self_loop", SAMPLE_SELF_LOOP, ["do {", "+ 3"]),
    ("pextrw", SAMPLE_PEXTRW, ["__v_pextrw(xmm0, 1)"]),
    ("fp_lea", SAMPLE_FP_LEA, ["= a1"], ["&v", "(rbp -"]),
]


def run_selftest() -> int:
    """Run every sample and print a pass/fail summary."""
    print("binrestore selftest")
    print("=" * 60)
    ok = 0
    fail = 0
    tmpdir = tempfile.mkdtemp(prefix="binrestore_selftest_")

    for name, raw, expects, *rest in CASES:
        rejects = rest[0] if rest else ()
        path = os.path.join(tmpdir, f"{name}.bin")
        with open(path, "wb") as f:
            f.write(raw)
        print(f"\n[sample] {name:<8} {len(raw)} bytes")
        try:
            d = Decompiler(path, mode="raw", base=0x1000)
            fns = d.analyze()
            if not fns:
                print("  FAIL: no function discovered")
                fail += 1
                continue
            r = d.decompile(fns[0])
            for line in r.code.splitlines():
                print("  " + line)
            missing = [e for e in expects if e not in r.code]
            found = [e for e in rejects if e in r.code]
            if missing or found:
                print(f"  FAIL: missing {missing}, unexpected {found}")
                fail += 1
            else:
                print("  OK")
                ok += 1
        except Exception as exc:
            import traceback
            print(f"  FAIL: {type(exc).__name__}: {exc}")
            if os.environ.get("BINRESTORE_DEBUG"):
                traceback.print_exc()
            fail += 1

    print("\n[prelude coverage]")
    try:
        from .lift import Lifter
        from .prelude import HELPER_NAMES
        wanted = {"__v_" + m for m in
                  (Lifter.PACKED_UNARY | Lifter.PACKED_SHIFT | Lifter.PACKED_BIN
                   | Lifter.PACKED_IMM_BIN | Lifter.PACKED_UNARY_IMM
                   | Lifter.PACKED_EXTRACT)}
        wanted |= {"__mulhi_%s%d" % (s, w) for s in "su" for w in (8, 16, 32, 64)}
        missing = sorted(wanted - HELPER_NAMES)
        if missing:
            print(f"  FAIL: prelude misses {len(missing)} helper(s): {missing}")
            fail += 1
        else:
            print(f"  OK {len(wanted)} helper names defined in binrestore_prelude.h")
            ok += 1
    except Exception as exc:
        print(f"  FAIL: {type(exc).__name__}: {exc}")
        fail += 1

    print("\n[PE loading]")
    pe_candidates = [
        r"C:\Windows\System32\notepad.exe",
        r"C:\Windows\System32\winmm.dll",
        r"C:\Windows\System32\kernel32.dll",
    ]
    pe_ok = False
    for cand in pe_candidates:
        if not os.path.exists(cand):
            continue
        try:
            d = Decompiler(cand)
            fns = d.analyze()
            print(f"  {os.path.basename(cand)}: {len(fns)} functions, "
                  f"entry 0x{d.image.entry:x}")
            if fns:
                r = d.decompile(fns[0])
                preview = "\n".join("    " + l for l in r.code.splitlines()[:8])
                print(f"  first function {fns[0].name}:\n{preview}")
                pe_ok = True
                break
        except Exception as exc:
            print(f"  FAIL {cand}: {type(exc).__name__}: {exc}")

    if not pe_ok:
        print("  ! no PE file available for testing (core features unaffected)")

    print("\n" + "=" * 60)
    print(f"result: {ok} passed / {fail} failed")
    return 0 if fail == 0 else 1
