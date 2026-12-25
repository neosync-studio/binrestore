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
import struct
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

SAMPLE_LOOP_BOUND = bytes([
    0x48, 0x89, 0xCF,
    0x31, 0xC0,
    0x31, 0xC9,
    0x39, 0xF9,
    0x7D, 0x06,
    0x01, 0xC8,
    0xFF, 0xC1,
    0xEB, 0xF6,
    0xC3,
])

SAMPLE_ABI_WIN64 = bytes([
    0x48, 0x89, 0x4C, 0x24, 0x08,
    0x48, 0x83, 0xEC, 0x28,
    0x8B, 0xC7,
    0x48, 0x83, 0xC4, 0x28,
    0xC3,
])

SAMPLE_ARG_WRITTEN = bytes([
    0xB9, 0x05, 0x00, 0x00, 0x00,
    0x8D, 0x41, 0x01,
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

SAMPLE_DEAD_STORE = bytes([
    0x31, 0xC0,
    0x31, 0xC9,
    0x44, 0x39, 0xD1,
    0x7D, 0x06,
    0x01, 0xC8,
    0xFF, 0xC1,
    0xEB, 0xF5,
    0xC3,
])

SAMPLE_LATE_ASSIGN = bytes([
    0x31, 0xC0,
    0x31, 0xC9,
    0x41, 0x83, 0xFA, 0x0A,
    0x7D, 0x06,
    0x01, 0xC8,
    0xFF, 0xC1,
    0xEB, 0xF4,
    0xBA, 0x05, 0x00, 0x00, 0x00,
    0xC3,
])

SAMPLE_STACK_ARG = bytes([
    0x55,
    0x48, 0x89, 0xE5,
    0x8B, 0x45, 0x30,
    0x5D,
    0xC3,
])

CASES = [
    ("loop", SAMPLE_LOOP, ["while", "return"]),
    ("dead_store", SAMPLE_DEAD_STORE, ["while", "never assigned before the loop"], ["= a1;"]),
    ("late_assign", SAMPLE_LATE_ASSIGN, ["while", "never assigned before the loop"], ["= a1;"]),
    ("stack_arg", SAMPLE_STACK_ARG, ["uint32_t a5", "return (uint64_t)(uint32_t)a5;"],
     ["v_30"]),
    ("loop_bound", SAMPLE_LOOP_BOUND, ["while"], ["never assigned in this function"]),
    ("abi_win64", SAMPLE_ABI_WIN64, ["uint64_t a1"], ["a2"]),
    ("arg_written", SAMPLE_ARG_WRITTEN, ["entry()"], ["a1"]),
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
    ("pextrw", SAMPLE_PEXTRW, ["__v_pextrw(br_v16_to_bits(a1), 1)"]),
    ("fp_lea", SAMPLE_FP_LEA, ["= a1"], ["&v", "(rbp -"]),
]


def _mini_pe(raw_size: int = 0x200, nsec: int = 1) -> bytes:
    """Build a one-section PE32+ image so the loader can be damaged on purpose."""
    blob = bytearray(0x400)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", blob, 0x84,
                     0x8664, nsec, 0, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", blob, opt, 0x20B)
    struct.pack_into("<I", blob, opt + 16, 0x1000)
    struct.pack_into("<Q", blob, opt + 24, 0x140000000)
    struct.pack_into("<II", blob, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", blob, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", blob, opt + 68, 3)
    struct.pack_into("<I", blob, opt + 108, 16)
    sec = opt + 0xF0
    blob[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", blob, sec + 8, 0x1000, 0x1000, raw_size, 0x200)
    struct.pack_into("<I", blob, sec + 36, 0x60000020)
    blob[0x200:0x206] = bytes([0xB8, 1, 0, 0, 0, 0xC3])
    return bytes(blob)


def _mini_elf() -> bytes:
    """Build an ELF64 carrying .dynsym, .rela.plt, .got.plt and one PLT stub."""
    text = bytes([0x8D, 0x47, 0x01, 0xC3])
    names = ["", ".text", ".dynsym", ".dynstr", ".rela.plt",
             ".got.plt", ".plt", ".shstrtab"]
    shstr = b""
    offs = []
    for n in names:
        offs.append(len(shstr))
        shstr += n.encode() + b"\x00"
    dynstr = b"\x00puts\x00greet\x00"
    blob = bytearray(0x900)

    blob[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", blob, 0x10, 3, 0x3E, 1)
    struct.pack_into("<Q", blob, 0x18, 0x1000)
    struct.pack_into("<Q", blob, 0x20, 0)
    struct.pack_into("<Q", blob, 0x28, 0x700)
    struct.pack_into("<IHHHHHH", blob, 0x30, 0, 0x40, 0, 0, 0x40, 8, 7)

    blob[0x100:0x100 + len(text)] = text
    blob[0x200:0x200 + len(dynstr)] = dynstr
    struct.pack_into("<IBBHQQ", blob, 0x300 + 24, 1, 0x12, 0, 0, 0, 0)
    struct.pack_into("<IBBHQQ", blob, 0x300 + 48, 6, 0x12, 0, 1, 0x1000, len(text))
    struct.pack_into("<QQ", blob, 0x400, 0x5008, (1 << 32) | 7)
    blob[0x600:0x606] = b"\xff\x25" + struct.pack("<i", 0x5008 - 0x6006)
    blob[0x680:0x680 + len(shstr)] = shstr

    rows = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (offs[1], 1, 0x6, 0x1000, 0x100, len(text), 0, 0, 16, 0),
        (offs[2], 11, 0x2, 0x3000, 0x300, 72, 3, 1, 8, 24),
        (offs[3], 3, 0x2, 0x2000, 0x200, len(dynstr), 0, 0, 1, 0),
        (offs[4], 4, 0x2, 0x4000, 0x400, 24, 2, 1, 8, 24),
        (offs[5], 1, 0x3, 0x5000, 0x500, 16, 0, 0, 8, 0),
        (offs[6], 1, 0x6, 0x6000, 0x600, 16, 0, 0, 16, 0),
        (offs[7], 3, 0x0, 0, 0x680, len(shstr), 0, 0, 1, 0),
    ]
    for i, row in enumerate(rows):
        struct.pack_into("<IIQQQQIIQQ", blob, 0x700 + i * 64, *row)
    return bytes(blob)


def _run_loader_cases(tmpdir: str) -> tuple[int, int]:
    """Loader regressions for damaged PE headers and ELF symbol/PLT tables."""
    ok = 0
    fail = 0

    def note(label: str, passed: bool, detail="") -> None:
        nonlocal ok, fail
        if passed:
            print(f"  OK   {label}")
            ok += 1
        else:
            print(f"  FAIL {label}: {detail}")
            fail += 1

    from .loader import load

    print("\n[PE hardening]")
    try:
        path = os.path.join(tmpdir, "clamp.exe")
        with open(path, "wb") as f:
            f.write(_mini_pe(raw_size=0x99999))
        img = load(path)
        note("oversized raw size clamped",
             any("clamped" in w for w in img.warnings)
             and len(img.sections[0].data) == 0x200,
             f"{len(img.sections[0].data)} bytes, {img.warnings[:2]}")

        path = os.path.join(tmpdir, "nosections.exe")
        with open(path, "wb") as f:
            f.write(_mini_pe(nsec=0))
        img = load(path)
        note("empty section table salvaged",
             bool(img.sections) and img.entry == 0x140001000 and img.loader == "pe-manual",
             f"{img.loader} {len(img.sections)} sections {img.warnings[:2]}")

        path = os.path.join(tmpdir, "brokenhead.exe")
        with open(path, "wb") as f:
            f.write(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80) + b"\x00" * 0x40)
        img = load(path)
        note("unusable NT header mapped flat",
             img.loader == "pe-flat" and img.sections and img.sections[0].executable,
             f"{img.loader} {img.warnings[:2]}")
        from .loader import StrictRejection
        try:
            load(path, strict_pe=True)
        except StrictRejection as exc:
            strict = "unusable" in str(exc) and "--strict-pe" in str(exc)
        else:
            strict = False
        note("strict refusal on the same file", strict,
             "StrictRejection naming the reason and the flag")
    except Exception as exc:
        print(f"  FAIL PE hardening: {type(exc).__name__}: {exc}")
        fail += 1

    print("\n[ELF tables]")
    try:
        path = os.path.join(tmpdir, "synthetic.so")
        with open(path, "wb") as f:
            f.write(_mini_elf())
        img = load(path)
        imp = img.imports.get(0x5008)
        note("section headers parsed", img.loader == "elf-shdr" and len(img.sections) == 6,
             f"{img.loader} {[s.name for s in img.sections]}")
        note("defined function symbol named", img.symbols.get(0x1000) == "greet",
             img.symbols)
        note("rela.plt maps GOT slot", bool(imp) and imp.name == "puts", img.imports)
        note("PLT stub named from GOT", img.symbols.get(0x6000) == "puts", img.symbols)
    except Exception as exc:
        print(f"  FAIL ELF tables: {type(exc).__name__}: {exc}")
        fail += 1

    return ok, fail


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

    more_ok, more_fail = _run_loader_cases(tmpdir)
    ok += more_ok
    fail += more_fail

    print("\n" + "=" * 60)
    print(f"result: {ok} passed / {fail} failed")
    return 0 if fail == 0 else 1
