"""One library of shapes, lifted and executed against itself.

Every other test here was written after a specific defect was found, which means
each one only proves that defect stays fixed. This one is the other direction:
a fixture of routine compiler output -- narrowing, sign extension, mixed-width
comparisons, cmov, bt, rotates, byte swap, a jump table, a counted loop, a
128-bit multiply, a variable shift, floating point, and both float/integer
conversions -- compiled by whatever compiler is on the box, lifted function by
function under --strict, compiled back with -Werror, and then called through
ctypes on both sides over the same inputs.

A function that does not lift is reported on a coverage line rather than
counted as a failure: an unmodeled instruction is honest. A function that lifts
and disagrees with the original is the failure this test exists to catch --
that is code which compiles, prints no warning, and computes something else.

Inputs are fixed rather than random so a disagreement can be reproduced, but
they cover the shapes that break signedness: INT64_MIN, INT32_MIN widened,
all-ones, and a 0x8000_0000 boundary.

Fixed-address loads from read-only data are folded by the lifter when no
relocation crosses them, so a scalar or floating-point constant in .rdata /
.rodata lifts to its value instead of a zero placeholder. dfold exercises
that path together with the XMM argument seed; ro64_load does so for a
64-bit scalar defined as a hidden const in a second translation unit; dtoi
needs no constants. A
shape whose instruction set is not modelled on a platform, such as clang's
cmpltsd mask compare on Windows, is reported on the coverage line rather than
counted as a failure.
"""

from __future__ import annotations

import ctypes
import math
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "codegen_diff"
SRC = OUT / "shapes.c"
RODATA_SRC = OUT / "rodata.c"
LIB = OUT / ("shapes.dll" if os.name == "nt" else "shapes.so")

FIXTURE = """/* built by scripts/verify_codegen_diff.py */
#include <stdint.h>
#if defined(__GNUC__)
#define BR_HIDDEN __attribute__((visibility("hidden")))
#else
#define BR_HIDDEN
#endif

typedef unsigned __int128 u128;

uint64_t mix_signed(uint64_t a, uint64_t b) {
    return (uint64_t)((int64_t)a / 7 + (int64_t)b % 5);
}

uint64_t udiv_pow(uint64_t a, uint64_t b) {
    return a / 1024u + b % 64u;
}

uint64_t narrow8(uint64_t a, uint64_t b) {
    return (uint64_t)(int8_t)(a + b);
}

uint64_t narrow16(uint64_t a, uint64_t b) {
    return (uint64_t)(uint16_t)(a * b);
}

uint64_t narrow32(uint64_t a, uint64_t b) {
    return (uint64_t)(int32_t)(a - b);
}

uint64_t cmp_uns(uint64_t a, uint64_t b) {
    return a < b ? a + 1 : b - 1;
}

uint64_t cmp_sgn(uint64_t a, uint64_t b) {
    return (int64_t)a < (int64_t)b ? ~a : b;
}

uint64_t add_ovf(uint64_t a, uint64_t b) {
    int64_t out = 0;
    if (__builtin_add_overflow((int64_t)a, (int64_t)b, &out)) {
        return 0xDEAD0000u | (uint64_t)(out & 0xFF);
    }
    return (uint64_t)out;
}

uint64_t bits_scan(uint64_t a, uint64_t b) {
    return (uint64_t)__builtin_popcountll(a) + (uint64_t)__builtin_clzll(a | 1)
         + (uint64_t)__builtin_ctzll(b | 0x100);
}

uint64_t bswap_rot(uint64_t a, uint64_t b) {
    uint64_t r = (b << 13) | (b >> 51);
    return __builtin_bswap64(a) ^ r;
}

uint64_t cmov_chain(uint64_t a, uint64_t b) {
    uint64_t m = a < b ? b : a;
    return m > 7 ? m * 3 : m;
}

uint64_t loop32(uint64_t a, uint64_t b) {
    uint32_t s = 0;
    uint32_t n = (uint32_t)(b & 7);
    for (uint32_t i = 0; i < n; i++) {
        s += (uint32_t)a * i;
    }
    return s;
}

uint64_t switch_dense(uint64_t a, uint64_t b) {
    switch (a & 7) {
    case 0: return b + 11;
    case 1: return b * 3;
    case 2: return b ^ 0xFF00;
    case 3: return b >> 2;
    case 4: return ~b;
    case 5: return b - 0x1234;
    case 6: return b | 0x8000;
    default: return b + 0x7777;
    }
}

uint64_t bit_test(uint64_t a, uint64_t b) {
    return (a & ((uint64_t)1 << (b & 63))) ? 0xAAu : 0x55u;
}

uint64_t mul_128(uint64_t a, uint64_t b) {
    return (uint64_t)(((u128)a * (u128)b) >> 64);
}

uint64_t shift_var(uint64_t a, uint64_t b) {
    uint64_t n = b & 63;
    return (a << n) ^ (uint64_t)((int64_t)a >> n);
}

uint64_t abs_signed(uint64_t a) {
    int64_t v = (int64_t)a;
    return (uint64_t)(v < 0 ? -v : v);
}

uint64_t widening(uint64_t a, uint64_t b) {
    int32_t x = (int32_t)a;
    uint32_t y = (uint32_t)b;
    int64_t s = (int64_t)x * (int64_t)y;
    uint64_t u = (uint64_t)(uint32_t)x + (uint64_t)y;
    return (uint64_t)s + u;
}

BR_HIDDEN extern const uint64_t br_ro64;

uint64_t ro64_load(uint64_t a, uint64_t b) {
    return br_ro64;
}

double dfold(double a, double b) {
    double m = a < b ? b : -b;
    return a * 2.5 + m;
}

uint64_t dtoi(double a) {
    return (uint64_t)((int64_t)a + (int64_t)(a * 2.0));
}

uint64_t signed_div_var(uint64_t a, uint64_t b) {
    int64_t x = (int64_t)a, y = (int64_t)b;
    if (y == 0) return (uint64_t)x;
    if (x == (int64_t)0x8000000000000000ULL && y == -1) return (uint64_t)x;
    int64_t q = x / y;
    int64_t r = x % y;
    return (uint64_t)((x ^ y) < 0 ? q - r : q + r);
}

uint64_t lea_first(uint64_t a, uint64_t b) {
    uint64_t x = a * 5 + 3;
    return x + b * 3 + (a << 2);
}

uint64_t nested_loop_masks(uint64_t a, uint64_t b) {
    uint64_t total = 0;
    for (uint64_t i = 0; i < (a & 15); i++) {
        if (i == 3) continue;
        for (uint64_t j = 0; j < (b & 7); j++) {
            if (j == 5) break;
            total += i * j + 1;
        }
        if (total > 200) break;
    }
    return total;
}

uint64_t do_multi_exit(uint64_t a, uint64_t b) {
    uint64_t x = a | 1, n = 0;
    do {
        if ((x & 3) == 1) x = (x >> 1) + 1;
        else x = (x ^ b) >> 1;
        n++;
        if (x == 2 && n < 5) continue;
        if (n > 20) break;
        n += 1;
    } while (x > 3 && x != 7);
    return x + n * 3;
}

uint64_t multi_exit_loop(uint64_t a, uint64_t b) {
    uint64_t x = a, n = 0;
    while (n < 40) {
        n++;
        if (x < b) break;
        if (x == (b ^ 5)) return x + n;
        x = (x >> 1) ^ (b & 7);
        if ((x & 1) && n > 5) continue;
        x += 3;
    }
    return x ^ (n * 7);
}
"""

INT_FUNCS = ("mix_signed", "udiv_pow", "narrow8", "narrow16", "narrow32",
             "cmp_uns", "cmp_sgn", "add_ovf", "bits_scan", "bswap_rot",
             "cmov_chain", "loop32", "switch_dense", "bit_test", "mul_128",
             "shift_var", "abs_signed", "widening", "ro64_load",
             "signed_div_var", "lea_first", "nested_loop_masks",
             "do_multi_exit", "multi_exit_loop")

DOUBLE_FUNCS = ("dfold", "dtoi")
DOUBLE_TO_U64_FUNCS = ("dtoi",)

U64 = [
    0, 1, 2, 3, 7, 8, 0xFF, 0x100, 0x7FFFFFFF, 0x80000000,
    0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF,
    0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFF9,
    0x123456789ABCDEF0, 0xFEDCBA9876543210,
]

PAIRS = [
    (0, 0), (1, 7), (7, 1), (3, 0x7FFFFFFFFFFFFFFF),
    (0x8000000000000000, 0xFFFFFFFFFFFFFFFF), (0xFFFFFFFF, 0x100000000),
    (0x80000000, 0x7FFFFFFF), (13, 0xFFFFFFFFFFFFFFF9),
    (0x123456789ABCDEF0, 0xFEDCBA9876543210), (255, 0x100),
    (0xFFFFFFFFFFFFFFFF, 0x8000000000000000), (0x7FFFFFFF, 0xFFFFFFFF),
]

DOUBLE_PAIRS = [
    (0.0, 0.0), (1.0, 2.0), (2.0, 1.0), (-1.5, 0.5), (1e300, -1e300),
    (3.0, 3.0), (-0.0, 0.0),
]


def cc_prefix() -> list:
    """Compiler command line, with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build() -> None:
    """Compile the fixture into a shared library."""
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    RODATA_SRC.write_text(
        "/* built by scripts/verify_codegen_diff.py */\n"
        "#include <stdint.h>\n"
        "#if defined(__GNUC__)\n"
        "#define BR_HIDDEN __attribute__((visibility(\"hidden\")))\n"
        "#else\n"
        "#define BR_HIDDEN\n"
        "#endif\n"
        "BR_HIDDEN const uint64_t br_ro64 = 0x123456789ABCDEF0ULL;\n",
        encoding="utf-8")
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-std=gnu11", "-O2", "-fPIC", "-shared"] + extra + [
        "-o", str(LIB), str(SRC), str(RODATA_SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def lift(outdir: Path, names) -> tuple:
    """Decompile named functions under --strict; returns (failed, output).

    Each function is lifted into its own directory: a run rewrites
    binrestore_globals.c for the functions it saw, so lifting two functions
    into one directory leaves the first one's globals undeclared and the set
    does not link. The per-function globals are unioned back together below.
    """
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    failed = []
    text = []
    globals_seen = set()
    prelude = None
    outdir.mkdir(parents=True, exist_ok=True)
    for name in names:
        one = outdir / ("_" + name)
        if one.exists():
            for old in one.iterdir():
                old.unlink()
        cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB), "--func",
               name, "--strict", "--out", str(one)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True,
                              text=True, env=env)
        out = (proc.stdout or "") + (proc.stderr or "")
        text.append(out)
        if proc.returncode != 0:
            hit = re.search(r"Unmodeled instruction '([^']+)'", out)
            failed.append((name, hit.group(1) if hit else
                           "rc=%d" % proc.returncode))
            continue
        for path in one.glob("*_globals.c"):
            globals_text = path.read_text(encoding="utf-8")
            for line in globals_text.splitlines():
                if re.match(r"^[A-Za-z_][\w \*]*g_[0-9a-fA-F]+;", line):
                    globals_seen.add(line.strip())
            for match in re.finditer(
                    r"_Alignas\(16\) unsigned char (g_[0-9a-fA-F]+)\[[^\]]*\]\s*=\s*\{.*?\};",
                    globals_text, re.S):
                globals_seen.add(match.group(0))
            path.unlink()
        if prelude is None:
            for path in one.glob("*prelude.h"):
                prelude = path.read_text(encoding="utf-8")
                break
        for path in one.glob("*.c"):
            path.replace(outdir / path.name)
    if globals_seen:
        (outdir / "binrestore_globals.c").write_text(
            '/* built by scripts/verify_codegen_diff.py */\n'
            '#include "binrestore_prelude.h"\n\n'
            + "\n".join(sorted(globals_seen)) + "\n", encoding="utf-8")
    if prelude is not None:
        (outdir / "binrestore_prelude.h").write_text(prelude, encoding="utf-8")
    for one in outdir.glob("_*"):
        if one.is_dir():
            shutil.rmtree(one, ignore_errors=True)
    return failed, "\n".join(text)


def recompile(sources: list, outdir: Path) -> Path:
    """Compile every emitted file into one library, warnings fatal."""
    lib = outdir / ("rec_shapes" + (".dll" if os.name == "nt" else ".so"))
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-fPIC", "-shared"] + extra + [
        "-o", str(lib)] + [str(p) for p in sources] + ["-I", str(outdir)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-4000:] or "recompiling failed")
    return lib


def load_int(lib: Path, name: str):
    """name as a (u64, u64) -> u64 callable."""
    fn = getattr(ctypes.CDLL(str(lib)), name)
    fn.restype = ctypes.c_uint64
    fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    return lambda a, b: int(fn(ctypes.c_uint64(a), ctypes.c_uint64(b)))


def load_double(lib: Path, name: str):
    """name as a (double, double) -> double callable."""
    fn = getattr(ctypes.CDLL(str(lib)), name)
    fn.restype = ctypes.c_double
    fn.argtypes = [ctypes.c_double, ctypes.c_double]
    return lambda a, b: float(fn(ctypes.c_double(a), ctypes.c_double(b)))


def load_double_to_u64(lib: Path, name: str):
    """name as a (double) -> u64 callable."""
    fn = getattr(ctypes.CDLL(str(lib)), name)
    fn.restype = ctypes.c_uint64
    fn.argtypes = [ctypes.c_double]
    return lambda a: int(fn(ctypes.c_double(a)))


def same_double(x: float, y: float) -> bool:
    """Bit-identical, with every NaN treated as equal to every other."""
    if math.isnan(x) and math.isnan(y):
        return True
    return struct.pack("<d", x) == struct.pack("<d", y)


def main() -> int:
    """Lift every shape and compare each one against the original."""
    checks = 0
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, failures
        checks += 1
        if not ok:
            failures += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    build()
    rec = OUT / "rec"
    if rec.exists():
        for old in rec.iterdir():
            if old.is_dir():
                for f in old.iterdir():
                    f.unlink()
                old.rmdir()
            else:
                old.unlink()
    names = INT_FUNCS + DOUBLE_FUNCS
    failed, text = lift(rec, names)
    dropped = dict(failed)
    check("at least half the shapes lift under --strict",
          len(dropped) <= len(names) // 2, ", ".join(
              "%s (%s)" % (n, w) for n, w in list(dropped.items())[:6]))
    if dropped:
        print("note %d of %d shapes not modelled yet: %s" % (
            len(dropped), len(names), ", ".join(
                "%s (%s)" % (n, w) for n, w in dropped.items())))

    sources = sorted(rec.glob("*.c"))
    check("the lifted ones produced files", len(sources) > 0,
          "nothing was written")

    lib = recompile(sources, rec) if sources else None
    agree = 0
    lifted = [n for n in names if n not in dropped]
    if lib is not None:
        for name in lifted:
            is_double_to_u64 = name in DOUBLE_TO_U64_FUNCS
            is_double = name in DOUBLE_FUNCS and not is_double_to_u64
            try:
                if is_double_to_u64:
                    want, got = (load_double_to_u64(LIB, name),
                                 load_double_to_u64(lib, name))
                    inputs = [a for a, _ in DOUBLE_PAIRS]
                elif is_double:
                    want, got = load_double(LIB, name), load_double(lib, name)
                    pairs = DOUBLE_PAIRS
                else:
                    want, got = load_int(LIB, name), load_int(lib, name)
                    pairs = [(a, b) for a in U64 for b in U64] + PAIRS
            except AttributeError:
                check("%s agrees with the original" % name, False, "symbol missing")
                continue
            bad = []
            if is_double_to_u64:
                for a in inputs:
                    left, right = want(a), got(a)
                    if left != right:
                        bad.append((a, left, right))
            else:
                for a, b in pairs:
                    left, right = want(a, b), got(a, b)
                    same = same_double(left, right) if is_double else left == right
                    if not same:
                        bad.append((a, b, left, right))
            detail = ""
            if bad:
                if is_double_to_u64:
                    a, left, right = bad[0]
                    detail = "%d of %d inputs differ, first (%r): ours %#x vs %#x" % (
                        len(bad), len(inputs), a, right, left)
                else:
                    a, b, left, right = bad[0]
                    if is_double:
                        detail = "%d of %d inputs differ, first (%r, %r): ours %r vs %r" % (
                            len(bad), len(pairs), a, b, right, left)
                    else:
                        detail = "%d of %d inputs differ, first (%#x, %#x): ours %#x vs %#x" % (
                            len(bad), len(pairs), a, b, right, left)
            check("%s agrees with the original" % name, not bad, detail)
            if not bad:
                agree += 1

    check("every lifted shape was executed on both sides",
          agree == len(lifted), "%d of %d" % (agree, len(lifted)))

    print("\nresult: %d checks, %d failure(s), %d shape(s) covered" % (
        checks, failures, agree))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())