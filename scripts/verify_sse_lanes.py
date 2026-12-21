"""
SSE lane coverage for the instructions that used to be unmodeled.

Three groups:

1. Every new helper is compared with the matching intrinsic over 2000 random
   128-bit operand pairs plus a set of edge patterns (all zero, all ones,
   sign-bit lanes, saturation boundaries).
2. A fixture DLL exercises the same instructions at source level. It is
   decompiled, the generated C is compiled again, and both DLLs are called
   with the same arguments.
3. The five switch stress functions are decompiled and compared with the
   original DLL, with the referenced globals seeded from the image.

NaN results compare as NaN, everything else compares bit for bit.
"""

from __future__ import annotations

import ctypes
import os
import random
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc
from binrestore.pipeline import Decompiler

OUT = ROOT / "out" / "verify" / "sse_lanes"
HELPER_SRC = OUT / "helper_compare.c"
FIXTURE_SRC = OUT / "lane_fixture.s"
STRESS_DLL = ROOT / "out" / "verify" / "switch_stress.dll"


def cc_prefix() -> list:
    """Compiler command line with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build(src: Path, dll: Path, optimize: str = "-O1") -> None:
    """Compile one shared library, raising with the compiler output on failure."""
    cmd = cc_prefix() + [optimize, "-fPIC", "-shared", "-o", str(dll), str(src),
                         "-I", str(OUT)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-4000:] or "compiler failed")


def bitsof(value: float) -> int:
    """Reinterpret a double as raw bits so -0.0 and NaN payloads stay visible."""
    return struct.unpack("<Q", struct.pack("<d", value))[0]


HELPER_C = r'''
#include <emmintrin.h>
#include <stdint.h>
#include "binrestore_prelude.h"

static br_u128 V(uint64_t lo, uint64_t hi)
{
    return (br_u128)lo | ((br_u128)hi << 64);
}

static void OUT(uint64_t *lo, uint64_t *hi, br_u128 v)
{
    *lo = (uint64_t)v;
    *hi = (uint64_t)(v >> 64);
}

static void SOUT(uint64_t *lo, uint64_t *hi, __m128i r)
{
    uint64_t t[2];
    _mm_storeu_si128((__m128i *)t, r);
    *lo = t[0];
    *hi = t[1];
}

static __m128i INS16(__m128i a, int v, unsigned idx)
{
    switch (idx & 7u) {
    case 0: return _mm_insert_epi16(a, v, 0);
    case 1: return _mm_insert_epi16(a, v, 1);
    case 2: return _mm_insert_epi16(a, v, 2);
    case 3: return _mm_insert_epi16(a, v, 3);
    case 4: return _mm_insert_epi16(a, v, 4);
    case 5: return _mm_insert_epi16(a, v, 5);
    case 6: return _mm_insert_epi16(a, v, 6);
    default: return _mm_insert_epi16(a, v, 7);
    }
}

#define BIN(NAME, HELPER, INTRIN) \
void t_##NAME(uint64_t *lo, uint64_t *hi, uint64_t alo, uint64_t ahi, \
              uint64_t blo, uint64_t bhi) \
{ OUT(lo, hi, HELPER(V(alo, ahi), V(blo, bhi))); } \
void n_##NAME(uint64_t *lo, uint64_t *hi, uint64_t alo, uint64_t ahi, \
              uint64_t blo, uint64_t bhi) \
{ SOUT(lo, hi, INTRIN(_mm_set_epi64x((long long)ahi, (long long)alo), \
                      _mm_set_epi64x((long long)bhi, (long long)blo))); }

BIN(pcmpeqw, __v_pcmpeqw, _mm_cmpeq_epi16)
BIN(pminub, __v_pminub, _mm_min_epu8)
BIN(pminsw, __v_pminsw, _mm_min_epi16)
BIN(psubusw, __v_psubusw, _mm_subs_epu16)
BIN(packuswb, __v_packuswb, _mm_packus_epi16)

void t_andnps(uint64_t *lo, uint64_t *hi, uint64_t alo, uint64_t ahi,
              uint64_t blo, uint64_t bhi)
{ OUT(lo, hi, __v_andnps(V(alo, ahi), V(blo, bhi))); }

void n_andnps(uint64_t *lo, uint64_t *hi, uint64_t alo, uint64_t ahi,
              uint64_t blo, uint64_t bhi)
{
    __m128 a = _mm_castsi128_ps(_mm_set_epi64x((long long)ahi, (long long)alo));
    __m128 b = _mm_castsi128_ps(_mm_set_epi64x((long long)bhi, (long long)blo));
    SOUT(lo, hi, _mm_castps_si128(_mm_andnot_ps(a, b)));
}

void t_cmpunordss(uint64_t *lo, uint64_t *hi, uint64_t alo, uint64_t ahi,
                  uint64_t blo, uint64_t bhi)
{ OUT(lo, hi, __v_cmpunordss(V(alo, ahi), V(blo, bhi))); }

void n_cmpunordss(uint64_t *lo, uint64_t *hi, uint64_t alo, uint64_t ahi,
                  uint64_t blo, uint64_t bhi)
{
    __m128 a = _mm_castsi128_ps(_mm_set_epi64x((long long)ahi, (long long)alo));
    __m128 b = _mm_castsi128_ps(_mm_set_epi64x((long long)bhi, (long long)blo));
    SOUT(lo, hi, _mm_castps_si128(_mm_cmpunord_ss(a, b)));
}

void t_pinsrw(uint64_t *lo, uint64_t *hi, uint64_t alo, uint64_t ahi,
              uint32_t value, uint32_t index)
{ OUT(lo, hi, __v_pinsrw(V(alo, ahi), value, index)); }

void n_pinsrw(uint64_t *lo, uint64_t *hi, uint64_t alo, uint64_t ahi,
              uint32_t value, uint32_t index)
{
    __m128i a = _mm_set_epi64x((long long)ahi, (long long)alo);
    int idx = (int)(index & 7u);
    __m128i r = INS16(a, (int)(value & 0xFFFFu), (unsigned)idx);
    SOUT(lo, hi, r);
}

uint32_t t_pmovmskb(uint64_t alo, uint64_t ahi)
{ return __v_pmovmskb(V(alo, ahi)); }

uint32_t n_pmovmskb(uint64_t alo, uint64_t ahi)
{ return (uint32_t)_mm_movemask_epi8(_mm_set_epi64x((long long)ahi, (long long)alo)); }

uint32_t t_movmskps(uint64_t alo, uint64_t ahi)
{ return __v_movmskps(V(alo, ahi)); }

uint32_t n_movmskps(uint64_t alo, uint64_t ahi)
{
    __m128 a = _mm_castsi128_ps(_mm_set_epi64x((long long)ahi, (long long)alo));
    return (uint32_t)_mm_movemask_ps(a);
}

uint32_t t_movmskpd(uint64_t alo, uint64_t ahi)
{ return __v_movmskpd(V(alo, ahi)); }

uint32_t n_movmskpd(uint64_t alo, uint64_t ahi)
{
    __m128d a = _mm_castsi128_pd(_mm_set_epi64x((long long)ahi, (long long)alo));
    return (uint32_t)_mm_movemask_pd(a);
}
'''

FIXTURE_ASM = r'''
    .text
    .globl lane_pinsrw
lane_pinsrw:
    movd %ecx, %xmm0
    pinsrw $5, %edx, %xmm0
    pmovmskb %xmm0, %eax
    ret
    .globl lane_pminub
lane_pminub:
    movd %ecx, %xmm0
    movd %edx, %xmm1
    pminub %xmm1, %xmm0
    pmovmskb %xmm0, %eax
    ret
    .globl lane_pminsw
lane_pminsw:
    movd %ecx, %xmm0
    movd %edx, %xmm1
    pminsw %xmm1, %xmm0
    pmovmskb %xmm0, %eax
    ret
    .globl lane_psubusw
lane_psubusw:
    movd %ecx, %xmm0
    movd %edx, %xmm1
    psubusw %xmm1, %xmm0
    pmovmskb %xmm0, %eax
    ret
    .globl lane_packuswb
lane_packuswb:
    movd %ecx, %xmm0
    movd %edx, %xmm1
    packuswb %xmm1, %xmm0
    pmovmskb %xmm0, %eax
    ret
    .globl lane_pcmpeqw
lane_pcmpeqw:
    movd %ecx, %xmm0
    movd %edx, %xmm1
    pcmpeqw %xmm1, %xmm0
    pmovmskb %xmm0, %eax
    ret
    .globl lane_andnps
lane_andnps:
    movd %ecx, %xmm0
    movd %edx, %xmm1
    andnps %xmm1, %xmm0
    movmskps %xmm0, %eax
    ret
    .globl lane_cmpunordss
lane_cmpunordss:
    movd %ecx, %xmm0
    movd %edx, %xmm1
    cmpunordss %xmm1, %xmm0
    movmskps %xmm0, %eax
    ret
    .globl lane_movmskpd
lane_movmskpd:
    movd %ecx, %xmm0
    movmskpd %xmm0, %eax
    ret
'''


def run_helpers() -> tuple:
    """Compare every new helper with its intrinsic and return (passed, checks)."""
    src = OUT / "helper_compare.c"
    src.write_text(HELPER_C, encoding="ascii")
    dll = OUT / "helper_compare.dll"
    build(src, dll)
    lib = ctypes.CDLL(str(dll))
    rng = random.Random(20261214)
    patterns = [
        (0, 0), (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
        (0x8000000000000000, 0), (0, 0x8000000000000000),
        (0x7FFF7FFF7FFF7FFF, 0x8000800080008000),
        (0x0100010001000100, 0x00FF00FF00FF00FF),
        (0xFFFF0000FFFF0000, 0x0000FFFF0000FFFF),
    ]
    pairs = patterns + [(rng.getrandbits(64), rng.getrandbits(64))
                        for _ in range(2000)]
    checks = []

    vec_names = ["pcmpeqw", "pminub", "pminsw", "psubusw", "packuswb",
                 "andnps", "cmpunordss"]
    for name in vec_names:
        t = getattr(lib, "t_" + name)
        n = getattr(lib, "n_" + name)
        for fn in (t, n):
            fn.argtypes = [ctypes.POINTER(ctypes.c_uint64),
                           ctypes.POINTER(ctypes.c_uint64),
                           ctypes.c_uint64, ctypes.c_uint64,
                           ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = None
        bad = 0
        for alo, ahi in pairs:
            for blo, bhi in pairs[:24]:
                lo1, hi1 = ctypes.c_uint64(), ctypes.c_uint64()
                lo2, hi2 = ctypes.c_uint64(), ctypes.c_uint64()
                t(ctypes.byref(lo1), ctypes.byref(hi1), alo, ahi, blo, bhi)
                n(ctypes.byref(lo2), ctypes.byref(hi2), alo, ahi, blo, bhi)
                if (lo1.value, hi1.value) != (lo2.value, hi2.value):
                    bad += 1
        checks.append((f"__v_{name} matches intrinsic", bad == 0))

    bad = 0
    t = lib.t_pinsrw
    n = lib.n_pinsrw
    for fn in (t, n):
        fn.argtypes = [ctypes.POINTER(ctypes.c_uint64),
                       ctypes.POINTER(ctypes.c_uint64),
                       ctypes.c_uint64, ctypes.c_uint64,
                       ctypes.c_uint32, ctypes.c_uint32]
        fn.restype = None
    for alo, ahi in pairs[:300]:
        for value in (0, 1, 0x1234, 0xFFFF, 0x10000, 0xDEADBEEF):
            for index in range(8):
                lo1, hi1 = ctypes.c_uint64(), ctypes.c_uint64()
                lo2, hi2 = ctypes.c_uint64(), ctypes.c_uint64()
                t(ctypes.byref(lo1), ctypes.byref(hi1), alo, ahi, value, index)
                n(ctypes.byref(lo2), ctypes.byref(hi2), alo, ahi, value, index)
                if (lo1.value, hi1.value) != (lo2.value, hi2.value):
                    bad += 1
    checks.append(("__v_pinsrw matches intrinsic", bad == 0))

    for name in ("pmovmskb", "movmskps", "movmskpd"):
        t = getattr(lib, "t_" + name)
        n = getattr(lib, "n_" + name)
        for fn in (t, n):
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_uint32
        bad = 0
        for alo, ahi in pairs:
            if t(alo, ahi) != n(alo, ahi):
                bad += 1
        checks.append((f"__v_{name} matches intrinsic", bad == 0))
    return checks


def decompiled_source(d: Decompiler, results: list) -> str:
    """Join decompiled code plus the globals it reads, initialised from the image."""
    body = "\n".join(r.code for r in results)
    defs = []
    seen = set()
    for ctype, addr in re.findall(r"extern (uint(?:8|16|32|64)_t) g_([0-9a-f]+);", body):
        if addr in seen:
            continue
        raw = d.image.read(int(addr, 16), int(ctype[4:-2]) // 8)
        if raw:
            seen.add(addr)
            defs.append(f"{ctype} g_{addr} = 0x{int.from_bytes(raw, 'little'):x};")
    for addr in re.findall(r"extern unsigned char g_([0-9a-f]+)\[\];", body):
        if addr in seen:
            continue
        raw = d.image.read(int(addr, 16), 16) or b"\0" * 16
        seen.add(addr)
        values = ", ".join(f"0x{b:02x}" for b in raw[:16])
        defs.append(f"unsigned char g_{addr}[16] = {{{values}}};")
    return '#include "binrestore_prelude.h"\n' + "\n".join(defs) + "\n" + body


def build_fixture_asm() -> str:
    """Return lane fixture assembly adapted to the active calling convention."""
    if os.name == "nt" or "windows" in " ".join(cc_prefix()):
        return FIXTURE_ASM
    asm = FIXTURE_ASM.replace("%ecx", "%edi").replace("%edx", "%esi")
    return re.sub(r"^[ \t]*\.globl[ \t]+(\w+)[ \t]*$",
                  r"    .globl \1\n    .type \1, @function",
                  asm, flags=re.M)


def run_fixture() -> tuple:
    """Decompile an assembly fixture that forces each new instruction."""
    checks = []
    FIXTURE_SRC.write_text(
        build_fixture_asm(), encoding="ascii")
    original = OUT / "lane_fixture.dll"
    build(FIXTURE_SRC, original)
    d = Decompiler(str(original))
    d.analyze()
    names = ["lane_pinsrw", "lane_pminub", "lane_pminsw", "lane_psubusw",
             "lane_packuswb", "lane_pcmpeqw", "lane_andnps",
             "lane_cmpunordss", "lane_movmskpd"]
    results = [d.decompile(d.find(n)[0]) for n in names]
    generated = OUT / "lane_fixture_rebuilt.c"
    generated.write_text(decompiled_source(d, results), encoding="utf-8")
    rebuilt = OUT / "lane_fixture_rebuilt.dll"
    build(generated, rebuilt)

    a = ctypes.CDLL(str(original))
    b = ctypes.CDLL(str(rebuilt))
    values = [-1, 0, 1, 2, 3, 0x1234, 0x8000, 0x7FFF, 0xFFFF,
              0x12345678, -2147483648, 2147483647]
    pairs = [(x, y) for x in values for y in values]
    unary = [(x,) for x in values]
    for name in names:
        fa = getattr(a, name)
        fb = getattr(b, name)
        args = unary if name == "lane_movmskpd" else pairs
        fa.argtypes = [ctypes.c_int] * (1 if name == "lane_movmskpd" else 2)
        fa.restype = ctypes.c_int
        fb.argtypes = [ctypes.c_uint64] * (1 if name == "lane_movmskpd" else 2)
        fb.restype = ctypes.c_int
        bad = 0
        for args_i in args:
            ra = fa(*args_i)
            rb = fb(*[ctypes.c_uint64(v & 0xFFFFFFFF) for v in args_i])
            if int(ra) != int(rb):
                bad += 1
        checks.append((f"fixture {name} matches", bad == 0))
    text = generated.read_text(encoding="utf-8")
    lifted = ["__v_pinsrw(", "__v_pminub(", "__v_pminsw(", "__v_psubusw(",
              "__v_packuswb(", "__v_pcmpeqw(", "__v_andnps(",
              "__v_cmpunordss(", "__v_movmskpd("]
    checks.append(("all nine instructions lifted through helpers",
                   all(token in text for token in lifted)))
    return checks


def run_stress() -> tuple:
    """Compare the five switch stress functions with the original DLL."""
    if not STRESS_DLL.exists():
        build(ROOT / "samples" / "stress" / "switch_stress.c", STRESS_DLL, "-O0")
    d = Decompiler(str(STRESS_DLL))
    d.analyze()
    names = ["sse_case_1", "sse_case_2", "float_case_1", "float_case_2",
             "double_case_1"]
    results = [d.decompile(d.find(n)[0]) for n in names]
    src = OUT / "stress_rebuilt.c"
    src.write_text(decompiled_source(d, results), encoding="utf-8")
    rebuilt = OUT / "stress_rebuilt.dll"
    build(src, rebuilt)
    a = ctypes.CDLL(str(STRESS_DLL))
    b = ctypes.CDLL(str(rebuilt))
    rng = random.Random(7)
    ints = [-2**31, -65536, -1000, -3, -1, 0, 1, 2, 3, 5, 15, 51, 255,
            0x7fffffff] + [rng.randint(-2**31, 2**31 - 1) for _ in range(120)]
    floats = [0.0, -0.0, 1.0, -1.0, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5,
              float("inf"), float("-inf"), float("nan"), 1e30, -1e30]
    floats += [rng.uniform(-1e6, 1e6) for _ in range(40)]
    plan = [
        ("sse_case_1", ctypes.c_int, ctypes.c_int, "int"),
        ("sse_case_2", ctypes.c_float, ctypes.c_float, "float"),
        ("float_case_1", ctypes.c_float, ctypes.c_float, "float"),
        ("float_case_2", ctypes.c_float, ctypes.c_float, "float"),
        ("double_case_1", ctypes.c_double, ctypes.c_double, "double"),
    ]
    total = 0
    bad = 0
    for name, ytype, restype, kind in plan:
        fa = getattr(a, name)
        fb = getattr(b, name)
        fa.argtypes = [ctypes.c_int, ytype]
        fa.restype = restype
        fb.argtypes = [ctypes.c_uint64, ytype]
        fb.restype = restype
        ys = ints if kind == "int" else floats
        for x in range(-4, 10):
            for y in ys:
                total += 1
                ra = fa(x, y if kind == "int" else ytype(y))
                rb = fb(ctypes.c_uint64(x & 0xFFFFFFFFFFFFFFFF),
                        y if kind == "int" else ytype(y))
                if kind == "int":
                    same = (int(ra) & 0xFFFFFFFF) == (int(rb) & 0xFFFFFFFF)
                else:
                    same = (ra != ra and rb != rb) or bitsof(float(ra)) == bitsof(float(rb))
                if not same:
                    bad += 1
    return [("stress functions match on %d pairs" % total, bad == 0)]


def main() -> int:
    """Run all three groups and print one line per check."""
    OUT.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-m", "binrestore", "prelude", "--out", str(OUT)],
                   cwd=str(ROOT), check=True, stdout=subprocess.DEVNULL,
                   env=dict(os.environ, PYTHONPATH=str(ROOT / "src")))
    checks = []
    checks += run_helpers()
    checks += run_fixture()
    checks += run_stress()
    failures = 0
    for label, passed in checks:
        print(f"{'OK  ' if passed else 'FAIL'} {label}")
        failures += 0 if passed else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
