"""
Regression checks for the third adversarial bug-hunt round.

Covers five independent lifting defects found with differential execution:
missing lazy XMM parameter seeding, scalar minsd/maxsd helper bit casts,
cmp plus sbb multiword 128-bit flags, stale register state at multi-predecessor
joins, and partial-width stack stores widened to the slot's maximum width.
"""

from __future__ import annotations

import ctypes
import math
import os
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "round3_fixes"
SRC = OUT / "round3.c"
LIB = OUT / ("round3.dll" if os.name == "nt" else "round3.so")
U64 = ctypes.c_uint64
DOUBLE = ctypes.c_double

FIXTURE = r"""/* built by scripts/verify_round3_fixes.py */
#include <stdint.h>
#if defined(_WIN32)
#define EX __declspec(dllexport)
#else
#define EX __attribute__((visibility("default")))
#endif
typedef uint64_t u64;
typedef int64_t i64;
typedef uint32_t u32;
typedef unsigned __int128 u128;
typedef __int128 i128;

EX u64 fp_param_cases(double a, double b) {
    u64 m = 0;
    m |= (a < b) ? 1u : 0u;
    m |= (a <= b) ? 2u : 0u;
    m |= (a == b) ? 4u : 0u;
    m |= (a != b) ? 8u : 0u;
    m |= (a > b) ? 16u : 0u;
    m |= (a >= b) ? 32u : 0u;
    union { double d; u64 u; } ua, uz;
    ua.d = a;
    uz.d = 0.0;
    m |= (ua.u == uz.u) ? 64u : 0u;
    m |= (b < 0.0) ? 128u : 0u;
    return m;
}

EX double fp_minmax_cases(double a, double b) {
    double m1 = (a < b) ? a : b;
    double m2 = (a > b) ? a : b;
    double m3 = (b != 0.0) ? a / b : a;
    return m1 + m2 * 2.0 + m3 * 0.25;
}

EX u64 cmp_i128(u64 a, u64 b) {
    u128 x = ((u128)a << 64) | b;
    u128 y = ((u128)b << 64) | a;
    i128 sx = (i128)x;
    i128 sy = (i128)y;
    u64 r = 0;
    r |= (x < y) ? 1u : 0u;
    r |= (x >= y) ? 2u : 0u;
    r |= (sx < sy) ? 4u : 0u;
    r |= (sx >= sy) ? 8u : 0u;
    r |= (x == y) ? 16u : 0u;
    r |= (u64)((x - y) >> 64) << 24;
    r |= (u64)((u128)(sx - sy) >> 32) << 32;
    return r;
}

EX u64 div_join(u64 a, u64 b) {
    i64 x = (i64)a;
    i64 y = (i64)b;
    if (y == 0) y = 1;
    if (x == (i64)0x8000000000000000ULL && y == -1) y = 1;
    i64 q = x / y;
    i64 r = x % y;
    u64 uq = a / (b | 1ULL);
    u64 ur = a % (b | 1ULL);
    return (u64)q ^ ((u64)r * 3u) ^ (uq << 7) ^ ur;
}

EX u64 partial_slot(u64 a, u64 b) {
    struct S {
        unsigned x:3;
        int y:9;
        unsigned z:19;
        signed char c;
        unsigned short h;
    };
    union { struct S s; unsigned char bytes[sizeof(struct S)]; } u;
    for (unsigned i = 0; i < sizeof(u.bytes); i++) u.bytes[i] = 0;
    u.s.x = (unsigned)a;
    u.s.y = (int)(b & 0x1ffu) - 256;
    u.s.z = (unsigned)(a >> 7);
    u.s.c = (signed char)b;
    u.s.h = (unsigned short)(a >> 19);
    u64 t = (u64)u.s.x * 3u + (u64)(u32)u.s.y + ((u64)u.s.z << 5)
          + (u64)(i64)u.s.c * 7u + u.s.h;
    for (unsigned i = 0; i < sizeof(u.bytes); i++) {
        t = (t << 3) ^ u.bytes[i];
    }
    return t;
}
#if defined(_WIN32)
int DllMainCRTStartup(void *a, unsigned b, void *c) {
    (void)a; (void)b; (void)c; return 1;
}
#endif
"""

EDGES = [0, 1, 2, 3, 7, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF,
         0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x7FFFFFFFFFFFFFFF,
         0x8000000000000000, 0xFFFFFFFFFFFFFFFF]
DOUBLE_BITS = [0x0000000000000000, 0x8000000000000000,
               0x3FF0000000000000, 0xBFF0000000000000,
               0x7FF0000000000000, 0xFFF0000000000000,
               0x7FF8000000000000, 0x400921FB54442D18]

INT_FUNCS = ("cmp_i128", "div_join", "partial_slot")
FP_FUNCS = ("fp_param_cases", "fp_minmax_cases")


def cc_prefix() -> list:
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def run_cli(args: list) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def int_pairs() -> list:
    out = []
    for i in range(36):
        out.append((EDGES[i % len(EDGES)],
                    EDGES[(i * 5 + 1) % len(EDGES)]))
    rng = random.Random(20261223)
    out += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(24)]
    return out


def fp_pairs() -> list:
    vals = [struct.unpack("<d", struct.pack("<Q", b))[0] for b in DOUBLE_BITS]
    out = []
    for i, a in enumerate(vals):
        for j, b in enumerate(vals):
            if (i + j) % 2 == 0 or i == j:
                out.append((a, b))
    out += [(1.0, 127.0), (3.0, float(1 << 63)), (-0.0, 0.0),
            (float("nan"), 2.5), (2.5, float("nan"))]
    return out


def same_fp(want: float, got: float) -> bool:
    if math.isnan(want) or math.isnan(got):
        return math.isnan(want) and math.isnan(got)
    return struct.pack("<d", want) == struct.pack("<d", got)


def main() -> int:
    checks = 0
    bad = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, bad
        checks += 1
        if not ok:
            bad += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    opts = ("-O0", "-O1", "-O2")
    for opt in opts:
        lib = OUT / ("orig_%s%s" % (opt[1:], ".dll" if os.name == "nt" else ".so"))
        extra = (["-nostdlib", "-fno-sanitize=all",
                  "-mno-stack-arg-probe", "-Wl,-e,DllMainCRTStartup"]
                 if os.name == "nt" else [])
        cmd = cc_prefix() + ["-std=gnu11", opt, "-fno-stack-protector",
                             "-fno-builtin", "-fPIC", "-shared"] + extra + [
            "-o", str(lib), str(SRC)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        if proc.returncode != 0:
            check("fixture builds %s" % opt, False, proc.stderr[-2000:])
            break
        check("fixture builds %s" % opt, True)

        em = OUT / ("emitted_%s" % opt[1:])
        if em.exists():
            shutil.rmtree(em)
        em.mkdir()
        dec = run_cli(["dec", str(lib), "--all", "--min-size", "0", "--out", str(em)])
        check("decompile all %s" % opt, dec.returncode == 0,
              (dec.stderr or dec.stdout)[-1500:])
        if dec.returncode != 0:
            continue

        sources = sorted(p for p in em.glob("*.c") if p.name != "compat.c")
        out_lib = em / ("emitted.dll" if os.name == "nt" else "emitted.so")
        extra = (["-Wl,--export-all-symbols"] if os.name == "nt"
                 else ["-Wl,--allow-multiple-definition"])
        comp = subprocess.run(
            cc_prefix() + ["-std=gnu11", "-O1", "-fPIC", "-shared"]
            + extra + ["-I", str(em), "-o", str(out_lib)]
            + [str(p) for p in sources],
            cwd=str(ROOT), capture_output=True, text=True)
        check("emitted compiles %s" % opt, comp.returncode == 0,
              comp.stderr[-2500:])
        if comp.returncode != 0:
            continue

        orig = ctypes.CDLL(str(lib))
        mine = ctypes.CDLL(str(out_lib))
        for name in INT_FUNCS:
            fn_o = getattr(orig, name)
            fn_m = getattr(mine, name)
            fn_o.restype = fn_m.restype = U64
            fn_o.argtypes = fn_m.argtypes = [U64, U64]
            mismatch = None
            for args in int_pairs():
                try:
                    want = int(fn_o(*args))
                    got = int(fn_m(*args))
                except Exception as exc:
                    mismatch = (args, "exception", str(exc))
                    break
                if want != got:
                    mismatch = (args, want, got)
                    break
            if mismatch:
                args, want, got = mismatch
                check("%s agrees %s" % (name, opt), False,
                      "%r: want %r got %r" % (args, want, got))
            else:
                check("%s agrees %s" % (name, opt), True)

        for name in FP_FUNCS:
            fn_o = getattr(orig, name)
            fn_m = getattr(mine, name)
            rt = U64 if name == "fp_param_cases" else DOUBLE
            fn_o.restype = fn_m.restype = rt
            fn_o.argtypes = fn_m.argtypes = [DOUBLE, DOUBLE]
            mismatch = None
            for args in fp_pairs():
                try:
                    want = fn_o(*args)
                    got = fn_m(*args)
                except Exception as exc:
                    mismatch = (args, "exception", str(exc))
                    break
                if rt is U64:
                    ok = int(want) == int(got)
                else:
                    ok = same_fp(float(want), float(got))
                if not ok:
                    mismatch = (args, want, got)
                    break
            if mismatch:
                args, want, got = mismatch
                check("%s agrees %s" % (name, opt), False,
                      "%r: want %r got %r" % (args, want, got))
            else:
                check("%s agrees %s" % (name, opt), True)

    print("result: %d passed / %d failed" % (checks - bad, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
