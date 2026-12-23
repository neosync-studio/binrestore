"""
Linux ELF SysV stack-argument ABI regression checks.

Covers stack arguments after register exhaustion at -O0, -O1 and -O2:
leaf functions with late stack reads, lea rsp call setup, mixed push and
memory stack arguments, float stack slots, conditional stack reads, sparse
stack slots, and caller/callee agreement after canonical register padding.
"""

from __future__ import annotations

import ctypes
import math
import os
import platform
import random
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "verify" / "elf_sysv_stack"

FIXTURE = r"""
#pragma GCC diagnostic ignored "-Wunused-parameter"
typedef unsigned long long u64;
typedef double f64;
typedef float f32;
#define EX __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))

NOINLINE EX u64 bigmix(u64 i0, u64 i1, u64 i2, u64 i3, u64 i4, u64 i5,
                       u64 i6, u64 i7,
                       f64 d0, f64 d1, f64 d2, f64 d3, f64 d4, f64 d5,
                       f64 d6, f64 d7, f64 d8, f64 d9) {
    volatile f64 s = d0 + d1*2 + d2*3 + d3*4 + d4*5 + d5*6 + d6*7 + d7*8
                     + d8*9 + d9*10;
    volatile u64 t = i0 + i1*2 + i2*3 + i3*4 + i4*5 + i5*6 + i6*7 + i7*8;
    return t + (u64)s;
}
EX u64 call_bigmix(u64 a, f64 d, u64 b, f64 e) {
    return bigmix(a, b, a+1, b+2, a+3, b+4, a+5, b+6,
                  d, e, d+1, e+2, d+3, e+4, d+5, e+6, d+7, e+8) + 9;
}
NOINLINE EX u64 bigmix_tail(u64 i0, u64 i1, u64 i2, u64 i3, u64 i4, u64 i5,
                            u64 i6, u64 i7,
                            f64 d0, f64 d1, f64 d2, f64 d3, f64 d4, f64 d5,
                            f64 d6, f64 d7, f64 d8, f64 d9) {
    return i6 * 3 + i7 * 5 + (u64)(d8 * 2.0 + d9 * 3.0);
}
EX u64 call_tailbig(u64 a, u64 b, f64 x, f64 y) {
    return bigmix_tail(a, b, a+1, b+1, a+2, b+2, a+3, b+3,
                       x, y, x+1, y+1, x+2, y+2, x+3, y+3, x+4, y+4);
}
NOINLINE EX u64 condstack(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                          u64 g, u64 h, u64 k) {
    if (a & 1) return g * 3 + h * 5 + k * 7;
    if (b & 2) return h * 11 + k * 13;
    return k * 17 + f;
}
EX u64 call_condstack(u64 x, u64 y) {
    return condstack(x, y, x+1, y+2, x+3, y+4, x+5, y+6, x+7);
}
NOINLINE EX f64 fstack(f32 a, f32 b, f32 c, f32 d, f32 e, f32 f, f32 g,
                       f32 h, f32 i, f32 j, f32 k) {
    return (f64)a + b*2 + c*3 + d*4 + e*5 + f*6 + g*7 + h*8 + i*9 + j*10
           + k*11;
}
EX f64 call_fstack(f32 x, f32 y) {
    return fstack(x, y, x+1, y+2, x+3, y+4, x+5, y+6, x+7, y+8, x+9) + 0.5;
}
NOINLINE EX u64 sparse_stack(u64 i0, u64 i1, u64 i2, u64 i3, u64 i4, u64 i5,
                             u64 i6, u64 i7, u64 i8) {
    volatile u64 keep = i0 + i6;
    return i8 * 13 + (keep & 1);
}
EX u64 call_sparse(u64 a, u64 b) {
    return sparse_stack(a, b, a+1, b+1, a+2, b+2, a+3, b+3, a+4);
}
NOINLINE EX u64 noarg_zero(void) {
    volatile f64 z = 0.0;
    return (u64)z + 7;
}
EX u64 call_noarg(u64 a) {
    return noarg_zero() + a;
}

NOINLINE EX u64 branchstack(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                           u64 g, u64 h, u64 i) {
    if (a & 1) return i * 7 + 1;
    if (b & 2) return h * 5 + 3;
    return g * 3 + 5;
}
EX u64 call_branchstack(u64 x, u64 y) {
    return branchstack(x, y, x+1, y+2, x+3, y+4, x+5, y+6, x+7);
}
NOINLINE EX u64 branchhigh(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                           u64 g, u64 h, u64 i, u64 j) {
    if (a & 1) return i * 7 + 1;
    if (b & 2) return j * 5 + 3;
    return 7;
}
EX u64 call_branchhigh(u64 x, u64 y) {
    return branchhigh(x, y, x+1, y+2, x+3, y+4, x+5, y+6, x+7, x+8);
}
NOINLINE EX u64 branchmixstack(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                               u64 g, u64 h, u64 i,
                               f64 p, f64 q, f64 r, f64 s, f64 t, f64 u,
                               f64 v, f64 w, f64 x9, f64 y9) {
    if (a & 1) return i * 7 + (u64)(y9 * 2.0);
    return g * 3 + (u64)(x9 * 5.0);
}
EX u64 call_branchmixstack(u64 x, u64 y) {
    return branchmixstack(x, y, x+1, y+2, x+3, y+4, x+5, y+6, x+7,
                          1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0);
}
NOINLINE EX u64 mixed_late(u64 i0, u64 i1, u64 i2, u64 i3, u64 i4, u64 i5,
                           u64 i6, u64 i7,
                           f64 d0, f64 d1, f64 d2, f64 d3, f64 d4, f64 d5,
                           f64 d6, f64 d7, f64 d8, f64 d9) {
    return i7 * 11 + (u64)(d9 * 13.0) + i6 + (u64)(d8 * 3.0);
}
EX u64 call_mixed_late(u64 a, u64 b) {
    return mixed_late(a, b, a+1, b+1, a+2, b+2, a+3, b+3,
                      0.5, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 9.5);
}
NOINLINE EX f64 float_high_only(f64 a0, f64 a1, f64 a2, f64 a3, f64 a4,
                                f64 a5, f64 a6, f64 a7, f64 a8, f64 a9) {
    return a7 * 3.0 + a9 * 7.0 + a8;
}
EX f64 call_float_high(f64 x) {
    return float_high_only(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, x, x+1, x+2);
}
NOINLINE EX u64 sparse_only_stack(u64 i0, u64 i1, u64 i2, u64 i3, u64 i4,
                                  u64 i5, u64 i6, u64 i7, u64 i8) {
    return i8 * 17 + 9;
}
EX u64 call_sparse_only(u64 a) {
    return sparse_only_stack(a, a+1, a+2, a+3, a+4, a+5, a+6, a+7, a+8);
}

typedef u64 (*fn18)(u64, u64, u64, u64, u64, u64, u64, u64, u64,
                    f64, f64, f64, f64, f64, f64, f64, f64, f64, f64);
NOINLINE EX u64 sink18(u64 i0, u64 i1, u64 i2, u64 i3, u64 i4, u64 i5,
                       u64 i6, u64 i7, u64 i8,
                       f64 d0, f64 d1, f64 d2, f64 d3, f64 d4, f64 d5,
                       f64 d6, f64 d7, f64 d8, f64 d9) {
    return i0 + i1 * 2 + i8 * 9 + (u64)(d0 + d8 * 8.0 + d9 * 9.0);
}
EX u64 call_ind_bigmix(u64 a, u64 b, fn18 fp) {
    return fp(a, b, a + 1, b + 1, a + 2, b + 2, a + 3, b + 3, a + 4,
              1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0,
              a * 0.5, b * 0.5);
}

typedef u64 (*fn_f10)(u64, u64, u64,
                      f64, f64, f64, f64, f64, f64, f64, f64, f64, f64);
NOINLINE EX u64 sink_f10(u64 a, u64 b, u64 c,
                         f64 d0, f64 d1, f64 d2, f64 d3, f64 d4, f64 d5,
                         f64 d6, f64 d7, f64 d8, f64 d9) {
    return a + b * 2 + c * 3 + (u64)(d0 + d7 * 7.0 + d8 * 8.0 + d9 * 9.0);
}
EX u64 call_ind_f10(u64 a, u64 b, u64 c, fn_f10 fp) {
    return fp(a, b, c, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0,
              a * 0.25, b * 0.5);
}

"""

SIGS = {
    "bigmix": ([ctypes.c_uint64] * 8 + [ctypes.c_double] * 10,
               ctypes.c_uint64),
    "call_bigmix": ([ctypes.c_uint64, ctypes.c_double,
                     ctypes.c_uint64, ctypes.c_double], ctypes.c_uint64),
    "bigmix_tail": ([ctypes.c_uint64] * 8 + [ctypes.c_double] * 10,
                    ctypes.c_uint64),
    "call_tailbig": ([ctypes.c_uint64, ctypes.c_uint64,
                      ctypes.c_double, ctypes.c_double], ctypes.c_uint64),
    "condstack": ([ctypes.c_uint64] * 9, ctypes.c_uint64),
    "call_condstack": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "fstack": ([ctypes.c_float] * 11, ctypes.c_double),
    "call_fstack": ([ctypes.c_float, ctypes.c_float], ctypes.c_double),
    "sparse_stack": ([ctypes.c_uint64] * 9, ctypes.c_uint64),
    "call_sparse": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "branchstack": ([ctypes.c_uint64] * 9, ctypes.c_uint64),
    "call_branchstack": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "branchhigh": ([ctypes.c_uint64] * 10, ctypes.c_uint64),
    "call_branchhigh": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "branchmixstack": ([ctypes.c_uint64] * 9 + [ctypes.c_double] * 10,
                       ctypes.c_uint64),
    "call_branchmixstack": ([ctypes.c_uint64, ctypes.c_uint64],
                            ctypes.c_uint64),
    "mixed_late": ([ctypes.c_uint64] * 8 + [ctypes.c_double] * 10,
                   ctypes.c_uint64),
    "call_mixed_late": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "float_high_only": ([ctypes.c_double] * 10, ctypes.c_double),
    "call_float_high": ([ctypes.c_double], ctypes.c_double),
    "sparse_only_stack": ([ctypes.c_uint64] * 9, ctypes.c_uint64),
    "call_sparse_only": ([ctypes.c_uint64], ctypes.c_uint64),
    "sink18": ([ctypes.c_uint64] * 9 + [ctypes.c_double] * 10,
               ctypes.c_uint64),
    "call_ind_bigmix": ([ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p],
                        ctypes.c_uint64),
    "sink_f10": ([ctypes.c_uint64] * 3 + [ctypes.c_double] * 10,
                 ctypes.c_uint64),
    "call_ind_f10": ([ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
                      ctypes.c_void_p], ctypes.c_uint64),
    "noarg_zero": ([], ctypes.c_uint64),
    "call_noarg": ([ctypes.c_uint64], ctypes.c_uint64),
}


def check_opt(cc: str, opt: str) -> None:
    optdir = OUT / opt[1:]
    if optdir.exists():
        shutil.rmtree(optdir)
    optdir.mkdir(parents=True)
    src = optdir / "fixture.c"
    src.write_text(FIXTURE)
    lib = optdir / "orig.so"
    subprocess.run([cc, opt, "-fPIC", "-shared", "-fno-stack-protector",
                    "-Wall", "-Wextra", "-Werror", "-o", str(lib), str(src)],
                   check=True)
    emitted = optdir / "emitted"
    emitted.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    subprocess.run([sys.executable, "-m", "binrestore", "dec", str(lib),
                    "--all", "--min-size", "0", "--out", str(emitted)],
                   check=True, cwd=str(ROOT), env=env,
                   capture_output=True, text=True)
    sources = sorted(emitted.glob("*.c"))
    text = "\n".join(p.read_text() for p in sources)
    if "double call_ind_bigmix(" in text or \
            "double call_ind_f10(" in text:
        raise AssertionError(f"{opt}: indirect integer call inferred double")
    out_so = emitted / "emitted.so"
    subprocess.run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared",
                    "-Wall", "-Wextra", "-Werror", "-I", str(emitted),
                    "-Wl,--allow-multiple-definition", "-o", str(out_so)]
                   + [str(p) for p in sources], check=True)
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(out_so))
    rng = random.Random(20261223)

    def same(a, b):
        if isinstance(a, float) and isinstance(b, float):
            if math.isnan(a) and math.isnan(b):
                return True
            return abs(a - b) <= 1e-9 * max(1.0, abs(a), abs(b))
        return a == b

    for name, (argtypes, restype) in SIGS.items():
        ofn = getattr(orig, name)
        mfn = getattr(mine, name)
        for fn in (ofn, mfn):
            fn.argtypes = argtypes
            fn.restype = restype
        for _ in range(20):
            args = []
            for t in argtypes:
                if t is ctypes.c_uint64:
                    args.append(rng.getrandbits(32))
                elif t is ctypes.c_double:
                    args.append(rng.uniform(-10.0, 10.0))
                elif t is ctypes.c_void_p:
                    target = orig.sink18 if name == "call_ind_bigmix" \
                        else orig.sink_f10
                    args.append(ctypes.cast(target, ctypes.c_void_p).value)
                else:
                    args.append(rng.uniform(-3.0, 3.0))
            a, b = ofn(*args), mfn(*args)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}: {a!r} != {b!r} "
                                     f"for {args}")
    print(f"ok {opt}")


def main() -> int:
    if platform.system() != "Linux":
        print("skip: SysV stack ABI verify runs on Linux only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for opt in ("-O0", "-O1", "-O2"):
        check_opt(cc, opt)
    print("PASS elf sysv stack")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
