"""
Linux ELF SysV indirect-call and exported tail-thunk ABI checks.

Covers exported tail thunks (must not be dropped as import thunks at -O2),
indirect function-pointer wrappers with stack integer arguments, mixed
integer/double stack arguments, and pure float tail forwarders whose stack
parameters are only observable through the ABI.
"""

from __future__ import annotations

import ctypes
import math
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "verify" / "elf_indirect_tail"

FIXTURE = r"""
#pragma GCC diagnostic ignored "-Wunused-parameter"
typedef long long i64;
typedef double f64;
typedef float f32;
#define EX __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))

NOINLINE EX i64 sink_i9(i64 a0, i64 a1, i64 a2, i64 a3, i64 a4,
                        i64 a5, i64 a6, i64 a7, i64 a8) {
    return a0 + 2*a1 + 3*a2 + 4*a3 + 5*a4 + 6*a5 + 7*a6 + 8*a7 + 9*a8;
}

NOINLINE EX i64 thunk_i9(i64 a0, i64 a1, i64 a2, i64 a3, i64 a4,
                         i64 a5, i64 a6, i64 a7, i64 a8) {
    return sink_i9(a0, a1, a2, a3, a4, a5, a6, a7, a8);
}

NOINLINE EX i64 wrap_ind_i9(i64 (*f)(i64,i64,i64,i64,i64,i64,i64,i64,i64),
                            i64 a0, i64 a1, i64 a2, i64 a3, i64 a4,
                            i64 a5, i64 a6, i64 a7, i64 a8) {
    return f(a0, a1, a2, a3, a4, a5, a6, a7, a8);
}

NOINLINE EX f64 sink_d10(f64 a0, f64 a1, f64 a2, f64 a3, f64 a4,
                         f64 a5, f64 a6, f64 a7, f64 a8, f64 a9) {
    return a0 + 2*a1 + 3*a2 + 4*a3 + 5*a4 + 6*a5 + 7*a6 + 8*a7 + 9*a8 + 10*a9;
}

NOINLINE EX f64 thunk_d10(f64 a0, f64 a1, f64 a2, f64 a3, f64 a4,
                          f64 a5, f64 a6, f64 a7, f64 a8, f64 a9) {
    return sink_d10(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9);
}

NOINLINE EX f64 wrap_d10(f64 (*f)(f64,f64,f64,f64,f64,f64,f64,f64,f64,f64),
                         f64 x) {
    return f(x, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0);
}

NOINLINE EX f64 wrap_d10_pass(f64 (*f)(f64,f64,f64,f64,f64,f64,f64,f64,f64,f64),
                              f64 a0, f64 a1, f64 a2, f64 a3, f64 a4,
                              f64 a5, f64 a6, f64 a7, f64 a8, f64 a9) {
    return f(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9);
}

NOINLINE EX f64 sink_mix(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g,
                         f64 x, f64 y, f64 z) {
    return (f64)(a + 2*b + 3*c + 4*d + 5*e + 6*f + 7*g)
           + x*1.5 + y*2.5 + z*3.5;
}

NOINLINE EX f64 wrap_ind_mix(f64 (*fn)(i64,i64,i64,i64,i64,i64,i64,f64,f64,f64),
                             i64 a, i64 b, i64 c, i64 d, i64 e, i64 f6, i64 g,
                             f64 x, f64 y, f64 z) {
    return fn(a, b, c, d, e, f6, g, x, y, z);
}

NOINLINE EX f64 sink_d2(f64 x, f64 y) { return x * 1.5 + y; }
NOINLINE EX f32 sink_f2(f32 x, f32 y) { return (f32)(x * 1.5f + y); }

NOINLINE EX f64 wrap_ind_d2(f64 (*f)(f64,f64), f64 x, f64 y) {
    return f(x, y);
}

NOINLINE EX f32 wrap_ind_f2(f32 (*f)(f32,f32), f32 x, f32 y) {
    return f(x, y);
}

NOINLINE EX f64 wrap_ind_d2_const(f64 (*f)(f64,f64), f64 x) {
    return f(x, 3.5);
}
"""

I64 = ctypes.c_int64
U64 = ctypes.c_uint64
F64 = ctypes.c_double
F32 = ctypes.c_float
VP = ctypes.c_void_p

SIGS = {
    "thunk_i9": ([I64] * 9, I64),
    "sink_i9": ([I64] * 9, I64),
    "wrap_ind_i9": ([VP] + [I64] * 9, I64),
    "thunk_d10": ([F64] * 10, F64),
    "sink_d10": ([F64] * 10, F64),
    "wrap_d10": ([VP, F64], F64),
    "wrap_d10_pass": ([VP] + [F64] * 10, F64),
    "sink_mix": ([I64] * 7 + [F64] * 3, F64),
    "wrap_ind_mix": ([VP] + [I64] * 7 + [F64] * 3, F64),
    "sink_d2": ([F64, F64], F64),
    "wrap_ind_d2": ([VP, F64, F64], F64),
    "wrap_ind_d2_const": ([VP, F64], F64),
    "sink_f2": ([F32, F32], F32),
    "wrap_ind_f2": ([VP, F32, F32], F32),
}


def same(a, b) -> bool:
    if isinstance(a, float) and isinstance(b, float):
        if math.isnan(a) and math.isnan(b):
            return True
        return abs(a - b) <= 1e-5 * max(1.0, abs(a), abs(b))
    return a == b


def call_args(orig, name, rng):
    sig, _ = SIGS[name]
    args = []
    for kind in sig:
        if kind is VP:
            if name == "wrap_ind_i9":
                target = orig.sink_i9
            elif name in ("wrap_d10", "wrap_d10_pass"):
                target = orig.sink_d10
            elif name == "wrap_ind_mix":
                target = orig.sink_mix
            elif name == "wrap_ind_d2":
                target = orig.sink_d2
            elif name == "wrap_ind_d2_const":
                target = orig.sink_d2
            else:
                target = orig.sink_f2
            args.append(ctypes.cast(target, VP).value)
        elif kind is I64:
            args.append(rng.randint(1, 40))
        elif kind is F64:
            args.append(rng.uniform(-4.0, 4.0))
        else:
            args.append(rng.uniform(-4.0, 4.0))
    return args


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
    for name in ("thunk_i9", "thunk_d10"):
        if name not in text:
            raise AssertionError(f"{opt}: exported thunk {name} missing")
    if opt == "-O2":
        want = ("double thunk_d10(double a1, double a2, double a3, "
                "double a4, double a5, double a6, double a7, double a8, "
                "double a9, double a10) {")
        if want not in text:
            raise AssertionError(f"{opt}: thunk_d10 stack params not typed")
    out_so = emitted / "emitted.so"
    subprocess.run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared",
                    "-Wall", "-Wextra", "-Werror", "-I", str(emitted),
                    "-Wl,--allow-multiple-definition", "-o", str(out_so)]
                   + [str(p) for p in sources], check=True)
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(out_so))
    for name, (argtypes, restype) in SIGS.items():
        for obj in (orig, mine):
            fn = getattr(obj, name)
            fn.argtypes = argtypes
            fn.restype = restype
    # Deterministic pseudo-random cases plus fixed edge values.
    rng = __import__("random").Random(20261223)
    for name in SIGS:
        for _ in range(6):
            args = call_args(orig, name, rng)
            a = getattr(orig, name)(*args)
            b = getattr(mine, name)(*args)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}: {a!r} != {b!r} for {args}")
    fixed = {
        "thunk_d10": [float(i) for i in range(1, 11)],
        "wrap_d10_pass": [ctypes.cast(orig.sink_d10, VP).value]
        + [float(i) for i in range(1, 11)],
        "thunk_i9": list(range(10, 19)),
        "wrap_ind_i9": [ctypes.cast(orig.sink_i9, VP).value]
        + list(range(10, 19)),
    }
    for name, args in fixed.items():
        a = getattr(orig, name)(*args)
        b = getattr(mine, name)(*args)
        if not same(a, b):
            raise AssertionError(f"{opt} fixed {name}: {a!r} != {b!r}")
    print(f"ok {opt}")


def main() -> int:
    if platform.system() != "Linux":
        print("skip: ELF SysV indirect/tail verify runs on Linux only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for opt in ("-O0", "-O1", "-O2"):
        check_opt(cc, opt)
    print("PASS elf indirect tail")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
