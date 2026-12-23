"""
Linux ELF SysV ABI regression checks.

Exercises mixed integer/SSE call arguments, optimized argument-group slot
assignment, stack floating-point arguments, PLT-local symbol resolution,
GOT-based global materialization, and direct/tail indirect calls through
function pointers at -O0, -O1 and -O2. Every emitted translation is compiled
with -Wall -Wextra -Werror and compared against the original library.
"""

from __future__ import annotations

import ctypes
import math
import os
import platform
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "verify" / "elf_sysv_abi"

FIXTURE = r"""
typedef unsigned long long u64;
typedef double f64;
typedef float f32;
#define EX __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))

NOINLINE EX u64 mix6(u64 a, f64 b, u64 c, f64 d, u64 e, f64 f) {
    volatile f64 s = b + d + (f64)e + f;
    return a + c + (u64)s;
}
EX u64 call_mix6(u64 a, f64 b, u64 c, f64 d, u64 e, f64 f) {
    return mix6(a, b, c, d, e, f) + 3;
}
EX f64 tail_mix6(u64 a, f64 b, u64 c, f64 d, u64 e, f64 f) {
    return (f64)mix6(a, b, c, d, e, f) * 0.5;
}
NOINLINE EX f64 mixf6(f32 a, f64 b, f32 c, f64 d, f32 e, f64 f) {
    volatile f64 s = (f64)a + b + (f64)c + d + (f64)e + f;
    return s;
}
EX f64 call_mixf6(f32 a, f64 b, f32 c, f64 d, f32 e, f64 f) {
    return mixf6(a, b, c, d, e, f) + 1.5;
}
NOINLINE EX u64 mix6_const(u64 a, f64 b, u64 c, f64 d, u64 e, f64 f) {
    volatile f64 s = b + d + (f64)e + f;
    return a + c + (u64)s;
}
EX u64 call_mix6_const(u64 a, f64 b, u64 c, f64 d, u64 e, f64 f) {
    return mix6_const(a, b, c, d, e + 7, f + 2.0);
}
NOINLINE EX u64 sink10(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                       u64 g, u64 h, u64 i, u64 j) {
    return a + b*2 + c*3 + d*4 + e*5 + f*6 + g*7 + h*8 + i*9 + j*10;
}
EX u64 caller10(u64 a, u64 b) {
    return sink10(a, b, a+1, b+2, a+3, b+4, a+5, b+6, a+7, b+8) + 7;
}
NOINLINE EX f64 nine_double(f64 a, f64 b, f64 c, f64 d, f64 e,
                            f64 f, f64 g, f64 h, f64 i) {
    return a + b + c + d + e + f + g + h + i;
}
EX f64 caller_double(f64 x, f64 y) {
    return nine_double(x, y, x+1, y+2, x+3, y+4, x+5, y+6, x+7) + 0.5;
}
static u64 g_counter = 10;
EX u64 bump_g(u64 d) { g_counter += d; return g_counter; }
static f64 g_fp = 1.5;
EX f64 bump_fp(f64 d) { g_fp += d; return g_fp; }
EX u64 use_globals(u64 d, f64 e) {
    g_counter += d;
    g_fp += e;
    return g_counter + (u64)g_fp;
}
NOINLINE EX u64 add2i(u64 a, u64 b) { return a + b * 2; }
EX u64 call_ind(u64 x, u64 y, u64 (*fp)(u64,u64)) { return fp(x, y) + 5; }
EX u64 tail_ind(u64 x, u64 y, u64 (*fp)(u64,u64)) { return fp(x, y); }
NOINLINE EX f64 add2d(f64 a, f64 b) { return a + b * 2.0; }
EX f64 call_indf(f64 x, f64 y, f64 (*fp)(f64,f64)) { return fp(x, y) + 0.25; }
EX f64 tail_indf(f64 x, f64 y, f64 (*fp)(f64,f64)) { return fp(x, y); }
"""

SIGS = {
    "mix6": ([ctypes.c_uint64, ctypes.c_double, ctypes.c_uint64,
              ctypes.c_double, ctypes.c_uint64, ctypes.c_double],
             ctypes.c_uint64),
    "call_mix6": ([ctypes.c_uint64, ctypes.c_double, ctypes.c_uint64,
                   ctypes.c_double, ctypes.c_uint64, ctypes.c_double],
                  ctypes.c_uint64),
    "tail_mix6": ([ctypes.c_uint64, ctypes.c_double, ctypes.c_uint64,
                   ctypes.c_double, ctypes.c_uint64, ctypes.c_double],
                  ctypes.c_double),
    "mixf6": ([ctypes.c_float, ctypes.c_double, ctypes.c_float,
               ctypes.c_double, ctypes.c_float, ctypes.c_double],
              ctypes.c_double),
    "call_mixf6": ([ctypes.c_float, ctypes.c_double, ctypes.c_float,
                    ctypes.c_double, ctypes.c_float, ctypes.c_double],
                   ctypes.c_double),
    "mix6_const": ([ctypes.c_uint64, ctypes.c_double, ctypes.c_uint64,
                    ctypes.c_double, ctypes.c_uint64, ctypes.c_double],
                   ctypes.c_uint64),
    "call_mix6_const": ([ctypes.c_uint64, ctypes.c_double, ctypes.c_uint64,
                         ctypes.c_double, ctypes.c_uint64, ctypes.c_double],
                        ctypes.c_uint64),
    "sink10": ([ctypes.c_uint64] * 10, ctypes.c_uint64),
    "caller10": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "nine_double": ([ctypes.c_double] * 9, ctypes.c_double),
    "caller_double": ([ctypes.c_double, ctypes.c_double], ctypes.c_double),
    "bump_g": ([ctypes.c_uint64], ctypes.c_uint64),
    "bump_fp": ([ctypes.c_double], ctypes.c_double),
    "use_globals": ([ctypes.c_uint64, ctypes.c_double], ctypes.c_uint64),
    "add2i": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "add2d": ([ctypes.c_double, ctypes.c_double], ctypes.c_double),
}
INDIRECT = {
    "call_ind": ([ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64],
                 ctypes.c_uint64, "add2i"),
    "tail_ind": ([ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64],
                 ctypes.c_uint64, "add2i"),
    "call_indf": ([ctypes.c_double, ctypes.c_double, ctypes.c_uint64],
                  ctypes.c_double, "add2d"),
    "tail_indf": ([ctypes.c_double, ctypes.c_double, ctypes.c_uint64],
                  ctypes.c_double, "add2d"),
}


def build(cc: str, opt: str, lib: Path) -> None:
    src = OUT / "fixture.c"
    if not src.exists():
        src.write_text(FIXTURE)
    subprocess.run([cc, opt, "-fPIC", "-shared", "-fno-stack-protector",
                    "-o", str(lib), str(src)], check=True)


def check_opt(cc: str, opt: str) -> None:
    lib = OUT / f"orig_{opt[1:]}.so"
    build(cc, opt, lib)
    emitted = OUT / f"emitted_{opt[1:]}"
    if emitted.exists():
        shutil.rmtree(emitted)
    emitted.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    subprocess.run([sys.executable, "-m", "binrestore", "dec", str(lib),
                    "--all", "--min-size", "0", "--out", str(emitted)],
                   check=True, cwd=str(ROOT), env=env,
                   capture_output=True, text=True)
    sources = sorted(emitted.glob("*.c"))
    for name in ("mix6", "call_mix6", "call_mix6_const", "call_ind",
                 "tail_ind"):
        pat = re.compile(r"(?m)^[A-Za-z_][^;{}\n]*\b" + name
                         + r"\s*\([^;]*\)\s*\{")
        defs = 0
        for p in sources:
            defs += len(pat.findall(p.read_text()))
        if defs != 1:
            raise AssertionError(f"{opt}: expected one definition of {name}, "
                                 f"got {defs}")
    out_so = emitted / "emitted.so"
    subprocess.run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared",
                    "-Wall", "-Wextra", "-Werror", "-I", str(emitted),
                    "-Wl,--allow-multiple-definition", "-o", str(out_so)]
                   + [str(p) for p in sources], check=True)
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(out_so))
    rng = random.Random(20261223)

    def same(a, b):
        return (a == b) or (isinstance(a, float) and isinstance(b, float)
                            and math.isnan(a) and math.isnan(b))

    for name, (argtypes, restype) in SIGS.items():
        ofn = getattr(orig, name)
        mfn = getattr(mine, name)
        for fn in (ofn, mfn):
            fn.argtypes = argtypes
            fn.restype = restype
        for _ in range(12):
            args = []
            for t in argtypes:
                if t is ctypes.c_uint64:
                    args.append(rng.getrandbits(40))
                elif t is ctypes.c_double:
                    args.append(rng.uniform(-50.0, 50.0))
                else:
                    args.append(rng.uniform(-5.0, 5.0))
            a, b = ofn(*args), mfn(*args)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}: {a!r} != {b!r} for {args}")
        if name in ("bump_g", "bump_fp", "use_globals"):
            # keep global state aligned for subsequent randomized calls
            ofn.restype = restype
    for name, (argtypes, restype, target) in INDIRECT.items():
        ofn = getattr(orig, name)
        mfn = getattr(mine, name)
        target_addr = ctypes.cast(getattr(orig, target), ctypes.c_void_p).value
        for fn in (ofn, mfn):
            fn.argtypes = argtypes
            fn.restype = restype
        for _ in range(12):
            if target == "add2i":
                args = (rng.getrandbits(32), rng.getrandbits(32), target_addr)
            else:
                args = (rng.uniform(-20.0, 20.0), rng.uniform(-20.0, 20.0),
                        target_addr)
            a, b = ofn(*args), mfn(*args)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}: {a!r} != {b!r} for {args}")
    print(f"ok {opt}")


def main() -> int:
    if platform.system() != "Linux":
        print("skip: ELF SysV ABI verify runs on Linux only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for opt in ("-O0", "-O1", "-O2"):
        check_opt(cc, opt)
    print("PASS elf sysv abi")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
