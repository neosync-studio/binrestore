"""
Linux ELF SysV long double call/return ABI regression checks.

Covers long double arguments passed on the stack, x87 return values, direct
and tail forwarders, optimized constant materialization through flds/fstpt
stack temporaries, and stack parameter type propagation across forwarding
wrappers.
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "verify" / "elf_long_double_args"

SRC = r"""
typedef long long i64;
#define EX __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))

EX NOINLINE long double sink_ld(long double a, long double b, i64 c,
                                long double d) {
    return a * 1.5L + b * 2.25L + c * 0.5L + d * 0.125L;
}
EX NOINLINE long double wrap_ld(long double a, long double b, i64 c,
                                long double d) {
    return sink_ld(a, b, c, d) + a;
}
EX NOINLINE long double call_ld(i64 x) {
    return wrap_ld(1.5L, 2.25L, x, 3.5L) + 0.75L;
}
EX NOINLINE long double wrap_ld_tail(long double a, long double b, i64 c,
                                     long double d) {
    return sink_ld(a + 1.0L, b, c + 1, d);
}
EX NOINLINE long double call_ld_tail(i64 x) {
    return wrap_ld_tail(1.5L, 2.25L, x, 3.5L);
}
EX NOINLINE long double sink_mix(i64 a, long double b, double c, i64 d,
                                 double e, long double f, i64 g,
                                 long double h) {
    return b * 2.0L + (long double)c * 0.5 + (long double)(a + d + g) * 0.25L
         + f * 0.125L + h * 0.0625L + (long double)e;
}
EX NOINLINE long double wrap_mix(i64 a, long double b, double c, i64 d,
                                 double e, long double f, i64 g,
                                 long double h) {
    return sink_mix(a + 1, b, c + 1.0, d + 2, e + 2.0, f + 1.0L, g + 3, h) + b;
}
EX NOINLINE long double call_mix(double c, i64 d, double e, i64 g, i64 a) {
    return wrap_mix(a, 1.5L, c, d, e, 2.5L, g, 3.5L) + 0.75L;
}
EX NOINLINE long double sink6(long double a, long double b, long double c,
                              long double d, long double e, long double f) {
    return a + b * 2.0L + c * 3.0L + d * 4.0L + e * 5.0L + f * 6.0L;
}
EX NOINLINE long double wrap6(long double a, long double b, long double c,
                              long double d, long double e, long double f) {
    return sink6(a, b + 1.0L, c, d + 2.0L, e, f + 3.0L) + a;
}
EX NOINLINE long double call6(i64 x) {
    return wrap6(1.5L, 2.25L, 3.125L, x, 5.5L, 6.75L);
}
"""

SIGS = {
    "sink_ld": ([ctypes.c_longdouble, ctypes.c_longdouble, ctypes.c_int64,
                 ctypes.c_longdouble], ctypes.c_longdouble),
    "wrap_ld": ([ctypes.c_longdouble, ctypes.c_longdouble, ctypes.c_int64,
                 ctypes.c_longdouble], ctypes.c_longdouble),
    "wrap_ld_tail": ([ctypes.c_longdouble, ctypes.c_longdouble, ctypes.c_int64,
                      ctypes.c_longdouble], ctypes.c_longdouble),
    "call_ld": ([ctypes.c_int64], ctypes.c_longdouble),
    "call_ld_tail": ([ctypes.c_int64], ctypes.c_longdouble),
    "sink_mix": ([ctypes.c_int64, ctypes.c_longdouble, ctypes.c_double,
                  ctypes.c_int64, ctypes.c_double, ctypes.c_longdouble,
                  ctypes.c_int64, ctypes.c_longdouble], ctypes.c_longdouble),
    "wrap_mix": ([ctypes.c_int64, ctypes.c_longdouble, ctypes.c_double,
                  ctypes.c_int64, ctypes.c_double, ctypes.c_longdouble,
                  ctypes.c_int64, ctypes.c_longdouble], ctypes.c_longdouble),
    "call_mix": ([ctypes.c_double, ctypes.c_int64, ctypes.c_double,
                  ctypes.c_int64, ctypes.c_int64], ctypes.c_longdouble),
    "sink6": ([ctypes.c_longdouble] * 6, ctypes.c_longdouble),
    "wrap6": ([ctypes.c_longdouble] * 6, ctypes.c_longdouble),
    "call6": ([ctypes.c_int64], ctypes.c_longdouble),
}


def same(a, b) -> bool:
    try:
        return a == b or (a != a and b != b)
    except TypeError:
        return False


def check_opt(cc, opt):
    d = OUT / opt.strip("-")
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    src = d / "ld.c"
    src.write_text(SRC)
    lib = d / "orig.so"
    subprocess.run([cc, opt, "-fPIC", "-fno-stack-protector", "-shared",
                    "-Wall", "-Wextra", "-Werror", str(src), "-o", str(lib)],
                   check=True)
    emitted = d / "emitted"
    emitted.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    subprocess.run([sys.executable, "-m", "binrestore", "dec", str(lib),
                    "--all", "--min-size", "0", "--out", str(emitted)],
                   cwd=str(ROOT), env=env, check=True,
                   capture_output=True, text=True)
    sources = sorted(emitted.glob("*.c"))
    if len(sources) < 11:
        raise AssertionError(f"{opt}: expected 11 functions, got {len(sources)}")
    out_so = emitted / "emitted.so"
    subprocess.run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wall",
                    "-Wextra", "-Werror", "-I", str(emitted),
                    "-Wl,--allow-multiple-definition", "-o", str(out_so)]
                   + [str(p) for p in sources], check=True)
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(out_so))
    for name, (at, rt) in SIGS.items():
        for obj in (orig, mine):
            fn = getattr(obj, name)
            fn.argtypes = at
            fn.restype = rt
    for x in (0, 1, -5, 123456789, -9999999999):
        for name in ("call_ld", "call_ld_tail"):
            a = getattr(orig, name)(x)
            b = getattr(mine, name)(x)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}({x}): {a!r} != {b!r}")
    for args in ((1.5, 2.25, 7, 3.5), (-3.75, 0.5, -9, 2.0)):
        for name in ("sink_ld", "wrap_ld", "wrap_ld_tail"):
            a = getattr(orig, name)(*args)
            b = getattr(mine, name)(*args)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}{args}: {a!r} != {b!r}")
    mix_args = ((2, 1.5, 3.5, 7, 4.25, 2.5, 9, 3.5),
                (0, -3.75, 0.5, -5, 1.5, 2.25, 3, 2.0))
    for args in mix_args:
        for name in ("sink_mix", "wrap_mix"):
            a = getattr(orig, name)(*args)
            b = getattr(mine, name)(*args)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}{args}: {a!r} != {b!r}")
    for args in ((3.5, 7, 4.25, 9, 2), (0.0, -5, 1.5, 3, -1)):
        a = orig.call_mix(*args)
        b = mine.call_mix(*args)
        if not same(a, b):
            raise AssertionError(f"{opt} call_mix{args}: {a!r} != {b!r}")
    for args in ((1.5, 2.25, 3.125, 4.0, 5.5, 6.75),
                 (-1.5, 2.25, 3.125, -4.0, 5.5, -6.75)):
        for name in ("sink6", "wrap6"):
            a = getattr(orig, name)(*args)
            b = getattr(mine, name)(*args)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}{args}: {a!r} != {b!r}")
    for x in (0, 4, -7):
        a = orig.call6(x)
        b = mine.call6(x)
        if not same(a, b):
            raise AssertionError(f"{opt} call6({x}): {a!r} != {b!r}")
    print(f"ok {opt}")


def main():
    if platform.system() != "Linux":
        print("skip: ELF long double verify runs on Linux only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for opt in ("-O0", "-O1", "-O2"):
        check_opt(cc, opt)
    print("PASS elf long double args")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
