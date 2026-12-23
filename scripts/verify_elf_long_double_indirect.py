"""
Linux ELF SysV indirect-call long double ABI regression checks.

Covers function pointers returning long double in ST0, x87 single-precision
constant arithmetic after indirect calls, two consecutive indirect calls with
long double stack arguments, and long double return forwarding.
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
OUT = ROOT / "out" / "verify" / "elf_long_double_indirect"

SRC = r"""
typedef long double (*ldfn)(long double, long double);
#define EX __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))

EX NOINLINE long double add_ld(long double a, long double b) {
    return a * 2.0L + b;
}
EX NOINLINE long double use_fp(ldfn f, long double a, long double b) {
    return f(a, b) + 1.0L;
}
EX NOINLINE long double call_fp(long double x) {
    return use_fp(add_ld, x, 3.5L);
}
EX NOINLINE long double use_glob(long double a, long double b) {
    return add_ld(a, b) * 3.0L;
}
EX NOINLINE long double call_glob(long double x) {
    return use_glob(x, 2.5L);
}
EX NOINLINE long double tail_fp(ldfn f, long double a, long double b) {
    return f(a, b);
}
EX NOINLINE long double tail_fp_plus(ldfn f, long double a, long double b) {
    return f(a, b) + 1.25L;
}
EX NOINLINE long double two_calls(ldfn f, ldfn g, long double a,
                                  long double b) {
    return f(a, b) + g(a + b, a - b);
}
EX NOINLINE long double store_fp(ldfn f, long double a, long double b) {
    long double r = f(a, b);
    volatile long double t = r;
    return t * 2.0L;
}
EX NOINLINE long double call_tail(long double x) {
    return tail_fp(add_ld, x, 3.5L);
}
EX NOINLINE long double call_tail_plus(long double x) {
    return tail_fp_plus(add_ld, x, 3.5L);
}
EX NOINLINE long double call_two(long double x) {
    return two_calls(add_ld, add_ld, x, 1.5L);
}
EX NOINLINE long double call_store(long double x) {
    return store_fp(add_ld, x, 3.5L);
}
EX NOINLINE long double mul_ld(long double a, long double b) {
    return a * b + 0.25L;
}
static ldfn tbl[2] = { add_ld, mul_ld };
EX NOINLINE long double neg_fp(ldfn f, long double a, long double b) {
    return -f(a, b);
}
EX NOINLINE long double cmp_fp(ldfn f, long double a, long double b) {
    long double r = f(a, b);
    if (r > 2.0L) {
        return r + 1.0L;
    }
    return r - 1.0L;
}
EX NOINLINE long double pass_fp(ldfn f, ldfn g, long double a,
                                long double b) {
    return g(f(a, b), a);
}
EX NOINLINE long double nested_call(ldfn f, ldfn g, long double a,
                                    long double b) {
    return g(f(a, b), f(b, a));
}
EX NOINLINE long double call_table(long long i, long double a,
                                   long double b) {
    return tbl[i & 1](a, b);
}
EX NOINLINE long double call_neg(long double x) {
    return neg_fp(add_ld, x, 3.5L);
}
EX NOINLINE long double call_cmp(long double x) {
    return cmp_fp(add_ld, x, 3.5L);
}
EX NOINLINE long double call_pass(long double x) {
    return pass_fp(add_ld, mul_ld, x, 1.5L);
}
EX NOINLINE long double call_nested(long double x) {
    return nested_call(add_ld, mul_ld, x, 1.5L);
}
EX NOINLINE long double call_tbl0(long double x) {
    return call_table(0, x, 1.5L);
}
EX NOINLINE long double call_tbl1(long double x) {
    return call_table(1, x, 1.5L);
}
"""

CALLS = ("call_fp", "call_glob", "call_tail", "call_tail_plus",
         "call_two", "call_store", "call_neg", "call_cmp", "call_pass",
         "call_nested", "call_tbl0", "call_tbl1")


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
    src = d / "id.c"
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
    if len(sources) < 25:
        raise AssertionError(f"{opt}: expected at least 25 functions, got {len(sources)}")
    out_so = emitted / "emitted.so"
    subprocess.run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wall",
                    "-Wextra", "-Werror", "-I", str(emitted),
                    "-Wl,--allow-multiple-definition", "-o", str(out_so)]
                   + [str(p) for p in sources], check=True)
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(out_so))
    for obj in (orig, mine):
        for name in CALLS:
            fn = getattr(obj, name)
            fn.argtypes = [ctypes.c_longdouble]
            fn.restype = ctypes.c_longdouble
    for x in (1.5, -2.25, 0.0, 4.75):
        for name in CALLS:
            a = getattr(orig, name)(x)
            b = getattr(mine, name)(x)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}({x}): {a!r} != {b!r}")
    print(f"ok {opt}")


def main():
    if platform.system() != "Linux":
        print("skip: ELF long double indirect verify runs on Linux only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for opt in ("-O0", "-O1", "-O2"):
        check_opt(cc, opt)
    print("PASS elf long double indirect")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
