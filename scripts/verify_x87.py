"""
x87 modelling coverage.

The lifter keeps the x87 register stack as a list of long double
expressions. This checks that end to end:

1. A fixture built from inline assembly exercises the forms the compiler emits
   around floating point: push and pop, the reversed and popping arithmetic,
   fistp under a "round toward zero" control word, fcomip with its integer
   flags, the loop whose accumulator lives on the stack across block
   boundaries, and 80-bit round trips.
2. Every fixture function is decompiled with --strict, so a single unmodeled
   instruction fails the run, then the generated C is compiled with -Werror.
3. Both libraries are called through ctypes with the same arguments and the
   results must match exactly, int64 bit for bit and double bit for bit.
4. Two older status-word fixtures (x87_status and x87_statusword) still hit
   paths without a model, and the script asserts they are reported as
   unmodeled instead of being silently lifted into something that looks
   plausible.

The stack depth of every fixture function is balanced on purpose: a function
that leaves a value behind would break the next call, and the mismatch would
look like a lifter bug.
"""

from __future__ import annotations

import ctypes
import itertools
import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "x87"
FIXTURE_SRC = OUT / "x87_fixture.c"
LIB = OUT / ("x87_fixture.dll" if os.name == "nt" else "x87_fixture.so")

FIXTURE_C = r'''
#include <stdint.h>

__attribute__((noinline)) int64_t x87_sum3(int64_t a, int64_t b, int64_t c)
{
    int64_t r;
    __asm__ __volatile__(
        "fildq %1\n\t"
        "fildq %2\n\t"
        "faddp %%st, %%st(1)\n\t"
        "fildq %3\n\t"
        "faddp %%st, %%st(1)\n\t"
        "fistpq %0\n\t"
        : "=m"(r) : "m"(a), "m"(b), "m"(c) : "st");
    return r;
}

__attribute__((noinline)) int64_t x87_div(int64_t a, int64_t b)
{
    int64_t r;
    uint16_t cw = 0;
    uint16_t cr = 0;
    __asm__ __volatile__(
        "fnstcw %1\n\t"
        "movzwl %1, %%eax\n\t"
        "orl $0xc00, %%eax\n\t"
        "movw %%ax, %2\n\t"
        "fildq %3\n\t"
        "fildq %4\n\t"
        "fdivp %%st, %%st(1)\n\t"
        "fldcw %2\n\t"
        "fistpq %0\n\t"
        "fldcw %1\n\t"
        : "=m"(r), "=m"(cw), "=m"(cr) : "m"(a), "m"(b) : "eax", "st");
    return r;
}

__attribute__((noinline)) int64_t x87_subr(int64_t a, int64_t b)
{
    int64_t r;
    __asm__ __volatile__(
        "fildq %1\n\t"
        "fildq %2\n\t"
        "fxch %%st(1)\n\t"
        "fsubp %%st, %%st(1)\n\t"
        "fistpq %0\n\t"
        : "=m"(r) : "m"(a), "m"(b) : "st");
    return r;
}

__attribute__((noinline)) int64_t x87_loop(int64_t n)
{
    int64_t r;
    __asm__ __volatile__(
        "fld1\n\t"
        "movq $2, %%rcx\n\t"
        "1:\n\t"
        "cmpq %1, %%rcx\n\t"
        "jg 2f\n\t"
        "movq %%rcx, %0\n\t"
        "fildq %0\n\t"
        "fmulp %%st, %%st(1)\n\t"
        "incq %%rcx\n\t"
        "jmp 1b\n\t"
        "2:\n\t"
        "fistpq %0\n\t"
        : "=m"(r) : "m"(n) : "rcx", "st");
    return r;
}

__attribute__((noinline)) int64_t x87_cmp(int64_t a, int64_t b)
{
    int64_t r = 0;
    __asm__ __volatile__(
        "fildq %1\n\t"
        "fildq %2\n\t"
        "fcomip %%st(1), %%st\n\t"
        "ja 1f\n\t"
        "jb 2f\n\t"
        "movq $0, %0\n\t"
        "jmp 3f\n\t"
        "1:\n\t"
        "movq $1, %0\n\t"
        "jmp 3f\n\t"
        "2:\n\t"
        "movq $-1, %0\n\t"
        "3:\n\t"
        "fstp %%st(0)\n\t"
        : "+m"(r) : "m"(a), "m"(b) : "cc", "st", "rax");
    return r;
}

__attribute__((noinline)) int64_t x87_trunc(double v)
{
    int64_t r;
    uint16_t cw = 0;
    uint16_t cr = 0;
    __asm__ __volatile__(
        "fnstcw %1\n\t"
        "movzwl %1, %%eax\n\t"
        "orl $0xc00, %%eax\n\t"
        "movw %%ax, %2\n\t"
        "fldl %3\n\t"
        "fldcw %2\n\t"
        "fistpq %0\n\t"
        "fldcw %1\n\t"
        : "=m"(r), "=m"(cw), "=m"(cr) : "m"(v) : "eax", "st");
    return r;
}

__attribute__((noinline)) int64_t x87_trunc32(double v)
{
    int32_t r;
    uint16_t cw = 0;
    uint16_t cr = 0;
    __asm__ __volatile__(
        "fnstcw %1\n\t"
        "movzwl %1, %%eax\n\t"
        "orl $0xc00, %%eax\n\t"
        "movw %%ax, %2\n\t"
        "fldl %3\n\t"
        "fldcw %2\n\t"
        "fistpl %0\n\t"
        "fldcw %1\n\t"
        : "=m"(r), "=m"(cw), "=m"(cr) : "m"(v) : "eax", "st");
    return r;
}

__attribute__((noinline)) int64_t x87_wide(int64_t a)
{
    long double t = 0;
    int64_t r;
    uint16_t cw = 0;
    uint16_t cr = 0;
    __asm__ __volatile__(
        "fnstcw %2\n\t"
        "movzwl %2, %%eax\n\t"
        "orl $0xc00, %%eax\n\t"
        "movw %%ax, %3\n\t"
        "fildq %4\n\t"
        "fstpt %1\n\t"
        "fldt %1\n\t"
        "fsqrt\n\t"
        "fldcw %3\n\t"
        "fistpq %0\n\t"
        "fldcw %2\n\t"
        : "=m"(r), "=m"(t), "=m"(cw), "=m"(cr) : "m"(a) : "eax", "st");
    return r;
}

__attribute__((noinline)) int64_t x87_unordered(double a, double b)
{
    int64_t r = 0;
    __asm__ __volatile__(
        "fldl %1\n\t"
        "fldl %2\n\t"
        "fucomip %%st(1), %%st\n\t"
        "jp 1f\n\t"
        "movq $0, %0\n\t"
        "jmp 2f\n\t"
        "1:\n\t"
        "movq $1, %0\n\t"
        "2:\n\t"
        "fstp %%st(0)\n\t"
        : "+m"(r) : "m"(a), "m"(b) : "cc", "st");
    return r;
}

__attribute__((noinline)) int64_t x87_mixed(double a, int64_t b)
{
    long double s = 0;
    int64_t r;
    uint16_t cw = 0;
    uint16_t cr = 0;
    __asm__ __volatile__(
        "fnstcw %2\n\t"
        "movzwl %2, %%eax\n\t"
        "orl $0xc00, %%eax\n\t"
        "movw %%ax, %3\n\t"
        "fldl %4\n\t"
        "fildq %5\n\t"
        "faddp %%st, %%st(1)\n\t"
        "fstpt %1\n\t"
        "fldt %1\n\t"
        "fldcw %3\n\t"
        "fistpq %0\n\t"
        "fldcw %2\n\t"
        : "=m"(r), "=m"(s), "=m"(cw), "=m"(cr) : "m"(a), "m"(b)
        : "eax", "st");
    return r;
}

__attribute__((noinline)) int64_t x87_status(double a, double b)
{
    int64_t r = 0;
    __asm__ __volatile__(
        "fldl %1\n\t"
        "fldl %2\n\t"
        "fcomi %%st(1), %%st\n\t"
        "fstp %%st(0)\n\t"
        "fnstsw %%ax\n\t"
        "sahf\n\t"
        "jne 1f\n\t"
        "movq $0, %0\n\t"
        "jmp 2f\n\t"
        "1:\n\t"
        "movq $1, %0\n\t"
        "2:\n\t"
        "fstp %%st(0)\n\t"
        : "+m"(r) : "m"(a), "m"(b) : "cc", "st", "rax");
    return r;
}

__attribute__((noinline)) int64_t x87_statusword(double a, double b)
{
    int64_t r = 0;
    __asm__ __volatile__(
        "fldl %1\n\t"
        "fldl %2\n\t"
        "fcompp\n\t"
        "fnstsw %%ax\n\t"
        "sahf\n\t"
        "jne 1f\n\t"
        "jmp 2f\n\t"
        "1:\n\t"
        "movq $1, %0\n\t"
        "2:\n\t"
        : "+m"(r) : "m"(a), "m"(b) : "cc", "st", "rax");
    return r;
}
'''

CASES = {
    "x87_sum3": [[a, b, c] for a, b, c in
                 itertools.product([0, 1, -1, 7, -7, 2 ** 31, -2 ** 31, 2 ** 40, -3],
                                   [0, 3, -5, 2 ** 31 - 1, -9],
                                   [0, 1, -2, 2 ** 20])],
    "x87_div": [[a, b] for a, b in
                itertools.product([0, 7, -7, 1000, -1000, 3, 2 ** 31, -2 ** 31],
                                  [1, -1, 3, -3, 7, 2 ** 20, -1048576])],
    "x87_subr": [[a, b] for a, b in
                 itertools.product([0, 7, -7, 1000, -3, 2 ** 31],
                                   [1, -1, 5, -5, 2 ** 20])],
    "x87_loop": [[n] for n in [0, 1, 2, 3, 5, 10, 12, 20, 25]],
    "x87_cmp": [[a, b] for a, b in
                itertools.product([0, 1, -1, 5, 2 ** 31, -2 ** 31],
                                  [0, 1, -1, 5, 2 ** 31, -2 ** 31])],
    "x87_trunc": [[v] for v in [0.0, -0.0, 1.5, -1.5, 2.999, -2.999, 1e18,
                                -1e18, 4503599627370496.0, float("nan"),
                                float("inf"), -1e300]],
    "x87_trunc32": [[v] for v in [0.0, 1.5, -1.5, 2 ** 31 - 1.0, 2 ** 31 + 10.0,
                                  -2 ** 31 - 10.0, 1e9, float("nan")]],
    "x87_wide": [[v] for v in [0, 1, 4, 9, 16, 100, -1, 2 ** 31]],
    "x87_unordered": [[a, b] for a, b in
                      [(1.0, 1.0), (1.0, 2.0), (float("nan"), 1.0),
                       (1.0, float("nan")), (float("inf"), float("inf"))]],
    "x87_mixed": [[a, b] for a, b in
                  [(1.5, 2), (-1.5, 2), (0.0, 0), (2.5, -3)]],
}

UNMODELED = ["x87_status", "x87_statusword"]


def cc_prefix() -> list:
    """Compiler command line with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build_fixture() -> None:
    """Compile the inline-assembly fixture into a shared library."""
    cmd = cc_prefix() + ["-O1", "-fno-stack-protector", "-fPIC", "-shared",
                         "-o", str(LIB), str(FIXTURE_SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-4000:] or "fixture build failed")


def decompile(name: str, outdir: Path) -> str:
    """Run the CLI on one fixture function and return its combined output."""
    cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB),
           "--func", name, "--strict", "--out", str(outdir)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env=env)
    return f"rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"


def build_rec(name: str, outdir: Path) -> Path:
    """Compile the decompiled C back into a shared library."""
    src = outdir / f"{name}.c"
    if not src.exists():
        found = sorted(outdir.glob(f"{name}_*.c"))
        if not found:
            raise SystemExit(f"no generated source for {name} in {outdir}")
        src = found[0]
    lib = outdir / ("rec_" + name + (".dll" if os.name == "nt" else ".so"))
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-O1", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                         "-fPIC", "-shared"] + extra + ["-o", str(lib),
                         str(src), "-I", str(outdir)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-4000:]
                         or f"recompiling {name} failed")
    return lib


def bits(value: float) -> int:
    """Reinterpret a double as raw bits so -0.0 and NaN payloads stay visible."""
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def main() -> int:
    """Build, decompile, recompile and compare every fixture function."""
    OUT.mkdir(parents=True, exist_ok=True)
    FIXTURE_SRC.write_text(FIXTURE_C)
    build_fixture()
    failures = 0
    checks = 0
    for name in list(CASES) + UNMODELED:
        outdir = OUT / name
        if outdir.exists():
            for old in outdir.glob("*"):
                old.unlink()
        outdir.mkdir(parents=True, exist_ok=True)
        text = decompile(name, outdir)
        rc = int(text.splitlines()[0].split("=")[1])
        unmodeled = [line for line in text.splitlines() if "Unmodeled" in line]
        if name in UNMODELED:
            if rc == 0 or not unmodeled:
                print(f"FAIL {name}: the status-word path was lifted silently")
                failures += 1
            else:
                print(f"OK   {name}: reported unmodeled as expected")
            continue
        if rc != 0:
            print(f"FAIL {name}: strict decompilation failed\n{text[-2000:]}")
            failures += 1
            continue
        if unmodeled:
            print(f"FAIL {name}: {len(unmodeled)} unmodeled instruction(s)")
            failures += 1
            continue
        lib = build_rec(name, outdir)
        orig = ctypes.CDLL(str(LIB))
        rec = ctypes.CDLL(str(lib))
        of = getattr(orig, name)
        rf = getattr(rec, name)
        bad = 0
        for args in CASES[name]:
            types = [ctypes.c_double if isinstance(v, float) else ctypes.c_int64
                     for v in args]
            of.restype = rf.restype = ctypes.c_int64
            of.argtypes = rf.argtypes = types
            want = of(*args)
            got = rf(*args)
            checks += 1
            if int(want) != int(got):
                bad += 1
                if bad <= 5:
                    print(f"  MISMATCH {name}{tuple(args)}: "
                          f"want={want} got={got}")
        if bad:
            print(f"FAIL {name}: {bad}/{len(CASES[name])} mismatched")
            failures += 1
        else:
            print(f"OK   {name}: {len(CASES[name])} cases match")
    print(f"\nresult: {checks} runtime checks, {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())