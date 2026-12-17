"""SysV long double stack arguments and x87 returns.

A long double argument on x86-64 System V lives on the stack and every
operation on it uses the x87 register stack, with the result handed back in
ST(0). Compiler-generated code therefore exercises forms that inline-assembly
fixtures with int64 arguments never reach: `fld xword [rsp+...]`, ST(0) returns
typed as `void`, and comparisons that read parameter stack slots as writes.

The fixture below is plain C compiled with the normal driver:

- build a shared ELF object from the C fixture;
- lift every function with `--strict` and require no unmodeled instruction;
- require long double signatures and no silent void returns;
- compile the recovered C with `-Wall -Wextra -Werror`;
- on Linux, run both libraries through ctypes over normal and extreme values;
- on Windows, compile the recovered C to an object for ELF and skip runtime,
  since the fixture is a Linux target.
"""

from __future__ import annotations

import ctypes
import math
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "x87_ld"
SRC = OUT / "ld.c"
LIB = OUT / "ld.so"
REC = OUT / "rec"

FIXTURE = r'''
#include <stdint.h>

long double lx(long double a, long double b) { return a + b; }
long double ld_neg(long double a) { return -a; }
long double from_i(long long a) { return (long double)a; }
int to_i(long double a) { return (int)(a * 3.0f); }
int cmp_ld(long double a, long double b)
{
    int v2 = a < b;
    int v3 = a > b;
    return v2 | (v3 << 1);
}
long double lx_mul(long double a, long double b) { return a * b; }
int to_i_round(long double a) { return (int)(a + 0.5f); }
long double fdiv2(long long a, long long b)
{
    return (long double)a / (long double)b;
}
long double fmul2(long long a, long long b)
{
    return (long double)a * (long double)b;
}
long double fsub2(long long a, long long b)
{
    return (long double)a - (long double)b;
}
'''

FUNCS = ("lx", "ld_neg", "from_i", "to_i", "cmp_ld", "lx_mul", "to_i_round",
         "fdiv2", "fmul2", "fsub2")


def cc_prefix() -> list:
    """Compiler command line targeting x86-64 Linux System V."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-linux-gnu"]
    return cmd


def build() -> None:
    """Compile the plain C fixture as a shared ELF object."""
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    cmd = cc_prefix() + ["-O1", "-fno-stack-protector", "-fPIC", "-shared",
                         "-o", str(LIB), str(SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def lift_func(name: str) -> tuple:
    """Decompile one fixture function strictly; returns (rc, text, file)."""
    cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB),
           "--func", name, "--strict", "--out", str(REC)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env=env)
    files = sorted(REC.glob(f"{name}_*.c"))
    return proc.returncode, (proc.stdout or "") + (proc.stderr or ""), files


def compile_recovered(files: list) -> tuple:
    """Compile the recovered C; returns (rc, stderr, linked so path)."""
    objs = []
    for src in files:
        obj = src.with_suffix(".o")
        cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                             "-O1", "-I", str(REC), "-c", str(src),
                             "-o", str(obj)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        if proc.returncode != 0:
            return proc.returncode, proc.stderr, None
        objs.append(str(obj))
    if os.name == "nt":
        return 0, "", None
    lib = REC / "rec_ld.so"
    cmd = cc_prefix() + ["-shared", "-fPIC", "-o", str(lib)] + objs
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        return proc.returncode, proc.stderr, None
    return 0, "", lib


def runtime_compare(lib: Path) -> tuple:
    """Compare the original and recovered libraries through ctypes."""
    orig = ctypes.CDLL(str(LIB))
    rec = ctypes.CDLL(str(lib))
    s = ctypes.c_longdouble
    i32 = ctypes.c_int32
    i64 = ctypes.c_int64
    sigs = {
        "lx": ([s, s], s),
        "ld_neg": ([s], s),
        "from_i": ([i64], s),
        "to_i": ([s], i32),
        "cmp_ld": ([s, s], i32),
        "lx_mul": ([s, s], s),
        "to_i_round": ([s], i32),
        "fdiv2": ([i64, i64], s),
        "fmul2": ([i64, i64], s),
        "fsub2": ([i64, i64], s),
    }
    for name, (args, res) in sigs.items():
        for handle in (orig, rec):
            fn = getattr(handle, name)
            fn.argtypes = args
            fn.restype = res

    def same(got, want) -> bool:
        if isinstance(got, float):
            return (math.isnan(got) and math.isnan(want)) or got == want
        return got == want

    checks = 0
    failures = 0
    pairs = [(1.5, 2.25), (-3.75, 0.5), (0.0, -0.0),
             (100.1, -100.1), (3.0, 3.0)]
    vals = [0.0, 1.5, -1.5, 2.9, -2.9, 10.1, -10.1,
            123.75, -123.75, 0.5, -0.5, 3.5, -3.5]
    for a, b in pairs:
        for name in ("lx", "lx_mul", "cmp_ld"):
            want = getattr(orig, name)(a, b)
            got = getattr(rec, name)(a, b)
            checks += 1
            if not same(got, want):
                failures += 1
                print(f"FAIL {name}({a:g}, {b:g}): {got} != {want}")
    for v in vals:
        for name in ("ld_neg", "to_i", "to_i_round"):
            want = getattr(orig, name)(v)
            got = getattr(rec, name)(v)
            checks += 1
            if not same(got, want):
                failures += 1
                print(f"FAIL {name}({v:g}): {got} != {want}")
    for v in (0, 1, -1, 5, -5, 123456789, -123456789, 1 << 40, -(1 << 40)):
        want = orig.from_i(v)
        got = rec.from_i(v)
        checks += 1
        if not same(got, want):
            failures += 1
            print(f"FAIL from_i({v}): {got} != {want}")
    for a, b in ((7, 2), (-9, 4), (123456789, -3), (0, 5), (3, 3)):
        for name in ("fdiv2", "fmul2", "fsub2"):
            want = getattr(orig, name)(a, b)
            got = getattr(rec, name)(a, b)
            checks += 1
            if not same(got, want):
                failures += 1
                print(f"FAIL {name}({a}, {b}): {got} != {want}")
    return checks, failures


def main() -> int:
    """Run the long-double regression checks."""
    checks = 0
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, failures
        checks += 1
        if not ok:
            failures += 1
        print(("OK   " if ok else "FAIL ") + label
              + ("" if ok else "  <- " + detail.strip()))

    build()
    if REC.exists():
        for old in REC.iterdir():
            old.unlink()
    REC.mkdir(parents=True, exist_ok=True)

    files = []
    for name in FUNCS:
        rc, text, found = lift_func(name)
        check(f"{name} lifts under --strict", rc == 0,
              text.strip().splitlines()[-1] if text.strip() else "")
        check(f"{name} emitted", len(found) == 1,
              ", ".join(p.name for p in REC.glob("*.c"))[:200])
        check(f"{name} has no unmodeled instruction", "Unmodeled" not in text)
        if found:
            files.append(found[0])
    if len(files) != len(FUNCS):
        print("\nresult: %d checks, %d failure(s)" % (checks, failures))
        return 1

    bodies = {f.name: f.read_text(encoding="utf-8", errors="replace")
              for f in files}

    def body_of(name):
        for fname, text in bodies.items():
            stem = fname.rsplit(".", 1)[0]
            if stem.startswith(name + "_") and all(c in "0123456789abcdef" for c in stem[len(name) + 1:]):
                return text
        return ""

    for name in ("lx", "ld_neg", "from_i", "lx_mul", "fdiv2", "fmul2", "fsub2"):
        body = body_of(name)
        check(f"{name} returns long double", "long double " + name + "(" in body,
              body.splitlines()[:1][0] if body else "")
        check(f"{name} is not a void stub", "void " + name + "(" not in body)
    for name in ("lx", "lx_mul", "cmp_ld"):
        body = body_of(name)
        check(f"{name} takes long double parameters",
              body.count("long double a") >= 2, body.splitlines()[:1][0] if body else "")
    body = body_of("to_i")
    check("to_i takes a long double parameter", "long double a1" in body,
          body.splitlines()[:1][0] if body else "")

    rc, err, rec_lib = compile_recovered(files)
    check("recovered C compiles with -Werror", rc == 0, err[-500:])
    if rc == 0 and rec_lib is not None:
        rchecks, rfail = runtime_compare(rec_lib)
        checks += rchecks
        failures += rfail
        print(("OK   " if rfail == 0 else "FAIL ")
              + f"runtime comparison: {rchecks} checks, {rfail} failure(s)")
    elif os.name == "nt":
        print("SKIP runtime comparison (ELF fixture on Windows; compile-only checked)")

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())