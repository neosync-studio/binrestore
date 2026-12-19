"""Parity predicates after scalar SSE floating-point comparisons.

`ucomiss`/`ucomisd` set PF=1 when either operand is NaN. The lifter tracks
floating-point compares separately so `setp`/`setnp` and `jp`/`jnp` become an
unordered check instead of an integer parity of `a - b`. Without that flag a
`x != x` test folded to the constant parity of zero and always took the same
branch.

The fixture covers single and double precision, setcc and branch forms. Every
function is lifted with `--strict`, recompiled with `-Wall -Wextra -Werror`,
and compared against the original library over finite, infinite and NaN
values.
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

OUT = ROOT / "out" / "verify" / "fp_parity"
SRC = OUT / "fp_parity.c"
LIB = OUT / ("fp_parity.dll" if os.name == "nt" else "fp_parity.so")

FIXTURE = r'''
#include <stdint.h>

int d_ne(double x) { return x != x; }
int d_eq(double x) { return x == x; }
int f_ne(float x) { return x != x; }
int f_eq(float x) { return x == x; }
int d_branch(double x)
{
    if (x != x) {
        return 7;
    }
    return 3;
}
'''

FUNCS = ("d_ne", "d_eq", "f_ne", "f_eq", "d_branch")
EDGES = [0.0, -0.0, 1.0, -1.0, 3.5, float("inf"), float("-inf"),
         float("nan")]


def cc_prefix() -> list:
    """Compiler command line, with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build() -> None:
    """Compile the plain C fixture as a shared library."""
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-O1", "-fno-stack-protector", "-fPIC", "-shared"] \
        + extra + ["-o", str(LIB), str(SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def lift(name: str, outdir: Path) -> tuple:
    """Decompile one fixture function strictly; returns (rc, output)."""
    cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB),
           "--func", name, "--strict", "--out", str(outdir)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env=env)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def compile_recovered(files: list, outdir: Path) -> Path:
    """Compile the recovered sources into one shared library."""
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    lib = outdir / ("rec_fp" + (".dll" if os.name == "nt" else ".so"))
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-fPIC", "-shared"] + extra + ["-o", str(lib)] \
        + [str(p) for p in files] + ["-I", str(outdir)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("recompiling failed:\n" + (proc.stderr or "")[-3000:])
    return lib


def load(lib: Path, name: str, is_float: bool):
    """Load one predicate as an integer-returning callable."""
    fn = getattr(ctypes.CDLL(str(lib)), name)
    fn.restype = ctypes.c_int
    arg = ctypes.c_float if is_float else ctypes.c_double
    fn.argtypes = [arg]
    return lambda x: int(fn(arg(x)))


def main() -> int:
    """Lift every fixture function and compare it with the original."""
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
            old.unlink()
    rec.mkdir(parents=True, exist_ok=True)

    files = []
    for name in FUNCS:
        rc, text = lift(name, rec)
        check("%s lifts under --strict" % name, rc == 0,
              text.strip().splitlines()[-1] if text.strip() else "")
        check("%s has no unmodeled instruction" % name,
              "Unmodeled" not in text, text[-300:])
        found = sorted(rec.glob("%s_*.c" % name))
        check("%s emitted" % name, len(found) == 1,
              ", ".join(p.name for p in sorted(rec.glob("*.c")))[:200])
        if len(found) == 1:
            body = found[0].read_text(encoding="utf-8", errors="replace")
            check("%s uses an unordered check" % name,
                  "br_x87_unordered" in body and "__builtin_parity" not in body,
                  body[-300:])
            files.extend(found)

    if not files:
        print("\nresult: %d checks, %d failure(s)" % (checks, failures))
        return 1

    lib = compile_recovered(files, rec)
    for name in FUNCS:
        is_float = name.startswith("f_")
        want = load(LIB, name, is_float)
        got = load(lib, name, is_float)
        for value in EDGES:
            av = want(value)
            bv = got(value)
            label = "%s(%s)" % (
                name, "nan" if value != value else "%g" % value)
            check(label, bv == av, "got %d want %d" % (bv, av))

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())