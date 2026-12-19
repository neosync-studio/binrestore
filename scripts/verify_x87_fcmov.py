"""x87 conditional moves after a floating-point compare.

`fcomi`/`fucomi` put the result of comparing ST(0) with ST(i) into the integer
flags, and `fcmovcc st(0), st(i)` copies ST(i) over ST(0) when the named
condition holds. Compilers emit this pair for long-double min, abs and select
sequences; the lifter used to leave `fcmov` as an unmodeled comment, dropping
the conditional copy.

The fixture defines all eight FCMOVcc instructions over two double arguments,
stores the selected value back through XMM0, and compares the recovered code
against the original compiler output on Linux and Windows.

Every function is lifted with `--strict`, recompiled with `-Wall -Wextra
-Werror`, and executed side by side over ordered, equal, signed-zero and NaN
inputs.
"""

from __future__ import annotations

import ctypes
import math
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "x87_fcmov"
SRC = OUT / "fcmov.c"
LIB = OUT / ("fcmov.dll" if os.name == "nt" else "fcmov.so")

CASES = (
    "fcmovb",
    "fcmove",
    "fcmovbe",
    "fcmovu",
    "fcmovnb",
    "fcmovne",
    "fcmovnbe",
    "fcmovnu",
)

PAIRS = [
    (1.0, 2.0), (2.0, 1.0), (5.0, 5.0), (-3.0, -4.0),
    (0.0, -0.0), (-0.0, 0.0), (float("inf"), 1.0),
    (1.0, float("-inf")), (float("nan"), 1.0),
    (1.0, float("nan")), (float("nan"), float("nan")),
]


def asm_function(name: str, mnem: str) -> str:
    """Assembly body for one FCMOVcc function over two doubles."""
    head = ".text\n.globl %s\n" % name
    if os.name != "nt":
        head += ".type %s,@function\n" % name
    tail = (".size %s,.-%s\n" % (name, name)) if os.name != "nt" else ""
    return (
        head
        + "%s:\n" % name
        + "  sub $40, %rsp\n"
        + "  movsd %xmm0, 0(%rsp)\n"
        + "  movsd %xmm1, 8(%rsp)\n"
        + "  fldl 0(%rsp)\n"
        + "  fldl 8(%rsp)\n"
        + "  fcomi %st(1), %st\n"
        + "  %s %%st(1), %%st\n" % mnem
        + "  fstpl 16(%rsp)\n"
        + "  fstp %st(0)\n"
        + "  movsd 16(%rsp), %xmm0\n"
        + "  add $40, %rsp\n"
        + "  ret\n"
        + tail
    )


def build() -> None:
    """Compile the assembly fixture into a shared library."""
    OUT.mkdir(parents=True, exist_ok=True)
    bodies = "\n".join(asm_function(n, n) for n in CASES)
    text = '#include <stdint.h>\n\n__asm__("%s");\n' % (
        bodies.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n"))
    SRC.write_text(text, encoding="utf-8")
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-O1", "-fno-stack-protector", "-fPIC", "-shared"] \
        + extra + ["-o", str(LIB), str(SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def cc_prefix() -> list:
    """Compiler command line, with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def lift(name: str, outdir: Path) -> tuple:
    """Decompile one fixture function strictly; returns (rc, output)."""
    cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB),
           "--func", name, "--strict", "--out", str(outdir)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env=env)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def compile_recovered(files: list, outdir: Path) -> tuple:
    """Compile the recovered sources into one shared library."""
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    lib = outdir / ("rec_fcmov" + (".dll" if os.name == "nt" else ".so"))
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-fPIC", "-shared"] + extra + [
        "-o", str(lib)] + [str(p) for p in files] + ["-I", str(outdir)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("recompiling failed:\n" + (proc.stderr or "")[-3000:])
    return lib


def load_fn(lib: Path, name: str):
    """Load one (double, double) -> double fixture symbol."""
    fn = getattr(ctypes.CDLL(str(lib)), name)
    fn.restype = ctypes.c_double
    fn.argtypes = [ctypes.c_double, ctypes.c_double]
    return lambda a, b: float(fn(ctypes.c_double(a), ctypes.c_double(b)))


def same(got: float, want: float) -> bool:
    """Bitwise equality for NaN and signed zero, exact for ordinary values."""
    if math.isnan(got) and math.isnan(want):
        return True
    if got == 0.0 and want == 0.0:
        return math.copysign(1.0, got) == math.copysign(1.0, want)
    return got == want


def main() -> int:
    """Lift every FCMOVcc function and compare it with the original."""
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
    for name in CASES:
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
            check("%s keeps a conditional selection" % name,
                  "?" in body and "unmodeled" not in body.lower(), body[-300:])
            files.extend(found)

    if not files:
        print("\nresult: %d checks, %d failure(s)" % (checks, failures))
        return 1

    lib = compile_recovered(files, rec)
    for name in CASES:
        try:
            want = load_fn(LIB, name)
            got = load_fn(lib, name)
        except AttributeError as exc:
            check("%s exported" % name, False, str(exc))
            continue
        for a, b in PAIRS:
            av = want(a, b)
            bv = got(a, b)
            label = "%s(%s, %s)" % (
                name,
                "nan" if a != a else "%g" % a,
                "nan" if b != b else "%g" % b,
            )
            check(label, same(bv, av), "got %r want %r" % (bv, av))

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())