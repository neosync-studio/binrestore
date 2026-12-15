"""An x87 comparison whose result travels through the status word.

`fcomi` puts the comparison straight into CF/PF/ZF. The older form does not:
`fcom`/`fcomp` write C0/C2/C3 in the x87 status word, `fnstsw %ax` copies that
word into AX, and `sahf` lands its high half in the integer flags -- the three
bits line up on purpose (SW bit 8 is CF, bit 10 is PF, bit 14 is ZF).

The lifter modelled `fcomi` and refused the status-word form, so a function
built this way lifted with `// [WARN] Unmodeled instruction:` on the `fcom`,
no comparison at all, and a `ja` that tested whatever flags happened to be
pending -- a dropped branch, not a missing comment. The triple is folded into
one flag-setting compare now, and only when `fnstsw %ax` and `sahf` are the
next two instructions, so a status word read any other way stays unmodeled.

The fixture compares two doubles loaded onto the x87 stack and returns 1 when
the second is greater, 2 otherwise. Both sides are executed: the original
through ctypes, the recovered code recompiled from what the lifter printed.
"""

from __future__ import annotations

import ctypes
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "x87_sw_compare"
SRC = OUT / "sw_cmp.c"
LIB = OUT / ("sw_cmp.dll" if os.name == "nt" else "sw_cmp.so")

HEAD = ('.text\n.globl sw_gt\n'
        + ('.type sw_gt,@function\n' if os.name != "nt" else ""))
TAIL = '.size sw_gt,.-sw_gt\n' if os.name != "nt" else ""

BODY = (
    "sw_gt:\n"
    "  sub $40, %rsp\n"
    "  movsd %xmm0, 0(%rsp)\n"
    "  movsd %xmm1, 8(%rsp)\n"
    "  fldl 0(%rsp)\n"
    "  fldl 8(%rsp)\n"
    "  fcomp %st(1)\n"
    "  fnstsw %ax\n"
    "  sahf\n"
    "  ja 1f\n"
    "  mov $2, %eax\n"
    "  jmp 2f\n"
    "1:\n"
    "  mov $1, %eax\n"
    "2:\n"
    "  add $40, %rsp\n"
    "  ret\n"
)

ASM_TEXT = HEAD + BODY + TAIL
ASM_STRING = ASM_TEXT.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

FIXTURE = '#include <stdint.h>\n\n__asm__("%s");\n' % ASM_STRING

NAN = float("nan")
CASES = [(1.0, 2.0), (2.0, 1.0), (5.0, 5.0), (-3.0, -4.0),
         (NAN, 1.0), (1.0, NAN), (NAN, NAN)]


def cc_prefix() -> list:
    """Compiler command line, with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build() -> None:
    """Compile the assembly fixture into a shared library."""
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-O1", "-fno-stack-protector", "-fPIC", "-shared"] \
        + extra + ["-o", str(LIB), str(SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def lift(outdir: Path) -> tuple:
    """Decompile the fixture; returns (rc, combined output)."""
    cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB), "--func", "sw_gt",
           "--strict", "--out", str(outdir)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env=env)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def recompile(src: Path, outdir: Path) -> Path:
    """Compile the emitted file back into a shared library."""
    lib = outdir / ("rec_sw" + (".dll" if os.name == "nt" else ".so"))
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-fPIC", "-shared"] + extra + [
        "-o", str(lib), str(src), "-I", str(outdir)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "recompiling failed")
    return lib


def load(lib: Path):
    """`sw_gt` as a (double, double) -> uint64 callable."""
    fn = getattr(ctypes.CDLL(str(lib)), "sw_gt")
    fn.restype = ctypes.c_uint64
    fn.argtypes = [ctypes.c_double, ctypes.c_double]
    return lambda a, b: int(fn(ctypes.c_double(a), ctypes.c_double(b)))


def main() -> int:
    """Lift the fixture and compare it against the original."""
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
    rc, text = lift(rec)
    check("the status-word triple lifts under --strict", rc == 0,
          text.strip().splitlines()[-1] if text.strip() else "")
    check("no unmodeled instruction", "Unmodeled" not in text,
          "the fcomp still fell out" if "Unmodeled" in text else "")

    srcs = sorted(rec.glob("sw_gt*.c"))
    check("lifted function emitted", len(srcs) == 1,
          ", ".join(p.name for p in sorted(rec.glob("*.c")))[:200])
    if not srcs:
        print("\nresult: %d checks, %d failure(s)" % (checks, failures))
        return 1

    body = srcs[0].read_text(encoding="utf-8", errors="replace")
    check("the comparison survives as an operator",
          bool(re.search(r"[<>]", body)) and "sahf" not in body.lower(),
          body.strip()[-200:])

    lib = recompile(srcs[0], rec)
    want, got = load(LIB), load(lib)
    for a, b in CASES:
        label = "sw_gt(%s, %s) == %d" % (
            "nan" if a != a else "%g" % a, "nan" if b != b else "%g" % b, want(a, b))
        check(label, want(a, b) == got(a, b), "got %d" % got(a, b))

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())