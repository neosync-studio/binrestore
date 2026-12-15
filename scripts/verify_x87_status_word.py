"""Reading the x87 status word without going through `sahf`.

`fcom`/`fcomp` do not touch the integer flags. The result lives in C0/C2/C3 of
the status word, and `fnstsw %ax` copies that word into AX. Compilers use the
copy directly when they only want "is this unordered?":

    fcomp %st(1)
    fnstsw %ax
    and $0x400, %ax
    jnz  unordered

The lifter had `fnstsw` write the control word (`fpucw` -- the rounding and
precision settings) into AX, so `0x400` was tested against a value that has
nothing to do with the comparison: the branch resolved to a concrete but wrong
answer instead of being flagged unknown. `fcomp` was also refused outright when
`sahf` did not follow, so the whole comparison dropped out.

The status word is now an expression over the two compared values, with C0 =
below-or-unordered (bit 8), C2 = unordered (bit 10) and C3 = equal-or-unordered
(bit 14), and `fnstsw` writes it to the register or the memory slot it is
pointed at. If no compare has run, `fnstsw` stays unmodeled rather than handing
out a value.

Three fixtures: the `and $0x400` shape, all three condition codes masked at
once, and a pair of compares that only line up if `fcomp` pops. Each is executed
both as the original library and as the recovered code compiled back.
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

OUT = ROOT / "out" / "verify" / "x87_status_word"
SRC = OUT / "sw_word.c"
LIB = OUT / ("sw_word.dll" if os.name == "nt" else "sw_word.so")

FUNCS = ("sw_unord", "sw_bits", "sw_pop", "sw_mem")

HEAD = (".text\n.globl " + "\n.globl ".join(FUNCS) + "\n"
        + "".join(".type %s,@function\n" % f for f in FUNCS
                  if os.name != "nt"))
TAIL = "".join(".size %s,.-%s\n" % (f, f) for f in FUNCS
               if os.name != "nt")

UNORD_BODY = (
    "sw_unord:\n"
    "  sub $40, %rsp\n"
    "  movsd %xmm0, 0(%rsp)\n"
    "  movsd %xmm1, 8(%rsp)\n"
    "  fldl 0(%rsp)\n"
    "  fldl 8(%rsp)\n"
    "  fcomp %st(1)\n"
    "  fnstsw %ax\n"
    "  and $0x400, %ax\n"
    "  movzwl %ax, %eax\n"
    "  jz 1f\n"
    "  mov $7, %eax\n"
    "  jmp 2f\n"
    "1:\n"
    "  mov $3, %eax\n"
    "2:\n"
    "  fstp %st(0)\n"
    "  add $40, %rsp\n"
    "  ret\n"
)

BITS_BODY = (
    "sw_bits:\n"
    "  sub $40, %rsp\n"
    "  movsd %xmm0, 0(%rsp)\n"
    "  movsd %xmm1, 8(%rsp)\n"
    "  fldl 0(%rsp)\n"
    "  fldl 8(%rsp)\n"
    "  fcomp %st(1)\n"
    "  fstsw %ax\n"
    "  and $0x4700, %ax\n"
    "  movzwl %ax, %eax\n"
    "  fstp %st(0)\n"
    "  add $40, %rsp\n"
    "  ret\n"
)

MEM_BODY = (
    "sw_mem:\n"
    "  sub $40, %rsp\n"
    "  movsd %xmm0, 0(%rsp)\n"
    "  movsd %xmm1, 8(%rsp)\n"
    "  fldl 0(%rsp)\n"
    "  fldl 8(%rsp)\n"
    "  fcomp %st(1)\n"
    "  fnstsww 24(%rsp)\n"
    "  movzwl 24(%rsp), %eax\n"
    "  and $0x4700, %eax\n"
    "  fstp %st(0)\n"
    "  add $40, %rsp\n"
    "  ret\n"
)

POP_BODY = (
    "sw_pop:\n"
    "  sub $40, %rsp\n"
    "  movsd %xmm0, 0(%rsp)\n"
    "  movsd %xmm1, 8(%rsp)\n"
    "  movsd %xmm2, 16(%rsp)\n"
    "  fldl 0(%rsp)\n"
    "  fldl 8(%rsp)\n"
    "  fcomp %st(1)\n"
    "  fldl 16(%rsp)\n"
    "  fcomp %st(1)\n"
    "  fnstsw %ax\n"
    "  and $0x4700, %ax\n"
    "  movzwl %ax, %eax\n"
    "  fstp %st(0)\n"
    "  add $40, %rsp\n"
    "  ret\n"
)

ASM_TEXT = HEAD + UNORD_BODY + BITS_BODY + MEM_BODY + POP_BODY + TAIL
ASM_STRING = ASM_TEXT.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

FIXTURE = '#include <stdint.h>\n\n__asm__("%s");\n' % ASM_STRING

NAN = float("nan")
PAIRS = [(1.0, 2.0), (2.0, 1.0), (5.0, 5.0), (-3.0, -4.0),
         (NAN, 1.0), (1.0, NAN), (NAN, NAN)]
TRIPLES = [(3.0, 1.0, 2.0), (1.0, 3.0, 2.0), (2.0, 2.0, 2.0),
           (NAN, 1.0, 2.0), (2.0, 1.0, NAN)]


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
    """Decompile each fixture function; returns (rc, combined output)."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    rc = 0
    text = ""
    for name in FUNCS:
        cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB),
               "--func", name, "--strict", "--out", str(outdir)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True,
                              text=True, env=env)
        rc = rc or proc.returncode
        text += (proc.stdout or "") + (proc.stderr or "")
    return rc, text


def recompile(srcs: list, outdir: Path) -> Path:
    """Compile the emitted files back into one shared library."""
    lib = outdir / ("rec_word" + (".dll" if os.name == "nt" else ".so"))
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-fPIC", "-shared"] + extra + [
        "-o", str(lib)] + [str(p) for p in srcs] + ["-I", str(outdir)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-4000:] or "recompiling failed")
    return lib


def load(lib: Path, name: str, argc: int):
    """`name` from the library as a uint64-returning double-taking callable."""
    fn = getattr(ctypes.CDLL(str(lib)), name)
    fn.restype = ctypes.c_uint64
    fn.argtypes = [ctypes.c_double] * argc
    return lambda *args: int(fn(*[ctypes.c_double(a) for a in args]))


def main() -> int:
    """Lift the fixtures and compare every path against the original."""
    checks = 0
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, failures
        checks += 1
        if not ok:
            failures += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    def show(x: float) -> str:
        return "nan" if x != x else "%g" % x

    build()
    rec = OUT / "rec"
    if rec.exists():
        for old in rec.iterdir():
            old.unlink()
    rc, text = lift(rec)
    check("the status-word fixtures lift under --strict", rc == 0,
          text.strip().splitlines()[-1] if text.strip() else "")
    check("no unmodeled instruction", "Unmodeled" not in text,
          "an x87 op still fell out" if "Unmodeled" in text else "")

    srcs = sorted(p for p in rec.glob("*.c"))
    names = []
    for want in FUNCS:
        hits = [p for p in srcs if re.search(r"\b%s\s*\(" % want,
                                             p.read_text(encoding="utf-8",
                                                         errors="replace"))]
        check("%s emitted" % want, len(hits) == 1,
              ", ".join(p.name for p in srcs)[:200])
        names.extend(hits)
    if len(names) != len(FUNCS):
        print("\nresult: %d checks, %d failure(s)" % (checks, failures))
        return 1

    joined = "".join(p.read_text(encoding="utf-8", errors="replace")
                     for p in names)
    check("the status word is built from the comparison",
          bool(re.search(r"<<\s*0x?a\b", joined)) and "fpucw" not in joined,
          "still writes the control word" if "fpucw" in joined else joined[-200:])

    lib = recompile(srcs, rec)
    for name, argc in (("sw_unord", 2), ("sw_bits", 2), ("sw_mem", 2),
                       ("sw_pop", 3)):
        want = load(LIB, name, argc)
        got = load(lib, name, argc)
        cases = PAIRS if argc == 2 else TRIPLES
        for args in cases:
            label = "%s(%s) == 0x%x" % (
                name, ", ".join(show(a) for a in args), want(*args))
            check(label, want(*args) == got(*args),
                  "got 0x%x" % got(*args))

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())