"""
A conditional jump whose flags were set in another block.

`sub rcx, rdx; jle L; ...; L: jns M` is ordinary compiler output: the `jns`
reads the sign flag the `sub` left, and there is a whole block between them.
The lifter walks blocks in address order, so by the time it reaches `L` the
pending comparison belongs to whatever block happens to sit before it -- here
the positive arm, which ends in `jmp` and therefore cannot fall into `L` at
all. `L` used to be treated as the fallthrough of that arm, the comparison was
never restored from its real predecessor, and the `jns` came out as
`// [WARN] Unmodeled instruction:` -- the jump was dropped and control fell
through, which for `a == b` returns 101 instead of 1.

Two things are checked:

1. The lifted function reports no unmodeled instructions under `--strict`.
2. It computes what the original computes. Three inputs cover the three arms:
   greater, equal, less.

The block layout is the point of the fixture: nothing here is reachable by
fallthrough into the `jns`, so a lifter that assumes layout adjacency instead
of edges gets it wrong.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "cross_block_flags"
FIXTURE_SRC = OUT / "flags_fixture.c"
LIB = OUT / ("flags_fixture.dll" if os.name == "nt" else "flags_fixture.so")

ASM_ELF = (
    '__asm__(".text\\n.globl xbf\\n.type xbf, @function\\nxbf:\\n'
    ' mov $1, %eax\\n mov %rdi, %rcx\\n sub %rsi, %rcx\\n jle 1f\\n'
    ' add $10, %eax\\n jmp 2f\\n1:\\n jns 2f\\n add $100, %eax\\n2:\\n ret\\n'
    '.size xbf, .-xbf\\n");\n'
)
ASM_WIN = (
    '__asm__(".text\\n.globl xbf\\nxbf:\\n'
    ' mov $1, %eax\\n sub %rdx, %rcx\\n jle 1f\\n'
    ' add $10, %eax\\n jmp 2f\\n1:\\n jns 2f\\n add $100, %eax\\n2:\\n ret\\n");\n'
)

FIXTURE_C = "#include <stdint.h>\n\n" + (ASM_WIN if os.name == "nt" else ASM_ELF)

CASES = [(7, 3), (5, 5), (2, 9)]


def cc_prefix() -> list:
    """Compiler command line with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build_fixture() -> None:
    """Compile the assembly fixture into a shared library."""
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-O1", "-fno-stack-protector", "-fPIC", "-shared"] \
        + extra + ["-o", str(LIB), str(FIXTURE_SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-4000:] or "fixture build failed")


def lift(outdir: Path) -> str:
    """Decompile the fixture function, returning the combined CLI output."""
    cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB), "--func", "xbf",
           "--strict", "--out", str(outdir)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env=env)
    return f"rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"


def recompile(src: Path, outdir: Path) -> Path:
    """Compile one emitted file back into a shared library."""
    lib = outdir / ("rec_flags" + (".dll" if os.name == "nt" else ".so"))
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                         "-O1", "-fPIC", "-shared"] + extra + [
        "-o", str(lib), str(src), "-I", str(outdir)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-4000:] or "recompiling failed")
    return lib


def call(lib: Path, a: int, b: int) -> int:
    """Call `xbf` through ctypes and return the value."""
    fn = ctypes.CDLL(str(lib)).xbf
    fn.restype = ctypes.c_int64
    fn.argtypes = [ctypes.c_int64, ctypes.c_int64]
    return int(fn(a, b))


def main() -> int:
    """Lift the fixture and compare it against the original."""
    OUT.mkdir(parents=True, exist_ok=True)
    FIXTURE_SRC.write_text(FIXTURE_C)
    build_fixture()

    rec = OUT / "rec"
    if rec.exists():
        for old in rec.iterdir():
            old.unlink()
    text = lift(rec)
    checks = 0
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, failures
        checks += 1
        if not ok:
            failures += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    check("fixture lifts under --strict", text.startswith("rc=0"),
          text.splitlines()[-1] if text.strip() else "")
    check("no unmodeled instruction", "Unmodeled" not in text,
          "the jns still fell out" if "Unmodeled" in text else "")

    srcs = sorted(rec.glob("xbf_*.c"))
    check("lifted function emitted", len(srcs) == 1,
          ", ".join(p.name for p in sorted(rec.glob("*.c")))[:200])
    if srcs:
        lib = recompile(srcs[0], rec)
        for a, b in CASES:
            want = call(LIB, a, b)
            got = call(lib, a, b)
            check("xbf(%d, %d) == %d" % (a, b, want), want == got, "got %d" % got)

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())