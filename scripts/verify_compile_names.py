"""
Names and declarations that have to survive -Werror.

Compiling the emitted C for a glibc binary failed on seven files, in two
classes:

1. A function whose symbol name is also a GCC builtin -- mempcpy, stpcpy,
   stpncpy -- because uint64_t mempcpy() is not a legal redeclaration and
   gcc answers with -Wbuiltin-declaration-mismatch. naming.c_ident now
   carries the set of names gcc reserves (GCC_BUILTIN_NAMES, measured, not
   guessed) and prefixes them like memcpy always was.
2. A function that calls setjmp. A local written after the call and read
   after the matching longjmp is exactly what -Wclobbered reports, and the
   honest answer is volatile: the value really can be reloaded from memory.
   The emitter now applies it when the rendered body calls one of the
   returns_twice functions.

The fixture defines the colliding symbols in inline assembly on purpose: a C
compiler refuses to define mempcpy itself, and the point is to hand the
lifter a symbol table entry with that name at its own address. Coff has no
.type / .size, so the assembly body differs per object format while the
symbol names do not.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc
from binrestore.loader import Image, Section
from binrestore.naming import GCC_BUILTIN_NAMES, c_ident
from binrestore.pipeline import Decompiler

OUT = ROOT / "out" / "verify" / "names"
FIXTURE_SRC = OUT / "names_fixture.c"
LIB = OUT / ("names_fixture.dll" if os.name == "nt" else "names_fixture.so")

BODIES = [
    ("mempcpy", 7),
    ("stpcpy", 3),
    ("stpncpy", 11),
]

ASM_ELF = "".join(
    '__asm__(".text\\n.globl %s\\n.type %s, @function\\n%s:\\n lea %d(%%rdi), '
    '%%rax\\n ret\\n.size %s, .-%s\\n");\n' % (n, n, n, v, n, n)
    for n, v in BODIES
)
ASM_WIN = "".join(
    '__asm__(".text\\n.globl %s\\n%s:\\n lea %d(%%rcx), %%rax\\n ret\\n");\n'
    % (n, n, v)
    for n, v in BODIES
)
ASM = ASM_WIN if os.name == "nt" else ASM_ELF

FIXTURE_C = (
    "#include <stdint.h>\n#include <setjmp.h>\n\n"
    + ASM
    + """
static jmp_buf br_buf;

__attribute__((noinline)) int64_t br_setjmpish(int64_t a, int64_t b)
{
    int64_t x = 0;
    int64_t y = a * 5;
    if (setjmp(br_buf) == 0) {
        x = y + b;
        longjmp(br_buf, 1);
    }
    return x + y;
}
"""
)


def cc_prefix() -> list:
    """Compiler command line with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build_fixture() -> None:
    """Compile the fixture into a shared library."""
    cmd = cc_prefix() + ["-O1", "-fno-stack-protector", "-fPIC", "-shared",
                         "-o", str(LIB), str(FIXTURE_SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-4000:] or "fixture build failed")


def decompile_all(outdir: Path) -> None:
    """Lift every function the fixture contains, tiny stubs included."""
    cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB),
           "--all", "--min-size", "0", "--out", str(outdir)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env=env)
    if proc.returncode != 0:
        raise SystemExit("decompiling the fixture failed:\n"
                         + (proc.stderr[-4000:] or proc.stdout[-4000:]))


def compile_one(src: Path, outdir: Path) -> str:
    """Compile one emitted file with the flags the compile gate uses."""
    obj = outdir / (src.stem + ".o")
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                         "-O1", "-c", str(src), "-I", str(outdir),
                         "-o", str(obj)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    obj.unlink(missing_ok=True)
    return "" if proc.returncode == 0 else (proc.stderr[-1200:]
                                            or "compiler failed")


def main() -> int:
    """Check the identifier table, then lift a fixture and compile the result."""
    OUT.mkdir(parents=True, exist_ok=True)
    checks = 0
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, failures
        checks += 1
        if not ok:
            failures += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    for name in ("mempcpy", "stpcpy", "stpncpy", "memcpy", "memmove", "abort",
                 "acos", "strlen", "memset", "sqrt"):
        check("c_ident(%s) is prefixed" % name,
              c_ident(name) == "x_" + name, c_ident(name))
    prefixed = [n for n in GCC_BUILTIN_NAMES if c_ident(n) != "x_" + n]
    check("every one of the %d reserved builtins is prefixed"
          % len(GCC_BUILTIN_NAMES), not prefixed, ", ".join(sorted(prefixed)))
    for name in ("sub_401000", "br_setjmpish", "main_hook"):
        check("c_ident(%s) untouched" % name, c_ident(name) == name,
              c_ident(name))
    check("prefixing is idempotent", c_ident(c_ident("mempcpy")) == "x_mempcpy",
          c_ident(c_ident("mempcpy")))

    data = Section(".rdata", 0x1000, 32, 0, 32, b"A" * 32)
    image = Image(path="sym.exe", fmt="PE", bits=64, arch="x64",
                  image_base=0, entry=0, sections=[data],
                  symbols={0x1000: "??_7__non_rtti_object@@6B@"})
    dec = object.__new__(Decompiler)
    dec.image = image
    dec._data_anchors = dec._build_data_anchors()
    anchor_name = dec._data_anchors[0][2] if dec._data_anchors else ""
    check("data anchor sanitizes a C++ symbol",
          anchor_name == "___7__non_rtti_object__6B_", anchor_name)
    aliases = dec.global_alias_map({0x1010: "g_1010"})
    check("interior alias uses the sanitized data anchor",
          aliases.get(0x1010) == ("___7__non_rtti_object__6B_", 0x10),
          str(aliases.get(0x1010)))

    FIXTURE_SRC.write_text(FIXTURE_C)
    build_fixture()

    rec = OUT / "rec"
    if rec.exists():
        for old in rec.iterdir():
            old.unlink()
    decompile_all(rec)

    names = {p.name for p in rec.glob("*.c")}
    for name, _ in BODIES:
        hit = [n for n in names if n.startswith("x_%s_" % name)]
        check("lifted %s under a prefixed name" % name, len(hit) == 1,
              ", ".join(sorted(names))[:200])
        plain = [n for n in names if n.startswith(name + "_")]
        check("no unprefixed %s file" % name, not plain, ", ".join(plain))

    setjmp_src = [n for n in names if n.startswith("br_setjmpish")]
    check("lifted the setjmp fixture", len(setjmp_src) == 1,
          ", ".join(sorted(names))[:200])
    if setjmp_src:
        text = (rec / setjmp_src[0]).read_text()
        check("setjmp fixture declares volatile locals",
              "volatile uint64_t" in text, "no volatile in the output")

    for name, _ in BODIES:
        for path in sorted(rec.glob("x_%s_*.c" % name)):
            err = compile_one(path, rec)
            check("compiles %s" % path.name, not err, err)
    for path in sorted(rec.glob("br_setjmpish_*.c")):
        err = compile_one(path, rec)
        check("compiles %s" % path.name, not err, err)

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())