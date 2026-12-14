"""
`sar` shifts the sign bit in, `>>` on a `uint64_t` shifts zero in.

Signed division by a constant is the shape that exposes it. Compilers turn
`x / 7` into a multiply high, an arithmetic shift of the product, and a
correction built from the sign mask:

    movabs $0x4924924924924925,%rdx
    mov    %rdi,%rax
    imul   %rdx              ; rdx:rax = a * M, high half in rdx
    sar    %rdx              ; arithmetic, keep the sign
    sar    $0x3f,%rdi        ; rdi = -1 for a negative a, else 0
    mov    %rdx,%rax
    sub    %rdi,%rax

That last `sar` of the parameter by 63 is the sign mask. Lifted as `a1 >> 63`
it yields 1 instead of -1, so the correction goes the wrong way and the result
is off by two for every negative input -- `differ` caught it on a fixture and
reported `orig ...3e19` against `ours ...3e17`.

The fixture holds the four shapes that matter: signed divide, signed modulo,
a plain arithmetic shift, and a 32-bit `sar` (where the operand sits in the low
half of a 64-bit value and the sign bit is at 31). Each recovered function is
compared against the original library, loaded through ctypes, on inputs that
include negative values.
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

OUT = ROOT / "out" / "verify" / "sar"
SRC = OUT / "sar_fixture.c"
LIB = OUT / ("sar_fixture.dll" if os.name == "nt" else "sar_fixture.so")

FIXTURE = """/* built by scripts/verify_sar.py */
#include <stdint.h>

uint64_t sdiv7(uint64_t a) { return (uint64_t)((int64_t)a / 7); }
uint64_t srem7(uint64_t a) { return (uint64_t)((int64_t)a % 7); }
uint64_t asr5(uint64_t a) { return (uint64_t)((int64_t)a >> 5); }
uint64_t asr32(uint64_t a) { return (uint64_t)(int64_t)((int32_t)a >> 3); }
uint64_t shl3(uint64_t a) { return a << 3; }
uint64_t shr3(uint64_t a) { return a >> 3; }
"""

FUNCS = ("sdiv7", "srem7", "asr5", "asr32", "shl3", "shr3")

CASES = [
    0, 1, 7, 8, 13, 255,
    0xFFFFFFFFFFFFFFFF,               # -1
    0xFFFFFFFFFFFFFFF9,               # -7
    0x8000000000000000,               # INT64_MIN
    0xFFFFFFFF80000000,               # INT32_MIN widened
    0x7FFFFFFFFFFFFFFF,
    0x123456789ABCDEF0,
]


def cc_prefix() -> list:
    """Compiler command line, with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build() -> None:
    """Compile the fixture into a shared library."""
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-std=gnu11", "-O1", "-fPIC", "-shared"] + extra + [
        "-o", str(LIB), str(SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def lift(outdir: Path) -> tuple:
    """Decompile the fixture one named function at a time.

    `--all` would also walk the CRT code the linker folds into the image, which
    on Windows uses `tzcnt`; `--strict` then aborts on a function this test is
    not about. Naming the six functions keeps the scope on the shifts.
    """
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    out = []
    rc_all = 0
    for name in FUNCS:
        cmd = [sys.executable, "-m", "binrestore", "dec", str(LIB), "--func",
               name, "--strict", "--out", str(outdir)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                              env=env)
        rc_all = rc_all or proc.returncode
        out.append(proc.stdout or "")
        out.append(proc.stderr or "")
    return rc_all, "\n".join(out)


def recompile(sources: list, outdir: Path) -> Path:
    """Compile every emitted file into one library, warnings fatal."""
    lib = outdir / ("rec_sar" + (".dll" if os.name == "nt" else ".so"))
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-fPIC", "-shared"] + extra + [
        "-o", str(lib)] + [str(p) for p in sources] + ["-I", str(outdir)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "recompiling failed")
    return lib


def load(lib: Path, name: str):
    """Fetch an exported function as a uint64 -> uint64 callable."""
    fn = getattr(ctypes.CDLL(str(lib)), name)
    fn.restype = ctypes.c_uint64
    fn.argtypes = [ctypes.c_uint64]
    return lambda a: int(fn(ctypes.c_uint64(a)))


def main() -> int:
    """Lift the fixture and compare every shape against the original."""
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
    check("the fixture lifts under --strict", rc == 0,
          text.strip().splitlines()[-1] if text.strip() else "")
    check("nothing unmodeled", "Unmodeled" not in text,
          "a shift still fell out" if "Unmodeled" in text else "")

    sources = sorted(rec.glob("*.c"))
    check("one file per function", len(sources) >= len(FUNCS),
          "%d file(s)" % len(sources))

    joined = "".join(p.read_text(encoding="utf-8", errors="replace")
                     for p in sources)
    check("no bare `>>` left where the code asked for a sign fill",
          "__sar64(" in joined and "__sar32(" in joined,
          "sar was lifted as a logical shift")

    lib = recompile(sources, rec) if sources else None
    exact = 0
    bad = []
    if lib is not None:
        for name in FUNCS:
            try:
                want = load(LIB, name)
                got = load(lib, name)
            except AttributeError:
                bad.append("%s missing" % name)
                continue
            for a in CASES:
                if want(a) != got(a):
                    bad.append("%s(%#x): %#x != %#x" % (name, a, got(a), want(a)))
                    break
            else:
                exact += 1
    check("every shape agrees with the original", exact == len(FUNCS) and not bad,
          "; ".join(bad[:4]) or "%d/%d" % (exact, len(FUNCS)))

    negative = [a for a in CASES if a >> 63]
    check("the negatives are covered", len(negative) >= 3, "%d case(s)" % len(negative))

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())