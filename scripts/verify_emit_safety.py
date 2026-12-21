"""
Emitter safety checks.

Three shapes used to produce C the compiler refused: a float parameter read as
bits by an SSE bitwise instruction, a division by a constant zero, and a
recovered function returning a pointer into its own frame. The first broke type
checking (float & uint64_t), the second is a hard error, the third is
-Wreturn-stack-address under -Werror. Each case is decompiled, compiled and
checked for the construct that makes it build.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "emit_safety"
TARGET = OUT / "emit_safety.dll"
SOURCE = OUT / "emit_safety.c"

SOURCE_TEXT = """#include <stdint.h>
#include <immintrin.h>
#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

BR_EXPORT int bits_or(float a, float b)
{
    __m128 x = _mm_set_ss(a);
    __m128 y = _mm_set_ss(b);
    return _mm_cvtsi128_si32(_mm_castps_si128(_mm_or_ps(x, y)));
}

BR_EXPORT int div_zero(int x)
{
    return x / 0;
}

BR_EXPORT uint64_t frame_addr(void)
{
    volatile int local = 0;
    return (uint64_t)(uintptr_t)&local;
}
"""


def cc_command() -> list:
    """Compiler command line with the Windows target when zig is used."""
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build() -> None:
    """Compile the sample DLL the cases are recovered from."""
    OUT.mkdir(parents=True, exist_ok=True)
    SOURCE.write_text(SOURCE_TEXT, encoding="utf-8")
    cmd = cc_command() + ["-O0", "-fPIC", "-shared",
                          "-Wno-division-by-zero",
                          "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def run(args: list) -> subprocess.CompletedProcess:
    """Run the CLI with the source tree first on the path."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def compiles(path: Path) -> tuple:
    """Compile one generated file with warnings as errors."""
    cmd = cc_command() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                          "-I", str(OUT), "-c", "-o", str(path) + ".o",
                          str(path)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    return proc.returncode == 0, (proc.stderr or proc.stdout)


def one(name: str) -> tuple:
    """Decompile one export and return its text."""
    proc = run(["dec", str(TARGET), "--func", name, "--no-refs",
                "--out", str(OUT)])
    if proc.returncode != 0:
        return False, "dec failed: " + (proc.stderr or proc.stdout)
    files = sorted(OUT.glob(name + "*.c"))
    if not files:
        return False, "no output file for " + name
    return True, files[0].read_text(encoding="utf-8")


def main() -> int:
    """Run the checks and print a summary."""
    build()
    checks = []

    prelude = (OUT / "binrestore_prelude.h").read_text(encoding="utf-8") \
        if (OUT / "binrestore_prelude.h").exists() else ""
    if not prelude:
        run(["dec", str(TARGET), "--func", "bits_or", "--out", str(OUT)])
        prelude = (OUT / "binrestore_prelude.h").read_text(encoding="utf-8")
    checks.append(("prelude br_addr", "br_addr" in prelude))
    checks.append(("prelude br_zero", "br_zero" in prelude))

    ok, text = one("bits_or")
    checks.append(("bits_or decompiled", ok))
    if ok:
        direct = re.search(r"[&|^]\s*a[12]\b", text) is not None
        checks.append(("float param kept out of bitwise", not direct))
        built, log = compiles(sorted(OUT.glob("bits_or*.c"))[0])
        checks.append(("bits_or compiles", built))
        if not built:
            checks.append(("bits_or error", log.splitlines()[0] if log else "?"))

    ok, text = one("div_zero")
    checks.append(("div_zero decompiled", ok))
    if ok:
        checks.append(("constant divisor replaced", "br_zero()" in text))
        built, log = compiles(sorted(OUT.glob("div_zero*.c"))[0])
        checks.append(("div_zero compiles", built))
        if not built:
            checks.append(("div_zero error", log.splitlines()[0] if log else "?"))

    ok, text = one("frame_addr")
    checks.append(("frame_addr decompiled", ok))
    if ok:
        built, log = compiles(sorted(OUT.glob("frame_addr*.c"))[0])
        checks.append(("frame_addr compiles", built))
        if not built:
            checks.append(("frame_addr error",
                           log.splitlines()[0] if log else "?"))

    bad = 0
    for name, passed in checks:
        print(("OK   " if passed else "FAIL ") + name)
        bad += 0 if passed else 1
    print()
    print("result: %d passed / %d failed" % (len(checks) - bad, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
