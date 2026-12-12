"""
Limit checks.

Two promises the tool now keeps. A cut-short PE is refused instead of being
decompiled into confident nonsense, and `--timeout` actually stops the
structurer rather than being consulted once every sixty-four blocks. Both used
to pass silently, which is exactly why they are pinned here.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "limits"
TARGET = OUT / "limits.dll"
TRUNC = OUT / "truncated.dll"
SOURCE = OUT / "limits.c"
CASES = 24


def build() -> None:
    """Compile a DLL with one wide switch and one trivial export."""
    OUT.mkdir(parents=True, exist_ok=True)
    body = ["#include <stdint.h>", "",
            "__declspec(dllexport) int many_cases(int v) {",
            "    switch (v) {"]
    for i in range(CASES):
        body.append(f"    case {i}: return {i * 7 + 1};")
    body.append("    default: return -1;")
    body.append("    }")
    body.append("}")
    body.append("")
    body.append("__declspec(dllexport) int simple_add(int a, int b) { return a + b; }")
    SOURCE.write_text("\n".join(body) + "\n", encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O0", "-shared", "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")
    TRUNC.write_bytes(TARGET.read_bytes()[:1024])


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run `python -m binrestore` with the source tree on the path."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True, text=True,
                          errors="replace")


def compiles(path: Path, include: Path) -> tuple:
    """Compile one generated file with warnings as errors."""
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-Wall", "-Wextra", "-Werror", "-c", "-o", str(path) + ".o",
            "-I", str(include), str(path)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    return proc.returncode, (proc.stderr or proc.stdout or "").strip()


def main() -> int:
    """Run every check and report one line each."""
    build()
    checks = []

    info = run_cli(["info", str(TRUNC)])
    checks.append(("truncated info refused", info.returncode == 1))
    checks.append(("truncated info explains", "is truncated" in info.stderr))

    dec = run_cli(["dec", str(TRUNC)])
    checks.append(("truncated dec refused", dec.returncode == 1))

    forced = run_cli(["dec", str(TRUNC), "--ignore-truncated"])
    checks.append(("override decompiles", forced.returncode == 0))
    checks.append(("override keeps output", "{" in forced.stdout))

    diff = run_cli(["differ", str(TRUNC), "--rounds", "2"])
    checks.append(("truncated differ refused", diff.returncode == 1))

    good = run_cli(["info", str(TARGET)])
    checks.append(("valid image accepted", good.returncode == 0))

    tight = run_cli(["dec", str(TARGET), "--func", "many_cases",
                     "--timeout", "1e-9"])
    checks.append(("budget stop reported", tight.returncode == 0
                   and "budget was exhausted" in tight.stderr))
    checks.append(("budget stop marked", "time budget exhausted" in tight.stdout))
    checks.append(("budget stop drops body", tight.stdout.count("case 0x") == 0))

    roomy = run_cli(["dec", str(TARGET), "--func", "many_cases",
                     "--timeout", "30"])
    checks.append(("generous budget full", roomy.stdout.count("case 0x") >= CASES))
    checks.append(("generous budget quiet", "budget was exhausted" not in roomy.stderr))

    default = run_cli(["dec", str(TARGET), "--func", "many_cases"])
    checks.append(("no budget unchanged", default.stdout.count("case 0x")
                   == roomy.stdout.count("case 0x")))

    outdir = OUT / "cut"
    if outdir.exists():
        for f in outdir.iterdir():
            f.unlink()
    written = run_cli(["dec", str(TARGET), "--func", "many_cases",
                       "--timeout", "1e-9", "--out", str(outdir)])
    produced = sorted(outdir.glob("many_cases*.c"))
    checks.append(("truncated file written", written.returncode == 0
                   and len(produced) == 1))
    if produced:
        rc, log = compiles(produced[0], outdir)
        checks.append(("truncated file compiles", rc == 0))
        if rc != 0:
            print("    " + log.splitlines()[0] if log else "    no compiler log")

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
