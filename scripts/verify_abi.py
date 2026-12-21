"""
Compile one C file twice -- SysV ELF and Win64 PE -- and check the recovered
signatures follow the calling convention of each container.

The point is the argument registers, not the bodies:

    sysv   rdi/rsi/... are arguments, float arguments arrive in xmm0...
    win64  rcx/rdx/r8/r9 are arguments, xmm0..3 are float arguments
    raw    no container, so the lifter votes from the first argument register
           the function reads (rdi before a write means SysV)

Usage:

    python scripts/verify_abi.py
    python scripts/verify_abi.py --work out/verify
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from binrestore.pipeline import Decompiler

SRC = ROOT / "samples" / "verify" / "abi_probe.c"

TARGETS = {
    "sysv": ("x86_64-linux-gnu", "abi_probe.so"),
    "win64": ("x86_64-windows-gnu", "abi_probe.dll"),
}

EXPECT = {
    "sysv": {
        "sum_to": "uint64_t sum_to(uint64_t a1) {",
        "half": "double half(double a1) {",
        "mix": "uint32_t mix(uint64_t a1, double a2) {",
        "flip": "double flip(double a1, uint64_t a2) {",
        "widen": "uint64_t widen(uint64_t a1, uint64_t a2) {",
    },
    "win64": {
        "sum_to": "uint64_t sum_to(uint64_t a1) {",
        "half": "double half(double a1) {",
        "mix": "uint32_t mix(uint64_t a1, double a2) {",
        "flip": "double flip(double a1, uint64_t a2) {",
        "widen": "uint32_t widen(uint64_t a1, uint64_t a2) {",
    },
}


def zig_prefix() -> list:
    """Command prefix for zig cc, preferring a system zig executable."""
    zig = shutil.which("zig")
    if zig:
        return [zig, "cc"]
    return [sys.executable, "-m", "ziglang", "cc"]


def build(triple: str, dest: Path) -> None:
    """Compile the probe with zig cc; sanitizers off keeps the code readable."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = zig_prefix() + ["-target", triple,
           "-O0", "-shared", "-fPIC", "-fno-sanitize=all",
           "-o", str(dest), str(SRC)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"zig cc failed for {triple}:\n{proc.stderr[-2000:]}")


def signature(code: str) -> str:
    """First non-indented ... { line: the emitted function header."""
    for line in code.splitlines():
        stripped = line.strip()
        if stripped.endswith("{") and "(" in stripped and not line.startswith(" "):
            return stripped
    return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=str(ROOT / "out" / "verify"))
    args = ap.parse_args()
    work = Path(args.work)
    if not SRC.exists():
        raise SystemExit(f"sample not found: {SRC}")

    rows = []
    fails = 0
    for abi, (triple, name) in TARGETS.items():
        dest = work / "abi" / name
        build(triple, dest)
        dec = Decompiler(str(dest))
        dec.analyze()
        for func, want in EXPECT[abi].items():
            hits = dec.find(func)
            if not hits:
                rows.append((abi, func, "<missing>", "FAIL"))
                fails += 1
                continue
            code = dec.decompile(hits[0]).code
            got = signature(code)
            warned = "WARN" in code
            ok = got == want and not warned
            rows.append((abi, func, got, "PASS" if ok else "FAIL"))
            if not ok:
                fails += 1
                if warned:
                    print(f"  warning present in {abi}/{func}")

    print(f"{'abi':<7}{'function':<10}{'signature':<52}verdict")
    for abi, func, got, verdict in rows:
        print(f"{abi:<7}{func:<10}{got:<52}{verdict}")
    print()
    if fails:
        print(f"{fails} of {len(rows)} ABI checks failed")
        return 1
    print(f"ALL OK ({len(rows)}/{len(rows)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
