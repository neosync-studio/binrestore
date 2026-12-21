"""
Compile stack_probe.c for SysV and Win64 and check the recovered signatures.

The checks separate four cases:

    register-only   a function with four or fewer Win64 / six or fewer SysV
                    integer arguments must not grow a stack parameter
    stack tail      the fifth Win64 and seventh SysV integer argument must
                    appear as a typed parameter at the right slot
    locals          a local frame must not be mistaken for an incoming
                    stack argument
    leaf frames     the same source is compiled at -O0 (rbp frame) and at
                    -O2 -fomit-frame-pointer (rsp-only leaf); signatures must
                    agree, including a leaf with locals and a leaf with a
                    branch
    floating point  scalar double/float arguments must be typed as such,
                    both when the stack slot is read by movsd/movss and when
                    a mixed integer/SSE signature puts the float late

Usage:

    python scripts/verify_stack.py
    python scripts/verify_stack.py --work out/verify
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

SRC = ROOT / "samples" / "verify" / "stack_probe.c"

TARGETS = {
    "sysv": ("x86_64-linux-gnu", "stack_probe.so"),
    "win64": ("x86_64-windows-gnu", "stack_probe.dll"),
}

EXPECT = {
    "sysv": {
        "five": ("uint32_t five(uint64_t a1, uint64_t a2, uint64_t a3, "
                 "uint64_t a4, uint64_t a5) {", False),
        "seven": ("uint32_t seven(uint64_t a1, uint64_t a2, uint64_t a3, "
                  "uint64_t a4, uint64_t a5, uint64_t a6, uint32_t a7) {", True),
        "local_only": ("uint32_t local_only(uint64_t a1) {", False),
        "five_local": ("uint32_t five_local(uint64_t a1, uint64_t a2, uint64_t a3, "
                       "uint64_t a4, uint64_t a5) {", False),
        "five_byte": ("uint32_t five_byte(uint64_t a1, uint64_t a2, uint64_t a3, "
                      "uint64_t a4, uint64_t a5) {", False),
        "five_short": ("uint32_t five_short(uint64_t a1, uint64_t a2, uint64_t a3, "
                       "uint64_t a4, uint64_t a5) {", False),
        "leaf_local": ("uint32_t leaf_local(uint64_t a1) {", False),
        "leaf_branch": ("uint32_t leaf_branch(uint64_t a1) {", False),
        "nine_double": ("double nine_double(double a1, double a2, double a3, "
                        "double a4, double a5, double a6, double a7, double a8, "
                        "double a9) {", True),
        "nine_float": ("float nine_float(float a1, float a2, float a3, "
                       "float a4, float a5, float a6, float a7, float a8, "
                       "float a9) {", True),
        "mixed7": ("double mixed7(uint64_t a1, uint64_t a2, uint64_t a3, "
                   "uint64_t a4, uint64_t a5, uint64_t a6, double a7) {", False),
        "local_double": ("double local_double(uint64_t a1) {", False),
    },
    "win64": {
        "five": ("uint32_t five(uint64_t a1, uint64_t a2, uint64_t a3, "
                 "uint64_t a4, uint32_t a5) {", False),
        "seven": ("uint32_t seven(uint64_t a1, uint64_t a2, uint64_t a3, "
                  "uint64_t a4, uint32_t a5, uint32_t a6, uint32_t a7) {", False),
        "local_only": ("uint32_t local_only(uint64_t a1) {", False),
        "five_local": ("uint32_t five_local(uint64_t a1, uint64_t a2, uint64_t a3, "
                       "uint64_t a4, uint32_t a5) {", False),
        "five_byte": ("uint32_t five_byte(uint64_t a1, uint64_t a2, uint64_t a3, "
                      "uint64_t a4, uint8_t a5) {", False),
        "five_short": ("uint32_t five_short(uint64_t a1, uint64_t a2, uint64_t a3, "
                       "uint64_t a4, uint16_t a5) {", False),
        "leaf_local": ("uint32_t leaf_local(uint64_t a1) {", False),
        "leaf_branch": ("uint32_t leaf_branch(uint64_t a1) {", False),
        "nine_double": ("double nine_double(double a1, double a2, double a3, "
                        "double a4, double a5, double a6, double a7, double a8, "
                        "double a9) {", False),
        "nine_float": ("float nine_float(float a1, float a2, float a3, "
                       "float a4, float a5, float a6, float a7, float a8, "
                       "float a9) {", False),
        "mixed7": ("double mixed7(uint64_t a1, uint64_t a2, uint64_t a3, "
                   "uint64_t a4, uint32_t a5, uint32_t a6, double a7) {", False),
        "local_double": ("double local_double(uint64_t a1) {", False),
    },
}


def zig_prefix() -> list:
    """Command prefix for zig cc, preferring a system zig executable."""
    zig = shutil.which("zig")
    if zig:
        return [zig, "cc"]
    return [sys.executable, "-m", "ziglang", "cc"]


def build(triple: str, dest: Path, flags: list[str]) -> None:
    """Compile the probe with zig cc and the requested optimisation flags."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if "windows" in triple:
        # Windows x64 omits frame pointers at -O2 by default; passing the
        # flag explicitly makes some zig cc versions loop in the optimizer.
        flags = [f for f in flags if f != "-fomit-frame-pointer"]
    cmd = zig_prefix() + ["-target", triple,
           *flags, "-shared", "-fPIC", "-fno-sanitize=all",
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
    builds = (
        ("O0", ["-O0"]),
        ("O2", ["-O2", "-fomit-frame-pointer", "-fno-inline"]),
    )
    for abi, (triple, name) in TARGETS.items():
        for label, flags in builds:
            dest = work / "stack" / f"{label}_{name}"
            build(triple, dest, flags)
            dec = Decompiler(str(dest))
            dec.analyze()
            for func, (want, want_note) in EXPECT[abi].items():
                hits = dec.find(func)
                if not hits:
                    rows.append((f"{abi}-{label}", func, "<missing>", "FAIL"))
                    fails += 1
                    continue
                code = dec.decompile(hits[0]).code
                got = signature(code)
                has_note = "stack argument numbering" in code
                ok = got == want and has_note == want_note and "WARN" not in code
                rows.append((f"{abi}-{label}", func, got, "PASS" if ok else "FAIL"))
                if not ok:
                    fails += 1
                    if has_note != want_note:
                        print(f"  note mismatch in {abi}-{label}/{func}: {has_note}")

    print(f"{'abi':<11}{'function':<16}{'signature':<100}verdict")
    for abi, func, got, verdict in rows:
        print(f"{abi:<11}{func:<16}{got:<100}{verdict}")
    print()
    if fails:
        print(f"{fails} of {len(rows)} stack-argument checks failed")
        return 1
    print(f"ALL OK ({len(rows)}/{len(rows)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
