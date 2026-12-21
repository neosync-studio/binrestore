"""
Regression check for the dense control-flow jump table.

The sample forces a real table by giving every case a distinct arithmetic
body. -O0 keeps the table and the guard; the old resolver lost the table
when the index was copied through a temporary register and a frame slot.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc
from binrestore.pipeline import Decompiler

SOURCE = ROOT / "samples" / "verify" / "dense_switch.c"
OFFSET_SOURCE = ROOT / "samples" / "verify" / "dense_switch_offset.c"
NEGATIVE_SOURCE = ROOT / "samples" / "verify" / "switch_negatives.c"
SINGLE_SOURCE = ROOT / "samples" / "verify" / "single_block_switch.c"
OUT = ROOT / "out" / "verify" / "switch"
TARGET = OUT / "dense_switch_o0.dll"
OFFSET_TARGET = OUT / "dense_switch_offset_o0.dll"
NEGATIVE_TARGET = OUT / "switch_negatives_o0.dll"
SINGLE_TARGET = OUT / "single_block_switch_o0.dll"


def build(source: Path, target: Path) -> None:
    """Compile one sample into a PE with a real jump table."""
    OUT.mkdir(parents=True, exist_ok=True)
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O0", "-fPIC", "-shared", "-o", str(target), str(source)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def cases(target: Path, name: str) -> str:
    """Return the pseudo-C body for one exported sample function."""
    dec = Decompiler(str(target))
    dec.analyze()
    hit = dec.find(name)
    if not hit:
        raise SystemExit(f"{name} not found")
    return dec.decompile(hit[0]).code


def main() -> int:
    """Decompile dense switches and require structured Switch nodes."""
    build(SOURCE, TARGET)
    build(OFFSET_SOURCE, OFFSET_TARGET)
    build(NEGATIVE_SOURCE, NEGATIVE_TARGET)
    build(SINGLE_SOURCE, SINGLE_TARGET)
    code = cases(TARGET, "dense_pick")
    offset_code = cases(OFFSET_TARGET, "offset_pick")
    sparse_code = cases(NEGATIVE_TARGET, "sparse_pick")
    data_code = cases(NEGATIVE_TARGET, "data_pick")
    single_code = cases(SINGLE_TARGET, "single_block_pick")
    offset_single = cases(SINGLE_TARGET, "offset_single_block_pick")
    call_single = cases(SINGLE_TARGET, "call_single_block_pick")
    checks = [
        ("switch present", "switch (" in code),
        ("case 0", "case 0x0:" in code),
        ("case 9", "case 0x9:" in code),
        ("no raw indirect dispatch", "(*(br_fn)" not in code),
        ("non-zero base switch", "switch (" in offset_code),
        ("non-zero base case 9", "case 0x9:" in offset_code),
        ("sparse cases stay if chain", "switch (" not in sparse_code),
        ("data table stays a load", "switch (" not in data_code),
        ("single block switch", "switch (" in single_code),
        ("single block case body", "case 0x0:" in single_code
         and "= 0xb;" in single_code and single_code.count("goto loc_") == 1),
        ("single block offset", "switch (" in offset_single
         and "case 0x9:" in offset_single and offset_single.count("goto loc_") == 1),
        ("single block call", "switch (" in call_single
         and ("sub_" in call_single or "switch_call_sink(" in call_single)
         and call_single.count("goto loc_") == 1),
    ]
    failures = 0
    for label, ok in checks:
        print(f"{'OK  ' if ok else 'FAIL'} {label}")
        failures += 0 if ok else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
