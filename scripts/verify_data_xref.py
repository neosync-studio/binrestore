"""
Direct global read/write cross-reference checks.

The index is built from lifted Global nodes only, so a mov eax, [rip+...]
or mov [rip+...], eax becomes a read or write entry; an access through a
computed pointer must not appear.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc
from binrestore.pipeline import Decompiler

SOURCE = ROOT / "samples" / "verify" / "global_xref.c"
OUT = ROOT / "out" / "verify" / "global_xref"
TARGET = OUT / "global_xref.dll"


def build() -> None:
    """Compile the sample with direct global reads and writes."""
    OUT.mkdir(parents=True, exist_ok=True)
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O0", "-fPIC", "-shared", "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def main() -> int:
    """Build the index and check reads, writes and mapped-address filtering."""
    build()
    dec = Decompiler(str(TARGET))
    dec.analyze()
    refs = dec.data_xrefs()
    read_only = [addr for addr, ref in refs.items()
                 if "read_global" in ref["reads"]
                 and not ref["writes"]]
    written = [addr for addr, ref in refs.items()
               if "write_global" in ref["writes"]
               and "write_global" in ref["reads"]]
    filtered = all(dec.image.section_of(addr) is not None
                   or addr in dec.image.imports for addr in refs)
    hit = dec.find("read_global")
    single = dec.decompile(hit[0]) if hit else None
    if single:
        single_ok = bool(single.data_refs) and all(
            ref.addr in refs and "read_global" in refs[ref.addr]["reads"]
            for ref in single.data_refs)
    else:
        single_ok = False

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    target = written[0] if written else 0
    proc = subprocess.run(
        [sys.executable, "-m", "binrestore", "xref", str(TARGET),
         "--addr", hex(target), "--data"],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    auto = subprocess.run(
        [sys.executable, "-m", "binrestore", "xref", str(TARGET),
         "--addr", hex(target)],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    one = subprocess.run(
        [sys.executable, "-m", "binrestore", "dec", str(TARGET),
         "--func", "read_global"],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    checks = [
        ("read entry", bool(read_only)),
        ("write entry", bool(written)),
        ("mapped addresses only", filtered),
        ("single function refs", single_ok),
        ("xref --data runs", proc.returncode == 0),
        ("xref prints writes", "data writes" in proc.stdout),
        ("data target auto-scans", auto.returncode == 0
         and "data writes" in auto.stdout),
        ("dec prints refs", one.returncode == 0
         and "referenced globals:" in one.stdout),
    ]
    failures = 0
    for label, ok in checks:
        print(f"{'OK  ' if ok else 'FAIL'} {label}")
        failures += 0 if ok else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
