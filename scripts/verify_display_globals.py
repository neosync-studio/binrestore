"""
Display-string naming checks.

The raw global key must stay g_<address> in IR and in the internal maps;
only the rendered C identifier changes. The generated globals file must use the
same display names as the function body.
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

SOURCE = ROOT / "samples" / "verify" / "display_strings.c"
OUT = ROOT / "out" / "verify" / "display_strings"
TARGET = OUT / "display_strings.dll"
GLOBALS = OUT / "c" / "binrestore_globals.c"


def build() -> None:
    """Compile the sample with a read-only string section."""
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
    """Check display names in the body, internal keys and globals file."""
    build()
    dec = Decompiler(str(TARGET))
    dec.analyze()
    hit = dec.find("strings_demo")
    if not hit:
        raise SystemExit("strings_demo not found")
    body = dec.decompile(hit[0]).code
    mutable_hit = dec.find("mutable_demo")
    mutable = dec.decompile(mutable_hit[0]).code if mutable_hit else ""
    mapping = dec.image.display_globals
    ascii_raw = next((raw for raw, shown in mapping.items()
                      if shown.startswith("str_")), "")
    wide_raw = next((raw for raw, shown in mapping.items()
                     if shown.startswith("wstr_")), "")
    has_ascii = bool(ascii_raw) and ascii_raw not in body
    has_wide = bool(wide_raw) and wide_raw not in body

    globals_out = OUT / "c"
    if globals_out.exists():
        for path in globals_out.glob("*"):
            path.unlink()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "binrestore", "dec", str(TARGET),
         "--func", "strings_demo", "--out", str(globals_out)],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    cli = subprocess.run(
        [sys.executable, "-m", "binrestore", "dec", str(TARGET),
         "--func", "strings_demo"],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    globals_text = GLOBALS.read_text(encoding="utf-8") if GLOBALS.exists() else ""
    checks = [
        ("display map populated", bool(mapping)),
        ("raw key unchanged", bool(ascii_raw) and ascii_raw.startswith("g_")),
        ("ascii renamed", has_ascii and mapping.get(ascii_raw, "") in body),
        ("wide renamed", has_wide and mapping.get(wide_raw, "") in body),
        ("globals command", proc.returncode == 0),
        ("globals declaration", f"unsigned char {mapping.get(ascii_raw, '')}["
         in globals_text and " = {" in globals_text),
        ("no raw string declaration", f"unsigned char {ascii_raw}[" not in globals_text),
        ("writable global untouched", "str_" not in mutable
         and "wstr_" not in mutable
         and ("g_" in mutable or "extern unsigned char" in mutable)),
        ("string contents in refs", cli.returncode == 0
         and "hello from rdata" in cli.stdout and "wide hello" in cli.stdout),
    ]
    failures = 0
    for label, ok in checks:
        print(f"{'OK  ' if ok else 'FAIL'} {label}")
        failures += 0 if ok else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
