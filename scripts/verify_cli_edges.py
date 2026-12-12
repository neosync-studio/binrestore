"""
CLI edge checks.

Two shapes that used to fail silently: disassembling an address that is not
inside an executable section returned success with no output, and `strings`
printed read-only blobs at full length, so a 5 KB literal produced a 5 KB
terminal line. This script pins both behaviors and keeps the short-string path
unchanged.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "cli_edges"
TARGET = OUT / "edges.dll"
SOURCE = OUT / "edges.c"
LONG = "Q" * 5000
SHORT = "short text here"


def build() -> None:
    """Compile a DLL with one 5 KB literal and one short literal."""
    OUT.mkdir(parents=True, exist_ok=True)
    SOURCE.write_text(
        "#include <stdint.h>\n"
        f'static const char long_text[] = "{LONG}";\n'
        f'static const char short_text[] = "{SHORT}";\n'
        "__declspec(dllexport) int read_long(unsigned a) { return (int)long_text[a & 1]; }\n"
        "__declspec(dllexport) int read_short(unsigned a) { return (int)short_text[a & 1]; }\n",
        encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O1", "-shared", "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run `python -m binrestore` with the source tree on the path."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True, text=True,
                          errors="replace")


def main() -> int:
    """Check the disassembly and string-listing edges."""
    checks = []
    build()
    dll = str(TARGET)

    good = run_cli(["dis", dll, "--addr", "0x180001000", "-c", "3"])
    empty = run_cli(["dis", dll, "--addr", "0xffffffffffffffff", "-c", "3"])
    data = run_cli(["dis", dll, "--addr", "0x180029088", "-c", "3"])

    checks.append(("dis works", good.returncode == 0 and "0x180001000:" in good.stdout))
    checks.append(("dis empty fails", empty.returncode == 1 and not empty.stdout))
    checks.append(("dis empty explains",
                   "no instructions" in empty.stderr
                   and "not mapped" in empty.stderr))
    checks.append(("dis decodes data bytes",
                   data.returncode == 0 and "0x180029" in data.stdout))

    default = run_cli(["strings", dll])
    capped = run_cli(["strings", dll, "--max-len", "40"])
    full = run_cli(["strings", dll, "--max-len", "0"])

    default_lines = default.stdout.splitlines()
    capped_lines = capped.stdout.splitlines()
    full_lines = full.stdout.splitlines()

    checks.append(("strings ok", default.returncode == 0 and "string(s)" in default.stdout))
    checks.append(("default capped",
                   max(len(line) for line in default_lines) < 260))
    checks.append(("default marks length", "(len=5000)" in default.stdout))
    checks.append(("explicit cap",
                   any(line.endswith("...  (len=5000)") for line in capped_lines)
                   and max(len(line) for line in capped_lines) < 100))
    checks.append(("cap keeps short strings", SHORT in capped.stdout))
    checks.append(("zero cap shows all",
                   any(line.count("Q") == len(LONG) for line in full_lines)))
    checks.append(("short strings untouched", "..." not in
                   [line for line in default_lines if SHORT in line][0]))

    help_text = run_cli(["strings", "--help"])
    checks.append(("cap documented", "--max-len" in help_text.stdout))

    neg = run_cli(["strings", dll, "--max-len", "-5"])
    checks.append(("negative cap rejected", neg.returncode == 2))
    checks.append(("negative cap explains", "must be zero or positive" in neg.stderr))

    explain = run_cli(["differ", dll, "--explain", "--rounds", "2", "--min-size", "8"])
    checks.append(("explain lists skips",
                   explain.returncode == 0 and "skipped :" in explain.stdout))
    checks.append(("explain shows a reason",
                   any(row.strip().startswith("0x") and "global" in row
                       for row in explain.stdout.splitlines())))
    checks.append(("explain documented",
                   "--explain" in run_cli(["differ", "--help"]).stdout))

    failures = 0
    for label, passed in checks:
        print(f"{'OK  ' if passed else 'FAIL'} {label}")
        failures += 0 if passed else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
