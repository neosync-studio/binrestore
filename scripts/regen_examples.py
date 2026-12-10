"""
Regenerate the reference outputs
================================
Rewrites `examples/*.c` from the binaries they came from, so a release can diff
the new output against the checked-in copy. A function that suddenly loses five
lines is either a real simplification or five statements that stopped being
printed; the header line of each file says which function it is and how many
instructions it had.

    python scripts/regen_examples.py
    python scripts/regen_examples.py --dry-run

Only meaningful on Windows: the sources are `notepad.exe` and `winmm.dll`.
"""

import argparse
import io
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
EXAMPLES = os.path.join(ROOT, "examples")
SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")

SOURCES = {
    "notepad": os.path.join(SYSTEM32, "notepad.exe"),
    "winmm": os.path.join(SYSTEM32, "winmm.dll"),
}


def decompile(binary, func):
    """Return the CLI text for one function, or None when the call failed."""
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run([sys.executable, "-m", "binrestore", "dec", binary, "--func", func],
                          cwd=ROOT, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    if proc.returncode != 0 or not proc.stdout.strip():
        print(f"    failed: {(proc.stderr or '').strip()[:120]}")
        return None
    return proc.stdout


def main():
    """Walk examples/, work out which function each file holds, and rewrite it."""
    ap = argparse.ArgumentParser(description="regenerate examples/*.c")
    ap.add_argument("--dry-run", action="store_true", help="report without writing")
    args = ap.parse_args()

    if os.name != "nt":
        raise SystemExit("examples come from Windows system binaries; run this on Windows")

    changed = 0
    for name in sorted(os.listdir(EXAMPLES)):
        if not name.endswith(".c"):
            continue
        path = os.path.join(EXAMPLES, name)
        head = io.open(path, encoding="utf-8").read(400)
        m = re.search(r"// (\S+)\s+@ 0x([0-9a-f]+)", head)
        if not m:
            print(f"{name:24s} skipped, no header")
            continue
        func = m.group(1)
        binary = SOURCES.get(name.split("_")[0])
        if binary is None or not os.path.isfile(binary):
            print(f"{name:24s} skipped, source binary missing")
            continue
        text = decompile(binary, func)
        if text is None:
            continue
        old = io.open(path, encoding="utf-8").read()
        diff = len(text.splitlines()) - len(old.splitlines())
        if not args.dry_run:
            io.open(path, "w", encoding="utf-8", newline="\n").write(text)
        changed += 1
        print(f"{name:24s} {func:18s} {len(text.splitlines()):4d} lines ({diff:+d})")
    print(f"{changed} file(s) {'would be ' if args.dry_run else ''}rewritten")


if __name__ == "__main__":
    main()
