"""
Build the differential corpus
=============================
Compiles `scripts/diff_corpus.c` into a shared library that `binrestore differ` can
load, using whatever x86_64 compiler the machine has.

The corpus is eighteen small integer functions: switch, nested if, do/while,
rotates, mixed widths, div/mul pairs and sign extension. `differ` screens them,
calls the survivors with random inputs and compares the original against the
decompiled copy.

    python scripts/build_corpus.py
    python scripts/build_corpus.py -o build/corpus.dll
    BINRESTORE_CC=clang python scripts/build_corpus.py

Windows targets: `-target x86_64-windows-gnu` is passed when the compiler is zig,
so a Linux or macOS host produces the same PE the tool is being tested against.
"""

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from binrestore.diffexec import find_cc

SOURCE = os.path.join(ROOT, "scripts", "diff_corpus.c")


def main():
    """Compile the corpus; the exit code is the compiler's."""
    ap = argparse.ArgumentParser(description="build the differ corpus")
    ap.add_argument("-o", "--out", default=os.path.join(ROOT, "out", "diff_corpus.dll"))
    ap.add_argument("--cc", default="", help="compiler to use (default: auto-detect)")
    ap.add_argument("--target", default="x86_64-windows-gnu",
                    help="zig target triple (ignored for gcc/clang)")
    args = ap.parse_args()

    cc = find_cc(args.cc)
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", args.target]
    cmd += ["-O1", "-shared", "-o", args.out, SOURCE]

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    print(" ".join(cmd))
    proc = subprocess.run(cmd, cwd=ROOT)
    if proc.returncode == 0:
        print(f"wrote {args.out} ({os.path.getsize(args.out) / 1024:.0f} KB)")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
