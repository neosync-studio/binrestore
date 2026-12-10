r"""
compile_gate
============
Compile gate: decompile real binaries and compile every emitted .c file.

This is the check behind the "output is valid C" claim. It is not part of
`binrestore selftest` because it needs a C compiler; run it on a machine that has
gcc, clang or zig, and it fails loudly if any generated file does not compile.

    python scripts/compile_gate.py C:\Windows\System32\notepad.exe -n 300
    python scripts/compile_gate.py <dll> <dll> -n 200 --cc "zig cc"
    python scripts/compile_gate.py <dll> -n 100 --no-werror      # keep warnings

Warnings count as failures by default: with `-Wall -Wextra -Werror` the current
corpora build clean -- msvcrt.dll 1521 files, ucrtbase.dll 1201, kernel32.dll
801, advapi32.dll 601, and two Linux executables built by the same compiler
(43 + 48 files) -- and anything that stops being clean is a regression worth
seeing. An ELF pair is made with zig itself:

    zig cc -target x86_64-linux-musl -O1 t.c -o t64.elf
    zig cc -target x86-linux-musl   -O1 t.c -o t32.elf
    python scripts/compile_gate.py t64.elf t32.elf -n 500

No `-fno-builtin` here on purpose -- the emitted code has to survive a compiler
that knows what `strspn` is.
"""
from __future__ import annotations

import argparse
import glob
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from binrestore.cli import main as cli_main


def find_cc(explicit: str) -> str:
    """Pick a C compiler: the argument, then gcc/clang/cc, then the zig wheel."""
    if explicit:
        return explicit
    for cand in ("gcc", "clang", "cc"):
        if shutil.which(cand):
            return cand
    try:
        out = subprocess.run([sys.executable, "-m", "ziglang", "cc", "--version"],
                             capture_output=True, text=True, timeout=30)
        if out.returncode == 0:
            return f"{sys.executable} -m ziglang cc"
    except Exception:
        pass
    raise SystemExit("no C compiler found: install gcc/clang or `pip install ziglang`")


def emit(binary: str, outdir: str, limit: int) -> int:
    """Decompile a binary into a folder, returning the CLI exit code."""
    argv = ["dec", binary, "--all", "-n", str(limit), "--out", outdir]
    try:
        cli_main(argv)
    except SystemExit as exc:
        if exc.code not in (0, None):
            return exc.code or 1
    return 0


def main(argv) -> int:
    """Run the gate over every binary on the command line."""
    ap = argparse.ArgumentParser(description="compile every emitted .c")
    ap.add_argument("binaries", nargs="+", help="PE/ELF files to decompile")
    ap.add_argument("-n", "--limit", type=int, default=300, help="functions per binary")
    ap.add_argument("--cc", default="", help="compiler command line, e.g. \"zig cc\"")
    ap.add_argument("--keep", action="store_true", help="keep the generated sources")
    ap.add_argument("--no-werror", action="store_true", help="report warnings, do not fail on them")
    args = ap.parse_args(argv)

    cc = find_cc(args.cc)
    root = tempfile.mkdtemp(prefix="binrestore_gate_") if not args.keep else os.path.join(
        os.getcwd(), "gate_out")
    if args.keep and os.path.isdir(root):
        shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root, exist_ok=True)

    flags = ["-std=gnu11", "-Wall", "-Wextra"]
    if not args.no_werror:
        flags.append("-Werror")
    total = failed = 0
    for binary in args.binaries:
        tag = os.path.splitext(os.path.basename(binary))[0]
        outdir = os.path.join(root, tag)
        os.makedirs(outdir, exist_ok=True)
        t0 = time.time()
        emit(binary, outdir, args.limit)
        files = sorted(glob.glob(os.path.join(outdir, "*.c")))
        bad = 0
        for f in files:
            obj = os.path.join(root, "_obj.o")
            cmd = cc.split() + flags + ["-I", outdir, "-c", "-o", obj, f]
            p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
            if p.returncode != 0:
                bad += 1
                if bad <= 3:
                    print("  FAIL %s" % os.path.basename(f))
                    print("\n".join("    " + l for l in p.stderr.strip().splitlines()[:4]))
        total += len(files)
        failed += bad
        print("%-14s %4d files  %3d failed  %5.1fs" % (tag, len(files), bad, time.time() - t0))

    if not args.keep:
        shutil.rmtree(root, ignore_errors=True)
    print("\n%s: %d file(s), %d failed" % ("FAIL" if failed else "OK", total, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
