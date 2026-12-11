"""
Run binrestore against one binary and print the whole transcript.

The CLI is subcommand based, so the shape is:

    python test_run.py <binary>
    python test_run.py --cmd info <binary>
    python test_run.py --cmd dec <binary> --func greet --asm

With no subcommand it runs `dec --all -n 3` and prints pseudo C for the first
few functions. The module is started with `-m binrestore`, so no installed
console script is required.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def build_command(bin_path: Path, sub: str, extra: list[str]) -> tuple[list[str], dict[str, str]]:
    """Assemble the argv and the environment that points at src/."""
    env = dict(os.environ)
    src = str(ROOT / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    cmd = [sys.executable, "-m", "binrestore", sub, str(bin_path), *extra]
    return cmd, env


def run_binrestore(bin_path: str, sub: str, extra: list[str], timeout: int, expect: int = 0) -> int:
    """Execute one command and report stdout, stderr and the exit code."""
    path = Path(bin_path).expanduser()
    if not path.exists():
        print(f"[FAIL] no such file: {path}")
        return 2

    cmd, env = build_command(path, sub, extra)
    print(f"[file] {path}  ({path.stat().st_size} bytes)")
    print(f"[cmd ] {' '.join(cmd)}")
    print("-" * 72)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"[FAIL] timed out after {timeout}s")
        return 3

    print("[stdout]")
    print(proc.stdout.rstrip() or "(empty)")
    print("\n[stderr]")
    print(proc.stderr.rstrip() or "(empty)")
    print("-" * 72)
    print(f"return code: {proc.returncode}")
    if proc.returncode == expect:
        print("[OK] exit code as expected")
        return 0
    print(f"[FAIL] expected exit {expect}, got {proc.returncode}")
    return 1


def main(argv: list[str]) -> int:
    """Parse the tiny argument list and dispatch."""
    if not argv:
        print("usage: python test_run.py [--cmd <sub>] [--expect N] <binary> [options]")
        print("default: dec --all -n 3, i.e. pseudo C for a few functions")
        return 2
    args = list(argv)
    sub = "dec"
    if args[0] in ("--cmd", "-c"):
        if len(args) < 3:
            print("--cmd needs a subcommand and a file")
            return 2
        sub = args[1]
        args = args[2:]
    timeout = 120
    expect = 0
    if "--timeout" in args:
        idx = args.index("--timeout")
        timeout = int(args[idx + 1])
        del args[idx:idx + 2]
    if "--expect" in args:
        idx = args.index("--expect")
        expect = int(args[idx + 1])
        del args[idx:idx + 2]
    extra = args[1:]
    if sub == "dec" and not any(a in extra for a in ("--all", "--func", "--addr", "--out")):
        extra = ["--all", "-n", "3", *extra]
    return run_binrestore(args[0], sub, extra, timeout, expect)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
