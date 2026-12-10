"""
Smoke test
==========
Runs every documented subcommand once and reports whether it produced output.

The point is not to validate the decompiler (selftest does that) but to catch the
embarrassing class of breakage: a command that raises on import, a flag that was
renamed, a path that only worked on the machine it was written on. Run it after
touching `cli.py` or anything in the loader.

Windows uses notepad.exe when it is there; every other host falls back to the
bundled raw sample, so the same command runs in CI without any system file.

    python scripts/smoke.py
    python scripts/smoke.py --portable
    python scripts/smoke.py --corpus out/diff_corpus.dll
"""

import argparse
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
WINDOWS_TARGET = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                              "System32", "notepad.exe")
RAW_SAMPLE = os.path.join(ROOT, "samples", "loop.bin")
RAW_ARGS = ["--mode", "raw", "--base", "0x1000", "--bits", "64"]


def child_env():
    """Environment that makes `python -m binrestore` resolve to this checkout."""
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run(args):
    """Run one CLI invocation and return (returncode, stdout, stderr)."""
    proc = subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=ROOT, env=child_env(), capture_output=True,
                          text=True, encoding="utf-8", errors="replace")
    return proc.returncode, proc.stdout, proc.stderr


def windows_cases(target, batch):
    """Commands that need a real PE with a known layout."""
    return [
        ("info", ["info", target]),
        ("funcs", ["funcs", target, "-n", "5"]),
        ("dis", ["dis", target, "--addr", "0x140001000", "-c", "5"]),
        ("dec func", ["dec", target, "--func", "sub_140001cb4"]),
        ("strings", ["strings", target, "--min", "8"]),
        ("xref", ["xref", target, "--addr", "0x1400270f0"]),
        ("graph", ["graph", target, "--func", "sub_140001cb4"]),
        ("dec all", ["dec", target, "--all", "-n", "20", "--out", batch]),
    ]


def raw_cases(target, batch):
    """The same commands against the bundled sample: no host files involved."""
    return [
        ("info", ["info", target] + RAW_ARGS),
        ("funcs", ["funcs", target, "-n", "5"] + RAW_ARGS),
        ("dis", ["dis", target, "--addr", "0x1000", "-c", "5"] + RAW_ARGS),
        ("dec func", ["dec", target] + RAW_ARGS),
        ("strings", ["strings", target, "--min", "4"] + RAW_ARGS),
        ("xref", ["xref", target, "--addr", "0x1000"] + RAW_ARGS),
        ("graph", ["graph", target] + RAW_ARGS),
        ("dec all", ["dec", target, "--all", "-n", "5", "--min-size", "0",
                     "--out", batch] + RAW_ARGS),
    ]


def main():
    """Pick a target, run the command list, print one line per command."""
    ap = argparse.ArgumentParser(description="run every subcommand once")
    ap.add_argument("--target", default="", help="file to test with")
    ap.add_argument("--portable", action="store_true",
                    help="use the bundled raw sample even when notepad.exe exists")
    ap.add_argument("--corpus", default=os.path.join(ROOT, "out", "diff_corpus.dll"),
                    help="shared library for the differ case (skipped when absent)")
    args = ap.parse_args()

    if args.target:
        target = args.target
        raw = not target.lower().endswith((".exe", ".dll"))
    elif args.portable or not os.path.isfile(WINDOWS_TARGET):
        target, raw = RAW_SAMPLE, True
    else:
        target, raw = WINDOWS_TARGET, False
    if not os.path.isfile(target):
        raise SystemExit(f"no binary to test with: {target} missing")

    batch = os.path.join(tempfile.mkdtemp(prefix="binrestore_smoke_"), "batch")
    cases = [("--help", ["--help"])]
    cases += raw_cases(target, batch) if raw else windows_cases(target, batch)
    cases.append(("selftest", ["selftest"]))
    if os.path.isfile(args.corpus):
        cases.insert(9, ("differ", ["differ", args.corpus, "-n", "0", "--rounds", "8"]))

    print(f"{'command':11s} {'rc':>3s} {'out':>7s}  first line")
    failed = 0
    for name, argv in cases:
        rc, out, err = run(argv)
        line = next((l for l in out.splitlines() if l.strip()), "")
        ok = rc == 0 and bool(line)
        failed += 0 if ok else 1
        print(f"{name:11s} {rc:3d} {len(out):7d}  {line[:60]}")
        if not ok:
            tail = (err.strip().splitlines() or [""])[-1]
            print(f"    stderr: {tail[:100]}")

    for name in os.listdir(ROOT):
        if name.startswith("cfg_") and name.endswith(".dot"):
            os.remove(os.path.join(ROOT, name))
    print("\n" + ("FAILED" if failed else "ALL OK") + f" ({len(cases) - failed}/{len(cases)})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
