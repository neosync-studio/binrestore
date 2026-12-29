"""
Smoke test
==========
Runs every documented subcommand once and reports whether it produced output.

The point is not to validate the decompiler (selftest does that) but to catch the
embarrassing class of breakage: a command that raises on import, a flag that was
renamed, a path that only worked on the machine it was written on. Run it after
touching cli.py or anything in the loader.

Windows uses notepad.exe when it is there; every other host falls back to the
bundled raw sample, so the same command runs in CI without any system file.

    python scripts/smoke.py
    python scripts/smoke.py --portable
    python scripts/smoke.py --corpus out/diff_corpus.dll
    python scripts/smoke.py --installed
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


def child_env(installed=False):
    """Environment that makes python -m binrestore resolve to this checkout.

    With installed, the checkout is taken off the path so the interpreter
    resolves whatever wheel is installed in the environment instead.
    """
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    if installed:
        env.pop("PYTHONPATH", None)
    else:
        env["PYTHONPATH"] = SRC
    return env


def package_path(installed):
    """Path of the module the child interpreter will import."""
    proc = subprocess.run([sys.executable, "-c",
                           "import binrestore; print(binrestore.__file__)"],
                          cwd=ROOT, env=child_env(installed), capture_output=True,
                          text=True, encoding="utf-8", errors="replace")
    return proc.stdout.strip() or proc.stderr.strip()


def run(args, installed=False):
    """Run one CLI invocation and return (returncode, stdout, stderr)."""
    proc = subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=ROOT, env=child_env(installed), capture_output=True,
                          text=True, encoding="utf-8", errors="replace")
    return proc.returncode, proc.stdout, proc.stderr


def discover_function(target):
    """Address and name of the first discovered function in a PE."""
    rc, out, err = run(["funcs", target, "-n", "1"])
    if rc != 0:
        raise SystemExit("funcs failed: " + (err.strip().splitlines() or [""])[-1])
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 5 and cols[0].startswith("0x"):
            return cols[0], cols[-1]
    raise SystemExit("funcs returned no function rows")


def windows_cases(target, batch):
    """Commands that need a real PE with a known layout.

    Addresses and names come from the host's own binary: notepad.exe differs
    between Windows builds, so hardcoded RVAs only pass on the build the smoke
    test was written against.
    """
    addr, func = discover_function(target)
    return [
        ("info", ["info", target]),
        ("funcs", ["funcs", target, "-n", "5"]),
        ("dis", ["dis", target, "--addr", addr, "-c", "5"]),
        ("dec func", ["dec", target, "--func", func]),
        ("strings", ["strings", target, "--min", "8"]),
        ("xref", ["xref", target, "--addr", addr]),
        ("graph", ["graph", target, "--func", func]),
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
    ap.add_argument("--installed", action="store_true",
                    help="test the installed package instead of this checkout")
    args = ap.parse_args()

    where = package_path(args.installed)
    print(f"package : {where}")
    if args.installed and os.path.normcase(where).startswith(
            os.path.normcase(SRC + os.sep)):
        raise SystemExit("smoke: --installed still resolves to the checkout; "
                         "install the wheel first")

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
        rc, out, err = run(argv, args.installed)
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
