"""
Both-sides timeout handling in differ.

A random 64-bit argument can push a legitimate loop past any budget, and then
the original and the recovered code are equally slow. That used to be counted
as a mismatch and turned the whole run red. Now it is skipped with a printed
line, and only one-sided slowness still counts. Both halves of that rule are
pinned here: an end-to-end run that has to skip, and the two branches of the
classifier.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore import diffexec
from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "differ_timeout"
SUFFIX = ".dll" if os.name == "nt" else ".so"
TARGET = OUT / ("differ_timeout" + SUFFIX)
SOURCE = OUT / "differ_timeout.c"

BODY = "\n".join([
    "#include <stdint.h>",
    "",
    "#if defined(_WIN32)",
    "#define BR_EXPORT __declspec(dllexport)",
    "#else",
    "#define BR_EXPORT __attribute__((visibility(\"default\")))",
    "#endif",
    "",
    "BR_EXPORT uint64_t br_spin(uint64_t n) {",
    "    uint64_t i = 0;",
    "    uint64_t acc = 1;",
    "    while (i < n) {",
    "        acc = acc * 3 + i;",
    "        i = i + 1;",
    "    }",
    "    return acc;",
    "}",
    "",
    "BR_EXPORT uint64_t br_add(uint64_t a, uint64_t b) {",
    "    return a + b;",
    "}",
    "",
])


def build() -> None:
    """Compile one shared library holding a slow loop and a fast export.

    The loop must stay a loop and must stay in registers: vectorising it or
    unrolling it with alignment padding would either close-form it away or plant
    a `nop word ptr [rax + rax]` that the screen reads as a memory access.
    """
    OUT.mkdir(parents=True, exist_ok=True)
    SOURCE.write_text(BODY, encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        if os.name == "nt":
            cmd += ["-target", "x86_64-windows-gnu"]
        cmd += ["-fno-vectorize", "-fno-slp-vectorize", "-fno-unroll-loops"]
    else:
        cmd += ["-fno-tree-vectorize"]
    cmd += ["-O1", "-fPIC", "-shared", "-o", str(TARGET), str(SOURCE)]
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


def classify(budget: float, side: dict) -> dict:
    """Run the classifier against a stubbed probe result."""
    real = diffexec._spawn
    diffexec._spawn = lambda *a, **k: side
    try:
        return diffexec._classify_timeout({"orig": "x", "export": "y"}, str(OUT),
                                          budget, str(ROOT / "src"))
    finally:
        diffexec._spawn = real


def main() -> int:
    """Run every check and report one line each."""
    build()
    checks = []

    job = OUT / "job.json"
    job.write_text("{}", encoding="utf-8")

    slow = classify(1.0, {"status": "timeout"})
    checks.append(("both slow is a skip", slow["status"] == "skip"))
    checks.append(("skip says both sides", "both sides" in slow["detail"]))

    fast = classify(1.0, {"status": "ok", "seconds": 0.01})
    checks.append(("one-sided slowness is a timeout", fast["status"] == "timeout"))
    checks.append(("timeout blames our side", "ours did not" in fast["detail"]))

    never = {"orig": str(TARGET), "harness": str(TARGET), "export": "br_add",
             "addr": 0x1000, "params": 1, "rounds": 1, "seed": 1,
             "out": str(OUT / "never.json"), "avoid_zero": False}
    zero = diffexec._spawn(sys.executable, never, 0.0, str(ROOT / "src"))
    checks.append(("a zero budget is a timeout", zero.get("status") == "timeout"))
    checks.append(("zero budget is a startup timeout", zero.get("where") == "start"))
    checks.append(("timeout row names its phase", zero.get("phase") == "differ"))
    checks.append(("timeout row carries elapsed",
                   isinstance(zero.get("elapsed"), float)))
    checks.append(("startup timeout reads as a skip",
                   classify(1.0, zero)["status"] == "skip"
                   and "did not start" in classify(1.0, zero)["detail"]))

    hang = dict(never, out=str(OUT / "hang.json"))
    stuck = diffexec._spawn(sys.executable, hang, 0.0, str(ROOT / "src"))
    checks.append(("a killed worker leaves no reply file",
                   not os.path.exists(hang["out"])))

    run = run_cli(["differ", str(TARGET), "--rounds", "4", "--seed", "7",
                   "--timeout", "1", "-n", "8", "--min-size", "4"])
    checks.append(("skipped run passes", run.returncode == 0))
    checks.append(("skip line printed",
                   "[SKIP] function br_spin timeout on both sides" in run.stdout))
    checks.append(("skip kept out of mismatch", "0 mismatch(es)" in run.stdout))
    checks.append(("skip counted once", "1 skipped" in run.stdout))
    checks.append(("fast export still compared", "exact 64-bit agree : 1" in run.stdout
                   or "exact 64-bit agree : 2" in run.stdout))
    checks.append(("skip does not crash", "Traceback" not in run.stderr))

    tight = run_cli(["differ", str(TARGET), "--rounds", "2", "--seed", "7",
                     "--timeout", "0.2", "-n", "8", "--min-size", "4"])
    checks.append(("tight budget stays clean", tight.returncode == 0
                   and "0 mismatch(es)" in tight.stdout))

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
