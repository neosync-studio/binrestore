"""
Timeout coverage for function discovery.

`--timeout` used to start its clock inside the lifter, so a scan of a huge text
section could run for ten seconds before the budget was consulted once. The
clock now starts at analyze() and a scan that overruns stops the run with
'error: timeout exceeded during function discovery'. The per-function budget
keeps working independently, which is pinned here too.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc
from binrestore.pipeline import Decompiler, DiscoveryTimeout

OUT = ROOT / "out" / "verify" / "timeout_discovery"
TARGET = OUT / ("wide" + (".dll" if os.name == "nt" else ".so"))
CASES = 4000


def build() -> None:
    """Compile a switch wide enough that lifting it costs real time."""
    OUT.mkdir(parents=True, exist_ok=True)
    body = ["#include <stdint.h>", "",
            "#if defined(_WIN32)",
            "#define BR_EXPORT __declspec(dllexport)",
            "#else",
            "#define BR_EXPORT __attribute__((visibility(\"default\")))",
            "#endif",
            "",
            "BR_EXPORT int wide_switch(int v) {",
            "    switch (v) {"]
    for i in range(CASES):
        body.append(f"    case {i}: return {i % 97 + 1};")
    body.append("    default: return -1;")
    body.append("    }")
    body.append("}")
    body.append("")
    source = OUT / "wide.c"
    source.write_text("\n".join(body) + "\n", encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc and os.name == "nt":
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O0", "-fPIC", "-shared", "-o", str(TARGET), str(source)]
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
    """Run every check and report one line each."""
    build()
    checks = []
    message = "error: timeout exceeded during function discovery"

    d = Decompiler(str(TARGET), max_funcs=4000)
    try:
        d.analyze(timeout=1e-9)
    except DiscoveryTimeout:
        raised = True
    else:
        raised = False
    checks.append(("analyze honours a spent budget", raised))
    checks.append(("analyze clears the deadline afterwards",
                   d.finder.deadline is None))

    fns = d.analyze(timeout=30)
    checks.append(("analyze with room finds functions", len(fns) >= 1))
    checks.append(("discovery timing recorded", d.analyze_time > 0))

    fresh = Decompiler(str(TARGET), max_funcs=4000)
    fresh_fns = fresh.analyze(timeout=30)
    checks.append(("retry after a timeout matches a fresh run",
                   [(f.name, f.size) for f in fns]
                   == [(f.name, f.size) for f in fresh_fns]))

    if fns:
        hit = [f for f in fns if f.name.lower().startswith("wide_switch")]
        hit = hit or [f for f in fns if f.size > 100]
        checks.append(("wide switch recovered", bool(hit)))
        if hit:
            r = d.decompile(hit[0], timeout=1e-9)
            checks.append(("per-function budget still truncates",
                           getattr(r, "timed_out", False)))

    tight = run_cli(["dec", str(TARGET), "--all", "--timeout", "1e-9"])
    checks.append(("cli exits 1 on scan overrun", tight.returncode == 1))
    checks.append(("cli prints the exact error", message in tight.stderr))
    checks.append(("cli no traceback", "Traceback" not in tight.stderr))
    checks.append(("cli writes no C", "return" not in tight.stdout))

    roomy = run_cli(["dec", str(TARGET), "--all", "--timeout", "60",
                     "--min-size", "64", "-n", "3"])
    checks.append(("cli with room succeeds", roomy.returncode == 0))
    checks.append(("cli with room keeps output", "return" in roomy.stdout))

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
