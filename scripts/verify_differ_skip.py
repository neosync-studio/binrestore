"""
Skip classification in differ.

Three things the harness cannot honestly compare used to come out as
mismatches or were never reported:

* the original export raises on a random argument (atol in msvcrt.dll takes a
  string pointer; the screen cannot see the read because it happens past a
  tail jump, and the original faulted on `0xFFFFFFFFFFFFFFFF`). That is the
  original failing to be probeable, not a defect in the recovered code;
* the function reads the SSE control/status word (`stmxcsr`) or the x87
  control word (`fnstcw`). The lifter keeps those in a zero-initialised local
  on purpose, so ours returns the harness's placeholder, not the word the
  original read;
* no instruction writes rax (`_CrtSetDbgBlockType` in the same DLL is a bare
  `ret`). The original hands back the caller's stale register, the lift says
  `return 0`, and neither value is a result.

The first is pinned with a raising callable and with a real function that
divides by zero on half its inputs; the other two with a fixture whose
exports are shaped like the two msvcrt functions.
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

OUT = ROOT / "out" / "verify" / "differ_skip"
SUFFIX = ".dll" if os.name == "nt" else ".so"
TARGET = OUT / ("differ_skip" + SUFFIX)
SOURCE = OUT / "differ_skip.c"

BODY = "\n".join([
    "#include <stdint.h>",
    "#include <xmmintrin.h>",
    "#if defined(_WIN32)",
    "#define BR_EXPORT __declspec(dllexport)",
    "#else",
    "#define BR_EXPORT __attribute__((visibility(\"default\")))",
    "#endif",
    "",
    "BR_EXPORT uint64_t br_add2(uint64_t a, uint64_t b) {",
    "    return a + b + 2;",
    "}",
    "",
    "BR_EXPORT uint64_t br_status(void) {",
    "    return (uint64_t)_mm_getcsr();",
    "}",
    "",
    "#if defined(_WIN32)",
    "volatile uint64_t br_zero = 0;",
    "",
    "BR_EXPORT uint64_t br_div_trap(uint64_t a, uint64_t b) {",
    "    return b / br_zero;",
    "}",
    "",
    "__asm__(",
    "\".section .drectve\\n\"",
    "\".ascii \\\" -export:br_bare\\\"\\n\"",
    "\".text\\n\"",
    "\".globl br_bare\\n\"",
    "\"br_bare:\\n\"",
    "\"  .byte 0xc2, 0x00, 0x00\\n\"",
    ");",
    "#else",
    "__asm__(",
    "\".text\\n\"",
    "\".globl br_bare\\n\"",
    "\".type br_bare, @function\\n\"",
    "\"br_bare:\\n\"",
    "\"  .byte 0xc2, 0x00, 0x00\\n\"",
    ");",
    "#endif",
    "",
])


def build() -> None:
    """Compile the fixture shared library."""
    OUT.mkdir(parents=True, exist_ok=True)
    SOURCE.write_text(BODY, encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc and os.name == "nt":
        cmd += ["-target", "x86_64-windows-gnu"]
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


def main() -> int:
    """Run every check and report one line each."""
    checks = []

    def boom(*_a):
        raise OSError("exception: access violation reading 0xFFFFFFFFFFFFFFFF")

    def forty_two(*_a):
        return 42

    res = diffexec._compare_rounds(boom, forty_two, 2, 8, 1, 0x1000, False)
    checks.append(("an original that raises is a skip",
                   res.get("status") == "skip"))
    checks.append(("skip names original_unprobeable",
                   res.get("reason") == "original_unprobeable"))
    checks.append(("skip keeps the original's message",
                   "access violation" in str(res.get("detail", ""))))

    calls = {"n": 0}

    def late(*_a):
        calls["n"] += 1
        if calls["n"] >= 3:
            raise OSError("exception: access violation")
        return 42

    res = diffexec._compare_rounds(late, forty_two, 1, 8, 1, 0x1000, False)
    checks.append(("a later original fault is still a skip",
                   res.get("status") == "skip" and res.get("rounds") == 2))

    def mine_boom(*_a):
        raise ZeroDivisionError("division by zero")

    res = diffexec._compare_rounds(forty_two, mine_boom, 1, 4, 1, 0x1000, False)
    checks.append(("a fault on our side stays an error",
                   res.get("status") == "error"))
    checks.append(("the error blames our side",
                   "ours raised" in str(res.get("detail", ""))))

    build()

    explain = run_cli(["differ", str(TARGET), "--rounds", "8", "--seed", "5",
                       "--timeout", "10", "-n", "16", "--min-size", "0",
                       "--explain"])
    checks.append(("fixture run passes", explain.returncode == 0))
    checks.append(("a status-word read is skipped as known_unmodeled",
                   any("br_status" in ln and "known_unmodeled" in ln
                       for ln in explain.stdout.splitlines())))
    checks.append(("a function that never writes rax is undefined_return",
                   any("br_bare" in ln and "undefined_return" in ln
                       for ln in explain.stdout.splitlines())))
    checks.append(("the arithmetic export is still compared",
                   "exact 64-bit agree : 1" in explain.stdout
                   or "exact 64-bit agree : 2" in explain.stdout))

    run = run_cli(["differ", str(TARGET), "--rounds", "8", "--seed", "5",
                   "--timeout", "10", "-n", "16", "--min-size", "0"])
    checks.append(("the run ends clean", run.returncode == 0
                   and "0 mismatch(es)" in run.stdout))
    checks.append(("no tracebacks", "Traceback" not in run.stderr))
    if os.name == "nt":
        checks.append(("a faulting original export is a skip line",
                       "[SKIP] function br_div_trap original unprobeable"
                       in run.stdout))
        checks.append(("it is counted once as skipped",
                       "1 skipped" in run.stdout))
        checks.append(("the summary still reports the clean comparison",
                       "OK: 2 function(s), 1 exact, 0 mismatch(es), 1 skipped"
                       in run.stdout))

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())