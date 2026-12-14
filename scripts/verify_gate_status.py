"""
The compile gate must fail on a binary it never looked at.

`compile_gate.py` decompiles a target and compiles what came out. When the
loader refuses the target -- a 32-bit image, a truncated section, a file that is
not an executable at all -- the CLI exits non-zero, nothing is emitted, and the
gate used to add zero files and zero failures: `OK: 0 file(s)`. That is a false
green in the one tool that certifies a release, so the exit code is checked now,
and an empty output directory counts as a failure by itself.

Two runs: a file that is not an image (must fail), and a real library limited to
a few functions (must pass). The second is what keeps the first honest -- a gate
that fails everything is just as useless.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts" / "compile_gate.py"
OUT = ROOT / "out" / "verify" / "gate_status"
JUNK = OUT / "not_an_image.bin"
INSIDE = ROOT / "out" / "verify" / "names"
LIB = INSIDE / ("names_fixture.dll" if os.name == "nt" else "names_fixture.so")


def run(target: Path, limit: int) -> subprocess.CompletedProcess:
    """Invoke the gate on one target."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    cmd = [sys.executable, str(GATE), str(target), "-n", str(limit)]
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env=env)


def main() -> int:
    """Fail on a refused target, pass on a real one."""
    OUT.mkdir(parents=True, exist_ok=True)
    JUNK.write_bytes(b"this is not an executable image\n" * 8)

    checks = 0
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, failures
        checks += 1
        if not ok:
            failures += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    refused = run(JUNK, 3)
    check("gate exits non-zero on a file it cannot load",
          refused.returncode != 0, "rc=%d" % refused.returncode)
    check("gate says FAIL, not OK",
          "FAIL" in refused.stdout and "OK: 0 file(s)" not in refused.stdout,
          refused.stdout.strip().splitlines()[-1] if refused.stdout.strip() else "")

    if LIB.exists():
        good = run(LIB, 3)
        check("gate still passes a real library",
              good.returncode == 0, (good.stdout or good.stderr)[-400:])
        check("gate compiled something", "0 file(s)" not in good.stdout,
              good.stdout.strip().splitlines()[-1] if good.stdout.strip() else "")
    else:
        print("SKIP gate pass-case: %s not built" % LIB.name)

    stub_dir = OUT / "stub_cwd"
    stub_out = stub_dir / "gate_out" / JUNK.stem
    stub_out.mkdir(parents=True, exist_ok=True)
    (stub_out / "gone.c").write_text(
        '#include "binrestore_prelude.h"\n\n/* decompilation failed: '
        'function scan truncated after 40 instructions */\n', encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    stub = subprocess.run([sys.executable, str(GATE), str(JUNK), "--no-emit",
                           "--keep"], cwd=str(stub_dir), capture_output=True,
                          text=True, env=env)
    check("a placeholder file is not a pass",
          stub.returncode != 0 and "placeholder" in stub.stdout,
          (stub.stdout or stub.stderr)[-300:])

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())