"""
Strict PE refusal.

A PE whose headers are unusable used to be mapped as one flat blob with a
loader warning nobody reads, and the run still succeeded. The default stays
that way, because a batch script may rely on it, but `--strict-pe` turns the
salvage into a hard refusal: exit code 1, a message naming the reason, and no
output files. Both halves are pinned here.
"""

from __future__ import annotations

import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc
from binrestore.loader import StrictRejection, load

OUT = ROOT / "out" / "verify" / "strict_pe"
BROKEN = OUT / "broken_head.dll"
HEALTHY = OUT / ("healthy" + (".dll" if os.name == "nt" else ".so"))


def build() -> None:
    """Write one header-less PE and compile one real export."""
    OUT.mkdir(parents=True, exist_ok=True)
    BROKEN.write_bytes(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40000000)
                       + b"\x00" * 0x40)
    source = OUT / "healthy.c"
    source.write_text("\n".join([
        "#include <stdint.h>",
        "#if defined(_WIN32)",
        "#define BR_EXPORT __declspec(dllexport)",
        "#else",
        "#define BR_EXPORT __attribute__((visibility(\"default\")))",
        "#endif",
        "BR_EXPORT uint64_t br_ok(uint64_t a) { return a + 7; }",
        "",
    ]), encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc and os.name == "nt":
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O1", "-shared", "-fPIC", "-o", str(HEALTHY), str(source)]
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

    img = load(str(BROKEN))
    checks.append(("default still salvages", img.loader == "pe-flat"))
    checks.append(("default warns about it",
                   any("mapped as flat image" in w for w in img.warnings)))

    try:
        load(str(BROKEN), strict_pe=True)
    except StrictRejection as exc:
        strict = exc
    else:
        strict = None
    checks.append(("strict loader refuses", strict is not None))
    checks.append(("strict names the reason",
                   strict is not None and "unusable" in str(strict)))
    checks.append(("strict names the flag",
                   strict is not None and "--strict-pe" in str(strict)))
    checks.append(("strict says why it helps",
                   strict is not None and "zero fill" in str(strict)))

    healthy = load(str(HEALTHY), strict_pe=True)
    checks.append(("healthy image accepted in strict mode",
                   healthy.bits == 64 and bool(healthy.sections)))

    loose = run_cli(["info", str(BROKEN)])
    checks.append(("default cli succeeds", loose.returncode == 0))
    checks.append(("default cli reports flat", "pe-flat" in loose.stdout
                   or "flat" in loose.stderr))

    tight = run_cli(["info", str(BROKEN), "--strict-pe"])
    checks.append(("strict cli exits 1", tight.returncode == 1))
    checks.append(("strict cli explains", "--strict-pe" in tight.stderr))
    checks.append(("strict cli offers the way out", "Drop the flag" in tight.stderr))
    checks.append(("strict cli no traceback", "Traceback" not in tight.stderr))

    dec = run_cli(["dec", str(BROKEN), "--strict-pe", "--all", "--out", str(OUT / "nope")])
    checks.append(("strict decompile refused", dec.returncode == 1))
    checks.append(("strict decompile writes nothing",
                   not (OUT / "nope").exists()))

    good = run_cli(["info", str(HEALTHY), "--strict-pe"])
    checks.append(("strict cli accepts a good dll", good.returncode == 0))

    diff = run_cli(["differ", str(BROKEN), "--strict-pe", "--rounds", "2"])
    checks.append(("differ honours the flag", diff.returncode == 1))

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
