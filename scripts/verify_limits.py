"""
Limit checks.

Two promises the tool now keeps. A cut-short PE is refused instead of being
decompiled into confident nonsense, and --timeout actually stops the
structurer rather than being consulted once every sixty-four blocks. Both used
to pass silently, which is exactly why they are pinned here.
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

OUT = ROOT / "out" / "verify" / "limits"
TARGET = OUT / "limits.dll"
TRUNC = OUT / "truncated.dll"
SOURCE = OUT / "limits.c"
CASES = 24


def build() -> None:
    """Compile a DLL with one wide switch and one trivial export."""
    OUT.mkdir(parents=True, exist_ok=True)
    body = ["#include <stdint.h>", "",
            "#if defined(_WIN32)",
            "#define BR_EXPORT __declspec(dllexport)",
            "#else",
            "#define BR_EXPORT __attribute__((visibility(\"default\")))",
            "#endif",
            "",
            "BR_EXPORT int many_cases(int v) {",
            "    switch (v) {"]
    for i in range(CASES):
        body.append(f"    case {i}: return {i * 7 + 1};")
    body.append("    default: return -1;")
    body.append("    }")
    body.append("}")
    body.append("")
    body.append("BR_EXPORT int simple_add(int a, int b) { return a + b; }")
    SOURCE.write_text("\n".join(body) + "\n", encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O0", "-fPIC", "-shared", "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")
    TRUNC.write_bytes(make_truncated(TARGET.read_bytes()))


def make_truncated(raw: bytes) -> bytes:
    """Cut a PE's section data, or overrun one ELF data section past EOF."""
    if raw[:4] != b"\x7fELF" or len(raw) < 64:
        return raw[:1024]
    data = bytearray(raw)
    bits64 = raw[4] == 2
    endian = "<" if raw[5] == 1 else ">"
    if bits64:
        shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
        shentsize = struct.unpack_from(endian + "H", data, 0x3A)[0] or 64
        shnum = struct.unpack_from(endian + "H", data, 0x3C)[0]
    else:
        shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
        shentsize = struct.unpack_from(endian + "H", data, 0x2E)[0] or 40
        shnum = struct.unpack_from(endian + "H", data, 0x30)[0]
    for i in range(min(shnum, 4096)):
        off = shoff + i * shentsize
        if off + shentsize > len(data):
            break
        if bits64:
            shtype, sflags = struct.unpack_from(endian + "IQ", data, off + 4)
            soff, ssize = struct.unpack_from(endian + "QQ", data, off + 24)
            size_at = off + 32
        else:
            shtype, sflags = struct.unpack_from(endian + "II", data, off + 4)
            soff, ssize = struct.unpack_from(endian + "II", data, off + 16)
            size_at = off + 20
        if (shtype != 1 or (sflags & 0x4) or not (sflags & 0x2)
                or not soff or not ssize):
            continue
        new_size = max(ssize, len(raw) - soff + 64)
        if bits64:
            struct.pack_into(endian + "Q", data, size_at, new_size)
        else:
            struct.pack_into(endian + "I", data, size_at, new_size)
        return bytes(data)
    return raw[:-1]


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run python -m binrestore with the source tree on the path."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True, text=True,
                          errors="replace")


def compiles(path: Path, include: Path) -> tuple:
    """Compile one generated file with warnings as errors."""
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-Wall", "-Wextra", "-Werror", "-c", "-o", str(path) + ".o",
            "-I", str(include), str(path)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    return proc.returncode, (proc.stderr or proc.stdout or "").strip()


def main() -> int:
    """Run every check and report one line each."""
    build()
    checks = []

    info = run_cli(["info", str(TRUNC)])
    checks.append(("truncated info refused", info.returncode == 1))
    checks.append(("truncated info explains", "is truncated" in info.stderr))

    dec = run_cli(["dec", str(TRUNC)])
    checks.append(("truncated dec refused", dec.returncode == 1))

    forced = run_cli(["dec", str(TRUNC), "--ignore-truncated"])
    checks.append(("override decompiles", forced.returncode == 0))
    checks.append(("override keeps output", "{" in forced.stdout))

    diff = run_cli(["differ", str(TRUNC), "--rounds", "2"])
    checks.append(("truncated differ refused", diff.returncode == 1))

    good = run_cli(["info", str(TARGET)])
    checks.append(("valid image accepted", good.returncode == 0))

    tight = run_cli(["dec", str(TARGET), "--func", "many_cases",
                     "--timeout", "1e-9"])
    checks.append(("discovery budget stops the run", tight.returncode == 1))
    checks.append(("discovery budget names the stage",
                   "timeout exceeded during function discovery" in tight.stderr))

    roomy = run_cli(["dec", str(TARGET), "--func", "many_cases",
                     "--timeout", "30"])
    checks.append(("generous budget full", roomy.stdout.count("case 0x") >= CASES))
    checks.append(("generous budget quiet", "budget was exhausted" not in roomy.stderr))

    default = run_cli(["dec", str(TARGET), "--func", "many_cases"])
    checks.append(("no budget unchanged", default.stdout.count("case 0x")
                   == roomy.stdout.count("case 0x")))

    outdir = OUT / "cut"
    if outdir.exists():
        for f in outdir.iterdir():
            f.unlink()
    written = run_cli(["dec", str(TARGET), "--func", "many_cases",
                       "--timeout", "30", "--out", str(outdir)])
    produced = sorted(outdir.glob("many_cases*.c"))
    checks.append(("whole file written", written.returncode == 0
                   and len(produced) == 1))
    if produced:
        rc, log = compiles(produced[0], outdir)
        checks.append(("written file compiles", rc == 0))
        if rc != 0:
            print("    " + log.splitlines()[0] if log else "    no compiler log")

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
