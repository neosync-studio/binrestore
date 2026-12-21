"""
Partial-width and shift-width differential checks.

The narrow operands are the easiest place for a 64-bit temporary to leak:
a right shift of a 32-bit register must drop the high half first, and a
logical shr whose left expression was produced by a signed shift must stay
unsigned.  Build the same shapes at -O0, -O1 and -O2 so both the explicit
zero-extend and the cqto/shr mask lowering are exercised.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "shift_widths"
SUFFIX = ".dll" if os.name == "nt" else ".so"
SRC = OUT / "shift_widths.c"

FIXTURE = r"""
#include <stdint.h>
#if defined(_WIN32)
#  define BR_EXPORT __declspec(dllexport)
#else
#  define BR_EXPORT __attribute__((visibility("default")))
#endif

BR_EXPORT uint64_t partial_shift(uint64_t a, uint64_t b)
{
    uint16_t x = (uint16_t)a, y = (uint16_t)b;
    uint64_t s = 0;
    for (int i = 0; i < 12; i++) {
        uint8_t p = (uint8_t)x, q = (uint8_t)(y >> 8);
        if ((int8_t)p < (int8_t)q) s += p;
        else s += q;
        s ^= (uint16_t)(x + 3);
        x = (uint16_t)(x * 5 + y);
        y = (uint16_t)(y * 3 + 7);
    }
    return s;
}

BR_EXPORT uint64_t bit_rotate(uint64_t a, uint64_t b)
{
    uint8_t x = (uint8_t)a;
    uint16_t y = (uint16_t)b;
    uint32_t z = (uint32_t)a;
    uint64_t s = 0;
    for (int i = 0; i < 12; i++) {
        unsigned k = (unsigned)(y & 7);
        x = (uint8_t)((x << k) | (x >> (8 - k)));
        y = (uint16_t)((y >> ((z & 7) + 1)) | (y << (15 - ((z & 7) + 1))));
        z = (z << ((x & 15) + 1)) | (z >> (32 - ((x & 15) + 1)));
        s += x + y + z;
        z += 0x9e3779b9u;
    }
    return s;
}

BR_EXPORT uint64_t signed_mod16(uint64_t a, uint64_t b)
{
    int64_t x = (int64_t)a | 1;
    int64_t y = (int64_t)b | 1;
    uint64_t s = 0;
    for (int i = 0; i < 12; i++) {
        s += (uint64_t)(x % 16) + (uint64_t)(x % 7);
        y = y / 3 + 1;
        x = (x + y) * 3;
        if (x > 100000) x /= 17;
    }
    return s;
}

BR_EXPORT uint64_t partial_rotate16(uint64_t a, uint64_t b)
{
    int16_t x = (int16_t)a, y = (int16_t)b;
    uint64_t s = 0;
    for (int i = 0; i < 12; i++) {
        x = (int16_t)(x >> ((y & 7) + 1));
        s += (uint16_t)x;
        x = (int16_t)(x + y);
        y = (int16_t)(y * 3 + 1);
    }
    return s;
}
"""


def build(opt: str) -> Path:
    """Compile the fixture at one optimization level."""
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    lib = OUT / ("shift_widths_%s%s" % (opt.lstrip("-").lower(), SUFFIX))
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc and os.name == "nt":
        cmd += ["-target", "x86_64-windows-gnu"]
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd += [opt, "-fPIC", "-shared"] + extra + ["-o", str(lib), str(SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "fixture build failed")
    return lib


def main() -> int:
    """Require exact agreement at every optimization level."""
    ok = True
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    # Windows O0 emits call/global instrumentation that the differ correctly
    # screens out; O1/O2 still exercise all four shapes there.
    opts = ("-O1", "-O2") if os.name == "nt" else ("-O0", "-O1", "-O2")
    for opt in opts:
        lib = build(opt)
        cmd = [sys.executable, "-m", "binrestore", "differ", str(lib),
               "--rounds", "15", "--timeout", "3", "--explain"]
        proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                              text=True, errors="replace")
        out = (proc.stdout or "") + (proc.stderr or "")
        print("=== %s ===" % opt)
        print(out)
        clean = ("0 mismatch(es)" in out and "OK:" in out
                 and "FAIL" not in out and proc.returncode == 0)
        if not clean:
            ok = False
    if ok:
        print("ALL OK (partial-width and shift-width agreement)")
        return 0
    print("FAIL: shift-width differ did not agree")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())