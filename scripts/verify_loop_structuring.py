"""Structured control flow and signed arithmetic differential regression.

The fixtures here are the shapes that used to slip through ordinary straight
path tests: a loop header with multiple predecessors carrying a masked
argument, a while(1) body whose exit edge fell off the loop instead of
breaking, complex do-while bodies with early exits, signed division through a
pinned temporary, and an argument first touched by a self-reading LEA.  They
are compiled with the host compiler and compared by the differ harness.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "loop_structuring"
SUFFIX = ".dll" if os.name == "nt" else ".so"
LIB = OUT / ("loop_shapes" + SUFFIX)
SRC = OUT / "loop_shapes.c"

FIXTURE = r"""/* built by scripts/verify_loop_structuring.py */
#include <stdint.h>
#if defined(_WIN32)
#  define BR_EXPORT __declspec(dllexport)
#elif defined(__GNUC__)
#  define BR_EXPORT __attribute__((visibility("default")))
#else
#  define BR_EXPORT
#endif

BR_EXPORT uint64_t loop_masks(uint64_t n, uint64_t m)
{
    uint64_t s = 0, x = n & 31, y = m & 15;
    for (uint64_t i = 0; i < x; i++) {
        if ((i & 3) == (m & 3) && i != 7) continue;
        s += (i * 3 + y) ^ ((m & 3) + 1);
        if (s > 500) return s;
    }
    return s;
}

BR_EXPORT uint64_t loop_three(uint64_t n, uint64_t m)
{
    uint64_t s = 0;
    for (uint64_t i = 0; i < (n & 7); i++) {
        for (uint64_t j = 0; j < (m & 3); j++) {
            if ((i + j) & 1) continue;
            s += i * j + 1;
            if (s > 20) return s;
        }
        if (i == 5) break;
        s += 2;
    }
    return s;
}

BR_EXPORT uint64_t switch_loop_cont(uint64_t n, uint64_t m)
{
    uint64_t s = 0;
    for (uint64_t i = 0; i < (n & 15); i++) {
        switch ((i + m) & 3) {
        case 0: s += 2; break;
        case 1: s += 5; continue;
        case 2: s ^= i; break;
        default: s += i * 3; break;
        }
        s += 1;
    }
    return s;
}

BR_EXPORT uint64_t phase2(uint64_t x, uint64_t y)
{
    uint64_t out = 0;
    for (uint64_t i = 0; i < (x & 7); i++) {
        if (i == (y & 3)) continue;
        for (uint64_t j = 0; j < (y >> 2 & 7); j++) {
            if (j == (x & 3)) break;
            out += i * j + (x & 7);
            if (out > 60) break;
        }
        if (out & 1) out ^= y & 7;
        if (out > 100) break;
    }
    return out;
}

BR_EXPORT uint64_t signed_div_var(uint64_t a, uint64_t b)
{
    int64_t x = (int64_t)a, y = (int64_t)b;
    if (y == 0) return a;
    if (x == (int64_t)0x8000000000000000ULL && y == -1) return a;
    int64_t q = x / y;
    int64_t r = x % y;
    return (uint64_t)((x ^ y) < 0 ? q - r : q + r);
}

BR_EXPORT uint64_t lea_self(uint64_t x, uint64_t y)
{
    x = x * 5 + 3;
    uint64_t s = 0;
    for (uint64_t i = 0; i < (y & 7); i++) {
        if (x & 1) x = (x >> 1) + 1;
        else x = x ^ (y + i);
        s += x + i;
        if (s > 100) break;
    }
    return s + x;
}

BR_EXPORT uint64_t do_multi_exit(uint64_t a, uint64_t b)
{
    uint64_t x = a | 1, n = 0;
    do {
        if ((x & 3) == 1) x = (x >> 1) + 1;
        else x = (x ^ b) >> 1;
        n++;
        if (x == 2 && n < 5) continue;
        if (n > 20) break;
        n += 1;
    } while (x > 3 && x != 7);
    return x + n * 3;
}

BR_EXPORT uint64_t multi_exit_loop(uint64_t a, uint64_t b)
{
    uint64_t x = a, n = 0;
    while (n < 40) {
        n++;
        if (x < b) break;
        if (x == (b ^ 5)) return x + n;
        x = (x >> 1) ^ (b & 7);
        if ((x & 1) && n > 5) continue;
        x += 3;
    }
    return x ^ (n * 7);
}

BR_EXPORT uint64_t nested_cont(uint64_t n, uint64_t m)
{
    uint64_t s = 0;
    for (uint64_t i = 0; i < (n & 7); i++) {
        uint64_t j = 0;
        while (j < (m & 7)) {
            j++;
            if ((i + j) == 4) continue;
            if (i * j > 20) break;
            if (j == 6) goto next;
            s += i * 5 + j;
        }
        s += 9;
next:
        if (s & 1) continue;
        s += 2;
    }
    return s;
}

BR_EXPORT uint64_t early_returns(uint64_t x, uint64_t y)
{
    uint64_t s = 0;
    for (uint64_t i = 0; i < 100; i++) {
        if (i > (x & 15)) return s + 1;
        if ((i + y) & 3) {
            s += i;
            continue;
        }
        s ^= i * 3;
        if (s > 50) return s * 2;
        if (i == 9) return s + 7;
    }
    return s;
}

BR_EXPORT uint64_t do2_shape(uint64_t x, uint64_t y)
{
    uint64_t n = 0;
    do {
        if (x & 1) x = x * 3 + 1;
        else x = x >> 1;
        n++;
        if (n > 60) break;
    } while (x > 3 && x != y);
    return n * 13 + x;
}

BR_EXPORT uint64_t narrow_cmp(uint64_t a, uint64_t b)
{
    uint8_t x = (uint8_t)a, y = (uint8_t)b;
    uint64_t s = 0;
    for (int i = 0; i < 12; i++) {
        if (x < y) s += x + i;
        else if ((int8_t)x > (int8_t)y) s ^= y + i;
        else s += 3;
        x = (uint8_t)(x * 7 + 1);
        y = (uint8_t)(y + 5);
    }
    return s;
}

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

BR_EXPORT uint64_t early_mod(uint64_t a, uint64_t b)
{
    uint64_t s = 0;
    for (uint64_t i = 0; i < 30; i++) {
        if ((i + a) % 3 == 0) {
            if (s > 30) return s ^ b;
            s += i;
        } else if ((i ^ b) & 7) {
            s += b & 7;
        } else {
            continue;
        }
        if (i == 17) return s + 99;
    }
    return s;
}

BR_EXPORT uint64_t loop_switch_cont(uint64_t n, uint64_t m)
{
    uint64_t s = 0;
    for (uint64_t i = 0; i < (n & 15); i++) {
        switch (i & 3) {
        case 0: s += m; break;
        case 1: s ^= i; break;
        case 2: if (m & 1) continue; s += 2; break;
        default: s += i * 4; break;
        }
        if (s > 100) return s;
        s += 1;
    }
    return s;
}
"""


def build() -> None:
    """Compile the fixture at -O1 so loop preheaders and branches stay visible."""
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc and os.name == "nt":
        cmd += ["-target", "x86_64-windows-gnu"]
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd += ["-O1", "-fPIC", "-shared"] + extra + [
        "-o", str(LIB), str(SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "fixture build failed")


def main() -> int:
    """Build the fixture and require the differ harness to agree on every row."""
    build()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [sys.executable, "-m", "binrestore", "differ", str(LIB),
           "--rounds", "15", "--timeout", "3", "--explain"]
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")
    out = (proc.stdout or "") + (proc.stderr or "")
    print(out)
    ok = proc.returncode == 0
    clean = "0 mismatch(es)" in out
    lines = out.splitlines()
    last = lines[-1].lower() if lines else ""
    if not clean or "ok:" not in out.lower() or "fail" in last:
        ok = False
    if ok:
        print("ALL OK (loop structuring and signed arithmetic)")
        return 0
    print("FAIL: differ did not agree on every loop shape")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
