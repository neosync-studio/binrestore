"""
Linux ELF stack-protector epilogue return checks.

GCC checks the stack canary through a scratch GPR immediately before leave/ret.
For float and double returns the compiler is free to use RAX for that scratch
value while the real return value stays in XMM0.  The lifter must ignore those
canary writes when deciding the return register and type, and must not return
the canary difference instead of XMM0.
"""

from __future__ import annotations

import ctypes
import math
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "verify" / "elf_canary_return"

FIXTURE = r"""
#define EX __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))

EX NOINLINE int can_i(int x) {
    volatile char buf[48];
    buf[x & 7] = (char)x;
    switch (x) {
    case 0: return 7;
    case 1: return -3;
    default: return x * 3 + (int)buf[x & 7];
    }
}

EX NOINLINE float can_f(int x, float y) {
    volatile char buf[48];
    buf[x & 7] = (char)x;
    switch (x) {
    case 0: return y + 1.5f;
    case 1: return y - 2.5f;
    case 2: return y * 3.5f;
    case 3: return y / 4.5f;
    default: return -1.0f;
    }
}

EX NOINLINE double can_d(int x, double y) {
    volatile char buf[48];
    buf[x & 7] = (char)x;
    switch (x) {
    case 0: return y + 1.25;
    case 1: return y * 2.5;
    case 2: return y / 4.0;
    case 3: return y - 0.75;
    default: return -0.5;
    }
}

EX NOINLINE long double can_ld(int x, long double y) {
    volatile char buf[48];
    buf[x & 7] = (char)x;
    switch (x) {
    case 0: return y + 1.25L;
    case 1: return y * 2.5L;
    case 2: return y - 4.75L;
    default: return -0.5L;
    }
}
"""


def same(a, b):
    if isinstance(a, float) and isinstance(b, float):
        return abs(a - b) <= 1e-5 * max(1.0, abs(a), abs(b))
    return a == b


def check_opt(cc, opt):
    d = OUT / opt[1:]
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    src = d / "fixture.c"
    src.write_text(FIXTURE)
    lib = d / "orig.so"
    subprocess.run([cc, opt, "-fPIC", "-shared", "-fstack-protector-all",
                    "-Wall", "-Wextra", "-Wno-unused-but-set-variable",
                    "-o", str(lib), str(src)], check=True)
    emitted = d / "emitted"
    emitted.mkdir()
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    subprocess.run([sys.executable, "-m", "binrestore", "dec", str(lib),
                    "--all", "--min-size", "0", "--out", str(emitted)],
                   cwd=str(ROOT), env=env, check=True, capture_output=True,
                   text=True)
    sources = sorted(emitted.glob("*.c"))
    text = "\n".join(p.read_text() for p in sources)
    if "float can_f(" not in text or "double can_d(" not in text:
        raise AssertionError(f"{opt}: stack-protector float return type lost")
    out_so = emitted / "emitted.so"
    subprocess.run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wall",
                    "-Wextra", "-Werror", "-I", str(emitted),
                    "-Wl,--allow-multiple-definition", "-o", str(out_so)]
                   + [str(p) for p in sources], check=True)
    a = ctypes.CDLL(str(lib))
    b = ctypes.CDLL(str(out_so))
    for obj in (a, b):
        obj.can_i.argtypes = [ctypes.c_int]
        obj.can_i.restype = ctypes.c_int
        obj.can_f.argtypes = [ctypes.c_int, ctypes.c_float]
        obj.can_f.restype = ctypes.c_float
        obj.can_d.argtypes = [ctypes.c_int, ctypes.c_double]
        obj.can_d.restype = ctypes.c_double
        obj.can_ld.argtypes = [ctypes.c_int, ctypes.c_longdouble]
        obj.can_ld.restype = ctypes.c_longdouble
    for x in range(-3, 9):
        cases = [
            ("can_i", (x,)),
            ("can_f", (x, 2.25)),
            ("can_f", (x, -7.5)),
            ("can_d", (x, 2.25)),
            ("can_d", (x, -7.5)),
            ("can_ld", (x, ctypes.c_longdouble(2.25))),
            ("can_ld", (x, ctypes.c_longdouble(-7.5))),
        ]
        for name, args in cases:
            va = getattr(a, name)(*args)
            vb = getattr(b, name)(*args)
            if not same(va, vb):
                raise AssertionError(f"{opt} {name}{args}: {va!r} != {vb!r}")
    print(f"ok {opt}")


def main():
    if platform.system() != "Linux":
        print("skip: ELF stack-protector verify runs on Linux only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for opt in ("-O0", "-O1", "-O2"):
        check_opt(cc, opt)
    print("PASS elf canary return")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
