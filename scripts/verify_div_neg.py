"""
Signed division, modulo and negative constant divisors.

64-bit signed division must not widen into a real 128-bit division, which
pulls in __divti3/__modti3 and fails to link in freestanding builds. Constant
divisors whose bit pattern has the sign bit set must stay signed in the
generated C instead of turning into a large unsigned literal.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "div_neg"
SOURCE = OUT / "fixture.c"
EXT = ".dll" if os.name == "nt" else ".so"

FIXTURE = """/* built by scripts/verify_div_neg.py */
#include <stdint.h>
int sdiv32(int a, int b) { return a / b; }
int smod32(int a, int b) { return a % b; }
uint32_t udiv32(uint32_t a, uint32_t b) { return a / b; }
uint32_t umod32(uint32_t a, uint32_t b) { return a % b; }
int64_t sdiv64(int64_t a, int64_t b) { return a / b; }
int64_t smod64(int64_t a, int64_t b) { return a % b; }
int sdiv_const(int a) { return a / 3 + a % 3; }
int sdiv_negconst(int a) { return a / -7 + a % -7; }
int64_t sdiv64_negconst(int64_t a) { return a / -7 + a % -7; }
uint32_t udiv_const(uint32_t a) { return a / 4294967289u + a % 4294967289u; }
uint64_t udiv64_negpattern(uint64_t a) { return a / 0xfffffffffffffff9ull; }
#ifdef _WIN32
int DllMainCRTStartup(void *h, unsigned r, void *p) { return 1; }
#endif
"""

CHECKS = []


def check(label: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((label, bool(ok), detail))


def cc_prefix() -> list:
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build_and_check(opt: str) -> None:
    work = OUT / ("build" + opt[1:])
    work.mkdir(parents=True, exist_ok=True)
    original = work / ("fixture" + EXT)
    rec = work / "rec"
    recovered = work / ("recovered" + EXT)
    if rec.exists():
        shutil.rmtree(rec)
    cmd = cc_prefix() + [opt, "-fwrapv", "-fno-sanitize=all", "-fno-builtin",
                         "-shared", "-nostdlib"]
    if os.name == "nt":
        cmd += ["-Wl,--export-all-symbols"]
    else:
        cmd += ["-fPIC"]
    cmd += ["-o", str(original), str(SOURCE)]
    r = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    check(f"{opt} fixture builds", r.returncode == 0, r.stderr[-1200:])
    if r.returncode:
        return
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    r = subprocess.run(
        [sys.executable, "-m", "binrestore", "dec", str(original),
         "--all", "--min-size", "0", "--out", str(rec)],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    check(f"{opt} decompiles", r.returncode == 0,
          (r.stderr or r.stdout)[-1200:])
    if r.returncode:
        return
    emitted = "\n".join(p.read_text(encoding="utf-8")
                        for p in sorted(rec.glob("*.c")))
    check(f"{opt} has no 128-bit division helper",
          "__divti3" not in emitted and "__modti3" not in emitted
          and "divisor sign unverified" not in emitted)
    sources = [str(p) for p in sorted(rec.glob("*.c"))]
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-shared", "-nostdlib"]
    if os.name == "nt":
        entry = work / "dll_entry.c"
        entry.write_text(
            "int DllMainCRTStartup("
            "void *h, unsigned r, void *p) { (void)h; (void)r; (void)p; return 1; }\n",
            encoding="utf-8")
        cmd += ["-Wl,--export-all-symbols", "-Wl,-e,DllMainCRTStartup"]
        sources.append(str(entry))
    else:
        cmd += ["-fPIC"]
    cmd += ["-I", str(rec), "-o", str(recovered)] + sources
    r = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    check(f"{opt} recompiles with -Werror", r.returncode == 0, r.stderr[-2000:])
    if r.returncode:
        return
    a = ctypes.CDLL(str(original))
    b = ctypes.CDLL(str(recovered))
    for lib in (a, b):
        for name in ("sdiv32", "smod32", "sdiv_const", "sdiv_negconst"):
            fn = getattr(lib, name)
            fn.argtypes = ([ctypes.c_int, ctypes.c_int]
                           if name in ("sdiv32", "smod32") else [ctypes.c_int])
            fn.restype = ctypes.c_int
        for name in ("udiv32", "umod32", "udiv_const"):
            fn = getattr(lib, name)
            fn.argtypes = ([ctypes.c_uint32, ctypes.c_uint32]
                           if name in ("udiv32", "umod32") else [ctypes.c_uint32])
            fn.restype = ctypes.c_uint32
        for name in ("sdiv64", "smod64", "sdiv64_negconst"):
            fn = getattr(lib, name)
            fn.argtypes = ([ctypes.c_int64, ctypes.c_int64]
                           if name in ("sdiv64", "smod64") else [ctypes.c_int64])
            fn.restype = ctypes.c_int64
        lib.udiv64_negpattern.argtypes = [ctypes.c_uint64]
        lib.udiv64_negpattern.restype = ctypes.c_uint64
    bad = []
    for x in (-13, -7, -1, 0, 1, 7, 13):
        for y in (-5, -2, -1, 1, 2, 5, 100):
            for name in ("sdiv32", "smod32"):
                va, vb = getattr(a, name)(x, y), getattr(b, name)(x, y)
                if va != vb:
                    bad.append((name, x, y, va, vb))
            xx = x * 1000000007
            for name in ("sdiv64", "smod64"):
                va, vb = getattr(a, name)(xx, y), getattr(b, name)(xx, y)
                if va != vb:
                    bad.append((name, xx, y, va, vb))
            for name in ("udiv32", "umod32"):
                ux, uy = x & 0xffffffff, y & 0xffffffff
                va, vb = getattr(a, name)(ux, uy), getattr(b, name)(ux, uy)
                if va != vb:
                    bad.append((name, ux, uy, va, vb))
        for name in ("sdiv_const", "sdiv_negconst"):
            va, vb = getattr(a, name)(x), getattr(b, name)(x)
            if va != vb:
                bad.append((name, x, va, vb))
        xx = x * 1000000007
        va, vb = a.sdiv64_negconst(xx), b.sdiv64_negconst(xx)
        if va != vb:
            bad.append(("sdiv64_negconst", xx, va, vb))
        ux = x & 0xffffffff
        va, vb = a.udiv_const(ux), b.udiv_const(ux)
        if va != vb:
            bad.append(("udiv_const", ux, va, vb))
        ullx = xx & 0xffffffffffffffff
        va, vb = a.udiv64_negpattern(ullx), b.udiv64_negpattern(ullx)
        if va != vb:
            bad.append(("udiv64_negpattern", ullx, va, vb))
    check(f"{opt} division and modulo values match", not bad,
          f"{len(bad)} mismatch(es), first {bad[:4]}")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    SOURCE.write_text(FIXTURE, encoding="utf-8")
    for opt in ("-O0", "-O1"):
        build_and_check(opt)
    failures = 0
    for label, ok, detail in CHECKS:
        print(("OK   " if ok else "FAIL ") + label)
        if not ok and detail:
            print("    " + detail)
        failures += 0 if ok else 1
    print(f"result: {len(CHECKS) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())