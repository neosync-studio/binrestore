"""
Spilled-pointer and merge-read checks.

At -O0 an argument is stored in a stack slot and later reloaded into a
register before a dereference. The lifter must not mistake that slot value
for a direct frame address, and a join block that reads a register through a
memory operand must carry the register in a variable. Both shapes used to
produce silent wrong code on otherwise trivial pointer functions.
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

OUT = ROOT / "out" / "verify" / "merge_mem"
SOURCE = OUT / "fixture.c"
REC_DIR = OUT / "rec"
EXT = ".dll" if os.name == "nt" else ".so"
ORIGINAL = OUT / ("fixture" + EXT)
RECOVERED = REC_DIR / ("recovered" + EXT)

FIXTURE = """/* built by scripts/verify_merge_mem.py */
#include <stdint.h>

int choose_mem(int x, const int *p) {
    int y = 5;
    if (x > 0) y = x * 3; else y = x + 7;
    return y + *p;
}

int branch_deref(int x, const int *p) {
    const int *q = p;
    if (x > 0) q = p + 1;
    return *q + x;
}

int deref_copy(int *p) { int x = *p; return x + *p; }

void swap_vals(int *a, int *b) { int t = *a; *a = *b; *b = t; }

int local_addr(int x) { int a = x; int *p = &a; *p += 2; return a; }

int DllMainCRTStartup(void *h, unsigned r, void *p) { return 1; }
"""

CHECKS = []


def check(label: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((label, bool(ok), detail))


def cc_prefix() -> list:
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build_original() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    SOURCE.write_text(FIXTURE, encoding="utf-8")
    cmd = cc_prefix() + ["-std=gnu11", "-O0", "-fwrapv", "-fno-sanitize=all",
                         "-fno-builtin", "-shared", "-nostdlib"]
    if os.name == "nt":
        cmd += ["-Wl,--export-all-symbols"]
    else:
        cmd += ["-fPIC"]
    cmd += ["-o", str(ORIGINAL), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def decompile() -> subprocess.CompletedProcess:
    if REC_DIR.exists():
        shutil.rmtree(REC_DIR)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "binrestore", "dec", str(ORIGINAL),
         "--all", "--min-size", "0", "--out", str(REC_DIR)],
        cwd=str(ROOT), env=env, capture_output=True, text=True)


def link_recovered() -> subprocess.CompletedProcess:
    sources = sorted(p for p in REC_DIR.glob("*.c"))
    cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1",
                         "-shared", "-nostdlib"]
    if os.name == "nt":
        entry = REC_DIR.parent / "dll_entry.c"
        entry.write_text(
            "int DllMainCRTStartup(void *h, unsigned r, void *p) "
            "{ (void)h; (void)r; (void)p; return 1; }\n",
            encoding="utf-8")
        cmd += ["-Wl,--export-all-symbols", "-Wl,-e,DllMainCRTStartup"]
        sources.append(entry)
    else:
        cmd += ["-fPIC"]
    cmd += ["-I", str(REC_DIR), "-o", str(RECOVERED)] + [str(p) for p in sources]
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)


def main() -> int:
    build_original()
    proc = decompile()
    check("decompile rc=0", proc.returncode == 0,
          (proc.stderr or proc.stdout)[-500:])
    link = link_recovered()
    check("recompiled with -Werror", link.returncode == 0,
          (link.stderr or link.stdout)[-1500:])
    if link.returncode == 0:
        a = ctypes.CDLL(str(ORIGINAL))
        b = ctypes.CDLL(str(RECOVERED))
        arr = (ctypes.c_int * 2)(10, 20)
        for lib in (a, b):
            for name in ("choose_mem", "branch_deref"):
                fn = getattr(lib, name)
                fn.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
                fn.restype = ctypes.c_int
            lib.deref_copy.argtypes = [ctypes.POINTER(ctypes.c_int)]
            lib.deref_copy.restype = ctypes.c_int
            lib.local_addr.argtypes = [ctypes.c_int]
            lib.local_addr.restype = ctypes.c_int
            lib.swap_vals.argtypes = [ctypes.POINTER(ctypes.c_int),
                                      ctypes.POINTER(ctypes.c_int)]
        for name in ("choose_mem", "branch_deref"):
            for x in (-3, 0, 4):
                va = getattr(a, name)(x, arr)
                vb = getattr(b, name)(x, arr)
                check(f"{name}({x})", va == vb, f"{va} vs {vb}")
        check("deref_copy", a.deref_copy(arr) == b.deref_copy(arr))
        check("local_addr", a.local_addr(4) == b.local_addr(4) == 6,
              f"{a.local_addr(4)} vs {b.local_addr(4)}")
        xa, ya = ctypes.c_int(5), ctypes.c_int(9)
        xb, yb = ctypes.c_int(5), ctypes.c_int(9)
        a.swap_vals(ctypes.byref(xa), ctypes.byref(ya))
        b.swap_vals(ctypes.byref(xb), ctypes.byref(yb))
        check("swap_vals", (xa.value, ya.value) == (xb.value, yb.value) == (9, 5),
              f"{(xa.value, ya.value)} vs {(xb.value, yb.value)}")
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