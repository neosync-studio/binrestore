"""
128-bit unsigned division helper recovery checks.

An ELF fixture compiled without libgcc calls __udivti3 through the PLT with
two 128-bit operands already in registers. The lifter must preserve the four
register arguments and the 128-bit return so the recovered C is ABI compatible
with the original function. On Linux the recovered library is also compared
against the original at runtime; on Windows the recovered C is cross-compiled
for x86_64-linux with warnings fatal.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "div128"
SOURCE = OUT / "fixture.c"
TARGET = OUT / "fixture.so"
REC_DIR = OUT / "rec"
DRIVER = OUT / "driver.c"

FIXTURE = """/* built by scripts/verify_div128.py */
#include <stdint.h>
unsigned __int128 d_div128(unsigned __int128 a, unsigned __int128 b) {
    return a / b;
}
"""

DRIVER_SOURCE = """#include <stdint.h>
#include <stdio.h>
#include <dlfcn.h>

typedef unsigned __int128 u128;
typedef u128 (*div_fn)(u128, u128);

static int check(void *h, u128 a, u128 b) {
    div_fn fn = (div_fn)dlsym(h, "d_div128");
    if (!fn) return 0;
    u128 got = fn(a, b);
    u128 want = a / b;
    if (got != want) {
        fprintf(stderr, "mismatch: got=%llx:%llx want=%llx:%llx\\n",
                (unsigned long long)(got >> 64),
                (unsigned long long)got,
                (unsigned long long)(want >> 64),
                (unsigned long long)want);
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    void *orig = dlopen(argv[1], RTLD_NOW);
    void *mine = dlopen(argv[2], RTLD_NOW);
    if (!orig || !mine) {
        fprintf(stderr, "dlopen failed: %s\\n", dlerror());
        return 2;
    }
    div_fn ofn = (div_fn)dlsym(orig, "d_div128");
    div_fn mfn = (div_fn)dlsym(mine, "d_div128");
    if (!ofn || !mfn) return 2;
    u128 vectors[][2] = {
        {1, 1},
        {100, 7},
        {((u128)1 << 100) + 12345, 3},
        {((u128)1 << 127) + 99, 0xffffffffffffffffULL},
        {((u128)0x123456789abcdefULL << 64) | 0xfedcba9876543210ULL,
         ((u128)0x102030405ULL << 32) | 7},
    };
    for (unsigned i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        u128 a = vectors[i][0], b = vectors[i][1];
        if (ofn(a, b) != mfn(a, b)) {
            fprintf(stderr, "step %u differs\\n", i);
            return 1;
        }
    }
    return 0;
}
"""

CHECKS = []


def check(label: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((label, bool(ok), detail))


def cc_prefix() -> list:
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-linux-gnu"]
    return cmd


def build_original() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    SOURCE.write_text(FIXTURE, encoding="utf-8")
    cmd = cc_prefix() + ["-std=gnu11", "-O1", "-fno-builtin", "-fPIC",
                         "-shared", "-nostdlib", "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def decompile() -> subprocess.CompletedProcess:
    if REC_DIR.exists():
        shutil.rmtree(REC_DIR)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "binrestore", "dec", str(TARGET),
         "--all", "--min-size", "0", "--out", str(REC_DIR)],
        cwd=str(ROOT), env=env, capture_output=True, text=True)


def main() -> int:
    build_original()
    proc = decompile()
    check("decompile rc=0", proc.returncode == 0,
          (proc.stderr or proc.stdout)[-500:])
    text = "\n".join(p.read_text(encoding="utf-8")
                     for p in sorted(REC_DIR.glob("*.c"))) if REC_DIR.exists() else ""
    check("helper arguments forwarded",
          bool(re.search(r"__udivti3\(\s*a1\s*,\s*a2\s*,\s*a3\s*,\s*a4\s*\)",
                         text)),
          text[-500:])
    check("128-bit helper return declared",
          "extern unsigned __int128 __udivti3();" in text)
    check("recovered function returns 128-bit value",
          bool(re.search(r"unsigned __int128 d_div128\(", text)))

    bad = 0
    sources = sorted(REC_DIR.glob("*.c"))
    check("recovered sources emitted", bool(sources))
    for src in sources:
        obj = OUT / "_obj.o"
        cmd = cc_prefix() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                             "-O1", "-I", str(REC_DIR), "-c", "-o", str(obj),
                             str(src)]
        p = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        if p.returncode != 0:
            bad += 1
            if bad <= 2:
                print("FAIL compile", src.name)
                print((p.stderr or p.stdout)[-800:])
    check("recovered C compiles with -Werror", bad == 0)

    if os.name != "nt" and sources:
        cc = cc_prefix()
        orig_rt = OUT / "orig_rt.so"
        rec_rt = OUT / "recovered.so"
        driver = OUT / "driver"
        main_sources = [p for p in sources
                        if "x_imp_" not in p.read_text(encoding="utf-8")]
        p1 = subprocess.run(
            cc + ["-std=gnu11", "-O1", "-fPIC", "-shared", "-o", str(orig_rt),
                  str(SOURCE)], cwd=str(ROOT), capture_output=True, text=True)
        p2 = subprocess.run(
            cc + ["-std=gnu11", "-O1", "-fPIC", "-shared", "-I", str(REC_DIR),
                  "-o", str(rec_rt)] + [str(p) for p in main_sources],
            cwd=str(ROOT), capture_output=True, text=True)
        DRIVER.write_text(DRIVER_SOURCE, encoding="utf-8")
        p3 = subprocess.run(
            cc + ["-std=gnu11", "-O1", "-o", str(driver), str(DRIVER), "-ldl"],
            cwd=str(ROOT), capture_output=True, text=True)
        check("runtime libraries build",
              p1.returncode == 0 and p2.returncode == 0 and p3.returncode == 0,
              (p1.stderr + p2.stderr + p3.stderr)[-1200:])
        if p1.returncode == 0 and p2.returncode == 0 and p3.returncode == 0:
            run = subprocess.run([str(driver), str(orig_rt), str(rec_rt)],
                                 cwd=str(ROOT), capture_output=True, text=True)
            check("runtime 128-bit division matches",
                  run.returncode == 0, (run.stderr or run.stdout)[-1200:])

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