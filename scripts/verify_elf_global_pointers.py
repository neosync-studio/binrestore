"""
ELF relocated pointer table materialization checks.

Position-independent ELF shared objects keep relative pointer slots zero in the
file and store their target in a RELA addend. The loader now records those
addends and the globals writer patches them into the materialized bytes before
turning pointer words into symbolic initializers. The fixture is cross-compiled
for Linux and inspected on the host; runtime execution is not possible on
Windows, so the check pins the generated initializers and verifies that every
recovered C file compiles for the target with warnings fatal.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "elf_global_pointers"
SOURCE = OUT / "fixture.c"
TARGET = OUT / "fixture.so"
REC_DIR = OUT / "rec"
GLOBALS = REC_DIR / "binrestore_globals.c"

FIXTURE = """/* built by scripts/verify_elf_global_pointers.py */
#include <stdint.h>

const char *msgs[3] = {"alpha", "beta", "gamma"};
int g_state = 5;
int add2(int x) { return x + 2; }
int mul3(int x) { return x * 3; }
int (*ops[2])(int) = {add2, mul3};

int first_char(int i) { return (unsigned char)msgs[i][0]; }
const char *get_msg(int i) { return msgs[i]; }
int is_add2(int i) { return ops[i] == add2; }
int bump_g(int d) { g_state += d; return g_state; }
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
    from binrestore.pipeline import Decompiler
    d = Decompiler(str(TARGET))
    d.analyze()
    check("ELF RELA addends recovered", bool(d.image.reloc_addends))
    proc = decompile()
    check("decompile rc=0", proc.returncode == 0,
          (proc.stderr or proc.stdout)[-500:])
    text = GLOBALS.read_text(encoding="utf-8") if GLOBALS.exists() else ""
    check("string table uses symbolic pointers",
          "uint64_t msgs[" in text
          and "(uint64_t)(uintptr_t)&str_" in text)
    check("function table uses symbolic pointers",
          "uint64_t ops[" in text
          and "&add2" in text and "&mul3" in text)
    bump = ""
    for src in sorted(REC_DIR.glob("*.c")):
        body = src.read_text(encoding="utf-8")
        if "bump_g(" in body and "return" in body:
            bump = body
            break
    return_line = next((line for line in bump.splitlines()
                        if line.strip().startswith("return")), "")
    check("ELF PIC GOT load-modify-store snapshots return",
          bool(return_line) and "*(uint32_t*)" not in return_line
          and "+" not in return_line, return_line)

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
    check("recovered C compiles for x86_64-linux", bad == 0)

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