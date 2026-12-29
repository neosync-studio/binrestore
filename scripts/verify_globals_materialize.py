"""
Global storage materialization checks.

Recovered C used to declare every global as a uint64_t placeholder and print
the bare identifier for both loads and addresses. That made lea produce the
contents instead of the address, read-only arrays all zero, and writes to
globals with add [g], a re-read the updated value on return.

This fixture compiles constant arrays, strings, writable scalars, a BSS slot,
floating-point globals and a 64-bit scalar; decompiles every function; links
the recovered sources against binrestore_globals.c; and compares behavior
through ctypes on both sides.
"""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "globals_materialize"
SOURCE = OUT / "fixture.c"
EXT = ".dll" if os.name == "nt" else ".so"
ORIGINAL = OUT / ("fixture" + EXT)
REC_DIR = OUT / "rec"
RECOVERED = REC_DIR / ("recovered" + EXT)
GLOBALS = REC_DIR / "binrestore_globals.c"

FIXTURE = """/* built by scripts/verify_globals_materialize.py */
#include <stdint.h>
#include <stddef.h>

const int table[4] = {11, 22, 33, 44};
const char message[] = "hi there";
int g_state = 5;
int bss_state;
double d_state = 1.5;
uint64_t g64 = 0x1122334455667788ULL;

#ifdef _WIN32
int DllMainCRTStartup(void *h, unsigned r, void *p) { return 1; }
#endif
int table_at(int i) { return table[i]; }
int message_at(int i) { return (unsigned char)message[i]; }
const char *get_message(void) { return message; }
int read_g(void) { return g_state; }
void write_g(int v) { g_state = v; }
int bump_g(int d) { g_state += d; return g_state; }
int bss_read(void) { return bss_state; }
void bss_write(int v) { bss_state = v; }
double read_d(void) { return d_state; }
void write_d(double v) { d_state = v; }
uint64_t read_g64(void) { return g64; }
void write_g64(uint64_t v) { g64 = v; }
"""

CHECKS = []


def check(label: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((label, bool(ok), detail))


def cc_prefix() -> list:
    """Compiler command line, with the Windows target when zig is in use."""
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build_original() -> None:
    """Compile the fixture shared library without a C runtime."""
    OUT.mkdir(parents=True, exist_ok=True)
    SOURCE.write_text(FIXTURE, encoding="utf-8")
    cmd = cc_prefix() + ["-std=gnu11", "-O1", "-shared", "-nostdlib"]
    if os.name == "nt":
        cmd += ["-Wl,--export-all-symbols"]
    else:
        cmd += ["-fPIC"]
    cmd += ["-o", str(ORIGINAL), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr[-3000:] or "fixture build failed")


def decompile() -> subprocess.CompletedProcess:
    """Recover every function with the CLI and emit globals storage."""
    if REC_DIR.exists():
        shutil.rmtree(REC_DIR)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "binrestore", "dec", str(ORIGINAL),
         "--all", "--min-size", "0", "--out", str(REC_DIR)],
        cwd=str(ROOT), env=env, capture_output=True, text=True)


def link_recovered() -> subprocess.CompletedProcess:
    """Compile every recovered file plus globals with warnings fatal."""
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


def bind(lib):
    """Configure ctypes signatures for every function in the fixture."""
    lib.table_at.argtypes = [ctypes.c_int32]
    lib.table_at.restype = ctypes.c_int32
    lib.message_at.argtypes = [ctypes.c_int32]
    lib.message_at.restype = ctypes.c_int32
    lib.get_message.restype = ctypes.c_char_p
    lib.read_g.restype = ctypes.c_int32
    lib.write_g.argtypes = [ctypes.c_int32]
    lib.bump_g.argtypes = [ctypes.c_int32]
    lib.bump_g.restype = ctypes.c_int32
    lib.bss_read.restype = ctypes.c_int32
    lib.bss_write.argtypes = [ctypes.c_int32]
    lib.read_d.restype = ctypes.c_double
    lib.write_d.argtypes = [ctypes.c_double]
    lib.read_g64.restype = ctypes.c_uint64
    lib.write_g64.argtypes = [ctypes.c_uint64]
    return lib


def main() -> int:
    build_original()
    proc = decompile()
    check("decompile rc=0", proc.returncode == 0,
          (proc.stderr or proc.stdout)[-500:])
    globals_text = GLOBALS.read_text(encoding="utf-8") if GLOBALS.exists() else ""
    check("table materialized", "unsigned char table[16]" in globals_text
          and "0x0b, 0x00, 0x00, 0x00" in globals_text)
    message_decl = re.search(r"unsigned char (?:message|str_[0-9a-f]+)\[9\]",
                             globals_text)
    message_bytes = "0x68, 0x69, 0x20, 0x74, 0x68, 0x65, 0x72, 0x65, 0x00,"
    check("message exact size", bool(message_decl) and message_bytes in globals_text)
    g_state = re.search(r"unsigned char g_state\[(\d+)\]", globals_text)
    check("writable global materialized", bool(g_state) and int(g_state.group(1)) >= 4
          and "0x05, 0x00, 0x00, 0x00" in globals_text)
    check("no legacy uint64 definition",
          "uint64_t table;" not in globals_text)

    link = link_recovered()
    check("recompiled with -Werror", link.returncode == 0,
          (link.stderr or link.stdout)[-1200:])
    if link.returncode != 0:
        for label, ok, detail in CHECKS:
            print(f"{'OK  ' if ok else 'FAIL'} {label}")
            if detail:
                print("    " + detail)
        print(f"result: {sum(1 for _, ok, _ in CHECKS if ok)} passed / "
              f"{sum(1 for _, ok, _ in CHECKS if not ok)} failed")
        return 1

    libs = [bind(ctypes.CDLL(str(ORIGINAL))),
            bind(ctypes.CDLL(str(RECOVERED)))]

    for i in range(4):
        a, b = libs[0].table_at(i), libs[1].table_at(i)
        check(f"table_at({i})", a == b, f"{a} vs {b}")
    for i in range(9):
        a, b = libs[0].message_at(i), libs[1].message_at(i)
        check(f"message_at({i})", a == b, f"{a} vs {b}")
    check("get_message pointer", libs[0].get_message() == libs[1].get_message()
          == b"hi there")

    for label, fn in (("read_g initial", lambda lib: lib.read_g()),):
        a, b = fn(libs[0]), fn(libs[1])
        check(label, a == b, f"{a} vs {b}")
    for lib in libs:
        lib.write_g(99)
    a, b = libs[0].read_g(), libs[1].read_g()
    check("write_g then read", a == b == 99, f"{a} vs {b}")
    a, b = libs[0].bump_g(1), libs[1].bump_g(1)
    check("bump_g return", a == b == 100, f"{a} vs {b}")
    a, b = libs[0].read_g(), libs[1].read_g()
    check("bump_g state", a == b == 100, f"{a} vs {b}")

    a, b = libs[0].bss_read(), libs[1].bss_read()
    check("bss initial zero", a == b == 0, f"{a} vs {b}")
    for lib in libs:
        lib.bss_write(1234)
    a, b = libs[0].bss_read(), libs[1].bss_read()
    check("bss write/read", a == b == 1234, f"{a} vs {b}")

    a, b = libs[0].read_d(), libs[1].read_d()
    check("double initial", a == b == 1.5, f"{a} vs {b}")
    for value in (0.0, -0.0, 3.25, -7.5):
        for lib in libs:
            lib.write_d(value)
        a, b = libs[0].read_d(), libs[1].read_d()
        check(f"double write {value!r}", a == b, f"{a} vs {b}")

    for lib in libs:
        lib.write_g64(0xFEDCBA9876543210)
    a, b = libs[0].read_g64(), libs[1].read_g64()
    check("uint64 write/read", a == b == 0xFEDCBA9876543210, f"{a} vs {b}")

    failures = 0
    for label, ok, detail in CHECKS:
        print(f"{'OK  ' if ok else 'FAIL'} {label}")
        if not ok and detail:
            print("    " + detail)
        failures += 0 if ok else 1
    print(f"result: {len(CHECKS) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())