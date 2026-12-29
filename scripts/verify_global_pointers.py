"""
Symbolic pointer materialization checks.

Raw bytes from a data section contain link-time addresses. Copying those bytes
verbatim into a newly compiled module leaves string tables and function-pointer
tables pointing into the original image. The globals writer now recognizes
pointer words that target emitted functions or materialized data objects and
emits symbolic pointer initializers instead.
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

OUT = ROOT / "out" / "verify" / "global_pointers"
SOURCE = OUT / "fixture.c"
REC_DIR = OUT / "rec"
GLOBALS = REC_DIR / "binrestore_globals.c"
EXT = ".dll" if os.name == "nt" else ".so"
ORIGINAL = OUT / ("fixture" + EXT)
RECOVERED = REC_DIR / ("recovered" + EXT)

FIXTURE = """/* built by scripts/verify_global_pointers.py */
#include <stdint.h>

static const char m0[] = "alpha";
static const char m1[] = "beta";
static const char m2[] = "gamma";
const char *msgs[3] = {m0, m1, m2};
const char *short_msgs[2] = {"q", "zz"};
int add2(int x) { return x + 2; }
int mul3(int x) { return x * 3; }
int (*ops[2])(int) = {add2, mul3};
struct pair { int a; int b; };
struct pair gp = {7, 8};
int *second = &gp.b;
int pair_sum(void) { return gp.a + *second; }
static struct pair hidden = {3, 4};
int *hidden_p = &hidden.b;
int *hidden_b2 = &hidden.b;
static int hidden_arr[4] = {10, 20, 30, 40};
int *hidden_ap = &hidden_arr[2];
int hidden_read(void) { return *hidden_p; }
int hidden_arr_read(void) { return *hidden_ap; }
int hidden_alias(int v) { *hidden_p = v; return *hidden_b2; }
int short_len(int i) { const char *p = short_msgs[i]; int n = 0; while (p[n]) n++; return n; }

struct node { int v; struct node *next; };
extern struct node n1;
struct node n2 = {2, &n1};
struct node n1 = {1, &n2};

#ifdef _WIN32
int DllMainCRTStartup(void *h, unsigned r, void *p) { return 1; }
#endif

int msg_len(int i) {
    const char *p = msgs[i];
    int n = 0;
    while (p[n]) n++;
    return n;
}

int first_char(int i) { return (unsigned char)msgs[i][0]; }
const char *get_msg(int i) { return msgs[i]; }
int is_add2(int i) { return ops[i] == add2; }
int is_mul3(int i) { return ops[i] == mul3; }
int node_walk(int k) {
    const struct node *p = (k & 1) ? &n2 : &n1;
    return p->v * 10 + p->next->v;
}
int node_set(int v) { n1.v = v; return n2.next->v; }
int node_relink(int k) {
    if (k) n1.next = &n1; else n2.next = &n2;
    const struct node *p = k ? &n1 : &n2;
    return p->next->v;
}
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
    cmd = cc_prefix() + ["-std=gnu11", "-O1", "-fno-builtin", "-shared", "-nostdlib"]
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


def bind(lib):
    lib.msg_len.argtypes = [ctypes.c_int32]
    lib.msg_len.restype = ctypes.c_int32
    lib.first_char.argtypes = [ctypes.c_int32]
    lib.first_char.restype = ctypes.c_int32
    lib.get_msg.argtypes = [ctypes.c_int32]
    lib.get_msg.restype = ctypes.c_void_p
    lib.is_add2.argtypes = [ctypes.c_int32]
    lib.is_add2.restype = ctypes.c_int32
    lib.is_mul3.argtypes = [ctypes.c_int32]
    lib.is_mul3.restype = ctypes.c_int32
    lib.node_walk.argtypes = [ctypes.c_int32]
    lib.node_walk.restype = ctypes.c_int32
    lib.node_set.argtypes = [ctypes.c_int32]
    lib.node_set.restype = ctypes.c_int32
    lib.node_relink.argtypes = [ctypes.c_int32]
    lib.node_relink.restype = ctypes.c_int32
    lib.pair_sum.restype = ctypes.c_int32
    lib.hidden_read.restype = ctypes.c_int32
    lib.hidden_arr_read.restype = ctypes.c_int32
    lib.hidden_alias.argtypes = [ctypes.c_int32]
    lib.hidden_alias.restype = ctypes.c_int32
    lib.short_len.argtypes = [ctypes.c_int32]
    lib.short_len.restype = ctypes.c_int32
    return lib


def main() -> int:
    build_original()
    proc = decompile()
    check("decompile rc=0", proc.returncode == 0,
          (proc.stderr or proc.stdout)[-500:])
    text = GLOBALS.read_text(encoding="utf-8") if GLOBALS.exists() else ""
    check("string table defined as pointer words",
          "uint64_t msgs[" in text and "(uint64_t)(uintptr_t)&" in text)
    check("function pointer table defined as pointer words",
          "uint64_t ops[" in text and "&add2" in text and "&mul3" in text)

    link = link_recovered()
    check("recompiled with -Werror", link.returncode == 0,
          (link.stderr or link.stdout)[-1500:])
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
    for i in range(3):
        a, b = libs[0].msg_len(i), libs[1].msg_len(i)
        check(f"msg_len({i})", a == b, f"{a} vs {b}")
        a, b = libs[0].first_char(i), libs[1].first_char(i)
        check(f"first_char({i})", a == b, f"{a} vs {b}")
        a = ctypes.string_at(libs[0].get_msg(i))
        b = ctypes.string_at(libs[1].get_msg(i))
        check(f"get_msg({i})", a == b, f"{a!r} vs {b!r}")
    for i in range(2):
        a, b = libs[0].is_add2(i), libs[1].is_add2(i)
        check(f"is_add2({i})", a == b and (a == 1) == (i == 0), f"{a} vs {b}")
        a, b = libs[0].is_mul3(i), libs[1].is_mul3(i)
        check(f"is_mul3({i})", a == b and (a == 1) == (i == 1), f"{a} vs {b}")
    for i in range(2):
        a, b = libs[0].node_walk(i), libs[1].node_walk(i)
        check(f"node_walk({i})", a == b, f"{a} vs {b}")
    a, b = libs[0].node_set(9), libs[1].node_set(9)
    check("node_set cycle pointer", a == b and a == 9, f"{a} vs {b}")
    a, b = libs[0].node_walk(0), libs[1].node_walk(0)
    check("node_walk after set", a == b and a == 92, f"{a} vs {b}")
    a, b = libs[0].pair_sum(), libs[1].pair_sum()
    check("interior pointer", a == b and a == 15, f"{a} vs {b}")
    a, b = libs[0].node_relink(1), libs[1].node_relink(1)
    check("field store aliases base object", a == b and a == 9, f"{a} vs {b}")
    a, b = libs[0].node_relink(0), libs[1].node_relink(0)
    check("field store aliases second object", a == b and a == 2, f"{a} vs {b}")
    for i, want in enumerate((1, 2)):
        a, b = libs[0].short_len(i), libs[1].short_len(i)
        check(f"short_len({i})", a == b and a == want, f"{a} vs {b}")
    a, b = libs[0].hidden_read(), libs[1].hidden_read()
    check("unreferenced base interior pointer", a == b and a == 4, f"{a} vs {b}")
    a, b = libs[0].hidden_arr_read(), libs[1].hidden_arr_read()
    check("unreferenced array interior pointer", a == b and a == 30, f"{a} vs {b}")
    a, b = libs[0].hidden_alias(77), libs[1].hidden_alias(77)
    check("two interior pointers alias one object", a == b and a == 77,
          f"{a} vs {b}")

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