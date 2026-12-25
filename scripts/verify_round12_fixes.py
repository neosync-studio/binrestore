"""
Regression checks for round twelve libc math ABI fixes.

Covers:
  * mixed long-double entry points whose integer/pointer arguments live in
    general registers while long double arguments and results use the x87
    stack, including ldexpl/frexpl/modfl/remquol/jnl/ynl and the qecvt family;
  * long-double arguments returning integer results in RAX;
  * double/float math entry points with mixed integer arguments
    (lgamma_r, ecvt/fcvt/gcvt, nexttoward) and ordinary drem/gamma;
  * glibc internal double-underscore math aliases;
  * strict -Werror compilation and runtime equivalence at every -O level.
"""

from __future__ import annotations

import ctypes
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <stdlib.h>

long double w_ldexpl(long double x, int e) { return ldexpl(x, e); }
long double w_ldexpl_use(long double x, int e) { return ldexpl(x, e) * 2.0L; }
long double w_scalbnl(long double x, int e) { return scalbnl(x, e); }
long double w_scalblnl(long double x, long e) { return scalblnl(x, e); }
long double w_frexpl(long double x, int *e) { return frexpl(x, e); }
long double w_modfl(long double x, long double *ip) { return modfl(x, ip); }
long double w_remquol(long double x, long double y, int *q) { return remquol(x, y, q); }
long double w_jnl(int n, long double x) { return jnl(n, x); }
long double w_ynl(int n, long double x) { return ynl(n, x); }
long double w_lgammal_r(long double x, int *s) { return lgammal_r(x, s); }
long double w_nexttowardl(long double x, long double y) { return nexttowardl(x, y); }
double w_nexttoward(double x, long double y) { return nexttoward(x, y); }
float w_nexttowardf(float x, long double y) { return nexttowardf(x, y); }
long long w_llroundl(long double x) { return llroundl(x); }
long w_lroundl(long double x) { return lroundl(x); }
long long w_llrintl(long double x) { return llrintl(x); }
long w_lrintl(long double x) { return lrintl(x); }
int w_ilogbl(long double x) { return ilogbl(x); }
int w_finitel(long double x) { return finitel(x); }
int w_isinfl(long double x) { return isinfl(x); }
int w_isnanl(long double x) { return isnanl(x); }
int w_signbit(double x) { return signbit(x); }
int w_signbitf(float x) { return signbit(x); }
int w_signbitl(long double x) { return signbit(x); }
int w_fpclassifyl(long double x) { return fpclassify(x); }
int w_iseqsig(double x, double y) { return iseqsig(x, y); }
int w_iseqsigl(long double x, long double y) { return iseqsig(x, y); }
int w_issignalingl(long double x) { return issignaling(x); }
double w_drem(double x, double y) { return drem(x, y); }
float w_dremf(float x, float y) { return dremf(x, y); }
double w_gamma(double x) { return gamma(x); }
float w_gammaf(float x) { return gammaf(x); }
double w_lgamma_r(double x, int *s) { return lgamma_r(x, s); }
float w_lgammaf_r(float x, int *s) { return lgammaf_r(x, s); }
char *w_ecvt(double x, int n, int *d, int *s) { return ecvt(x, n, d, s); }
char *w_fcvt(double x, int n, int *d, int *s) { return fcvt(x, n, d, s); }
char *w_gcvt(double x, int n, char *b) { return gcvt(x, n, b); }
char *w_qecvt(long double x, int n, int *d, int *s) { return qecvt(x, n, d, s); }
char *w_qfcvt(long double x, int n, int *d, int *s) { return qfcvt(x, n, d, s); }
char *w_qgcvt(long double x, int n, char *b) { return qgcvt(x, n, b); }
int w_ecvt_r(double x, int n, int *d, int *s, char *b, size_t z) {
    return ecvt_r(x, n, d, s, b, z);
}
int w_qecvt_r(long double x, int n, int *d, int *s, char *b, size_t z) {
    return qecvt_r(x, n, d, s, b, z);
}
"""

EXPECTED = {
    "w_ldexpl": (2, "long double"), "w_ldexpl_use": (2, "long double"),
    "w_scalbnl": (2, "long double"), "w_scalblnl": (2, "long double"),
    "w_frexpl": (2, "long double"), "w_modfl": (2, "long double"),
    "w_remquol": (3, "long double"), "w_jnl": (2, "long double"),
    "w_ynl": (2, "long double"), "w_lgammal_r": (2, "long double"),
    "w_nexttowardl": (2, "long double"), "w_nexttoward": (2, "double"),
    "w_nexttowardf": (2, "float"), "w_llroundl": (1, "uint64_t"),
    "w_lroundl": (1, "uint64_t"), "w_llrintl": (1, "uint64_t"),
    "w_lrintl": (1, "uint64_t"), "w_ilogbl": (1, "uint64_t"),
    "w_finitel": (1, "uint64_t"), "w_isinfl": (1, "uint64_t"),
    "w_isnanl": (1, "uint64_t"), "w_signbit": (1, "uint64_t"),
    "w_signbitf": (1, "uint64_t"), "w_signbitl": (1, "uint64_t"),
    "w_fpclassifyl": (1, "uint64_t"), "w_iseqsig": (2, "uint64_t"),
    "w_iseqsigl": (2, "uint64_t"), "w_issignalingl": (1, "uint64_t"),
    "w_drem": (2, "double"), "w_dremf": (2, "float"),
    "w_gamma": (1, "double"), "w_gammaf": (1, "float"),
    "w_lgamma_r": (2, "double"), "w_lgammaf_r": (2, "float"),
    "w_ecvt": (4, "uint64_t"), "w_fcvt": (4, "uint64_t"),
    "w_gcvt": (3, "uint64_t"), "w_qecvt": (4, "uint64_t"),
    "w_qfcvt": (4, "uint64_t"), "w_qgcvt": (3, "uint64_t"),
    "w_ecvt_r": (6, "uint64_t"), "w_qecvt_r": (6, "uint64_t"),
}

D = ctypes.c_double
LD = ctypes.c_longdouble
I = ctypes.c_int
L = ctypes.c_long
LL = ctypes.c_longlong
U = ctypes.c_uint64
PI = ctypes.POINTER(I)
PLD = ctypes.POINTER(LD)


def run(cmd, env=None, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          env=env, timeout=timeout)


def count_params(s: str) -> int:
    if not s.strip() or s.strip() == "void":
        return 0
    depth = 0
    n = 1
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            n += 1
    return n


def signatures(text: str):
    out = {}
    pat = re.compile(
        r"^\s*(?!extern\b)([A-Za-z_][A-Za-z0-9_ *]*?)\s+"
        r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{", re.M)
    for m in pat.finditer(text):
        out[m.group(2)] = (m.group(1).strip(), count_params(m.group(3)),
                           m.group(3).strip())
    return out


def close(a, b, tol=1e-8):
    if isinstance(a, float) or isinstance(b, float):
        if math.isnan(a) and math.isnan(b):
            return True
        return abs(float(a) - float(b)) <= tol * max(1.0, abs(float(a)))
    return a == b


def check_opt(cc: str, opt: str, tmp: Path) -> int:
    optname = opt.replace("-", "")
    d = tmp / optname
    d.mkdir(parents=True, exist_ok=True)
    src = d / "fixture.c"
    src.write_text(FIXTURE)
    lib = d / "orig.so"
    p = run([cc, opt, "-fPIC", "-shared", "-fno-stack-protector",
             "-Wall", "-Wextra", "-o", str(lib), str(src), "-lm"])
    if p.returncode:
        raise AssertionError(f"{opt}: fixture build failed: {p.stderr[:800]}")
    em = d / "emitted"
    em.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    p = run([sys.executable, "-m", "binrestore", "dec", str(lib),
             "--all", "--min-size", "0", "--out", str(em)], env=env)
    if p.returncode:
        raise AssertionError(f"{opt}: dec failed: {p.stdout[-300:]} {p.stderr[-300:]}")
    srcs = sorted(em.glob("*.c"))
    checks = 0
    objs = []
    for c in srcs:
        obj = d / (c.stem + ".o")
        q = run([cc, "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                 "-fPIC", "-I", str(em), "-c", str(c), "-o", str(obj)])
        if q.returncode:
            raise AssertionError(f"{opt}: strict compile failed for {c.name}: "
                                 f"{q.stderr.splitlines()[:8]}")
        objs.append(str(obj))
        checks += 1
    rec = d / "rec.so"
    q = run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wl,--no-undefined",
             "-Wl,--allow-multiple-definition", "-I", str(em), "-o", str(rec)]
            + objs + ["-lm"])
    if q.returncode:
        raise AssertionError(f"{opt}: link failed: {q.stderr[:600]}")
    checks += 1

    text = "\n".join(c.read_text(errors="replace") for c in srcs)
    sigs = signatures(text)
    for name, (nparams, rtype) in EXPECTED.items():
        sig = sigs.get(name)
        if sig is None:
            raise AssertionError(f"{opt}: missing generated function {name}")
        if sig[1] != nparams:
            raise AssertionError(f"{opt}: {name} has {sig[1]} params ({sig[0]}), "
                                 f"want {nparams}: {sig[2]}")
        if rtype == "uint64_t" and sig[0] in ("uint32_t", "int"):
            pass
        elif sig[0] != rtype:
            raise AssertionError(f"{opt}: {name} return type {sig[0]}, want {rtype}")
        checks += 1

    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(rec))

    def decl(lib_obj, name, args, restype):
        fn = getattr(lib_obj, name)
        fn.argtypes = args
        fn.restype = restype
        return fn

    # Long-double arithmetic and x87 return values.
    for name, args, restype, calls in (
        ("w_ldexpl", [LD, I], LD, [(2.5, 3), (-1.25, 4), (0.0, 0)]),
        ("w_ldexpl_use", [LD, I], LD, [(2.5, 3), (7.0, -2)]),
        ("w_scalbnl", [LD, I], LD, [(2.5, 3), (3.5, -1)]),
        ("w_scalblnl", [LD, L], LD, [(2.5, 3), (3.5, -1)]),
        ("w_nexttoward", [D, LD], D, [(1.0, 2.0), (-2.5, 0.0)]),
        ("w_nexttowardf", [ctypes.c_float, LD], ctypes.c_float, [(1.0, 2.0)]),
        ("w_nexttowardl", [LD, LD], LD, [(1.0, 2.0)]),
        ("w_llroundl", [LD], LL, [(-3.7,), (4.2,), (0.5,)]),
        ("w_lroundl", [LD], L, [(-3.7,), (4.2,), (3.5,)]),
        ("w_llrintl", [LD], LL, [(-3.5,), (4.5,)]),
        ("w_lrintl", [LD], L, [(-3.5,), (4.5,)]),
        ("w_ilogbl", [LD], I, [(8.0,), (0.125,), (0.0,)]),
        ("w_finitel", [LD], I, [(2.0,), (float("inf"),), (float("nan"),)]),
        ("w_isinfl", [LD], I, [(2.0,), (float("inf"),), (-float("inf"),)]),
        ("w_isnanl", [LD], I, [(2.0,), (float("nan"),)]),
        ("w_signbit", [D], I, [(-2.0,), (2.0,)]),
        ("w_signbitf", [ctypes.c_float], I, [(-2.0,), (2.0,)]),
        ("w_signbitl", [LD], I, [(-2.0,), (2.0,)]),
        ("w_fpclassifyl", [LD], I, [(0.0,), (2.0,), (float("nan"),)]),
        ("w_iseqsig", [D, D], I, [(1.0, 1.0), (1.0, 2.0), (float("nan"), 1.0)]),
        ("w_iseqsigl", [LD, LD], I, [(1.0, 1.0), (1.0, 2.0)]),
        ("w_issignalingl", [LD], I, [(2.0,), (-1.0,)]),
        ("w_drem", [D, D], D, [(7.5, 2.0), (-7.5, 2.0)]),
        ("w_dremf", [ctypes.c_float, ctypes.c_float], ctypes.c_float, [(7.5, 2.0)]),
        ("w_gamma", [D], D, [(5.0,), (0.5,)]),
        ("w_gammaf", [ctypes.c_float], ctypes.c_float, [(5.0,), (0.5,)]),
    ):
        for lib_obj in (orig, mine):
            decl(lib_obj, name, args, restype)
        for call in calls:
            try:
                go = getattr(orig, name)(*call)
                gm = getattr(mine, name)(*call)
            except Exception as exc:  # pragma: no cover - runtime call failure
                raise AssertionError(f"{opt}: {name}{call} raised {exc}")
            if not close(go, gm, 1e-6 if name == "w_nexttowardf" else 1e-9):
                raise AssertionError(f"{opt}: {name}{call} orig={go!r} mine={gm!r}")
            checks += 1

    # Pointer-output long-double entry points.
    for lib_obj in (orig, mine):
        for name in ("w_frexpl", "w_qecvt"):
            decl(lib_obj, name, [LD, PI] if name == "w_frexpl" else [LD, I, PI, PI],
                 LD if name == "w_frexpl" else ctypes.c_char_p)
        decl(lib_obj, "w_modfl", [LD, PLD], LD)
        decl(lib_obj, "w_remquol", [LD, LD, PI], LD)
        decl(lib_obj, "w_jnl", [I, LD], LD)
        decl(lib_obj, "w_ynl", [I, LD], LD)
        decl(lib_obj, "w_lgammal_r", [LD, PI], LD)

    for name in ("w_frexpl", "w_modfl", "w_remquol", "w_jnl", "w_ynl", "w_lgammal_r"):
        for lib_obj in (orig, mine):
            if name == "w_frexpl":
                e = I()
                got = getattr(lib_obj, name)(12.5, ctypes.byref(e))
                if not close(got, 0.78125) or e.value != 4:
                    raise AssertionError(f"{opt}: {name} -> {got!r}, exp {e.value}")
            elif name == "w_modfl":
                ip = LD()
                got = getattr(lib_obj, name)(12.5, ctypes.byref(ip))
                if not close(got, 0.5) or not close(ip.value, 12.0):
                    raise AssertionError(f"{opt}: {name} -> {got!r}, ip {ip.value}")
            elif name == "w_remquol":
                q = I()
                got = getattr(lib_obj, name)(7.5, 2.0, ctypes.byref(q))
                if not close(got, -0.5) or q.value != 4:
                    raise AssertionError(f"{opt}: {name} -> {got!r}, q {q.value}")
            elif name in ("w_jnl", "w_ynl"):
                got = getattr(lib_obj, name)(2, 3.0)
                want = 0.4860912605858911 if name == "w_jnl" else -0.16040039348492374
                if not close(got, want):
                    raise AssertionError(f"{opt}: {name} -> {got!r}")
            elif name == "w_lgammal_r":
                s = I()
                got = getattr(lib_obj, name)(5.5, ctypes.byref(s))
                if not close(got, 3.9578139676187165) or s.value != 1:
                    raise AssertionError(f"{opt}: {name} -> {got!r}, s {s.value}")
        checks += 1

    # lgamma_r family with mixed floating + pointer arguments.
    for lib_obj in (orig, mine):
        decl(lib_obj, "w_lgamma_r", [D, PI], D)
        decl(lib_obj, "w_lgammaf_r", [ctypes.c_float, PI], ctypes.c_float)
    for lib_obj in (orig, mine):
        s = I()
        got = lib_obj.w_lgamma_r(5.5, ctypes.byref(s))
        if not close(got, 3.9578139676187165) or s.value != 1:
            raise AssertionError(f"{opt}: w_lgamma_r -> {got!r}, s {s.value}")
        s = I()
        got = lib_obj.w_lgammaf_r(5.5, ctypes.byref(s))
        if not close(got, 3.9578137397766113, 1e-6) or s.value != 1:
            raise AssertionError(f"{opt}: w_lgammaf_r -> {got!r}, s {s.value}")
    checks += 2

    # ecvt / fcvt / gcvt families.
    for lib_obj in (orig, mine):
        for name in ("w_ecvt", "w_fcvt", "w_qecvt", "w_qfcvt"):
            decl(lib_obj, name, [D if name in ("w_ecvt", "w_fcvt") else LD,
                                 I, PI, PI], ctypes.c_char_p)
        for name in ("w_gcvt", "w_qgcvt"):
            decl(lib_obj, name, [D if name == "w_gcvt" else LD, I, ctypes.c_char_p],
                 ctypes.c_char_p)
        decl(lib_obj, "w_ecvt_r", [D, I, PI, PI, ctypes.c_char_p, ctypes.c_size_t], I)
        decl(lib_obj, "w_qecvt_r", [LD, I, PI, PI, ctypes.c_char_p, ctypes.c_size_t], I)
    for name in ("w_ecvt", "w_fcvt", "w_qecvt", "w_qfcvt"):
        got = []
        for lib_obj in (orig, mine):
            d = I(); s = I()
            got.append((getattr(lib_obj, name)(12.345, 4, ctypes.byref(d), ctypes.byref(s)),
                        d.value, s.value))
        if got[0] != got[1]:
            raise AssertionError(f"{opt}: {name} orig={got[0]} mine={got[1]}")
        checks += 1
    for name in ("w_gcvt", "w_qgcvt"):
        got = []
        for lib_obj in (orig, mine):
            buf = ctypes.create_string_buffer(64)
            got.append(getattr(lib_obj, name)(12.345, 5, buf))
        if got[0] != got[1]:
            raise AssertionError(f"{opt}: {name} orig={got[0]} mine={got[1]}")
        checks += 1
    for name in ("w_ecvt_r", "w_qecvt_r"):
        got = []
        for lib_obj in (orig, mine):
            d = I(); s = I(); buf = ctypes.create_string_buffer(64)
            rc = getattr(lib_obj, name)(12.345, 4, ctypes.byref(d), ctypes.byref(s), buf, 64)
            got.append((rc, d.value, s.value, buf.value))
        if got[0] != got[1]:
            raise AssertionError(f"{opt}: {name} orig={got[0]} mine={got[1]}")
        checks += 1
    return checks


def main() -> int:
    cc = os.environ.get("CC", "gcc")
    opts = ["-O0", "-O1", "-O2", "-O3", "-Os"]
    total = 0
    with tempfile.TemporaryDirectory(prefix="br-r12-") as td:
        tmp = Path(td)
        for opt in opts:
            n = check_opt(cc, opt, tmp)
            print(f"{opt}: {n} checks passed")
            total += n
    print(f"round12: {total} checks passed / 0 failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
