"""
Regression checks for round nine adversarial fixes.

Covers:
  * external long double math calls (sqrtl/sinl/powl): 16-byte stack
    arguments, ST0 return ABI, and x87 depth joins on conditional paths;
  * fortified varargs libc wrappers (__snprintf_chk family) preserving the
    fixed integer arguments and SSE vararg count;
  * immediate annihilator writes (or reg,-1 / and reg,0) not leaking bogus
    parameters into optimized signatures;
  * cross-optimization runtime parity for the combined semantic fixture.
"""

from __future__ import annotations

import ctypes
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>

long double ld_call_sqrt(long double x) { return sqrtl(x); }
long double ld_call_sin(long double x) { return sinl(x); }
long double ld_call_pow(long double x, long double y) { return powl(x, y); }
long double ld_sqrt_branch(int flag, long double x) {
    if (flag) return sqrtl(x);
    return x * 2.0L;
}
double m_erf(double x) { return erf(x); }
double m_erfc(double x) { return erfc(x); }
double m_acosh(double x) { return acosh(x); }
double m_asinh(double x) { return asinh(x); }
double m_atanh(double x) { return atanh(x); }
double m_lgamma(double x) { return lgamma(x); }
double m_tgamma(double x) { return tgamma(x); }
double m_fdim(double x, double y) { return fdim(x, y); }
double m_logb(double x) { return logb(x); }
double m_j0(double x) { return j0(x); }
double m_ldexp(double x, int n) { return ldexp(x, n); }
double m_scalbn(double x, int n) { return scalbn(x, n); }
double m_frexp(double x, int *e) { return frexp(x, e); }
double m_modf(double x, double *ip) { return modf(x, ip); }
float m_erff(float x) { return erff(x); }
float m_ldexpf(float x, int n) { return ldexpf(x, n); }
long m_lround(double x) { return lround(x); }
long long m_llroundf(float x) { return llroundf(x); }
int m_ilogb(double x) { return ilogb(x); }
double m_jn(int n, double x) { return jn(n, x); }
long m_getdelim(char **line, size_t *cap, int ch, void *fp) {
    return (long)getdelim(line, cap, ch, (FILE *)fp);
}
int fmt_int(char *buf, size_t n, int v) {
    return snprintf(buf, n, "%d", v);
}
int fmt_double(char *buf, size_t n, double v) {
    return snprintf(buf, n, "%.2f", v);
}
int fmt_two(char *buf, size_t n, int a, const char *s) {
    return snprintf(buf, n, "%d:%s", a, s);
}
int parse_two(const char *s, int *a, int *b) {
    return sscanf(s, "%d %d", a, b);
}
int parse_one(const char *s, int *a) {
    return sscanf(s, "%d", a);
}
long to_l(const char *s) { return strtol(s, 0, 10); }
double to_d(const char *s) { return strtod(s, 0); }
float to_f(const char *s) { return strtof(s, 0); }
uint64_t annihilate_ops(uint64_t x, uint64_t y) {
    uint64_t a = x | UINT64_MAX;
    uint64_t b = y & 0;
    return a ^ b;
}
int cmp_ptr(const int *a, const int *b, int n) {
    for (int i = 0; i < n; i++) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}
"""

D = ctypes.c_double
LD = ctypes.c_longdouble
I = ctypes.c_int
U = ctypes.c_uint64
SZ = ctypes.c_size_t
VP = ctypes.c_void_p


def run(cmd, env=None, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          env=env, timeout=timeout)


def find_source(em: Path, name: str) -> Path:
    for p in sorted(em.glob("*.c")):
        t = p.read_text(errors="replace")
        if re.search(r"^\s*(?!extern\b)[A-Za-z_][A-Za-z0-9_ *]*?\b"
                     + re.escape(name) + r"\s*\(", t, re.M):
            return p
    raise AssertionError(f"missing generated source for {name}")


def signature(text: str, name: str):
    m = re.search(r"^\s*(?!extern\b)([A-Za-z_][A-Za-z0-9_ *]*?)\s+"
                  + re.escape(name) + r"\s*\(([^;{}]*)\)\s*\{", text, re.M)
    if not m:
        return None
    return m.group(1).strip(), m.group(2).strip()


def param_count(params: str) -> int:
    p = params.strip()
    if not p or p == "void":
        return 0
    return len([x for x in p.split(",") if x.strip()])


def close_ld(a, b):
    if math.isnan(float(a)) or math.isnan(float(b)):
        return math.isnan(float(a)) and math.isnan(float(b))
    return abs(float(a) - float(b)) <= 1e-5 * max(1.0, abs(float(a)), abs(float(b)))


def check_opt(cc: str, opt: str, tmp: Path) -> int:
    d = tmp / opt.replace("-", "")
    d.mkdir(parents=True, exist_ok=True)
    src = d / "fixture.c"
    src.write_text(FIXTURE)
    lib = d / "orig.so"
    p = run([cc, opt, "-fPIC", "-shared", "-fno-stack-protector",
             "-Wall", "-Wextra", "-Werror", "-o", str(lib), str(src), "-lm"])
    if p.returncode:
        raise AssertionError(f"{opt}: fixture build failed: {p.stderr}")
    em = d / "emitted"
    em.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    p = run([sys.executable, "-m", "binrestore", "dec", str(lib),
             "--all", "--min-size", "0", "--out", str(em)], env=env, timeout=240)
    if p.returncode:
        raise AssertionError(f"{opt}: dec failed: {p.stdout[-300:]} {p.stderr[-300:]}")
    srcs = sorted(em.glob("*.c"))
    checks = 0
    for c in srcs:
        q = run([cc, "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                 "-fPIC", "-I", str(em), "-c", str(c), "-o",
                 str(d / (c.stem + ".o"))])
        if q.returncode:
            raise AssertionError(f"{opt}: strict compile failed for {c.name}: "
                                 f"{q.stderr.splitlines()[:4]}")
        checks += 1
    rec = d / "rec.so"
    objs = [str(d / (c.stem + ".o")) for c in srcs]
    q = run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wl,--no-undefined",
             "-Wl,--allow-multiple-definition", "-I", str(em), "-o", str(rec)]
            + objs + ["-lm"])
    if q.returncode:
        raise AssertionError(f"{opt}: link failed: {q.stderr[:400]}")
    checks += 1
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(rec))

    text = "\n".join(c.read_text(errors="replace") for c in srcs)
    for name in ("ld_call_sqrt", "ld_call_sin", "ld_call_pow", "ld_sqrt_branch"):
        sig = signature(text, name)
        if sig is None:
            raise AssertionError(f"{opt}: missing {name}")
        if "long double" not in sig[0]:
            raise AssertionError(f"{opt}: {name} return type {sig[0]!r}")
        checks += 1
    for name in ("m_erf", "m_erfc", "m_acosh", "m_asinh", "m_atanh",
                 "m_lgamma", "m_tgamma", "m_fdim", "m_logb", "m_j0",
                 "m_ldexp", "m_scalbn", "m_frexp", "m_modf"):
        sig = signature(text, name)
        if sig is None or "double" not in sig[0]:
            raise AssertionError(f"{opt}: {name} double return missing: {sig}")
        checks += 1
    for name in ("m_erff", "m_ldexpf"):
        sig = signature(text, name)
        if sig is None or "float" not in sig[0]:
            raise AssertionError(f"{opt}: {name} float return missing: {sig}")
        checks += 1
    for name in ("m_lround", "m_llroundf", "m_ilogb", "m_jn"):
        sig = signature(text, name)
        if sig is None:
            raise AssertionError(f"{opt}: missing {name}")
        checks += 1
    sig = signature(text, "m_getdelim")
    if sig is None or param_count(sig[1]) != 4:
        raise AssertionError(f"{opt}: m_getdelim signature {sig}")
    checks += 1
    if "sub_1030" in text:
        raise AssertionError(f"{opt}: unresolved local PLT symbol")
    if "Unmodeled instruction" in text:
        raise AssertionError(f"{opt}: unmodeled instruction in round9 fixture")
    for name, want in (("fmt_int", 3), ("fmt_double", 3), ("fmt_two", 4),
                       ("parse_two", 3), ("parse_one", 2), ("to_l", 1),
                       ("to_d", 1), ("to_f", 1)):
        sig = signature(text, name)
        if sig is None:
            raise AssertionError(f"{opt}: missing {name}")
        got = param_count(sig[1])
        if got != want:
            raise AssertionError(f"{opt}: {name} param count {got}, want {want}: {sig}")
        checks += 1

    for name, argt, rest in (
        ("ld_call_sqrt", [LD], LD), ("ld_call_sin", [LD], LD),
        ("ld_call_pow", [LD, LD], LD), ("ld_sqrt_branch", [I, LD], LD),
    ):
        fo = getattr(orig, name)
        fm = getattr(mine, name)
        fo.argtypes = argt
        fm.argtypes = argt
        fo.restype = rest
        fm.restype = rest
    cases = [
        ("ld_call_sqrt", [4.0]), ("ld_call_sqrt", [2.25]),
        ("ld_call_sin", [0.7]), ("ld_call_sin", [-1.2]),
        ("ld_call_pow", [2.0, 3.0]), ("ld_call_pow", [2.5, 3.0]),
        ("ld_sqrt_branch", [1, 4.0]), ("ld_sqrt_branch", [0, 4.0]),
        ("ld_sqrt_branch", [1, -1.0]), ("ld_sqrt_branch", [0, -2.0]),
    ]
    for name, vals in cases:
        av = [I(vals[0]), LD(vals[1])] if name == "ld_sqrt_branch" else [
            LD(v) for v in vals]
        a = getattr(orig, name)(*av)
        b = getattr(mine, name)(*av)
        if not close_ld(a, b):
            raise AssertionError(f"{opt}: {name}{vals}: {a!r} != {b!r}")
        checks += 1

    D = ctypes.c_double
    F = ctypes.c_float
    for name, argt, rest in (
        ("m_erf", [D], D), ("m_erfc", [D], D), ("m_acosh", [D], D),
        ("m_asinh", [D], D), ("m_atanh", [D], D), ("m_lgamma", [D], D),
        ("m_tgamma", [D], D), ("m_fdim", [D, D], D), ("m_logb", [D], D),
        ("m_j0", [D], D), ("m_ldexp", [D, I], D), ("m_scalbn", [D, I], D),
        ("m_frexp", [D, VP], D), ("m_modf", [D, VP], D),
        ("m_erff", [F], F), ("m_ldexpf", [F, I], F),
    ):
        fo = getattr(orig, name)
        fm = getattr(mine, name)
        for fn in (fo, fm):
            fn.argtypes = argt
            fn.restype = rest
    for name, vals in (("m_erf", [0.7]), ("m_erfc", [0.7]),
                       ("m_acosh", [2.0]), ("m_asinh", [-1.2]),
                       ("m_atanh", [0.4]), ("m_lgamma", [3.5]),
                       ("m_tgamma", [3.5]), ("m_fdim", [1.0, 2.5]),
                       ("m_logb", [8.0]), ("m_j0", [1.5])):
        a = getattr(orig, name)(*[D(v) for v in vals])
        b = getattr(mine, name)(*[D(v) for v in vals])
        if not close_ld(a, b):
            raise AssertionError(f"{opt}: {name}{vals}: {a!r} != {b!r}")
        checks += 1
    for name, vals in (("m_ldexp", [1.5, 4]), ("m_scalbn", [-0.75, 3])):
        a = getattr(orig, name)(D(vals[0]), I(vals[1]))
        b = getattr(mine, name)(D(vals[0]), I(vals[1]))
        if not close_ld(a, b):
            raise AssertionError(f"{opt}: {name}{vals}: {a!r} != {b!r}")
        checks += 1
    for name, x in (("m_frexp", 12.5), ("m_modf", -3.75)):
        eo = I(0); em = I(0)
        a = getattr(orig, name)(D(x), VP(ctypes.addressof(eo)))
        b = getattr(mine, name)(D(x), VP(ctypes.addressof(em)))
        if not close_ld(a, b) or eo.value != em.value:
            raise AssertionError(f"{opt}: {name}: {a} {eo.value} != {b} {em.value}")
        checks += 1
    for name, vals in (("m_erff", [0.7]),):
        a = getattr(orig, name)(F(vals[0]))
        b = getattr(mine, name)(F(vals[0]))
        if not close_ld(a, b):
            raise AssertionError(f"{opt}: {name}: {a!r} != {b!r}")
        checks += 1
    for name, argt, rest, vals in (
        ("m_lround", [D], ctypes.c_long, [2.6, -2.6]),
        ("m_llroundf", [F], ctypes.c_longlong, [2.6, -2.6]),
        ("m_ilogb", [D], I, [8.0, 0.25, 1.0]),
    ):
        fo = getattr(orig, name); fm = getattr(mine, name)
        for fn in (fo, fm):
            fn.argtypes = argt
            fn.restype = rest
        for v in vals:
            x = argt[0](v)
            a = fo(x); b = fm(x)
            if a != b:
                raise AssertionError(f"{opt}: {name}({v}): {a!r} != {b!r}")
            checks += 1
    fo = orig.m_jn; fm = mine.m_jn
    for fn in (fo, fm):
        fn.argtypes = [I, D]
        fn.restype = D
    for n, x in ((2, 1.5), (3, 2.5)):
        a = fo(I(n), D(x)); b = fm(I(n), D(x))
        if not close_ld(a, b):
            raise AssertionError(f"{opt}: m_jn({n},{x}): {a!r} != {b!r}")
        checks += 1
    a = orig.m_ldexpf(F(1.5), I(4)); b = mine.m_ldexpf(F(1.5), I(4))
    if not close_ld(a, b):
        raise AssertionError(f"{opt}: m_ldexpf: {a!r} != {b!r}")
    checks += 1

    for name, argt, vals in (
        ("fmt_int", [VP, SZ, I], [VP(0), SZ(64), I(-12345)]),
        ("fmt_double", [VP, SZ, D], [VP(0), SZ(64), D(3.14159)]),
        ("fmt_two", [VP, SZ, I, VP], [VP(0), SZ(64), I(7), VP(0)]),
    ):
        fo = getattr(orig, name)
        fm = getattr(mine, name)
        for fn in (fo, fm):
            fn.argtypes = argt
            fn.restype = I
        bo = ctypes.create_string_buffer(64)
        br = ctypes.create_string_buffer(64)
        s = ctypes.create_string_buffer(b"hi")
        if name == "fmt_two":
            vals_o = [VP(ctypes.addressof(bo)), SZ(64), I(-9),
                      VP(ctypes.addressof(s))]
            vals_m = [VP(ctypes.addressof(br)), SZ(64), I(-9),
                      VP(ctypes.addressof(s))]
        else:
            vals_o = list(vals)
            vals_m = list(vals)
            vals_o[0] = VP(ctypes.addressof(bo))
            vals_m[0] = VP(ctypes.addressof(br))
        ra = fo(*vals_o)
        rb = fm(*vals_m)
        if ra != rb or bo.value != br.value or not br.value:
            raise AssertionError(f"{opt}: {name}: {ra} {bo.value!r} != {rb} {br.value!r}")
        checks += 1

    so = ctypes.create_string_buffer(b"12 -34")
    sm = ctypes.create_string_buffer(b"12 -34")
    ao = I(0); bo2 = I(0); am = I(0); bm = I(0)
    fo = orig.parse_two; fm = mine.parse_two
    for fn in (fo, fm):
        fn.argtypes = [VP, VP, VP]
        fn.restype = I
    ra = fo(VP(ctypes.addressof(so)), VP(ctypes.addressof(ao)),
            VP(ctypes.addressof(bo2)))
    rb = fm(VP(ctypes.addressof(sm)), VP(ctypes.addressof(am)),
            VP(ctypes.addressof(bm)))
    if ra != rb or ao.value != am.value or bo2.value != bm.value:
        raise AssertionError(f"{opt}: parse_two: {ra} {ao.value} {bo2.value} != "
                             f"{rb} {am.value} {bm.value}")
    checks += 1
    co = I(0); cm = I(0)
    fo = orig.parse_one; fm = mine.parse_one
    for fn in (fo, fm):
        fn.argtypes = [VP, VP]
        fn.restype = I
    one = ctypes.create_string_buffer(b"-7")
    ra = fo(VP(ctypes.addressof(one)), VP(ctypes.addressof(co)))
    rb = fm(VP(ctypes.addressof(one)), VP(ctypes.addressof(cm)))
    if ra != rb or co.value != cm.value:
        raise AssertionError(f"{opt}: parse_one: {ra} {co.value} != {rb} {cm.value}")
    checks += 1
    for name, rest, conv in (("to_l", ctypes.c_long, int),
                             ("to_d", D, float), ("to_f", F, float)):
        fo = getattr(orig, name); fm = getattr(mine, name)
        for fn in (fo, fm):
            fn.argtypes = [VP]
            fn.restype = rest
        a = fo(VP(ctypes.addressof(one))); b = fm(VP(ctypes.addressof(one)))
        if not close_ld(a, b):
            raise AssertionError(f"{opt}: {name}: {a!r} != {b!r}")
        checks += 1
    fo = orig.cmp_ptr
    fm = mine.cmp_ptr
    for fn in (fo, fm):
        fn.argtypes = [VP, VP, I]
        fn.restype = I
    aa = (ctypes.c_int * 4)(1, 2, 3, 4)
    bb = (ctypes.c_int * 4)(1, 2, 4, 4)
    cc = (ctypes.c_int * 4)(1, 2, 3, 4)
    pair_vals = (
        (aa, bb, 4, -1), (bb, aa, 4, 1), (aa, cc, 4, 0),
    )
    for arr1, arr2, n, want in pair_vals:
        ra = fo(VP(ctypes.addressof(arr1)), VP(ctypes.addressof(arr2)), I(n))
        rb = fm(VP(ctypes.addressof(arr1)), VP(ctypes.addressof(arr2)), I(n))
        if ra != rb or ra != want:
            raise AssertionError(f"{opt}: cmp_ptr {want}: {ra} != {rb}")
        checks += 1
    fo = orig.annihilate_ops
    fm = mine.annihilate_ops
    for fn in (fo, fm):
        fn.argtypes = [U, U]
        fn.restype = U
    if fo(U(123), U(456)) != fm(U(123), U(456)):
        raise AssertionError(f"{opt}: annihilate_ops mismatch")
    checks += 1
    return checks


def main() -> int:
    if platform.system() != "Linux":
        print("skip: Linux ELF only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    total = 0
    with tempfile.TemporaryDirectory(prefix="br_round9_") as td:
        for opt in ("-O0", "-O1", "-O2", "-O3", "-Os"):
            n = check_opt(cc, opt, Path(td))
            total += n
            print(f"OK   {opt} ({n} checks)")
    print(f"result: {total} checks, 0 failure(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
