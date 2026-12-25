"""
Regression checks for round eight adversarial fixes.

Covers:
  * pointer-return functions whose RAX parameter copy is followed by a
    floating computation and store (pr12, pr_s, pr_int_store at -O1);
  * pure SSE register copies (movapd/movaps) keeping double/float width;
  * SSE bitwise scalar width recovery (neg, fabs, copysign) including -Os;
  * movd writing a 32-bit scalar into XMM0 (from_bitsf);
  * x87 integer-memory arithmetic (fiadd/fisub/fimul/fidiv and reverses);
  * external libc/math call ABI recovery and linkable import aliases
    (sin/cos/exp/log/pow/atan2/floor/sqrtf and strlen/strcmp/atoi/atof/memcpy).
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

FIXTURE = r"""#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>

typedef struct { double x; uint64_t y; } S;

double *pr12(double *p, double x) {
    *p = x + 1.0;
    return p;
}
S *pr_s(S *s, double v) {
    s->x = v + 1.0;
    return s;
}
int *pr_int_store(int *p, double x) {
    *p = (int)(x + 1.0);
    return p;
}
double d_store_other(double *p, double x) {
    *p = x + 1.0;
    return x + 2.0;
}

double d_param_second(double x, double y) { return y; }
double d_param_cond(int n, double x, double y) {
    if (n > 0) return x;
    return y;
}
double d_param_first(double x, double y) { return x; }
double d_neg(double x) { return -x; }
float f_neg(float x) { return -x; }
double ret_fabs(double x) { return __builtin_fabs(x); }
float ret_fabsf(float x) { return __builtin_fabsf(x); }
double ret_copysign(double x, double y) { return __builtin_copysign(x, y); }
float ret_copysignf(float x, float y) { return __builtin_copysignf(x, y); }
float from_bitsf(uint32_t u) {
    float x;
    __builtin_memcpy(&x, &u, 4);
    return x;
}

long double ld_add_int(int n, long double x) { return x + (long double)n; }
long double ld_sub_int(int n, long double x) { return x - (long double)n; }
long double ld_mul_int(int n, long double x) { return x * (long double)n; }
long double ld_div_int(int n, long double x) { return x / (long double)n; }
long double ld_int_radd(int n, long double x) { return (long double)n + x; }
long double ld_int_rmul(int n, long double x) { return (long double)n * x; }
long double ld_int_rdiv(int n, long double x) { return (long double)n / x; }
long long ld2ll_add(int n, long double x) {
    return (long long)(x + (long double)n);
}

double m_sin(double x) { return sin(x); }
double m_cos(double x) { return cos(x); }
double m_exp(double x) { return exp(x); }
double m_log(double x) { return log(x); }
double m_floor(double x) { return floor(x); }
double m_ceil(double x) { return ceil(x); }
double m_trunc(double x) { return trunc(x); }
double m_round(double x) { return round(x); }
double m_rint(double x) { return rint(x); }
double m_nearbyint(double x) { return nearbyint(x); }
float m_floorf(float x) { return floorf(x); }
float m_ceilf(float x) { return ceilf(x); }
float m_truncf(float x) { return truncf(x); }
float m_roundf(float x) { return roundf(x); }
float m_rintf(float x) { return rintf(x); }
float m_nearbyintf(float x) { return nearbyintf(x); }
double m_fabs(double x) { return fabs(x); }
double m_pow(double x, double y) { return pow(x, y); }
double m_atan2(double y, double x) { return atan2(y, x); }
double m_sin_use(double x) { return sin(x) * sin(x); }
float m_sqrtf(float x) { return sqrtf(x); }
float m_cosf(float x) { return cosf(x); }

int c_strlen(const char *s) { return (int)strlen(s); }
int c_strcmp(const char *a, const char *b) { return strcmp(a, b); }
int c_atoi(const char *s) { return atoi(s); }
double c_atof(const char *s) { return atof(s); }
void *c_memcpy(void *d, const void *s, size_t n) { return memcpy(d, s, n); }
"""

OPTS = ("-O0", "-O1", "-O2", "-O3", "-Os")
# -Os folds a plain double/float parameter copy to the same movaps pair;
# those two functions are machine twins there and are checked at O0..O3.
TWIN_AT_OS = {"d_param_second", "d_param_cond"}
TARGETS = {
    "pr12", "pr_s", "pr_int_store", "d_store_other",
    "d_param_second", "d_param_cond", "d_param_first",
    "d_neg", "f_neg", "ret_fabs", "ret_fabsf", "ret_copysign",
    "ret_copysignf", "from_bitsf",
    "ld_add_int", "ld_sub_int", "ld_mul_int", "ld_div_int",
    "ld_int_radd", "ld_int_rmul", "ld_int_rdiv", "ld2ll_add",
    "m_sin", "m_cos", "m_exp", "m_log", "m_floor", "m_ceil",
    "m_trunc", "m_round", "m_rint", "m_nearbyint",
    "m_floorf", "m_ceilf", "m_truncf", "m_roundf", "m_rintf",
    "m_nearbyintf", "m_fabs",
    "m_pow", "m_atan2", "m_sin_use", "m_sqrtf", "m_cosf",
    "c_strlen", "c_strcmp", "c_atoi", "c_atof", "c_memcpy",
}

CHECKS = 0
FAILURES = []


def check(cond: bool, message: str) -> None:
    global CHECKS
    CHECKS += 1
    if cond:
        print(f"OK   {message}")
    else:
        print(f"FAIL {message}")
        FAILURES.append(message)


def run(cmd, env=None, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True,
                          errors="replace", env=env, timeout=timeout)


def find_source(em: Path, name: str) -> Path | None:
    for path in sorted(em.glob("*.c")):
        text = path.read_text(errors="replace")
        if re.search(r"^[A-Za-z_][A-Za-z0-9_ *]*?\b" + re.escape(name)
                     + r"\s*\(", text, re.M):
            return path
    return None


def signature(text: str, name: str) -> tuple[str, str] | None:
    m = re.search(r"^([A-Za-z_][A-Za-z0-9_ *]*?)\s+" + re.escape(name)
                  + r"\s*\(([^)]*)\)\s*\{", text, re.M)
    if not m:
        return None
    return m.group(1).strip(), m.group(2).strip()


def param_count(params: str) -> int:
    params = params.strip()
    if not params or params == "void":
        return 0
    return len(params.split(","))


def kind(return_type: str) -> str:
    if "long double" in return_type:
        return "ld"
    if "double" in return_type:
        return "double"
    if "float" in return_type:
        return "float"
    if return_type.strip() == "void":
        return "void"
    return "int"


def close(a, b, eps=1e-5):
    a, b = float(a), float(b)
    return math.isnan(a) and math.isnan(b) or math.isclose(
        a, b, rel_tol=eps, abs_tol=eps)


def main() -> int:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    D = ctypes.c_double
    F = ctypes.c_float
    I = ctypes.c_int
    U = ctypes.c_uint32
    LD = ctypes.c_longdouble
    LL = ctypes.c_longlong
    P = ctypes.c_void_p
    C = ctypes.c_char_p

    specs = {
        "pr12": (P, [P, D], [0, 1.0]),
        "pr_s": (P, [P, D], [0, 2.0]),
        "pr_int_store": (P, [P, D], [0, 1.0]),
        "d_store_other": (D, [P, D], [0, 1.0]),
        "d_param_second": (D, [D, D], [1.0, 2.5]),
        "d_param_cond": (D, [I, D, D], [1, 1.5, 2.5]),
        "d_param_cond2": (D, [I, D, D], [0, 1.5, 2.5]),
        "d_param_first": (D, [D, D], [1.5, 2.5]),
        "d_neg": (D, [D], [-1.5]),
        "f_neg": (F, [F], [1.5]),
        "ret_fabs": (D, [D], [-2.5]),
        "ret_fabsf": (F, [F], [-2.5]),
        "ret_copysign": (D, [D, D], [2.5, -1.0]),
        "ret_copysignf": (F, [F, F], [2.5, -1.0]),
        "from_bitsf": (F, [U], [0x3fc00000]),
        "ld_add_int": (LD, [I, LD], [3, 1.5]),
        "ld_sub_int": (LD, [I, LD], [3, 1.5]),
        "ld_mul_int": (LD, [I, LD], [3, 1.5]),
        "ld_div_int": (LD, [I, LD], [3, 1.5]),
        "ld_int_radd": (LD, [I, LD], [3, 1.5]),
        "ld_int_rmul": (LD, [I, LD], [3, 1.5]),
        "ld_int_rdiv": (LD, [I, LD], [3, 1.5]),
        "ld2ll_add": (LL, [I, LD], [2, 3.7]),
        "m_sin": (D, [D], [0.7]),
        "m_cos": (D, [D], [0.7]),
        "m_exp": (D, [D], [1.2]),
        "m_log": (D, [D], [2.5]),
        "m_floor": (D, [D], [2.7]),
        "m_ceil": (D, [D], [-2.7]),
        "m_trunc": (D, [D], [-2.7]),
        "m_round": (D, [D], [-2.5]),
        "m_rint": (D, [D], [-2.5]),
        "m_nearbyint": (D, [D], [-2.5]),
        "m_floorf": (F, [F], [-2.7]),
        "m_ceilf": (F, [F], [2.7]),
        "m_truncf": (F, [F], [-2.7]),
        "m_roundf": (F, [F], [-2.5]),
        "m_rintf": (F, [F], [-2.5]),
        "m_nearbyintf": (F, [F], [-2.5]),
        "m_fabs": (D, [D], [-2.5]),
        "m_pow": (D, [D, D], [2.0, 3.0]),
        "m_atan2": (D, [D, D], [1.0, 2.0]),
        "m_sin_use": (D, [D], [0.7]),
        "m_sqrtf": (F, [F], [4.0]),
        "m_cosf": (F, [F], [0.7]),
        "c_strlen": (I, [C], [b"hello"]),
        "c_strcmp": (I, [C, C], [b"a", b"b"]),
        "c_atoi": (I, [C], [b"-42"]),
        "c_atof": (D, [C], [b"3.25"]),
    }
    external = {
        "m_sin", "m_cos", "m_exp", "m_log", "m_floor", "m_ceil",
        "m_trunc", "m_round", "m_rint", "m_nearbyint",
        "m_floorf", "m_ceilf", "m_truncf", "m_roundf", "m_rintf",
        "m_nearbyintf", "m_fabs", "m_pow", "m_atan2", "m_sin_use",
        "m_sqrtf", "m_cosf", "c_strlen", "c_strcmp", "c_atoi",
        "c_atof", "c_memcpy",
    }
    sig_types = {
        "pr12": ("ptr", 2), "pr_s": ("ptr", 2),
        "pr_int_store": ("ptr", 2), "d_store_other": ("double", 2),
        "d_param_second": ("double", 2), "d_param_cond": ("double", 3),
        "d_param_first": ("double", 2), "d_neg": ("double", 1),
        "f_neg": ("float", 1), "ret_fabs": ("double", 1),
        "ret_fabsf": ("float", 1), "ret_copysign": ("double", 2),
        "ret_copysignf": ("float", 2), "from_bitsf": ("float", 1),
        "ld_add_int": ("ld", 2), "ld_sub_int": ("ld", 2),
        "ld_mul_int": ("ld", 2), "ld_div_int": ("ld", 2),
        "ld_int_radd": ("ld", 2), "ld_int_rmul": ("ld", 2),
        "ld_int_rdiv": ("ld", 2), "ld2ll_add": ("int", 2),
        "m_sin": ("double", 1), "m_cos": ("double", 1),
        "m_exp": ("double", 1), "m_log": ("double", 1),
        "m_floor": ("double", 1), "m_ceil": ("double", 1),
        "m_trunc": ("double", 1), "m_round": ("double", 1),
        "m_rint": ("double", 1), "m_nearbyint": ("double", 1),
        "m_floorf": ("float", 1), "m_ceilf": ("float", 1),
        "m_truncf": ("float", 1), "m_roundf": ("float", 1),
        "m_rintf": ("float", 1), "m_nearbyintf": ("float", 1),
        "m_fabs": ("double", 1),
        "m_pow": ("double", 2), "m_atan2": ("double", 2),
        "m_sin_use": ("double", 1), "m_sqrtf": ("float", 1),
        "m_cosf": ("float", 1),
        "c_strlen": ("int", 1), "c_strcmp": ("int", 2),
        "c_atoi": ("int", 1), "c_atof": ("double", 1),
        "c_memcpy": ("int", 3),
    }

    with tempfile.TemporaryDirectory(prefix="binrestore_round8_") as tmp:
        work = Path(tmp)
        src = work / "round8.c"
        src.write_text(FIXTURE, encoding="utf-8")
        for opt in OPTS:
            tag = opt.replace("-", "").lower()
            wd = work / tag
            wd.mkdir()
            orig_so = wd / "orig.so"
            p = run(["gcc", opt, "-fno-stack-protector", "-fPIC", "-shared",
                     "-o", str(orig_so), str(src), "-lm"])
            if p.returncode != 0:
                check(False, f"{opt} fixture builds: {p.stderr[:200]}")
                continue
            check(True, f"{opt} fixture builds")
            em = wd / "em"
            em.mkdir()
            p = run([sys.executable, "-m", "binrestore", "dec", str(orig_so),
                     "--all", "--min-size", "0", "--out", str(em)],
                    env=env)
            if p.returncode != 0:
                check(False, f"{opt} decompiles: {p.stdout[-200:]}")
                continue
            check(True, f"{opt} decompiles")

            files = {}
            for name in TARGETS:
                path = find_source(em, name)
                if path is None:
                    check(False, f"{opt} {name} emitted")
                else:
                    files[name] = path
            if len(files) != len(TARGETS):
                continue

            objs = []
            cc_ok = True
            for name, path in sorted(files.items()):
                obj = wd / (path.stem + ".o")
                objs.append(str(obj))
                q = run(["gcc", "-std=gnu11", "-fPIC", "-Wall", "-Wextra",
                         "-Werror", "-I", str(em), "-c", str(path),
                         "-o", str(obj)])
                if q.returncode != 0:
                    check(False, f"{opt} {name} compiles -Werror: "
                                 f"{q.stderr.splitlines()[:2]}")
                    cc_ok = False
            check(cc_ok, f"{opt} all round8 outputs compile -Werror")
            if not cc_ok:
                continue

            rec_so = wd / "rec.so"
            q = run(["gcc", "-shared", "-Wl,--no-undefined", "-o",
                     str(rec_so)] + objs + ["-lm"])
            check(q.returncode == 0,
                  f"{opt} generated objects link with -lm only: "
                  f"{q.stderr[:160]}")
            if q.returncode != 0:
                continue

            texts = {name: path.read_text(errors="replace")
                     for name, path in files.items()}
            for name, (want_kind, want_args) in sig_types.items():
                if opt == "-Os" and name in TWIN_AT_OS:
                    continue
                if name == "d_param_first" and opt != "-O0":
                    print(f"NOTE {opt} d_param_first is endbr64; ret "
                          "machine twin with void; skipping strict signature")
                    continue
                sig = signature(texts[name], name)
                if sig is None:
                    check(False, f"{opt} {name} signature present")
                    continue
                ret, params = sig
                got_kind = kind(ret)
                if want_kind == "ptr":
                    good_kind = got_kind == "int"
                else:
                    good_kind = got_kind == want_kind
                check(good_kind and param_count(params) == want_args,
                      f"{opt} {name} signature {ret} "
                      f"({param_count(params)} args)")

            orig = ctypes.CDLL(str(orig_so))
            rec = ctypes.CDLL(str(rec_so))

            def call_pair(name, args, restype, argtypes):
                fo = getattr(orig, name)
                fr = getattr(rec, name)
                for fn in (fo, fr):
                    fn.restype = restype
                    fn.argtypes = argtypes
                return fo(*args), fr(*args)

            for name in ("pr12", "pr_s", "pr_int_store"):
                if opt == "-Os" and name in TWIN_AT_OS:
                    continue
                buf = ctypes.create_string_buffer(32)
                addr = ctypes.addressof(buf)
                a, b = call_pair(name, [P(addr), D(2.0 if name == "pr_s"
                                                       else 1.0)],
                                 P, [P, D])
                check(a == addr and b == addr,
                      f"{opt} {name} returns the input pointer")
                if name == "pr_int_store":
                    val = ctypes.cast(buf, ctypes.POINTER(ctypes.c_int)).contents.value
                    check(val == 2, f"{opt} {name} stores int truncation")
                else:
                    val = ctypes.cast(buf, ctypes.POINTER(ctypes.c_double)).contents.value
                    want = 3.0 if name == "pr_s" else 2.0
                    check(close(val, want), f"{opt} {name} stores float field")

            buf = ctypes.create_string_buffer(16)
            a, b = call_pair("d_store_other", [P(ctypes.addressof(buf)), D(1.0)],
                             D, [P, D])
            check(close(a, 3.0) and close(b, 3.0)
                  and close(ctypes.cast(buf, ctypes.POINTER(D)).contents.value,
                            2.0),
                  f"{opt} d_store_other stays double and stores")

            for name, vals in (
                    ("d_param_second", [D(1.0), D(2.5)]),
                    ("d_param_cond", [I(1), D(1.5), D(2.5)]),
                    ("d_param_cond2", [I(0), D(1.5), D(2.5)]),
                    ("d_param_first", [D(1.5), D(2.5)])):
                if name == "d_param_cond2":
                    continue
                if opt == "-Os" and name in TWIN_AT_OS:
                    continue
                if name == "d_param_first" and opt != "-O0":
                    continue
                types = [D, D] if name in ("d_param_second", "d_param_first") \
                    else [I, D, D]
                a, b = call_pair(name, vals, D, types)
                # d_param_cond is checked for the n>0 case; the n==0 case
                # uses the second call below.
                check(close(a, b), f"{opt} {name} result {b} agrees {a}")
            if opt != "-Os":
                a, b = call_pair("d_param_cond", [I(0), D(1.5), D(2.5)],
                                 D, [I, D, D])
                check(close(a, b) and close(b, 2.5),
                      f"{opt} d_param_cond fallback {b} agrees {a}")

            for name, rt, at, vals in (
                    ("d_neg", D, [D], [D(1.5)]),
                    ("f_neg", F, [F], [F(1.5)]),
                    ("ret_fabs", D, [D], [D(-2.5)]),
                    ("ret_fabsf", F, [F], [F(-2.5)]),
                    ("ret_copysign", D, [D, D], [D(2.5), D(-1.0)]),
                    ("ret_copysignf", F, [F, F], [F(2.5), F(-1.0)]),
                    ("from_bitsf", F, [U], [U(0x3fc00000)])):
                a, b = call_pair(name, vals, rt, at)
                check(close(a, b), f"{opt} {name} {b} agrees {a}")

            for name, vals in (
                    ("ld_add_int", [I(3), LD(1.5)]),
                    ("ld_sub_int", [I(3), LD(1.5)]),
                    ("ld_mul_int", [I(3), LD(1.5)]),
                    ("ld_div_int", [I(3), LD(1.5)]),
                    ("ld_int_radd", [I(3), LD(1.5)]),
                    ("ld_int_rmul", [I(3), LD(1.5)]),
                    ("ld_int_rdiv", [I(3), LD(1.5)])):
                a, b = call_pair(name, vals, LD, [I, LD])
                check(close(a, b), f"{opt} {name} {b} agrees {a}")
            a, b = call_pair("ld2ll_add", [I(2), LD(3.7)], LL, [I, LD])
            check(a == b, f"{opt} ld2ll_add {b} agrees {a}")

            for name in ("m_floor", "m_ceil", "m_trunc", "m_round",
                         "m_rint", "m_nearbyint"):
                fn_o, fn_r = getattr(orig, name), getattr(rec, name)
                for fn in (fn_o, fn_r):
                    fn.restype = D
                    fn.argtypes = [D]
                for x in (2.7, -2.7, -0.5, 0.0, -0.0, 1e20,
                          float("nan"), float("inf"), -float("inf")):
                    a, b = fn_o(D(x)), fn_r(D(x))
                    check(close(a, b), f"{opt} {name}({x}) {b} agrees {a}")
            for name in ("m_floorf", "m_ceilf", "m_truncf", "m_roundf",
                         "m_rintf", "m_nearbyintf"):
                fn_o, fn_r = getattr(orig, name), getattr(rec, name)
                for fn in (fn_o, fn_r):
                    fn.restype = F
                    fn.argtypes = [F]
                for x in (2.7, -2.7, -0.5, 0.0, 1e20,
                          float("nan"), float("inf"), -float("inf")):
                    a, b = fn_o(F(x)), fn_r(F(x))
                    check(close(a, b), f"{opt} {name}({x}) {b} agrees {a}")
            for name, rt, at, vals, compare in (
                    ("m_sin", D, [D], [D(0.7)], True),
                    ("m_cos", D, [D], [D(0.7)], True),
                    ("m_exp", D, [D], [D(1.2)], True),
                    ("m_log", D, [D], [D(2.5)], True),
                    ("m_floor", D, [D], [D(2.7)], True),
                    ("m_fabs", D, [D], [D(-2.5)], True),
                    ("m_pow", D, [D, D], [D(2.0), D(3.0)], True),
                    ("m_atan2", D, [D, D], [D(1.0), D(2.0)], True),
                    ("m_sin_use", D, [D], [D(0.7)], True),
                    ("m_sqrtf", F, [F], [F(4.0)], True),
                    ("m_cosf", F, [F], [F(0.7)], True)):
                if opt == "-Os" and name in TWIN_AT_OS:
                    continue
                a, b = call_pair(name, vals, rt, at)
                check(close(a, b), f"{opt} {name} {b} agrees {a}")

            for name, rt, at, vals in (
                    ("c_strlen", I, [C], [b"hello"]),
                    ("c_strcmp", I, [C, C], [b"a", b"b"]),
                    ("c_atoi", I, [C], [b"-42"]),
                    ("c_atof", D, [C], [b"3.25"])):
                a, b = call_pair(name, vals, rt, at)
                check(close(a, b), f"{opt} {name} {b} agrees {a}")

            srcb = ctypes.create_string_buffer(b"abcdef")
            dstb_o = ctypes.create_string_buffer(8)
            dstb_r = ctypes.create_string_buffer(8)
            fo, fr = orig.c_memcpy, rec.c_memcpy
            for fn in (fo, fr):
                fn.argtypes = [P, P, ctypes.c_size_t]
                fn.restype = P
            po, pr = fo(P(ctypes.addressof(dstb_o)),
                        P(ctypes.addressof(srcb)), 5), \
                fr(P(ctypes.addressof(dstb_r)),
                   P(ctypes.addressof(srcb)), 5)
            check(po == ctypes.addressof(dstb_o)
                  and pr == ctypes.addressof(dstb_r)
                  and dstb_o.raw[:5] == dstb_r.raw[:5] == b"abcde",
                  f"{opt} c_memcpy copies and returns destination")
            for name in sorted(external):
                text = texts[name]
                externs = [line for line in text.splitlines()
                           if line.startswith("extern ")]
                # GCC may inline the operation completely; only imported
                # extern declarations need a linkable asm alias.
                check(all("__asm__(" in line for line in externs),
                      f"{opt} {name} external import has linkable alias")

    print(f"\nresult: {CHECKS} checks, {len(FAILURES)} failure(s)")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
