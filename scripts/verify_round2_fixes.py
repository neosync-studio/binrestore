"""
Regression checks for the second adversarial bug-hunt round.

Covers seven independent lifting defects found with differential execution:
stack-pointer escape passed to a helper, shld/shrd first-operand reads,
stale register state after an address-order block switch, duplicate call
side effects in dead flag pins, xorpd/xorps preserving scalar float return
ABI, long double negation and partial slot writes, Select unsignedness in
carry comparisons, and refusal of dynamic stack allocation.
"""

from __future__ import annotations

import ctypes
import math
import os
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "round2_fixes"
SRC = OUT / "round2.c"
LIB = OUT / ("round2.dll" if os.name == "nt" else "round2.so")
U64 = ctypes.c_uint64

FIXTURE = r"""/* built by scripts/verify_round2_fixes.py */
#include <stdint.h>
#if defined(_WIN32)
#define EX __declspec(dllexport)
#else
#define EX __attribute__((visibility("default")))
#endif
typedef uint64_t u64;
typedef int64_t i64;
typedef uint32_t u32;
typedef int32_t i32;
typedef unsigned __int128 u128;
typedef __int128 i128;

EX u64 stack_ptr_arg(u64 a, u64 b) {
    i128 x = (i128)a;
    i128 y = (i128)b;
    if (y == 0) y = 7;
    if (x == (i128)(1ULL << 63) || x == 1) { }
    i128 q = x / y;
    i128 r = x % y;
    i128 z = (i128)((u128)a << 64 | b);
    i128 q2 = z / (i128)((b | 1u));
    i128 r2 = z % (i128)((a | 1u));
    return (u64)q ^ (u64)r ^ (u64)q2 ^ (u64)r2;
}

EX u64 shift_select(u64 a, u64 b) {
    u128 x = ((u128)a << 64) | b;
    u128 y = (u128)(b | 1u) * 0x9e3779b97f4a7c15ull;
    u64 sh = (u32)b & 127u;
    u128 r = (x << sh) + (y >> ((sh + 31) & 127));
    return (u64)(r >> 64) ^ (u64)r;
}

EX u64 cfg_switch(u64 a, u64 b, u64 op) {
    static u64 (*const tbl[4])(u64, u64) = { 0 };
    u64 r;
    switch (op & 3u) {
        case 0: r = a + b * 3u; break;
        case 1: r = a * b + 7u; break;
        case 2: r = (a >> 3) ^ (b << 5); break;
        default: r = a - b; break;
    }
    (void)tbl;
    return r;
}

EX u64 fib_call(u64 n) {
    if (n < 2) return n;
    return fib_call(n - 1) + fib_call(n - 2);
}

EX double fp_xorpd(u64 a, u64 b) {
    double x = (double)(i64)a * 0.125 + (double)(u32)b;
    double y = (double)(u32)(a >> 32) - (double)(i64)(b >> 1) * 0.5;
    float f = (float)x + (float)y * 0.25f;
    double r = x / (y + 1.0) + (double)f - (double)(long long)(x * 3.0);
    r = (r < 0.0) ? -r : r;
    return r;
}

EX float fp_xorps(u64 a, u64 b) {
    float x = (float)(i32)a * 1.5f;
    float y = (float)(u32)b;
    if ((b & 1u) != 0) x = x - y; else x = x + y;
    return x < 0.0f ? -x : x;
}

EX double fp_neg(u64 a, u64 b) {
    double x = (double)(i64)a * 0.25 + (double)(u32)b;
    return x < 0.0 ? -x : x;
}

EX long double ld_neg(u64 a, u64 b) {
    long double x = (long double)(i64)a;
    long double y = (long double)(u32)b + 1.0L;
    long double z = x / 3.0L + y * 2.5L - (x - y) * 0.25L;
    if (z < 0.0L) z = -z;
    return z;
}

EX u64 ld_cmp(u64 a, u64 b) {
    volatile long double x = (long double)(i64)a / 7.0L;
    volatile long double y = (long double)(u32)b / 3.0L;
    u64 r = 0;
    r |= (x < y) ? 1 : 0;
    r |= (x <= y) ? 2 : 0;
    r |= (x == y) ? 4 : 0;
    r |= (x != y) ? 8 : 0;
    r |= (x > y) ? 16 : 0;
    r |= (x >= y) ? 32 : 0;
    r |= ((i64)x << 8) ^ ((u64)y);
    return r;
}

EX u64 dyn_stack(u64 n, u64 seed) {
    n = n & 15u;
    uint8_t *p = (uint8_t*)__builtin_alloca(n + 1);
    for (u64 i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 7u);
    u64 r = 0;
    for (u64 i = 0; i < n; i++) r = (r << 5) ^ p[i];
    return r;
}
#if defined(_WIN32)
typedef union { __int128 v; struct { unsigned long long lo, hi; } w; } win_w128;
static void win_neg128(unsigned long long *hi, unsigned long long *lo) {
    unsigned long long nl = ~*lo + 1ULL;
    *hi = ~*hi + (nl == 0);
    *lo = nl;
}
static void win_udiv128(unsigned long long nh, unsigned long long nl,
                        unsigned long long dh, unsigned long long dl,
                        unsigned long long *qh, unsigned long long *ql,
                        unsigned long long *rh, unsigned long long *rl) {
    unsigned long long qho = 0, qlo = 0, rhi = 0, rlo = 0;
    for (int i = 127; i >= 0; i--) {
        unsigned long long bit;
        rhi = (rhi << 1) | (rlo >> 63);
        if (i >= 64) bit = (nh >> (i - 64)) & 1ULL;
        else bit = (nl >> i) & 1ULL;
        rlo = (rlo << 1) | bit;
        if (rhi > dh || (rhi == dh && rlo >= dl)) {
            unsigned long long borrow = (rlo < dl);
            rlo -= dl;
            rhi = rhi - dh - borrow;
            if (i >= 64) qho |= 1ULL << (i - 64);
            else qlo |= 1ULL << i;
        }
    }
    *qh = qho; *ql = qlo; *rh = rhi; *rl = rlo;
}
__int128 __divti3(__int128 a, __int128 b) {
    win_w128 ua, ub, out;
    unsigned long long qh, ql, rh, rl;
    ua.v = a; ub.v = b;
    int na = (int)(ua.w.hi >> 63);
    int nb = (int)(ub.w.hi >> 63);
    if (na) win_neg128(&ua.w.hi, &ua.w.lo);
    if (nb) win_neg128(&ub.w.hi, &ub.w.lo);
    win_udiv128(ua.w.hi, ua.w.lo, ub.w.hi, ub.w.lo, &qh, &ql, &rh, &rl);
    out.w.hi = qh; out.w.lo = ql;
    if (na != nb) win_neg128(&out.w.hi, &out.w.lo);
    return out.v;
}
__int128 __modti3(__int128 a, __int128 b) {
    win_w128 ua, ub, out;
    unsigned long long qh, ql, rh, rl;
    ua.v = a; ub.v = b;
    int na = (int)(ua.w.hi >> 63);
    int nb = (int)(ub.w.hi >> 63);
    if (na) win_neg128(&ua.w.hi, &ua.w.lo);
    if (nb) win_neg128(&ub.w.hi, &ub.w.lo);
    win_udiv128(ua.w.hi, ua.w.lo, ub.w.hi, ub.w.lo, &qh, &ql, &rh, &rl);
    out.w.hi = rh; out.w.lo = rl;
    if (na) win_neg128(&out.w.hi, &out.w.lo);
    return out.v;
}
int DllMainCRTStartup(void *a, unsigned b, void *c) {
    (void)a; (void)b; (void)c; return 1;
}
#endif
"""

EDGES = [0, 1, 2, 3, 7, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF,
         0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x7FFFFFFFFFFFFFFF,
         0x8000000000000000, 0xFFFFFFFFFFFFFFFF]

U64_FUNCS = ("stack_ptr_arg", "shift_select", "cfg_switch", "ld_cmp")
DOUBLE_FUNCS = ("fp_xorpd", "fp_neg")
FLOAT_FUNCS = ("fp_xorps",)
LD_FUNCS = ("ld_neg",)
ONE_ARG_FUNCS = ("fib_call",)


def cc_prefix() -> list:
    cmd = find_cc("").split()
    if "ziglang" in " ".join(cmd):
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def run_cli(args: list) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def pairs() -> list:
    out = []
    for i in range(36):
        out.append((EDGES[i % len(EDGES)],
                    EDGES[(i * 7 + 3) % len(EDGES)]))
    rng = random.Random(12345)
    out += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(24)]
    return out


def call_kind(name: str):
    if name in DOUBLE_FUNCS:
        return ctypes.c_double
    if name in FLOAT_FUNCS:
        return ctypes.c_float
    if name in LD_FUNCS:
        return ctypes.c_longdouble
    return ctypes.c_uint64


def same_value(name: str, x, y) -> bool:
    if name in LD_FUNCS:
        if math.isnan(x) or math.isnan(y):
            return math.isnan(x) and math.isnan(y)
        return x == y or abs(x - y) <= max(1.0, abs(y)) * 1e-12
    if name in DOUBLE_FUNCS or name in FLOAT_FUNCS:
        if math.isnan(x) or math.isnan(y):
            return math.isnan(x) and math.isnan(y)
        fmt = "<d" if name in DOUBLE_FUNCS else "<f"
        return struct.pack(fmt, x) == struct.pack(fmt, y)
    return int(x) == int(y)


def main() -> int:
    checks = 0
    bad = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, bad
        checks += 1
        if not ok:
            bad += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    opts = ("-O0", "-O1", "-O2")
    for opt in opts:
        lib = OUT / ("orig_%s%s" % (opt[1:], ".dll" if os.name == "nt" else ".so"))
        extra = (["-nostdlib", "-fno-sanitize=all",
                  "-mno-stack-arg-probe", "-Wl,-e,DllMainCRTStartup"]
                 if os.name == "nt" else [])
        cmd = cc_prefix() + ["-std=gnu11", opt, "-fno-stack-protector",
                             "-fPIC", "-shared"] + extra + [
            "-o", str(lib), str(SRC)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        if proc.returncode != 0:
            check("fixture builds %s" % opt, False, proc.stderr[-2000:])
            break
        check("fixture builds %s" % opt, True)

        em = OUT / ("emitted_%s" % opt[1:])
        if em.exists():
            shutil.rmtree(em)
        em.mkdir()
        dec = run_cli(["dec", str(lib), "--all", "--out", str(em)])
        check("decompile all %s" % opt, dec.returncode == 0,
              (dec.stderr or dec.stdout)[-1500:])
        if dec.returncode != 0:
            continue

        # The dynamic-stack function must be refused, not silently miscompiled.
        dyn = run_cli(["dec", str(lib), "--func", "dyn_stack"])
        dyn_out = (dyn.stdout or "") + (dyn.stderr or "")
        check("dynamic stack refused %s" % opt,
              "dynamic stack allocation" in dyn_out
              and "not supported" in dyn_out, dyn_out[-600:])

        sources = sorted(p for p in em.glob("*.c") if p.name != "compat.c")
        out_lib = em / ("emitted.dll" if os.name == "nt" else "emitted.so")
        extra = (["-Wl,--export-all-symbols"] if os.name == "nt"
                 else ["-Wl,--allow-multiple-definition"])
        comp = subprocess.run(
            cc_prefix() + ["-std=gnu11", "-O1", "-fPIC", "-shared"]
            + extra + ["-I", str(em), "-o", str(out_lib)]
            + [str(p) for p in sources],
            cwd=str(ROOT), capture_output=True, text=True)
        check("emitted compiles %s" % opt, comp.returncode == 0,
              comp.stderr[-2500:])
        if comp.returncode != 0:
            continue

        orig = ctypes.CDLL(str(lib))
        mine = ctypes.CDLL(str(out_lib))
        p2 = pairs()
        for name in U64_FUNCS + DOUBLE_FUNCS + FLOAT_FUNCS + LD_FUNCS:
            rt = call_kind(name)
            if rt is ctypes.c_longdouble and ctypes.sizeof(ctypes.c_longdouble) < 10:
                continue
            fn_o = getattr(orig, name)
            fn_m = getattr(mine, name)
            fn_o.restype = fn_m.restype = rt
            if name == "cfg_switch":
                fn_o.argtypes = fn_m.argtypes = [U64, U64, U64]
                args_list = [(a, b, EDGES[i % len(EDGES)])
                             for i, (a, b) in enumerate(p2)]
            else:
                fn_o.argtypes = fn_m.argtypes = [U64, U64]
                args_list = p2
            mismatch = None
            for args in args_list:
                try:
                    want = fn_o(*args)
                    got = fn_m(*args)
                except Exception as exc:
                    mismatch = (args, "exception", str(exc))
                    break
                if not same_value(name, want, got):
                    mismatch = (args, want, got)
                    break
            if mismatch:
                args, want, got = mismatch
                check("%s agrees %s" % (name, opt), False,
                      "%r: want %r got %r" % (args, want, got))
            else:
                check("%s agrees %s" % (name, opt), True)

        fn_o = getattr(orig, "fib_call")
        fn_m = getattr(mine, "fib_call")
        fn_o.restype = fn_m.restype = U64
        fn_o.argtypes = fn_m.argtypes = [U64]
        fib_bad = None
        for n in range(25):
            try:
                want = int(fn_o(n))
                got = int(fn_m(n))
            except Exception as exc:
                fib_bad = (n, str(exc))
                break
            if want != got:
                fib_bad = (n, want, got)
                break
        check("fib_call agrees %s" % opt, fib_bad is None, repr(fib_bad))

    print("result: %d passed / %d failed" % (checks - bad, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
