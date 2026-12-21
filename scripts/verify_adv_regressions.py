"""
Adversarial differential regressions for lift and emitter edge cases.

Covers five classes of real mismatches found by adversarial testing:
  1. 32-bit compare/setcc/cmov carry predicates must ignore high argument bits.
  2. narrow partial-register stores must not evaluate an old expression twice.
  3. recursive snapshots must not invalidate another register's deferred value.
  4. indexed local arrays need a real stack frame object, not one collapsed slot.
  5. extra callee-saved pushes must shift frame-pointer stack argument offsets.
"""

from __future__ import annotations

import ctypes
import os
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import PRELUDE, _signature, build_harness, find_cc
from binrestore.pipeline import Decompiler

DIRECT_TARGETS = {"stack_ptr_choose", "stack_ptr_reg", "stack_ptr_vol",
                  "stack_double_cond", "fp_signed_convert",
                  "stack_u128_alias", "stack_ld_x87_store",
                  "stack_ld_hiword", "stack_ld_ptr_alias",
                  "scalar_ptr_alias", "scalar_double_ptr_alias",
                  "global_ld_ptr_alias", "global_fp_ptr_alias",
                  "vec_ptr_alias", "escaped_stack_ptr", "escaped_stack_ptr_only",
                  "escaped_vec_ptr", "escaped_double_ptr", "escaped_vec_arr"}
PTR_TARGETS = {"arg_ptr_alias", "arg_dptr_alias", "arg_ldptr_alias"}

OUT = ROOT / "out" / "verify" / "adv_regressions"
SUFFIX = ".dll" if os.name == "nt" else ".so"
SRC = OUT / "adv_regressions.c"

FIXTURE = r"""
#include <stdint.h>
#if defined(_WIN32)
#  define BR_EXPORT __declspec(dllexport)
#else
#  define BR_EXPORT __attribute__((visibility("default")))
#endif

BR_EXPORT uint32_t cmp_carry32(uint32_t a, uint32_t b, uint32_t c, uint32_t d)
{
    uint32_t r = 0;
    if (a < b && c > d) r |= 1;
    if ((int32_t)a < (int32_t)b || (int32_t)c >= (int32_t)d) r |= 2;
    if (a >= b && c <= d) r |= 4;
    if ((int32_t)a > (int32_t)c && b != d) r |= 8;
    if (a == 0) r |= 16;
    if (((int32_t)a < 0) != ((int32_t)b < 0)) r |= 32;
    return r;
}

BR_EXPORT uint64_t partial_store16(uint64_t a, uint64_t b)
{
    uint16_t x = (uint16_t)a, y = (uint16_t)b;
    uint64_t s = 0;
    for (int i = 0; i < 9; i++) {
        uint16_t z = (uint16_t)(x + y);
        z = (uint16_t)((z << 8) | (z >> 8));
        z = (uint16_t)(z + 1);
        z = (uint16_t)((z << 8) | (z >> 8));
        x = (uint16_t)(x * 3 + z);
        y = (uint16_t)(y * 5 + 7);
        s += x + y + z;
    }
    return s;
}

BR_EXPORT uint64_t bswap_snapshot_loop(uint64_t a, uint64_t b)
{
    uint16_t x = (uint16_t)a, y = (uint16_t)b;
    uint32_t z = (uint32_t)a;
    uint64_t s = 0;
    for (int i = 0; i < 5; i++) {
        x = __builtin_bswap16((uint16_t)(x + y));
        z = __builtin_bswap32((uint32_t)(z + x));
        a = __builtin_bswap64(a + z);
        y = (uint16_t)(y * 3 + 1);
        s += x + y + z + a;
    }
    return s;
}

BR_EXPORT uint64_t stack_index_alias(uint64_t a, uint64_t b)
{
    uint64_t arr[8];
    for (int i = 0; i < 8; i++) arr[i] = a * (uint64_t)(i + 1) + b;
    unsigned p = (unsigned)((a >> 2) & 7);
    unsigned q = (unsigned)((b >> 3) & 7);
    uint64_t x = arr[p];
    arr[q] += x * 5;
    x += arr[p];
    arr[(p + 3) & 7] ^= x;
    x += arr[p];
    x += arr[q];
    return x;
}

BR_EXPORT uint64_t stack_u16_array(uint64_t a, uint64_t b)
{
    uint16_t arr[12];
    for (int i = 0; i < 12; i++)
        arr[i] = (uint16_t)(a + b * (uint64_t)(i + 1));
    unsigned p = (unsigned)((a >> 3) % 12);
    unsigned q = (unsigned)((b >> 2) % 12);
    uint32_t x = arr[p];
    arr[q] = (uint16_t)(arr[q] - x * 5);
    x ^= arr[(p + 3) % 12] + (uint32_t)arr[q];
    arr[(q + 4) % 12] = (uint16_t)(arr[(q + 4) % 12] + x);
    return x + arr[p] + arr[q];
}

BR_EXPORT uint64_t stack_params6(uint64_t a, uint64_t b, uint64_t c,
                                 uint64_t d, uint64_t e, uint64_t f)
{
    uint64_t arr[8];
    for (int i = 0; i < 8; i++)
        arr[i] = a + b * (uint64_t)i + c * (uint64_t)(i + 1);
    unsigned p = (unsigned)((a ^ d) & 7);
    unsigned q = (unsigned)((b ^ e ^ f) & 7);
    uint64_t x = arr[p];
    arr[q] += x + e + f;
    x ^= arr[q] + c + d;
    arr[(p + 5) & 7] ^= x;
    return x + arr[p] + arr[q] + arr[(q + 3) & 7] + e + f;
}

BR_EXPORT uint64_t stack_ptr_choose(uint64_t a, uint64_t b)
{
    uint64_t arr[8];
    for (int i = 0; i < 8; i++)
        arr[i] = a + b * (uint64_t)(i + 5);
    uint64_t *lo = arr;
    uint64_t *hi = arr + 4;
    uint64_t *p = (a & 1) ? lo : hi;
    unsigned k = (unsigned)((b >> 2) & 3);
    uint64_t x = p[k];
    p[k] = x * 3 + (uint64_t)k;
    return x + p[k] + p[(k + 1) & 3] + lo[(k + 2) & 3];
}

BR_EXPORT uint64_t stack_ptr_reg(uint64_t a, uint64_t b)
{
    uint64_t arr[8];
    arr[0] = a + b;
    arr[1] = a ^ (b + 1);
    arr[2] = a * 2 + b;
    arr[3] = (a >> 1) ^ (b << 2);
    arr[4] = a + b * 5;
    arr[5] = a - b;
    arr[6] = (a & b) + (a | b);
    arr[7] = a * b + 7;
    uint64_t *p = (a & 1) ? arr : arr + 4;
    unsigned k = (unsigned)((b >> 2) & 3);
    uint64_t x = p[k];
    p[k] = x * 3 + (uint64_t)k;
    return x + p[k] + p[(k + 1) & 3] + p[(k + 2) & 3];
}

BR_EXPORT uint64_t stack_ptr_vol(uint64_t a, uint64_t b)
{
    uint64_t arr[8];
    arr[0] = a + b;
    arr[1] = a ^ b;
    arr[2] = a * 3 + b;
    arr[3] = b * 7 + a;
    arr[4] = a + 11;
    arr[5] = b + 13;
    arr[6] = a - b;
    arr[7] = a * b;
    uint64_t *volatile p = arr + 3;
    uint64_t x = *p;
    *p = x * 3 + b;
    return x + *p + p[-1] + p[2];
}

BR_EXPORT uint64_t stack_double_cond(uint64_t a, uint64_t b)
{
    double arr[6];
    arr[0] = (double)(int64_t)a;
    arr[1] = (double)(int64_t)b;
    arr[2] = (double)(int64_t)(a + b);
    arr[3] = (double)(int64_t)(a ^ b);
    arr[4] = (double)(int64_t)(a - b);
    arr[5] = (double)(int64_t)(a * 3 + b);
    double *p = (a & 1) ? arr : arr + 3;
    unsigned k = (unsigned)((b >> 2) % 3);
    double x = p[k];
    p[k] = x * 1.5 + (double)(int64_t)b * 1e-4;
    double y = x + p[k] + p[(k + 1) % 3];
    uint64_t bits = 0;
    __builtin_memcpy(&bits, &y, sizeof(bits));
    return bits;
}

BR_EXPORT uint64_t fp_signed_convert(uint64_t a, uint64_t b)
{
    double d = (double)(int64_t)a;
    float f = (float)(int32_t)b;
    double r = d * 1e-4 + (double)f * 1e-3;
    uint64_t bits = 0;
    __builtin_memcpy(&bits, &r, sizeof(bits));
    return bits;
}

BR_EXPORT uint64_t stack_ld_x87_store(uint64_t a, uint64_t b)
{
    int64_t x = (int64_t)(int16_t)(a & 0x7fff) - 16384;
    int64_t y = (int64_t)(int16_t)(b & 0x7fff) - 16384;
    long double arr[4];
    arr[0] = (long double)x;
    arr[1] = (long double)y;
    arr[2] = (long double)(x * 3 + y);
    arr[3] = (long double)(x - y * 5);
    long double *p = (a & 1) ? arr : arr + 2;
    unsigned k = (unsigned)((b >> 2) & 1);
    long double v = p[k];
    p[k] = v * 1.5L + (long double)y * 0.25L;
    long double s = v + p[k] + p[1 - k];
    unsigned char buf[16] = {0};
    __builtin_memcpy(buf, &s, 10);
    uint64_t lo = 0, hi = 0;
    __builtin_memcpy(&lo, buf, 8);
    __builtin_memcpy(&hi, buf + 8, 2);
    return lo ^ (hi * 0x9e3779b97f4a7c15ull);
}

typedef uint64_t br_v2u __attribute__((vector_size(16)));
volatile long double br_gld;
volatile long double br_gsum;
volatile double br_gvd;
volatile double br_gvs;
uint64_t *volatile br_gp;
br_v2u *volatile br_gvp;
double *volatile br_gdp;

BR_EXPORT uint64_t escaped_vec_ptr(uint64_t a, uint64_t b)
{
    br_v2u x;
    br_gvp = &x;
    *br_gvp = (br_v2u){a, b};
    *br_gvp = *br_gvp * (br_v2u){3, 5} + (br_v2u){a ^ b, a + b};
    br_v2u s = *br_gvp;
    return s[0] ^ (s[1] * 0x9e3779b97f4a7c15ull);
}

BR_EXPORT uint64_t escaped_vec_arr(uint64_t a, uint64_t b)
{
    br_v2u arr[4];
    br_gvp = arr;
    br_gvp[0] = (br_v2u){a, b};
    br_gvp[1] = (br_v2u){a + 1, b + 2};
    br_gvp[2] = (br_v2u){a ^ b, a * 3 + b};
    br_gvp[3] = (br_v2u){a - b, b - a};
    unsigned k = (unsigned)(a & 3);
    br_v2u old = br_gvp[k];
    br_gvp[k] = old * (br_v2u){3, 5} + (br_v2u){a, b};
    br_v2u s = br_gvp[k] ^ br_gvp[(k + 1) & 3];
    return s[0] ^ (s[1] * 0x9e3779b97f4a7c15ull);
}

BR_EXPORT uint64_t escaped_double_ptr(uint64_t a, uint64_t b)
{
    double x = (double)(int64_t)a * 0.5;
    br_gdp = &x;
    double old = x;
    *br_gdp = old * 3.0 + (double)(int64_t)b;
    double s = old + x + *br_gdp;
    uint64_t r = 0;
    __builtin_memcpy(&r, &s, 8);
    return r;
}

BR_EXPORT uint64_t escaped_stack_ptr_only(uint64_t a, uint64_t b)
{
    uint64_t x;
    br_gp = &x;
    *br_gp = a * 7 + b;
    uint64_t old = *br_gp;
    *br_gp = old + b;
    return *br_gp;
}

BR_EXPORT uint64_t escaped_stack_ptr(uint64_t a, uint64_t b)
{
    uint64_t x = a;
    br_gp = &x;
    uint64_t old = x;
    *br_gp = old * 3 + b;
    return old + x + *br_gp;
}

BR_EXPORT uint64_t stack_ld_hiword(uint64_t a, uint64_t b)
{
    long double x = (long double)(int64_t)a * 1.5L
                    + (long double)(int64_t)b * 0.25L;
    uint64_t lo = 0;
    uint16_t hi = 0;
    __builtin_memcpy(&lo, &x, 8);
    __builtin_memcpy(&hi, ((unsigned char *)&x) + 8, 2);
    return lo ^ (uint64_t)hi * 0x9e3779b97f4a7c15ull;
}

BR_EXPORT uint64_t stack_ld_ptr_alias(uint64_t a, uint64_t b)
{
    long double x = (long double)(int64_t)a;
    long double *volatile p = &x;
    long double old = *p;
    *p = old * 1.5L + (long double)(int64_t)b;
    long double s = old + *p + x;
    return (uint64_t)(int64_t)s;
}

BR_EXPORT uint64_t scalar_ptr_alias(uint64_t a, uint64_t b)
{
    uint64_t x = a;
    uint64_t *volatile p = &x;
    uint64_t old = *p;
    *p = old * 3 + b;
    return old + *p + x;
}

BR_EXPORT uint64_t scalar_double_ptr_alias(uint64_t a, uint64_t b)
{
    double x = (double)(int64_t)a;
    double *volatile p = &x;
    double old = *p;
    *p = old * 1.5 + (double)(int64_t)b;
    double s = old + *p + x;
    uint64_t bits = 0;
    __builtin_memcpy(&bits, &s, 8);
    return bits;
}

BR_EXPORT uint64_t arg_ptr_alias(uint64_t *p, uint64_t b)
{
    uint64_t old = *p;
    *p = old * 3 + b;
    return old + *p;
}

BR_EXPORT uint64_t arg_dptr_alias(double *p, uint64_t b)
{
    double old = *p;
    *p = old * 1.5 + (double)(int64_t)b;
    double s = old + *p;
    uint64_t bits = 0;
    __builtin_memcpy(&bits, &s, 8);
    return bits;
}

BR_EXPORT uint64_t arg_ldptr_alias(uint64_t *p_raw, uint64_t b)
{
    long double *p = (long double *)p_raw;
    *p = (long double)(int64_t)b;
    long double old = *p;
    *p = old * 1.5L + 7.0L;
    long double s = old + *p;
    return (uint64_t)(int64_t)s;
}

BR_EXPORT uint64_t global_ld_ptr_alias(uint64_t a, uint64_t b)
{
    volatile long double *p = &br_gld;
    *p = (long double)(int64_t)a;
    long double old = *p;
    *p = old * 1.5L + (long double)(int64_t)b;
    br_gsum = old + *p + br_gld;
    return *(volatile uint64_t *)&br_gsum;
}

BR_EXPORT uint64_t global_fp_ptr_alias(uint64_t a, uint64_t b)
{
    volatile double *p = &br_gvd;
    *p = (double)(int64_t)a;
    double old = *p;
    *p = old * 1.5 + (double)(int64_t)b;
    br_gvs = old + *p + br_gvd;
    return *(volatile uint64_t *)&br_gvs;
}

BR_EXPORT uint64_t vec_ptr_alias(uint64_t a, uint64_t b)
{
    br_v2u arr[4];
    arr[0] = (br_v2u){a, b};
    arr[1] = (br_v2u){a + 1, b + 2};
    arr[2] = (br_v2u){a ^ b, a * 3 + b};
    arr[3] = (br_v2u){a - b, b - a};
    br_v2u *p = (a & 1) ? arr : arr + 2;
    unsigned k = (unsigned)((b >> 2) & 1);
    br_v2u old = p[k];
    p[k] = old * (br_v2u){3, 5} + (br_v2u){a, b};
    br_v2u s = old ^ p[k] ^ p[1 - k];
    return s[0] ^ (s[1] * 0x9e3779b97f4a7c15ull);
}

BR_EXPORT uint64_t stack_u128_alias(uint64_t a, uint64_t b)
{
    unsigned __int128 arr[4];
    unsigned __int128 base = ((unsigned __int128)a << 64) | b;
    for (int i = 0; i < 4; i++)
        arr[i] = (base + (unsigned __int128)(uint64_t)i)
                 ^ ((unsigned __int128)b << (i * 7));
    unsigned __int128 *p = arr + (unsigned)((a ^ b) & 3);
    *p ^= base + (unsigned __int128)0x9e3779b97f4a7c15ull;
    unsigned __int128 s = 0;
    for (int i = 0; i < 4; i++) {
        unsigned __int128 v = arr[i];
        s += (v ^ (v >> 13)) + (v << 29);
    }
    return (uint64_t)s ^ (uint64_t)(s >> 64);
}
"""


def build(opt: str) -> Path:
    """Compile the fixture at one optimization level."""
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    lib = OUT / ("adv_regressions_%s%s" % (opt.lstrip("-").lower(), SUFFIX))
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc and os.name == "nt":
        cmd += ["-target", "x86_64-windows-gnu"]
    extra = ["-Wl,--export-all-symbols"] if os.name == "nt" else []
    cmd += [opt, "-fno-stack-protector", "-fPIC", "-shared"] + extra \
        + ["-o", str(lib), str(SRC)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "fixture build failed")
    return lib


def _cli_emitted_library(lib: Path, targets: set[str]) -> Path | None:
    """Build the emitted C for selected targets through the production CLI path.

    ELF PIC code reaches globals through GOT slots whose initializers live in
    binrestore_globals.c; compiling that file with the selected function files
    keeps the comparison faithful to what binrestore actually emits.
    """
    outdir = Path(tempfile.mkdtemp(prefix="binrestore_adv_cli_"))
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "binrestore", "dec", str(lib), "--all",
         "--out", str(outdir)],
        cwd=str(ROOT), env=env, capture_output=True, text=True, errors="replace")
    if proc.returncode != 0:
        print("FAIL: emitted cli failed:\n" + (proc.stderr or proc.stdout)[-2000:])
        return None
    files = []
    found = set()
    for fn in Decompiler(str(lib)).analyze():
        if fn.name not in targets:
            continue
        cand = outdir / ("%s_%x.c" % (fn.name, fn.start))
        if not cand.exists():
            cands = sorted(outdir.glob("%s_*.c" % fn.name))
            exact = [p for p in cands
                     if p.stem == "%s_%x" % (fn.name, fn.start)
                     or p.stem.startswith("%s_%x_" % (fn.name, fn.start))]
            if len(exact) != 1:
                print("FAIL: emitted file missing for %s" % fn.name)
                return None
            cand = exact[0]
        code = cand.read_text(encoding="utf-8")
        sig = _signature(code)
        if sig is None or sig[1] or sig[0] != fn.name:
            print("FAIL: %s has an unexpected signature (%r)" % (fn.name, sig))
            return None
        files.append(cand)
        found.add(fn.name)
    if found != targets:
        print("FAIL: direct targets missing: %s" % sorted(targets - found))
        return None
    glob = outdir / "binrestore_globals.c"
    if not glob.exists():
        print("FAIL: emitted globals file missing")
        return None
    outso = outdir / ("emitted" + SUFFIX)
    cmd = find_cc("").split() + [
        "-std=gnu11", "-O1", "-fPIC", "-shared", "-I", str(outdir),
        "-Wl,--allow-multiple-definition", "-o", str(outso)]
    cmd += [str(p) for p in files] + [str(glob)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          errors="replace")
    if proc.returncode != 0:
        print("FAIL: emitted compile failed:\n" + (proc.stderr or proc.stdout)[-2000:])
        return None
    return outso


def direct_check(lib: Path) -> bool:
    """Compile emitted stack-pointer / frame-alias functions and run both sides.

    The differ screen rejects computed pointers derived from a stack address,
    so these two classes are verified by executing the emitted C directly.
    """
    if os.name != "nt":
        emitted = _cli_emitted_library(lib, DIRECT_TARGETS)
        if emitted is None:
            return False
        orig = ctypes.CDLL(str(lib))
        mine = ctypes.CDLL(str(emitted))
        rng = random.Random(20261221)
        for name in sorted(DIRECT_TARGETS):
            ofn = getattr(orig, name)
            mfn = getattr(mine, name)
            for f in (ofn, mfn):
                f.restype = ctypes.c_uint64
                f.argtypes = [ctypes.c_uint64] * 2
            for _ in range(300):
                args = [rng.getrandbits(64), rng.getrandbits(64)]
                x = int(ofn(*args))
                y = int(mfn(*args))
                if x != y:
                    print("FAIL: %s mismatch args=%r orig=%d emit=%d"
                          % (name, args, x, y))
                    return False
            print("OK   direct %s (%d randomized inputs)" % (name, 300))
        return True
    d = Decompiler(str(lib))
    d.analyze()
    items = []
    for fn in d.functions:
        if fn.name not in DIRECT_TARGETS:
            continue
        if fn.start not in d.image.exports:
            print("FAIL: missing export for %s" % fn.name)
            return False
        result = d.decompile(fn, timeout=5)
        if result.lifted is None:
            print("FAIL: %s did not lift" % fn.name)
            return False
        cname, is_void = _signature(result.code)
        if cname is None or is_void:
            print("FAIL: %s has no scalar signature" % fn.name)
            return False
        unique = "br_g_%x" % fn.start
        code = re.sub(r"\b%s\b" % re.escape(cname), unique, result.code)
        globs = {}
        for gm in re.finditer(r"extern unsigned char (\w+)\[\];", result.code):
            gname = gm.group(1)
            try:
                gaddr = int(gname.rsplit("_", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            raw = d.image.read(gaddr, 8)
            if raw and len(raw) == 8:
                globs[gname] = int.from_bytes(raw, "little")
        items.append({
            "addr": fn.start,
            "name": fn.name,
            "cname": unique,
            "void": is_void,
            "export": d.image.exports[fn.start],
            "params": result.params,
            "code": code,
            "globals": globs,
            "avoid_zero": False,
        })
    names = {it["name"] for it in items}
    if names != DIRECT_TARGETS:
        print("FAIL: direct targets missing: %s" % sorted(DIRECT_TARGETS - names))
        return False
    workdir = tempfile.mkdtemp(prefix="binrestore_adv_direct_")
    prelude = os.path.join(workdir, "binrestore_prelude.h")
    with open(prelude, "w", encoding="utf-8") as f:
        f.write(PRELUDE)
    harness = build_harness(items, workdir, find_cc(""))
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(harness)
    rng = random.Random(20261221)
    for it in items:
        ofn = getattr(orig, it["name"])
        mfn = getattr(mine, "br_test_%x" % it["addr"])
        for f in (ofn, mfn):
            f.restype = ctypes.c_uint64
            f.argtypes = [ctypes.c_uint64] * it["params"]
        for _ in range(300):
            args = [rng.getrandbits(64) for _ in range(it["params"])]
            x = ofn(*args)
            y = mfn(*args)
            if x != y:
                print("FAIL: %s mismatch args=%r orig=%d emit=%d"
                      % (it["name"], args, x, y))
                return False
        print("OK   direct %s (%d randomized inputs)" % (it["name"], 300))
    return True


def pointer_direct_check(lib: Path) -> bool:
    """Execute pointer-argument load-modify-store functions directly."""
    if os.name != "nt":
        emitted = _cli_emitted_library(lib, PTR_TARGETS)
        if emitted is None:
            return False
        orig = ctypes.CDLL(str(lib))
        mine = ctypes.CDLL(str(emitted))
        rng = random.Random(20261222)
        for name in sorted(PTR_TARGETS):
            ofn = getattr(orig, name)
            mfn = getattr(mine, name)
            ofn.restype = ctypes.c_uint64
            mfn.restype = ctypes.c_uint64
            ofn.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
            mfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            for _ in range(300):
                val = rng.getrandbits(64)
                arg2 = rng.getrandbits(64)
                if "dptr" in name:
                    val &= 0x3fefffffffffffff
                if "ldptr" in name:
                    arg2 &= 0xfffff
                buf1 = (ctypes.c_uint64 * 4)(val, val ^ arg2, 0, 0)
                buf2 = (ctypes.c_uint64 * 4)(val, val ^ arg2, 0, 0)
                x = int(ofn(ctypes.addressof(buf1), arg2))
                y = int(mfn(ctypes.addressof(buf2), arg2))
                if x != y or list(buf1) != list(buf2):
                    print("FAIL: %s mismatch val=%#x arg2=%#x orig=%#x emit=%#x"
                          % (name, val, arg2, x, y))
                    return False
            print("OK   pointer %s (%d randomized inputs)" % (name, 300))
        return True
    d = Decompiler(str(lib))
    d.analyze()
    items = []
    for fn in d.functions:
        if fn.name not in PTR_TARGETS:
            continue
        if fn.start not in d.image.exports:
            print("FAIL: missing export for %s" % fn.name)
            return False
        result = d.decompile(fn, timeout=5)
        if result.lifted is None:
            print("FAIL: %s did not lift" % fn.name)
            return False
        cname, is_void = _signature(result.code)
        if cname is None or is_void or result.params != 2:
            print("FAIL: %s has an unexpected signature" % fn.name)
            return False
        unique = "br_p_%x" % fn.start
        code = re.sub(r"\b%s\b" % re.escape(cname), unique, result.code)
        items.append({
            "addr": fn.start, "name": fn.name, "cname": unique,
            "void": is_void, "export": d.image.exports[fn.start],
            "params": 2, "code": code, "globals": {}, "avoid_zero": False,
        })
    names = {it["name"] for it in items}
    if names != PTR_TARGETS:
        print("FAIL: pointer targets missing: %s" % sorted(PTR_TARGETS - names))
        return False
    workdir = tempfile.mkdtemp(prefix="binrestore_adv_ptr_")
    with open(os.path.join(workdir, "binrestore_prelude.h"), "w",
              encoding="utf-8") as f:
        f.write(PRELUDE)
    harness = build_harness(items, workdir, find_cc(""))
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(harness)
    rng = random.Random(20261222)
    for it in items:
        ofn = getattr(orig, it["name"])
        mfn = getattr(mine, "br_test_%x" % it["addr"])
        ofn.restype = ctypes.c_uint64
        ofn.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        mfn.restype = ctypes.c_uint64
        mfn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        for _ in range(300):
            val = rng.getrandbits(64)
            arg2 = rng.getrandbits(64)
            if "dptr" in it["name"]:
                val &= 0x3fefffffffffffff
            if "ldptr" in it["name"]:
                arg2 &= 0xfffff
            buf1 = (ctypes.c_uint64 * 4)(val, val ^ arg2, 0, 0)
            buf2 = (ctypes.c_uint64 * 4)(val, val ^ arg2, 0, 0)
            x = int(ofn(ctypes.addressof(buf1), arg2))
            y = int(mfn(ctypes.addressof(buf2), arg2))
            if x != y or list(buf1) != list(buf2):
                print("FAIL: %s mismatch val=%#x arg2=%#x orig=%#x emit=%#x"
                      % (it["name"], val, arg2, x, y))
                return False
        print("OK   pointer %s (%d randomized inputs)" % (it["name"], 300))
    return True


def main() -> int:
    """Require exact agreement at every optimization level."""
    ok = True
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    opts = ("-O1", "-O2") if os.name == "nt" else ("-O0", "-O1", "-O2")
    for opt in opts:
        lib = build(opt)
        cmd = [sys.executable, "-m", "binrestore", "differ", str(lib),
               "--rounds", "15", "--timeout", "3", "--explain"]
        proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                              text=True, errors="replace")
        out = (proc.stdout or "") + (proc.stderr or "")
        print("=== %s ===" % opt)
        print(out)
        clean = ("0 mismatch(es)" in out and "OK:" in out
                 and "FAIL" not in out and proc.returncode == 0)
        if not clean:
            ok = False
        if not direct_check(lib):
            ok = False
        if not pointer_direct_check(lib):
            ok = False
    if ok:
        print("ALL OK (adversarial lift and stack-frame regressions)")
        return 0
    print("FAIL: adversarial regression differ did not agree")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())