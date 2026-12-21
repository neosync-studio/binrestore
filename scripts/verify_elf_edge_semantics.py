"""
Linux ELF end-to-end differential checks for stack frames, call ordering,
scalar XMM return copies, red-zone locals in loops and FP NaN conditions.

Each fixture is compiled at -O0, -O1 and -O2, decompiled by the production
CLI, compiled again and compared with ctypes against the original library.
"""

from __future__ import annotations

import ctypes
import os
import platform
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "verify" / "elf_edge_semantics"
FIXTURE = r"""
#include <stdint.h>
#include <string.h>
#include <emmintrin.h>
#define EX __attribute__((visibility("default")))
typedef uint64_t u64; typedef int64_t i64;
typedef uint32_t u32; typedef int32_t i32;
typedef uint16_t u16; typedef int16_t i16;
typedef uint8_t u8; typedef int8_t i8;
typedef unsigned __int128 u128;

EX u64 fp_nan_cond(u64 a, u64 b) {
    double x, y; memcpy(&x, &a, 8); memcpy(&y, &b, 8);
    u64 r = 0;
    r |= (x < y); r |= (x <= y) ? 2 : 0; r |= (x > y) ? 4 : 0;
    r |= (x >= y) ? 8 : 0; r |= (x == y) ? 16 : 0; r |= (x != y) ? 32 : 0;
    r |= (x < 0.0) ? 64 : 0; r |= (x >= 0.0) ? 128 : 0;
    r |= __builtin_isnan(x) ? 256 : 0; r |= __builtin_isinf(x) ? 512 : 0;
    return r;
}

EX u64 redzone_loop(u64 a, u64 b) {
    volatile u64 x = a, y = b;
    u64 r = 0;
    for (unsigned i = 0; i < 64; i += 7) {
        unsigned bit = (unsigned)((y >> i) & 63u);
        r += (x >> bit) & 1u;
        r ^= ((u128)x << (bit & 63)) >> 32;
    }
    volatile u32 p = (u32)a;
    u32 q = (u32)b;
    r ^= (u64)__builtin_bswap16((u16)p) << 3;
    r ^= (u64)__builtin_bswap32(q) << 7;
    { int rn = (int)(a & 31); u32 rq = (q >> rn) | (q << ((32 - rn) & 31)); r ^= (u64)rq << 11; }
    { u16 rv = (u16)p; int rs = (int)(b & 15); r ^= (u64)(u16)((rv << rs) | (rv >> ((16 - rs) & 15))) << 19; }
    u32 x32 = (u32)a;
    x32 |= 1u << ((u32)b & 31u);
    x32 &= ~(1u << (((u32)b >> 5) & 31u));
    x32 ^= 1u << (((u32)b >> 10) & 31u);
    r ^= (u64)x32 << 23;
    return r;
}

EX float ret_float_copy(float a, u64 b, float c) {
    float x = a * 1.25f + c * 0.5f;
    for (int i = 0; i < 5; i++) {
        if ((b >> (i * 3)) & 1u) x += 0.25f * (float)(i + 1);
        else x *= 0.875f;
    }
    return x - (float)(b & 0xffu) * 0.03125f;
}

EX u64 call_late_arg(u64 a, u64 b) {
    char s[64], t[64];
    for (int i = 0; i < 63; i++) s[i] = (char)('A' + ((a + (u64)i * 7 + b) % 26));
    s[63] = 0;
    unsigned n = (unsigned)(a % 20u) + 5u;
    memcpy(t, s, n);
    t[n] = 0;
    memmove(t + 3, t, n);
    memset(t + n + 3, (int)(b & 0x7f), 5);
    t[n + 8] = 0;
    int c = memcmp(t + 1, s, (size_t)(n - 1));
    size_t l = strlen(t);
    char u[128];
    strcpy(u, t);
    strcat(u, s + 2);
    return (u64)(unsigned)(unsigned char)u[2] ^ ((u64)l << 8)
         ^ ((u64)(c & 1) << 20) ^ (u64)(unsigned char)u[30];
}

EX u64 rbp_bottom_frame(u64 a, u64 b) {
    u64 arr[24];
    for (int i = 0; i < 24; i++) arr[i] = a * (u64)(i + 3) ^ (b + (u64)i);
    unsigned p = (unsigned)((a + b) % 24u);
    unsigned q = (unsigned)((a * 3u + b * 5u) % 24u);
    arr[p] += arr[q] * 7u;
    arr[(p + 5u) % 24u] ^= arr[(q + 13u) % 24u] + 0x123456789ull;
    u64 r = 0;
    for (int i = 0; i < 24; i++) r = r * 131u + arr[i];
    return r;
}
"""
COMPAT = r"""
#include <string.h>
void *x_imp_x_memcpy(void*d,const void*s,unsigned long n){return memcpy(d,s,n);}
void *x_imp_x_memmove(void*d,const void*s,unsigned long n){return memmove(d,s,n);}
void *x_imp_x_memset(void*d,int c,unsigned long n){return memset(d,c,n);}
int x_imp_x_memcmp(const void*a,const void*b,unsigned long n){return memcmp(a,b,n);}
unsigned long x_imp_x_strlen(const char*s){return strlen(s);}
char *x_imp_x_strcpy(char*d,const char*s){return strcpy(d,s);}
char *x_imp_x_strcat(char*d,const char*s){return strcat(d,s);}
void *x_imp_x___memcpy_chk(void*d,const void*s,unsigned long n,unsigned long dl){(void)dl;return memcpy(d,s,n);}
void *x_imp_x___memmove_chk(void*d,const void*s,unsigned long n,unsigned long dl){(void)dl;return memmove(d,s,n);}
void *x_imp_x___memset_chk(void*d,int c,unsigned long n,unsigned long dl){(void)dl;return memset(d,c,n);}
char *x_imp_x___strcpy_chk(char*d,const char*s,unsigned long dl){(void)dl;return strcpy(d,s);}
char *x_imp_x___strcat_chk(char*d,const char*s,unsigned long dl){(void)dl;return strcat(d,s);}
"""
SIGS = {
    "fp_nan_cond": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "redzone_loop": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "ret_float_copy": ([ctypes.c_float, ctypes.c_uint64, ctypes.c_float], ctypes.c_float),
    "call_late_arg": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
    "rbp_bottom_frame": ([ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64),
}
EDGES = [0, 1, 2, 3, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff,
         0x7fffffff, 0x80000000, 0xffffffff, 0x7fffffffffffffff,
         0x8000000000000000, 0xffffffffffffffff,
         0x7ff0000000000000, 0x7ff8000000000000, 0x3ff0000000000000]


def compile_fixture(cc: str, opt: str, out: Path) -> None:
    src = OUT / "fixture.c"
    if not src.exists():
        src.write_text(FIXTURE)
    subprocess.run([cc, opt, "-fno-stack-protector", "-fPIC", "-shared",
                    "-o", str(out), str(src)], check=True)


def test_opt(cc: str, opt: str) -> None:
    print("--", opt)
    lib = OUT / f"orig_{opt[1:]}.so"
    compile_fixture(cc, opt, lib)
    emitted = OUT / f"emitted_{opt[1:]}"
    if emitted.exists():
        shutil.rmtree(emitted)
    emitted.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    subprocess.run([sys.executable, "-m", "binrestore", "dec", str(lib),
                    "--all", "--out", str(emitted)], check=True,
                   cwd=str(ROOT), env=env, capture_output=True, text=True)
    compat = emitted / "compat.c"
    compat.write_text(COMPAT)
    all_c = sorted(p for p in emitted.glob("*.c") if p.name != "compat.c")
    out_so = emitted / "emitted.so"
    subprocess.run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-I",
                    str(emitted), "-Wl,--allow-multiple-definition", "-o",
                    str(out_so)] + [str(p) for p in all_c] + [str(compat)],
                   check=True)
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(out_so))
    rng = random.Random(20261222)
    for name, (argtypes, restype) in SIGS.items():
        ofn = getattr(orig, name)
        mfn = getattr(mine, name)
        for fn in (ofn, mfn):
            fn.argtypes = argtypes
            fn.restype = restype
        vals = [(EDGES[i % len(EDGES)], EDGES[(i * 7 + 3) % len(EDGES)])
                for i in range(40)]
        vals += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(100)]
        for idx, (aa, bb) in enumerate(vals):
            if name == "ret_float_copy":
                fvals = [1.0, -1.0, float("nan"), float("inf"), 0.25, -3.5]
                args = (fvals[idx % len(fvals)], aa, fvals[(idx * 3 + 1) % len(fvals)])
                x, y = ofn(*args), mfn(*args)
                xb = ctypes.c_uint32.from_buffer(ctypes.c_float(x)).value
                yb = ctypes.c_uint32.from_buffer(ctypes.c_float(y)).value
                if not (xb == yb or (x != x and y != y)):
                    raise AssertionError(f"{opt} {name} case {idx}: {xb:#x} != {yb:#x}")
            else:
                x, y = ofn(aa, bb), mfn(aa, bb)
                if x != y:
                    raise AssertionError(
                        f"{opt} {name} case {idx} ({aa:#x},{bb:#x}): "
                        f"{x:#x} != {y:#x}")
        print("ok", name)


def main() -> int:
    if platform.system() != "Linux":
        print("skip: ELF edge semantics verify runs on Linux only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for opt in ("-O0", "-O1", "-O2"):
        test_opt(cc, opt)
    print("PASS elf edge semantics")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
