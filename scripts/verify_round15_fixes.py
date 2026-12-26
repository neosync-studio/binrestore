"""
Regression checks for round fifteen mixed-ABI, vector, complex and stack-slot fixes.

Covers:
  * mixed SysV aggregate returns and arguments (D2/DL/ID/IF/FI/F3/DLD/D3/L3,
    int/float/double mixes, hidden sret pointer with extra parameters);
  * 128-bit vector arguments and returns through direct calls, tail jumps and
    forwarding wrappers, including scalar packing into a vector call;
  * complex float/double returns and libgcc complex helper calls;
  * 128-bit stack-slot high/low aliasing used by overlapping aggregate locals;
  * union 128-bit stack slot overlap, bitfields, char/short/bool returns,
    __int128 helpers, SSE intrinsics and long double mixed calls;
  * strict -Werror compilation at -O0/-O1/-O2/-O3/-Os and runtime
    differential checks against the original shared objects.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r'''#include <stdint.h>
#include <stdbool.h>
#include <math.h>
#include <emmintrin.h>

typedef struct { double a, b; } D2;
typedef struct { double a; int b; } DI;
typedef struct { int a; double b; } ID;
typedef struct { int a; float b; } IF;
typedef struct { float a; int b; } FI;
typedef struct { float a, b, c; } F3;
typedef struct { double a; long b; double c; } DLD;
typedef struct { long a, b, c; } L3;
typedef struct { double a, b, c; } D3;
typedef struct { char a; short b; int c; } CSI;
typedef struct { unsigned a:3; int b:5; unsigned c:12; unsigned d:12; } BF;
typedef struct { long a, b, c, d, e; } L5;

typedef double v2d __attribute__((vector_size(16)));
typedef float v4f __attribute__((vector_size(16)));
typedef long v2l __attribute__((vector_size(16)));
typedef int v4i __attribute__((vector_size(16)));

D2 mkD2(double a, double b) { D2 r = {a + 1.0, b + 2.0}; return r; }
double sumD2(D2 v) { return v.a * 2.0 + v.b * 3.0; }
double takeD2(D2 v, double x) { return v.a + v.b * x; }
D2 wD2ret(double a, double b) { return mkD2(a + 0.5, b + 0.25); }
double wD2(double a, double b) { D2 t = mkD2(a, b); return takeD2(t, 2.0); }

DI mkDI(double a, int b) { DI r = {a * 1.5, b + 3}; return r; }
double sumDI(DI v) { return v.a * 2.0 + v.b; }
double wDI(double a, int b) { DI t = mkDI(a, b); return sumDI(t) + t.a; }

ID mkID(int a, double b) { ID r = {a - 2, b * 1.25}; return r; }
double sumID(ID v) { return v.a + v.b * 4.0; }
double wID(int a, double b) { ID t = mkID(a, b); return sumID(t) + t.a; }

IF mkIF(int a, float b) { IF r = {a + 1, b * 2.0f}; return r; }
double sumIF(IF v) { return v.a * 0.5 + v.b; }
double wIF(int a, float b) { IF t = mkIF(a, b); return sumIF(t) + t.b; }

FI mkFI(float a, int b) { FI r = {a + 0.5f, b * 3}; return r; }
double sumFI(FI v) { return v.a * 4.0 + v.b; }
double wFI(float a, int b) { FI t = mkFI(a, b); return sumFI(t) + t.a; }

F3 mkF3(float a, float b, float c) { F3 r = {a + 1.0f, b + 2.0f, c + 3.0f}; return r; }
double sumF3(F3 v) { return v.a + v.b * 2.0 + v.c * 3.0; }
float wF3(float a, float b, float c) { F3 t = mkF3(a, b, c); return (float)sumF3(t) + t.b; }

DLD mkDLD(double a, long b, double c) { DLD r = {a + 0.5, b * 2, c - 0.25}; return r; }
double sumDLD(DLD v) { return v.a + (double)v.b + v.c * 3.0; }
double wDLD(double a, long b, double c) { DLD t = mkDLD(a, b, c); return sumDLD(t) + t.c; }

D3 mkD3m(long a, long b, int c, double d, long e) {
    D3 r = {(double)a + d, (double)b + (double)c, (double)e * 1.5};
    return r;
}
double sumD3m(D3 v) { return v.a * 2.0 + v.b * 3.0 + v.c * 5.0; }
double wD3m(long a, long b, int c, double d, long e) {
    D3 t = mkD3m(a, b, c, d, e);
    return sumD3m(t) + t.a;
}
double takeL3mix(int x, L3 v, double y) {
    return (double)x + v.a * 2.0 + v.b * 3.0 + v.c * 5.0 + y * 7.0;
}
double wL3mix(int x, double y) {
    L3 v = {(long)x + 1, (long)x + 2, (long)x + 3};
    return takeL3mix(x, v, y);
}

v2d vadd(v2d a, v2d b) { return a + b; }
v2d vscale(v2d a, double x) { return a * x; }
double vhsum(v2d a) { return a[0] + a[1] * 2.0; }
v2d vwrap(double x) { v2d a = {x, x + 1.0}; v2d b = {2.0, 3.0}; return vadd(a, b); }
v4f v4add(v4f a, v4f b) { return a + b; }
float v4hsum(v4f a) { return a[0] + a[1] * 2.0f + a[2] * 3.0f + a[3] * 4.0f; }
v4f v4wrap(float x) { v4f a = {x, x + 1.0f, x + 2.0f, x + 3.0f}; v4f b = {1.0f, 2.0f, 3.0f, 4.0f}; return v4add(a, b); }
v2l v2ladd(v2l a, v2l b) { return a + b; }
long v2lsum(v2l a) { return a[0] * 3 + a[1] * 5; }
v4i v4iadd(v4i a, v4i b) { return a + b; }
int v4isum(v4i a) { return a[0] + a[1] * 2 + a[2] * 3 + a[3] * 4; }

double hsum_mul(double x, double y) {
    __m128d a = _mm_set_pd(y, x);
    __m128d b = _mm_mul_pd(a, a);
    __m128d c = _mm_add_pd(b, a);
    return _mm_cvtsd_f64(c) + _mm_cvtsd_f64(_mm_unpackhi_pd(c, c));
}
float hsumf_mul(float x, float y) {
    __m128 a = _mm_set_ps(0.0f, 0.0f, y, x);
    __m128 b = _mm_mul_ps(a, a);
    __m128 c = _mm_add_ps(b, a);
    return _mm_cvtss_f32(c) + _mm_cvtss_f32(_mm_shuffle_ps(c, c, 0x55));
}

long double ldmul(long double a, long double b) { return a * b + 1.0L; }
double ldtake(long double a, double x) { return (double)a + x * 2.0; }
long double ldmix(int a, long double b, double c, long double d) {
    return b + (long double)c + d + (long double)a;
}
double wld(double x) { long double a = (long double)x + 0.5L; return ldtake(a, x); }

__complex__ double cmul(__complex__ double a, __complex__ double b) { return a * b; }
__complex__ double cadd(__complex__ double a, double x) { return a + x; }
double csum(__complex__ double a) { return __real__ a * 2.0 + __imag__ a * 3.0; }
__complex__ double cwrap(double x, double y) {
    __complex__ double a = x + y * 1.0i;
    __complex__ double b = 2.0 + 3.0i;
    return cmul(a, b);
}
__complex__ float cfmul(__complex__ float a, __complex__ float b) { return a * b; }
float cfsum(__complex__ float a) { return __real__ a * 2.0f + __imag__ a * 3.0f; }
__complex__ float cfwrap(float x, float y) {
    __complex__ float a = x + y * 1.0fi;
    __complex__ float b = 2.0f + 3.0fi;
    return cfmul(a, b);
}

int bf_sum(BF v) { return (int)v.a * 2 + v.b * 3 + (int)v.c * 5 + (int)v.d * 7; }
BF mkBF(unsigned x) {
    BF v;
    v.a = x & 7u;
    v.b = (int)((x >> 3) & 31u) - 16;
    v.c = (x * 3u) & 0xfffu;
    v.d = (x * 7u) & 0xfffu;
    return v;
}
int wBF(unsigned x) { BF v = mkBF(x); return bf_sum(v); }

CSI mkCSI(char a, short b, int c) { CSI r = {a, b, c}; return r; }
int sumCSI(CSI v) { return (int)v.a + v.b * 2 + v.c * 3; }
int wCSI(int x) { CSI v = mkCSI((char)x, (short)(x * 3), x * 5); return sumCSI(v) + v.c; }

signed char sc_ret(int x) { return (signed char)(x * 7 - 100); }
unsigned short us_ret(int x) { return (unsigned short)(x * 12345 + 7); }
short ss_ret(int x) { return (short)(x * 777 - 30000); }
unsigned char uc_ret(int x) { return (unsigned char)(x * 13 - 20); }
long small_use(int x) {
    signed char a = sc_ret(x);
    short b = ss_ret(x);
    unsigned short c = us_ret(x);
    unsigned char d = uc_ret(x);
    return (long)a * 100000 + (long)b * 100 + (long)c * 10 + d;
}

__int128 i128_mk(long lo, long hi) {
    return ((__int128)hi << 64) | (unsigned long)lo;
}
long i128_lo(__int128 v) { return (long)v; }
long i128_hi(__int128 v) { return (long)(v >> 64); }
__int128 i128_add(__int128 a, long b) { return a + b; }
long i128_wrap(long lo, long hi, long b) {
    __int128 v = i128_mk(lo, hi);
    __int128 w = i128_add(v, b);
    return i128_lo(w) * 3 + i128_hi(w) * 5;
}

typedef union { __int128 i; double d[2]; long l[2]; float f[4]; } U128;
double ov_d1(double x, double y) {
    U128 u;
    u.d[0] = x;
    u.d[1] = y;
    asm volatile("" : "+m"(u));
    return u.d[1] * 2.0 + u.d[0];
}
long ov_l1(double x, double y) {
    U128 u;
    u.d[0] = x;
    u.d[1] = y;
    asm volatile("" : "+m"(u));
    return u.l[1] * 3 + u.l[0];
}
double ov_f2(double x, double y) {
    U128 u;
    u.d[0] = x;
    u.d[1] = y;
    asm volatile("" : "+m"(u));
    return (double)u.f[2] + (double)u.f[3] * 2.0 + (double)u.f[1];
}
long ov_hi32(double x, double y) {
    U128 u;
    u.d[0] = x;
    u.d[1] = y;
    asm volatile("" : "+m"(u));
    unsigned int hi = *(unsigned int *)((char *)&u + 12);
    unsigned int lo = *(unsigned int *)((char *)&u + 4);
    return (long)hi * 3 + lo;
}
double ov_fp(double x) {
    U128 u;
    u.d[0] = x + 1.0;
    u.d[1] = x + 2.0;
    asm volatile("" : "+m"(u));
    double a = u.d[1];
    double b = u.d[0];
    return a * 2.0 + b;
}

double wfloor(double x) { return floor(x) + 1.0; }
float wfabsf(float x) { return fabsf(x) * 2.0f; }
double wsqrt(double x, double y) { return sqrt(x * x + y * y); }

double takeD3(D3 v) { return v.a * 2.0 + v.b * 3.0 + v.c * 5.0; }
double wtakeD3(double x) { D3 v = {x, x + 1.0, x + 2.0}; return takeD3(v); }
long sumL5(L5 v) { return v.a * 2 + v.b * 3 + v.c * 5 + v.d * 7 + v.e * 11; }
long takeL5(L5 v) { return v.a * 2 + v.b * 3 + v.c * 5 + v.d * 7 + v.e * 11; }
long wtakeL5(long x) { L5 v = {x, x + 1, x + 2, x + 3, x + 4}; return takeL5(v); }
'''

HARNESS = r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <math.h>
typedef struct { double a, b; } D2;
typedef struct { double a; int b; } DI;
typedef struct { int a; double b; } ID;
typedef struct { int a; float b; } IF;
typedef struct { float a; int b; } FI;
typedef struct { float a, b, c; } F3;
typedef struct { double a; long b; double c; } DLD;
typedef struct { long a, b, c; } L3;
typedef struct { double a, b, c; } D3;
typedef struct { char a; short b; int c; } CSI;
typedef struct { unsigned a:3; int b:5; unsigned c:12; unsigned d:12; } BF;
typedef double v2d __attribute__((vector_size(16)));
typedef float v4f __attribute__((vector_size(16)));
typedef long v2l __attribute__((vector_size(16)));
typedef int v4i __attribute__((vector_size(16)));
static int eqd(double a, double b) {
    if (a != a && b != b) return 1;
    if (a != a || b != b) return 0;
    double d = fabs(a - b);
    return d <= 1e-9 * (1.0 + fabs(a) + fabs(b));
}
static int fails = 0, total = 0;
static int ai = 0;
#define BAD(...) do { printf("bad "); printf(__VA_ARGS__); printf(" pair=%d\n", ai); fails++; } while (0)
#define GD(name, ret, ...) \
    ret (*fa)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))dlsym(o, name); \
    ret (*fb)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))dlsym(r, name); \
    if (!fa || !fb) { printf("missing %s\n", name); return 4; }
int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    for (ai = 1; ai + 1 < argc; ai += 2) {
        void *o = dlopen(argv[ai], RTLD_NOW);
        void *r = dlopen(argv[ai + 1], RTLD_NOW);
        if (!o || !r) { printf("dlopen fail\n"); return 3; }
#define CHECK(name, call, cmp) do { \
    total++; \
    for (int i = 0; i < 3; i++) { \
        (void)i; \
        if (!(cmp)) { BAD("%s i=%d", name, i); } \
    } \
} while (0)
        for (int k = 0; k < 3; k++) {
            double x = 1.5 + k, y = 2.25 + k * 0.5;
            long lx = 7 + k * 2, ly = -3 + k;
            int ix = 5 + k, iy = -7 - k;
            float fx = 1.25f + k, fy = 2.5f + k * 0.5f;
            {
                GD("mkD2", D2, double, double);
                total++; D2 a = fa(x, y), b = fb(x, y);
                if (!eqd(a.a, b.a) || !eqd(a.b, b.b)) BAD("mkD2 k=%d", k);
            }
            {
                GD("sumD2", double, D2);
                total++; D2 v = {x, y};
                double a = fa(v), b = fb(v);
                if (!eqd(a, b)) BAD("sumD2 k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("takeD2", double, D2, double);
                total++; D2 v = {x, y};
                double a = fa(v, 3.5), b = fb(v, 3.5);
                if (!eqd(a, b)) BAD("takeD2 k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wD2ret", D2, double, double);
                total++; D2 a = fa(x, y), b = fb(x, y);
                if (!eqd(a.a, b.a) || !eqd(a.b, b.b)) BAD("wD2ret k=%d", k);
            }
            {
                GD("wD2", double, double, double);
                total++; double a = fa(x, y), b = fb(x, y);
                if (!eqd(a, b)) BAD("wD2 k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("mkDI", DI, double, int);
                total++; DI a = fa(x, ix), b = fb(x, ix);
                if (!eqd(a.a, b.a) || a.b != b.b) BAD("mkDI k=%d", k);
            }
            {
                GD("sumDI", double, DI);
                total++; DI v = {x, ix};
                double a = fa(v), b = fb(v);
                if (!eqd(a, b)) BAD("sumDI k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wDI", double, double, int);
                total++; double a = fa(x, ix), b = fb(x, ix);
                if (!eqd(a, b)) BAD("wDI k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("mkID", ID, int, double);
                total++; ID a = fa(ix, x), b = fb(ix, x);
                if (a.a != b.a || !eqd(a.b, b.b)) BAD("mkID k=%d", k);
            }
            {
                GD("sumID", double, ID);
                total++; ID v = {ix, x};
                double a = fa(v), b = fb(v);
                if (!eqd(a, b)) BAD("sumID k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wID", double, int, double);
                total++; double a = fa(ix, x), b = fb(ix, x);
                if (!eqd(a, b)) BAD("wID k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("mkIF", IF, int, float);
                total++; IF a = fa(ix, fx), b = fb(ix, fx);
                if (a.a != b.a || !eqd(a.b, b.b)) BAD("mkIF k=%d", k);
            }
            {
                GD("sumIF", double, IF);
                total++; IF v = {ix, fx};
                double a = fa(v), b = fb(v);
                if (!eqd(a, b)) BAD("sumIF k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wIF", double, int, float);
                total++; double a = fa(ix, fx), b = fb(ix, fx);
                if (!eqd(a, b)) BAD("wIF k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("mkFI", FI, float, int);
                total++; FI a = fa(fx, ix), b = fb(fx, ix);
                if (!eqd(a.a, b.a) || a.b != b.b) BAD("mkFI k=%d", k);
            }
            {
                GD("sumFI", double, FI);
                total++; FI v = {fx, ix};
                double a = fa(v), b = fb(v);
                if (!eqd(a, b)) BAD("sumFI k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wFI", double, float, int);
                total++; double a = fa(fx, ix), b = fb(fx, ix);
                if (!eqd(a, b)) BAD("wFI k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("mkF3", F3, float, float, float);
                total++; F3 a = fa(fx, fy, fx), b = fb(fx, fy, fx);
                if (!eqd(a.a, b.a) || !eqd(a.b, b.b) || !eqd(a.c, b.c)) BAD("mkF3 k=%d", k);
            }
            {
                GD("sumF3", double, F3);
                total++; F3 v = {fx, fy, fx};
                double a = fa(v), b = fb(v);
                if (!eqd(a, b)) BAD("sumF3 k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wF3", float, float, float, float);
                total++; float a = fa(fx, fy, fx), b = fb(fx, fy, fx);
                if (!eqd(a, b)) BAD("wF3 k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("mkDLD", DLD, double, long, double);
                total++; DLD a = fa(x, lx, y), b = fb(x, lx, y);
                if (!eqd(a.a, b.a) || a.b != b.b || !eqd(a.c, b.c)) BAD("mkDLD k=%d", k);
            }
            {
                GD("sumDLD", double, DLD);
                total++; DLD v = {x, lx, y};
                double a = fa(v), b = fb(v);
                if (!eqd(a, b)) BAD("sumDLD k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wDLD", double, double, long, double);
                total++; double a = fa(x, lx, y), b = fb(x, lx, y);
                if (!eqd(a, b)) BAD("wDLD k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("mkD3m", D3, long, long, int, double, long);
                total++; D3 a = fa(lx, ly, ix, x, lx + 11), b = fb(lx, ly, ix, x, lx + 11);
                if (!eqd(a.a, b.a) || !eqd(a.b, b.b) || !eqd(a.c, b.c)) BAD("mkD3m k=%d", k);
            }
            {
                GD("sumD3m", double, D3);
                total++; D3 v = {x, y, x + y};
                double a = fa(v), b = fb(v);
                if (!eqd(a, b)) BAD("sumD3m k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wD3m", double, long, long, int, double, long);
                total++; double a = fa(lx, ly, ix, x, lx + 11), b = fb(lx, ly, ix, x, lx + 11);
                if (!eqd(a, b)) BAD("wD3m k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("takeL3mix", double, int, L3, double);
                total++; L3 v = {lx, ly, lx + 5};
                double a = fa(ix, v, x), b = fb(ix, v, x);
                if (!eqd(a, b)) BAD("takeL3mix k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wL3mix", double, int, double);
                total++; double a = fa(ix, x), b = fb(ix, x);
                if (!eqd(a, b)) BAD("wL3mix k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("vadd", v2d, v2d, v2d);
                total++; v2d va = {x, y}, vb = {1.5, -2.5};
                v2d a = fa(va, vb), b = fb(va, vb);
                if (!eqd(a[0], b[0]) || !eqd(a[1], b[1])) BAD("vadd k=%d", k);
            }
            {
                GD("vscale", v2d, v2d, double);
                total++; v2d va = {x, y};
                v2d a = fa(va, 2.5), b = fb(va, 2.5);
                if (!eqd(a[0], b[0]) || !eqd(a[1], b[1])) BAD("vscale k=%d", k);
            }
            {
                GD("vhsum", double, v2d);
                total++; v2d va = {x, y};
                double a = fa(va), b = fb(va);
                if (!eqd(a, b)) BAD("vhsum k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("vwrap", v2d, double);
                total++; v2d a = fa(x), b = fb(x);
                if (!eqd(a[0], b[0]) || !eqd(a[1], b[1])) BAD("vwrap k=%d", k);
            }
            {
                GD("v4add", v4f, v4f, v4f);
                total++; v4f va = {fx, fy, 1.0f, -2.0f}, vb = {2.0f, 3.0f, -1.0f, 0.5f};
                v4f a = fa(va, vb), b = fb(va, vb);
                if (!eqd(a[0], b[0]) || !eqd(a[1], b[1]) || !eqd(a[2], b[2]) || !eqd(a[3], b[3])) BAD("v4add k=%d", k);
            }
            {
                GD("v4hsum", float, v4f);
                total++; v4f va = {fx, fy, 1.0f, -2.0f};
                float a = fa(va), b = fb(va);
                if (!eqd(a, b)) BAD("v4hsum k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("v4wrap", v4f, float);
                total++; v4f a = fa(fx), b = fb(fx);
                if (!eqd(a[0], b[0]) || !eqd(a[1], b[1]) || !eqd(a[2], b[2]) || !eqd(a[3], b[3])) BAD("v4wrap k=%d", k);
            }
            {
                GD("v2ladd", v2l, v2l, v2l);
                total++; v2l va = {lx, ly}, vb = {100, -200};
                v2l a = fa(va, vb), b = fb(va, vb);
                if (a[0] != b[0] || a[1] != b[1]) BAD("v2ladd k=%d", k);
            }
            {
                GD("v2lsum", long, v2l);
                total++; v2l va = {lx, ly};
                long a = fa(va), b = fb(va);
                if (a != b) BAD("v2lsum k=%d %ld %ld", k, a, b);
            }
            {
                GD("v4iadd", v4i, v4i, v4i);
                total++; v4i va = {ix, iy, 3, -4}, vb = {10, 20, -30, 40};
                v4i a = fa(va, vb), b = fb(va, vb);
                if (a[0] != b[0] || a[1] != b[1] || a[2] != b[2] || a[3] != b[3]) BAD("v4iadd k=%d", k);
            }
            {
                GD("v4isum", int, v4i);
                total++; v4i va = {ix, iy, 3, -4};
                int a = fa(va), b = fb(va);
                if (a != b) BAD("v4isum k=%d %d %d", k, a, b);
            }
            {
                GD("hsum_mul", double, double, double);
                total++; double a = fa(x, y), b = fb(x, y);
                if (!eqd(a, b)) BAD("hsum_mul k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("hsumf_mul", float, float, float);
                total++; float a = fa(fx, fy), b = fb(fx, fy);
                if (!eqd(a, b)) BAD("hsumf_mul k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("ldmul", long double, long double, long double);
                total++; long double a = fa((long double)x, (long double)y);
                long double b = fb((long double)x, (long double)y);
                if (!eqd((double)a, (double)b)) BAD("ldmul k=%d %.17Lg %.17Lg", k, a, b);
            }
            {
                GD("ldtake", double, long double, double);
                total++; double a = fa((long double)x, y), b = fb((long double)x, y);
                if (!eqd(a, b)) BAD("ldtake k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("ldmix", long double, int, long double, double, long double);
                total++; long double a = fa(ix, (long double)x, y, (long double)(x + 1.0));
                long double b = fb(ix, (long double)x, y, (long double)(x + 1.0));
                if (!eqd((double)a, (double)b)) BAD("ldmix k=%d %.17Lg %.17Lg", k, a, b);
            }
            {
                GD("wld", double, double);
                total++; double a = fa(x), b = fb(x);
                if (!eqd(a, b)) BAD("wld k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("cmul", __complex__ double, __complex__ double, __complex__ double);
                total++; __complex__ double za = x + y * 1.0i, zb = 2.0 + 3.0i;
                __complex__ double a = fa(za, zb), b = fb(za, zb);
                if (!eqd(__real__ a, __real__ b) || !eqd(__imag__ a, __imag__ b)) BAD("cmul k=%d", k);
            }
            {
                GD("cadd", __complex__ double, __complex__ double, double);
                total++; __complex__ double za = x + y * 1.0i;
                __complex__ double a = fa(za, 4.5), b = fb(za, 4.5);
                if (!eqd(__real__ a, __real__ b) || !eqd(__imag__ a, __imag__ b)) BAD("cadd k=%d", k);
            }
            {
                GD("csum", double, __complex__ double);
                total++; __complex__ double za = x + y * 1.0i;
                double a = fa(za), b = fb(za);
                if (!eqd(a, b)) BAD("csum k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("cwrap", __complex__ double, double, double);
                total++; __complex__ double a = fa(x, y), b = fb(x, y);
                if (!eqd(__real__ a, __real__ b) || !eqd(__imag__ a, __imag__ b)) BAD("cwrap k=%d", k);
            }
            {
                GD("cfmul", __complex__ float, __complex__ float, __complex__ float);
                total++; __complex__ float za = fx + fy * 1.0fi, zb = 2.0f + 3.0fi;
                __complex__ float a = fa(za, zb), b = fb(za, zb);
                if (!eqd(__real__ a, __real__ b) || !eqd(__imag__ a, __imag__ b)) BAD("cfmul k=%d", k);
            }
            {
                GD("cfsum", float, __complex__ float);
                total++; __complex__ float za = fx + fy * 1.0fi;
                float a = fa(za), b = fb(za);
                if (!eqd(a, b)) BAD("cfsum k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("cfwrap", __complex__ float, float, float);
                total++; __complex__ float a = fa(fx, fy), b = fb(fx, fy);
                if (!eqd(__real__ a, __real__ b) || !eqd(__imag__ a, __imag__ b)) BAD("cfwrap k=%d", k);
            }
            {
                GD("bf_sum", int, BF);
                total++; BF v = {k, -3 + k, 100 + k, 3000 + k};
                int a = fa(v), b = fb(v);
                if (a != b) BAD("bf_sum k=%d %d %d", k, a, b);
            }
            {
                GD("mkBF", BF, unsigned);
                total++; unsigned ux = 12345u + k * 777u;
                BF a = fa(ux), b = fb(ux);
                if (a.a != b.a || a.b != b.b || a.c != b.c || a.d != b.d) BAD("mkBF k=%d", k);
            }
            {
                GD("wBF", int, unsigned);
                total++; unsigned ux = 12345u + k * 777u;
                int a = fa(ux), b = fb(ux);
                if (a != b) BAD("wBF k=%d %d %d", k, a, b);
            }
            {
                GD("mkCSI", CSI, char, short, int);
                total++; CSI a = fa((char)(ix - 3), (short)(iy * 10), ix * 7);
                CSI b = fb((char)(ix - 3), (short)(iy * 10), ix * 7);
                if (a.a != b.a || a.b != b.b || a.c != b.c) BAD("mkCSI k=%d", k);
            }
            {
                GD("sumCSI", int, CSI);
                total++; CSI v = {(char)(ix - 3), (short)(iy * 10), ix * 7};
                int a = fa(v), b = fb(v);
                if (a != b) BAD("sumCSI k=%d %d %d", k, a, b);
            }
            {
                GD("wCSI", int, int);
                total++; int a = fa(ix), b = fb(ix);
                if (a != b) BAD("wCSI k=%d %d %d", k, a, b);
            }
            {
                GD("sc_ret", signed char, int);
                total++; signed char a = fa(ix), b = fb(ix);
                if (a != b) BAD("sc_ret k=%d %d %d", k, a, b);
            }
            {
                GD("us_ret", unsigned short, int);
                total++; unsigned short a = fa(ix), b = fb(ix);
                if (a != b) BAD("us_ret k=%d %d %d", k, a, b);
            }
            {
                GD("ss_ret", short, int);
                total++; short a = fa(ix), b = fb(ix);
                if (a != b) BAD("ss_ret k=%d %d %d", k, a, b);
            }
            {
                GD("uc_ret", unsigned char, int);
                total++; unsigned char a = fa(ix), b = fb(ix);
                if (a != b) BAD("uc_ret k=%d %d %d", k, a, b);
            }
            {
                GD("small_use", long, int);
                total++; long a = fa(ix), b = fb(ix);
                if (a != b) BAD("small_use k=%d %ld %ld", k, a, b);
            }
            {
                GD("i128_mk", __int128, long, long);
                total++; __int128 a = fa(lx, ly), b = fb(lx, ly);
                if (a != b) BAD("i128_mk k=%d", k);
            }
            {
                GD("i128_lo", long, __int128);
                total++; __int128 v = ((__int128)ly << 64) | (unsigned long)lx;
                long a = fa(v), b = fb(v);
                if (a != b) BAD("i128_lo k=%d %ld %ld", k, a, b);
            }
            {
                GD("i128_hi", long, __int128);
                total++; __int128 v = ((__int128)ly << 64) | (unsigned long)lx;
                long a = fa(v), b = fb(v);
                if (a != b) BAD("i128_hi k=%d %ld %ld", k, a, b);
            }
            {
                GD("i128_add", __int128, __int128, long);
                total++; __int128 v = ((__int128)ly << 64) | (unsigned long)lx;
                __int128 a = fa(v, 17), b = fb(v, 17);
                if (a != b) BAD("i128_add k=%d", k);
            }
            {
                GD("i128_wrap", long, long, long, long);
                total++; long a = fa(lx, ly, 17), b = fb(lx, ly, 17);
                if (a != b) BAD("i128_wrap k=%d %ld %ld", k, a, b);
            }
            {
                GD("ov_d1", double, double, double);
                total++; double a = fa(x, y), b = fb(x, y);
                if (!eqd(a, b)) BAD("ov_d1 k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("ov_l1", long, double, double);
                total++; long a = fa(x, y), b = fb(x, y);
                if (a != b) BAD("ov_l1 k=%d %ld %ld", k, a, b);
            }
            {
                GD("ov_f2", double, double, double);
                total++; double a = fa(x, y), b = fb(x, y);
                if (!eqd(a, b)) BAD("ov_f2 k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("ov_hi32", long, double, double);
                total++; long a = fa(x, y), b = fb(x, y);
                if (a != b) BAD("ov_hi32 k=%d %ld %ld", k, a, b);
            }
            {
                GD("ov_fp", double, double);
                total++; double a = fa(x), b = fb(x);
                if (!eqd(a, b)) BAD("ov_fp k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wtakeD3", double, double);
                total++; double a = fa(x), b = fb(x);
                if (!eqd(a, b)) BAD("wtakeD3 k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wtakeL5", long, long);
                total++; long a = fa(lx), b = fb(lx);
                if (a != b) BAD("wtakeL5 k=%d %ld %ld", k, a, b);
            }
            {
                GD("wfloor", double, double);
                total++; double a = fa(x), b = fb(x);
                if (!eqd(a, b)) BAD("wfloor k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wfabsf", float, float);
                total++; float a = fa(-fx), b = fb(-fx);
                if (!eqd(a, b)) BAD("wfabsf k=%d %.17g %.17g", k, a, b);
            }
            {
                GD("wsqrt", double, double, double);
                total++; double a = fa(x, y), b = fb(x, y);
                if (!eqd(a, b)) BAD("wsqrt k=%d %.17g %.17g", k, a, b);
            }
        }
    }
    printf("round15 %d total %d fail\n", total, fails);
    return fails ? 1 : 0;
}
'''

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

td = Path(tempfile.mkdtemp(prefix='br_round15_'))
try:
    (td / 'fixture.c').write_text(FIXTURE)
    (td / 'h.c').write_text(HARNESS)
    q = run(['gcc', '-O1', '-o', str(td / 'h'), str(td / 'h.c'), '-ldl', '-lm'])
    if q.returncode:
        print(q.stderr[:3000]); sys.exit(1)
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + env.get('PYTHONPATH', '')
    pairs = []
    ssp_all = os.environ.get('BR_STACK_PROTECTOR') == 'all'
    stack_flag = ('-fstack-protector-all' if ssp_all
                  else '-fno-stack-protector')
    for opt in ('O0', 'O1', 'O2', 'O3', 'Os'):
        lib = td / f'o{opt}.so'
        q = run(['gcc', f'-{opt}', '-fPIC', '-shared', stack_flag, '-o', str(lib), str(td / 'fixture.c'), '-lm'])
        if q.returncode:
            print('FIXTURE COMPILE FAIL', opt, q.stderr[:3000]); sys.exit(1)
        em = td / f'em{opt}'
        dec = run([sys.executable, '-m', 'binrestore', 'dec', str(lib), '--all', '--min-size', '0', '--out', str(em)], env=env, timeout=240, cwd=ROOT)
        if dec.returncode:
            print('DECOMP FAIL', opt, dec.stderr[:2000]); sys.exit(1)
        objs = []
        for c in sorted(em.glob('*.c')):
            if c.name.startswith(('deregister_tm_clones_', 'register_tm_clones_', '__do_global_', '_fini_', '_init_')) or (not ssp_all and c.name == 'binrestore_globals.c'):
                continue
            o = td / f'{opt}_{c.stem}.o'
            q = run(['gcc', '-std=gnu11', '-O1', '-Wall', '-Wextra', '-Werror', '-Wno-builtin-declaration-mismatch', '-fPIC', '-I', str(em), '-c', str(c), '-o', str(o)])
            if q.returncode:
                print('COMPILE FAIL', opt, c.name, q.stderr[:2500]); sys.exit(1)
            objs.append(str(o))
        rec = td / f'r{opt}.so'
        q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared', '-Wl,--no-undefined', '-Wl,--allow-multiple-definition', '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
        if q.returncode:
            print('LINK FAIL', opt, q.stderr[:2500]); sys.exit(1)
        pairs.append((opt, str(lib), str(rec)))
    total_bad = 0
    for opt, lib, rec in pairs:
        q = run([str(td / 'h'), lib, rec], timeout=180)
        bad = [l for l in q.stdout.splitlines() if l.startswith('bad') or l.startswith('missing')]
        summary = q.stdout.strip().splitlines()[-1] if q.stdout.strip() else ''
        print('===', opt, 'rc', q.returncode, 'bad', len(bad), '|', summary)
        for l in bad[:40]:
            print(l)
        if q.stderr:
            print('stderr', q.stderr[:500])
        if q.returncode != 0 or bad:
            total_bad += max(1, len(bad))
    if total_bad:
        sys.exit(1)
finally:
    shutil.rmtree(td, ignore_errors=True)
