"""
Stack-protector-all regression variant of the round fourteen fixture.

Requires -fstack-protector-all and covers canary epilogues on the same
SysV aggregate return, tail jump, wrapper and caller-chain paths.

Covers:
  * SysV D2 ({double,double}) and DX ({double,uint64_t}) returns through
    XMM0/XMM1 and XMM0/RAX, including direct calls, tail jumps, call+ret
    forwarding wrappers, conditional returns and loop-carried returns;
  * caller chains that consume the aggregate, plus 16-byte integer structs,
    I4/I2/U1/F2/U3 aggregates already recovered on the same ABI path;
  * strict -Werror compilation of generated files at -O0/-O1/-O2/-O3/-Os;
  * runtime equivalence against the original shared objects for all cases.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#include <stdint.h>
#include <math.h>
#include <time.h>
typedef struct { uint64_t a, b; } U2;
typedef struct { uint32_t a, b, c, d; } I4;
typedef struct { uint32_t a; uint32_t b; } I2;
typedef struct { uint64_t a; } U1;
typedef struct { double x, y; } D2;
typedef struct { double x; uint64_t y; } DX;
typedef struct { float x; float y; } F2;
typedef struct { uint64_t a, b, c; } U3;

__attribute__((noinline)) D2 mkD2(double x, double y) { return (D2){x + 1.25, y * 2.5 - 3.0}; }
__attribute__((noinline)) double sumD2(D2 s) { return s.x * 2.0 + s.y * 3.0; }
__attribute__((noinline)) DX mkDX(double x, uint64_t y) { return (DX){x + 0.75, y ^ 0x1234}; }
__attribute__((noinline)) double sumDX(DX s) { return s.x * 2.0 + (double)s.y; }
__attribute__((noinline)) double wsin_cond(double x) { double d = sin(x); if (d < 0.0) return -d; return d; }
__attribute__((noinline)) float wsinf_cond(float x) { float d = sinf(x); if (d < 0.0f) return -d; return d; }
__attribute__((noinline)) double wdiff_cond(double a, double b) { double d = difftime((time_t)a, (time_t)b); if (d < 0.0) return -d; return d; }
__attribute__((noinline)) D2 wrap_call(double x, double y) { return mkD2(x, y); }
__attribute__((noinline)) D2 wrap_tail(double x, double y) { return mkD2(x + 1.0, y - 1.0); }
__attribute__((noinline)) D2 condD2(int c, double x, double y) {
    if (c) return mkD2(x, y);
    return (D2){x - 1.0, y + 2.0};
}
__attribute__((noinline)) D2 loopD2(int n, double x, double y) {
    for (int i = 0; i < n; i++) { x += 1.0; y *= 1.5; }
    return (D2){x, y};
}
__attribute__((noinline)) DX wrapDXC(double x, uint64_t y) { return mkDX(x, y); }
__attribute__((noinline)) DX wrapDXT(double x, uint64_t y) { return mkDX(x + 1.0, y + 2); }
__attribute__((noinline)) DX condDX(int c, double x, uint64_t y) {
    if (c) return mkDX(x, y);
    return (DX){x - 2.0, y + 9};
}
__attribute__((noinline)) D2 idD2(D2 s) { return s; }
__attribute__((noinline)) DX idDX(DX s) { return s; }
__attribute__((noinline)) uint64_t useWrap(double x, double y) {
    D2 s = wrap_call(x, y);
    return (uint64_t)(sumD2(s) + 1.0);
}
__attribute__((noinline)) uint64_t useTail(double x, double y) {
    D2 s = wrap_tail(x, y);
    return (uint64_t)(sumD2(s) + 1.0);
}
__attribute__((noinline)) uint64_t useCond(int c, double x, double y) {
    D2 s = condD2(c, x, y);
    return (uint64_t)(sumD2(s) + 1.0);
}
__attribute__((noinline)) double useWrapDX(double x, uint64_t y) {
    DX s = wrapDXC(x, y);
    return sumDX(s) + 1.0;
}
__attribute__((noinline)) double useWrapDXT(double x, uint64_t y) {
    DX s = wrapDXT(x, y);
    return sumDX(s) + 1.0;
}
__attribute__((noinline)) double useCondDX(int c, double x, uint64_t y) {
    DX s = condDX(c, x, y);
    return sumDX(s) + 1.0;
}
__attribute__((noinline)) U2 mkU2(uint64_t a, uint64_t b) { return (U2){a + 7, b ^ 0x55}; }
__attribute__((noinline)) uint64_t sumU2(U2 s) { return s.a * 3 + s.b; }
__attribute__((noinline)) uint64_t useU2(uint64_t a, uint64_t b) {
    U2 s = mkU2(a, b);
    uint64_t t = sumU2(s);
    U2 r = mkU2(t, b);
    return sumU2(r) + r.a;
}
__attribute__((noinline)) I4 mkI4(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    return (I4){a + 1, b + 2, c + 3, d + 4};
}
__attribute__((noinline)) uint64_t sumI4(I4 s) {
    return s.a * 5 + s.b * 7 + s.c * 11 + s.d * 13;
}
__attribute__((noinline)) I2 mkI2(uint32_t a, uint32_t b) { return (I2){a + 0x100, b + 0x200}; }
__attribute__((noinline)) uint32_t sumI2(I2 s) { return s.a * 3 + s.b; }
__attribute__((noinline)) U1 mkU1(uint64_t a) { return (U1){a + 9}; }
__attribute__((noinline)) uint64_t sumU1(U1 s) { return s.a * 5; }
__attribute__((noinline)) F2 mkF2(float x, float y) { return (F2){x + 1.5f, y * 2.0f - 0.5f}; }
__attribute__((noinline)) float sumF2(F2 s) { return s.x * 2.0f + s.y * 3.0f; }
__attribute__((noinline)) U3 mkU3(uint64_t a, uint64_t b, uint64_t c) {
    return (U3){a + 1, b + 2, c + 3};
}
__attribute__((noinline)) uint64_t sumU3(U3 s) { return s.a * 3 + s.b * 5 + s.c * 7; }
__attribute__((noinline)) uint64_t useD2(double x, double y) {
    D2 s = mkD2(x, y);
    D2 t = s;
    t.x += 1;
    return (uint64_t)sumD2(t);
}
__attribute__((noinline)) uint64_t useDX(double x, uint64_t y) {
    DX s = mkDX(x, y);
    DX t = s;
    t.y += 5;
    return (uint64_t)sumDX(t);
}
__attribute__((noinline)) uint64_t useF2(float x, float y) {
    F2 s = mkF2(x, y);
    F2 t = s;
    t.x += 1;
    return (uint64_t)sumF2(t);
}
__attribute__((noinline)) uint64_t useU3(uint64_t a, uint64_t b, uint64_t c) {
    U3 s = mkU3(a, b, c);
    U3 t = s;
    t.b += 4;
    return sumU3(t) + t.c;
}
__attribute__((noinline)) DX loopDX(int n, double x, uint64_t y) {
    for (int i = 0; i < n; i++) { x += 1.0; y += 3; }
    return (DX){x, y};
}
__attribute__((noinline)) DX sumcall(int n, double x, uint64_t y) {
    DX s = loopDX(n, x, y);
    return (DX){s.x * 2.0, s.y + 1};
}
__attribute__((noinline)) DX condLoopDX(int c, int n, double x, uint64_t y) {
    if (c) return loopDX(n, x, y);
    return (DX){x - 1.0, y ^ 7};
}
__attribute__((noinline)) D2 loopCondD2(int n, double x, double y) {
    D2 r = {x, y};
    for (int i = 0; i < n; i++) {
        if (i & 1) r.x += 1.0;
        else r.y *= 1.5;
    }
    return r;
}
__attribute__((noinline)) D2 branchD2(int c, double x, double y) {
    D2 r = {x, y};
    if (c) r.x += 1.5; else r.y *= 2.0;
    return r;
}
__attribute__((noinline)) DX branchDX(int c, double x, uint64_t y) {
    DX r = {x, y};
    if (c) { r.x -= 0.25; r.y += 7; }
    else { r.x += 2.0; r.y ^= 9; }
    return r;
}
__attribute__((noinline)) D2 modCallD2(double x, double y) {
    D2 s = mkD2(x, y);
    s.x += 1.0;
    return s;
}
__attribute__((noinline)) DX modCallDXC(double x, uint64_t y) {
    DX s = mkDX(x, y);
    s.x -= 0.5;
    return s;
}
__attribute__((noinline)) DX modCallDXT(double x, uint64_t y) {
    DX s = mkDX(x, y);
    s.y += 4;
    return s;
}
__attribute__((noinline)) D2 swapD2(D2 s) {
    return (D2){s.y * 2.0, s.x + 1.0};
}
__attribute__((noinline)) DX rotDX(DX s) {
    return (DX){s.x * 0.5, s.y + 9};
}
__attribute__((noinline)) D2 loopBranchD2(int n, double x, double y) {
    while (n-- > 0) {
        if (n & 1) x += 1.25; else y *= 1.5;
    }
    return (D2){x, y};
}
__attribute__((noinline)) D2 switchD2(int k, double x, double y) {
    switch (k & 3) {
    case 0: return (D2){x + 1, y + 2};
    case 1: return (D2){x * 2, y - 1};
    case 2: return (D2){x - 3, y * 4};
    default: return (D2){x + 0.5, y + 0.25};
    }
}
__attribute__((noinline)) DX switchDX(int k, double x, uint64_t y) {
    switch (k & 3) {
    case 0: return (DX){x + 1, y + 2};
    case 1: return (DX){x * 2, y - 1};
    case 2: return (DX){x - 3, y + 4};
    default: return (DX){x + 0.5, y ^ 9};
    }
}
__attribute__((noinline)) DX dx_cvt(double x) {
    return (DX){x + 1.0, (uint64_t)(x * 3.0)};
}
__attribute__((noinline)) DX dx_bits(double x) {
    union { double d; uint64_t u; } u;
    u.d = x;
    return (DX){x * 2.0, u.u};
}
__attribute__((noinline)) DX wrap_cvt(double x) { return dx_cvt(x); }
__attribute__((noinline)) DX tail_cvt(double x) { return dx_cvt(x + 1.0); }
"""

HARNESS = r"""#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
typedef struct { double x, y; } D2;
typedef struct { double x; uint64_t y; } DX;
static int eq(double a, double b) { return fabs(a - b) <= 1e-9 * (1 + fabs(a) + fabs(b)); }
int main(int argc, char **argv) {
    int fails = 0, total = 0;
    for (int k = 1; k + 1 < argc; k += 2) {
        void *o = dlopen(argv[k], RTLD_NOW);
        void *r = dlopen(argv[k + 1], RTLD_NOW);
        if (!o || !r) { printf("dl %s\n", dlerror()); return 2; }
#define D2P(n) D2 (*n##a)(double, double) = (D2 (*)(double, double))dlsym(o, #n); \
    D2 (*n##b)(double, double) = (D2 (*)(double, double))dlsym(r, #n)
        { D2P(wrap_call); total++; D2 x = wrap_calla(1.5, 2.25), y = wrap_callb(1.5, 2.25);
          if (!eq(x.x, y.x) || !eq(x.y, y.y)) { printf("bad wrap_call\n"); fails++; } }
        { D2P(wrap_tail); total++; D2 x = wrap_taila(1.5, 2.25), y = wrap_tailb(1.5, 2.25);
          if (!eq(x.x, y.x) || !eq(x.y, y.y)) { printf("bad wrap_tail\n"); fails++; } }
        { D2 (*a)(int, double, double) = (D2 (*)(int, double, double))dlsym(o, "condD2");
          D2 (*b)(int, double, double) = (D2 (*)(int, double, double))dlsym(r, "condD2");
          for (int c = 0; c < 2; c++) { total++; D2 x = a(c, 1.5, 2.25), y = b(c, 1.5, 2.25);
            if (!eq(x.x, y.x) || !eq(x.y, y.y)) { printf("bad condD2 c%d\n", c); fails++; } } }
        { D2 (*a)(int, double, double) = (D2 (*)(int, double, double))dlsym(o, "loopD2");
          D2 (*b)(int, double, double) = (D2 (*)(int, double, double))dlsym(r, "loopD2");
          int ns[3] = {0, 1, 4};
          for (int i = 0; i < 3; i++) { total++; D2 x = a(ns[i], 1.5, 2.25), y = b(ns[i], 1.5, 2.25);
            if (!eq(x.x, y.x) || !eq(x.y, y.y)) { printf("bad loopD2 n%d\n", ns[i]); fails++; } } }
#define DXP(n) DX (*n##a)(double, uint64_t) = (DX (*)(double, uint64_t))dlsym(o, #n); \
    DX (*n##b)(double, uint64_t) = (DX (*)(double, uint64_t))dlsym(r, #n)
        { DXP(wrapDXC); total++; DX x = wrapDXCa(1.5, 100), y = wrapDXCb(1.5, 100);
          if (!eq(x.x, y.x) || x.y != y.y) { printf("bad wrapDXC\n"); fails++; } }
        { DXP(wrapDXT); total++; DX x = wrapDXTa(1.5, 100), y = wrapDXTb(1.5, 100);
          if (!eq(x.x, y.x) || x.y != y.y) { printf("bad wrapDXT\n"); fails++; } }
        { DX (*a)(int, double, uint64_t) = (DX (*)(int, double, uint64_t))dlsym(o, "condDX");
          DX (*b)(int, double, uint64_t) = (DX (*)(int, double, uint64_t))dlsym(r, "condDX");
          for (int c = 0; c < 2; c++) { total++; DX x = a(c, 1.5, 100), y = b(c, 1.5, 100);
            if (!eq(x.x, y.x) || x.y != y.y) { printf("bad condDX c%d\n", c); fails++; } } }
        { D2 (*a)(D2) = (D2 (*)(D2))dlsym(o, "idD2");
          D2 (*b)(D2) = (D2 (*)(D2))dlsym(r, "idD2");
          D2 s = {1.5, 2.25}; total++; D2 x = a(s), y = b(s);
          if (!eq(x.x, y.x) || !eq(x.y, y.y)) { printf("bad idD2\n"); fails++; } }
        { DX (*a)(DX) = (DX (*)(DX))dlsym(o, "idDX");
          DX (*b)(DX) = (DX (*)(DX))dlsym(r, "idDX");
          DX s = {1.5, 100}; total++; DX x = a(s), y = b(s);
          if (!eq(x.x, y.x) || x.y != y.y) { printf("bad idDX\n"); fails++; } }
#define U2P(n) uint64_t (*n##a)(double, double) = (uint64_t (*)(double, double))dlsym(o, #n); \
    uint64_t (*n##b)(double, double) = (uint64_t (*)(double, double))dlsym(r, #n)
        { U2P(useWrap); total++; if (useWrapa(1.5, 2.25) != useWrapb(1.5, 2.25)) { printf("bad useWrap\n"); fails++; } }
        { U2P(useTail); total++; if (useTaila(1.5, 2.25) != useTailb(1.5, 2.25)) { printf("bad useTail\n"); fails++; } }
        { uint64_t (*a)(int, double, double) = (uint64_t (*)(int, double, double))dlsym(o, "useCond");
          uint64_t (*b)(int, double, double) = (uint64_t (*)(int, double, double))dlsym(r, "useCond");
          total++; if (a(1, 1.5, 2.25) != b(1, 1.5, 2.25)) { printf("bad useCond\n"); fails++; } }
        { double (*a)(double, uint64_t) = (double (*)(double, uint64_t))dlsym(o, "useWrapDX");
          double (*b)(double, uint64_t) = (double (*)(double, uint64_t))dlsym(r, "useWrapDX");
          total++; if (!eq(a(1.5, 100), b(1.5, 100))) { printf("bad useWrapDX\n"); fails++; } }
        { double (*a)(double, uint64_t) = (double (*)(double, uint64_t))dlsym(o, "useWrapDXT");
          double (*b)(double, uint64_t) = (double (*)(double, uint64_t))dlsym(r, "useWrapDXT");
          total++; if (!eq(a(1.5, 100), b(1.5, 100))) { printf("bad useWrapDXT\n"); fails++; } }
        { double (*a)(int, double, uint64_t) = (double (*)(int, double, uint64_t))dlsym(o, "useCondDX");
          double (*b)(int, double, uint64_t) = (double (*)(int, double, uint64_t))dlsym(r, "useCondDX");
          total++; if (!eq(a(1, 1.5, 100), b(1, 1.5, 100))) { printf("bad useCondDX\n"); fails++; } }
        { uint64_t (*a)(uint64_t, uint64_t) = (uint64_t (*)(uint64_t, uint64_t))dlsym(o, "useU2");
          uint64_t (*b)(uint64_t, uint64_t) = (uint64_t (*)(uint64_t, uint64_t))dlsym(r, "useU2");
          total++; if (a(11, 29) != b(11, 29)) { printf("bad useU2\n"); fails++; } }
        { uint64_t (*a)(uint32_t, uint32_t, uint32_t, uint32_t) =
              (uint64_t (*)(uint32_t, uint32_t, uint32_t, uint32_t))dlsym(o, "sumI4");
          uint64_t (*b)(uint32_t, uint32_t, uint32_t, uint32_t) =
              (uint64_t (*)(uint32_t, uint32_t, uint32_t, uint32_t))dlsym(r, "sumI4");
          total++; if (a(3, 7, 11, 13) != b(3, 7, 11, 13)) { printf("bad sumI4\n"); fails++; } }
        { uint32_t (*a)(uint32_t, uint32_t) = (uint32_t (*)(uint32_t, uint32_t))dlsym(o, "sumI2");
          uint32_t (*b)(uint32_t, uint32_t) = (uint32_t (*)(uint32_t, uint32_t))dlsym(r, "sumI2");
          total++; if (a(3, 7) != b(3, 7)) { printf("bad sumI2\n"); fails++; } }
        { uint64_t (*a)(uint64_t) = (uint64_t (*)(uint64_t))dlsym(o, "sumU1");
          uint64_t (*b)(uint64_t) = (uint64_t (*)(uint64_t))dlsym(r, "sumU1");
          total++; if (a(13) != b(13)) { printf("bad sumU1\n"); fails++; } }
        { float (*a)(float, float) = (float (*)(float, float))dlsym(o, "sumF2");
          float (*b)(float, float) = (float (*)(float, float))dlsym(r, "sumF2");
          total++; if (!eq(a(1.5f, 2.25f), b(1.5f, 2.25f))) { printf("bad sumF2\n"); fails++; } }
        { uint64_t (*a)(double, double) = (uint64_t (*)(double, double))dlsym(o, "useD2");
          uint64_t (*b)(double, double) = (uint64_t (*)(double, double))dlsym(r, "useD2");
          total++; if (a(1.5, 2.25) != b(1.5, 2.25)) { printf("bad useD2\n"); fails++; } }
        { uint64_t (*a)(double, uint64_t) = (uint64_t (*)(double, uint64_t))dlsym(o, "useDX");
          uint64_t (*b)(double, uint64_t) = (uint64_t (*)(double, uint64_t))dlsym(r, "useDX");
          total++; if (a(1.5, 100) != b(1.5, 100)) { printf("bad useDX\n"); fails++; } }
        { uint64_t (*a)(float, float) = (uint64_t (*)(float, float))dlsym(o, "useF2");
          uint64_t (*b)(float, float) = (uint64_t (*)(float, float))dlsym(r, "useF2");
          total++; if (a(1.5f, 2.25f) != b(1.5f, 2.25f)) { printf("bad useF2\n"); fails++; } }
        { uint64_t (*a)(uint64_t, uint64_t, uint64_t) =
              (uint64_t (*)(uint64_t, uint64_t, uint64_t))dlsym(o, "useU3");
          uint64_t (*b)(uint64_t, uint64_t, uint64_t) =
              (uint64_t (*)(uint64_t, uint64_t, uint64_t))dlsym(r, "useU3");
          total++; if (a(3, 7, 11) != b(3, 7, 11)) { printf("bad useU3\n"); fails++; } }
        { DX (*a)(int, double, uint64_t) =
              (DX (*)(int, double, uint64_t))dlsym(o, "loopDX");
          DX (*b)(int, double, uint64_t) =
              (DX (*)(int, double, uint64_t))dlsym(r, "loopDX");
          int ns[3] = {0, 1, 4};
          for (int i = 0; i < 3; i++) {
            total++; DX x = a(ns[i], 1.5, 100), y = b(ns[i], 1.5, 100);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad loopDX n%d\n", ns[i]); fails++;
            }
          }
        }
        { DX (*a)(int, double, uint64_t) =
              (DX (*)(int, double, uint64_t))dlsym(o, "sumcall");
          DX (*b)(int, double, uint64_t) =
              (DX (*)(int, double, uint64_t))dlsym(r, "sumcall");
          int ns[3] = {0, 1, 4};
          for (int i = 0; i < 3; i++) {
            total++; DX x = a(ns[i], 1.5, 100), y = b(ns[i], 1.5, 100);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad sumcall n%d\n", ns[i]); fails++;
            }
          }
        }
        { DX (*a)(int, int, double, uint64_t) =
              (DX (*)(int, int, double, uint64_t))dlsym(o, "condLoopDX");
          DX (*b)(int, int, double, uint64_t) =
              (DX (*)(int, int, double, uint64_t))dlsym(r, "condLoopDX");
          for (int c = 0; c < 2; c++) {
            total++; DX x = a(c, 4, 1.5, 100), y = b(c, 4, 1.5, 100);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad condLoopDX c%d\n", c); fails++;
            }
          }
        }
        { D2 (*a)(int, double, double) =
              (D2 (*)(int, double, double))dlsym(o, "loopCondD2");
          D2 (*b)(int, double, double) =
              (D2 (*)(int, double, double))dlsym(r, "loopCondD2");
          int ns[3] = {0, 1, 4};
          for (int i = 0; i < 3; i++) {
            total++; D2 x = a(ns[i], 1.5, 2.25), y = b(ns[i], 1.5, 2.25);
            if (!eq(x.x, y.x) || !eq(x.y, y.y)) {
              printf("bad loopCondD2 n%d\n", ns[i]); fails++;
            }
          }
        }
        { D2 (*a)(int, double, double) =
              (D2 (*)(int, double, double))dlsym(o, "branchD2");
          D2 (*b)(int, double, double) =
              (D2 (*)(int, double, double))dlsym(r, "branchD2");
          for (int c = 0; c < 2; c++) {
            total++; D2 x = a(c, 1.5, 2.25), y = b(c, 1.5, 2.25);
            if (!eq(x.x, y.x) || !eq(x.y, y.y)) {
              printf("bad branchD2 c%d\n", c); fails++;
            }
          }
        }
        { DX (*a)(int, double, uint64_t) =
              (DX (*)(int, double, uint64_t))dlsym(o, "branchDX");
          DX (*b)(int, double, uint64_t) =
              (DX (*)(int, double, uint64_t))dlsym(r, "branchDX");
          for (int c = 0; c < 2; c++) {
            total++; DX x = a(c, 1.5, 100), y = b(c, 1.5, 100);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad branchDX c%d\n", c); fails++;
            }
          }
        }
        { D2 (*a)(double, double) =
              (D2 (*)(double, double))dlsym(o, "modCallD2");
          D2 (*b)(double, double) =
              (D2 (*)(double, double))dlsym(r, "modCallD2");
          total++; D2 x = a(1.5, 2.25), y = b(1.5, 2.25);
          if (!eq(x.x, y.x) || !eq(x.y, y.y)) { printf("bad modCallD2\n"); fails++; } }
        { DX (*a)(double, uint64_t) =
              (DX (*)(double, uint64_t))dlsym(o, "modCallDXC");
          DX (*b)(double, uint64_t) =
              (DX (*)(double, uint64_t))dlsym(r, "modCallDXC");
          total++; DX x = a(1.5, 100), y = b(1.5, 100);
          if (!eq(x.x, y.x) || x.y != y.y) { printf("bad modCallDXC\n"); fails++; } }
        { DX (*a)(double, uint64_t) =
              (DX (*)(double, uint64_t))dlsym(o, "modCallDXT");
          DX (*b)(double, uint64_t) =
              (DX (*)(double, uint64_t))dlsym(r, "modCallDXT");
          total++; DX x = a(1.5, 100), y = b(1.5, 100);
          if (!eq(x.x, y.x) || x.y != y.y) { printf("bad modCallDXT\n"); fails++; } }
        { double (*a)(double) = (double (*)(double))dlsym(o, "wsin_cond");
          double (*b)(double) = (double (*)(double))dlsym(r, "wsin_cond");
          double vals[3] = {-1.0, 0.5, -2.5};
          for (int i = 0; i < 3; i++) {
            total++; if (!eq(a(vals[i]), b(vals[i]))) { printf("bad wsin_cond %d\n", i); fails++; }
          }
        }
        { float (*a)(float) = (float (*)(float))dlsym(o, "wsinf_cond");
          float (*b)(float) = (float (*)(float))dlsym(r, "wsinf_cond");
          float vals[3] = {-1.0f, 0.5f, -2.5f};
          for (int i = 0; i < 3; i++) {
            total++; if (!eq((double)a(vals[i]), (double)b(vals[i]))) { printf("bad wsinf_cond %d\n", i); fails++; }
          }
        }
        { double (*a)(double, double) = (double (*)(double, double))dlsym(o, "wdiff_cond");
          double (*b)(double, double) = (double (*)(double, double))dlsym(r, "wdiff_cond");
          double pairs[3][2] = {{100.0, 40.0}, {40.0, 100.0}, {12.0, 12.0}};
          for (int i = 0; i < 3; i++) {
            total++; if (!eq(a(pairs[i][0], pairs[i][1]), b(pairs[i][0], pairs[i][1]))) { printf("bad wdiff_cond %d\n", i); fails++; }
          }
        }
        { D2 (*a)(D2) = (D2 (*)(D2))dlsym(o, "swapD2");
          D2 (*b)(D2) = (D2 (*)(D2))dlsym(r, "swapD2");
          D2 s = {1.5, 2.25}; total++; D2 x = a(s), y = b(s);
          if (!eq(x.x, y.x) || !eq(x.y, y.y)) { printf("bad swapD2\n"); fails++; } }
        { DX (*a)(DX) = (DX (*)(DX))dlsym(o, "rotDX");
          DX (*b)(DX) = (DX (*)(DX))dlsym(r, "rotDX");
          DX s = {1.5, 100}; total++; DX x = a(s), y = b(s);
          if (!eq(x.x, y.x) || x.y != y.y) { printf("bad rotDX\n"); fails++; } }
        { D2 (*a)(int, double, double) =
              (D2 (*)(int, double, double))dlsym(o, "loopBranchD2");
          D2 (*b)(int, double, double) =
              (D2 (*)(int, double, double))dlsym(r, "loopBranchD2");
          int ns[3] = {0, 1, 4};
          for (int i = 0; i < 3; i++) {
            total++; D2 x = a(ns[i], 1.5, 2.25), y = b(ns[i], 1.5, 2.25);
            if (!eq(x.x, y.x) || !eq(x.y, y.y)) {
              printf("bad loopBranchD2 n%d\n", ns[i]); fails++;
            }
          }
        }
        { D2 (*a)(int, double, double) =
              (D2 (*)(int, double, double))dlsym(o, "switchD2");
          D2 (*b)(int, double, double) =
              (D2 (*)(int, double, double))dlsym(r, "switchD2");
          for (int c = 0; c < 4; c++) {
            total++; D2 x = a(c, 1.5, 2.25), y = b(c, 1.5, 2.25);
            if (!eq(x.x, y.x) || !eq(x.y, y.y)) {
              printf("bad switchD2 c%d\n", c); fails++;
            }
          }
        }
        { DX (*a)(int, double, uint64_t) =
              (DX (*)(int, double, uint64_t))dlsym(o, "switchDX");
          DX (*b)(int, double, uint64_t) =
              (DX (*)(int, double, uint64_t))dlsym(r, "switchDX");
          for (int c = 0; c < 4; c++) {
            total++; DX x = a(c, 1.5, 100), y = b(c, 1.5, 100);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad switchDX c%d\n", c); fails++;
            }
          }
        }
        { DX (*a)(double) = (DX (*)(double))dlsym(o, "dx_cvt");
          DX (*b)(double) = (DX (*)(double))dlsym(r, "dx_cvt");
          double xs[6] = {-3.5, -0.5, 0.0, 1.25, 2.75, 10.5};
          for (int i = 0; i < 6; i++) {
            total++; DX x = a(xs[i]), y = b(xs[i]);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad dx_cvt %g\n", xs[i]); fails++;
            }
          }
        }
        { DX (*a)(double) = (DX (*)(double))dlsym(o, "dx_bits");
          DX (*b)(double) = (DX (*)(double))dlsym(r, "dx_bits");
          double xs[5] = {-3.5, -0.0, 0.0, 1.25, 2.75};
          for (int i = 0; i < 5; i++) {
            total++; DX x = a(xs[i]), y = b(xs[i]);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad dx_bits %g\n", xs[i]); fails++;
            }
          }
        }
        { DX (*a)(double) = (DX (*)(double))dlsym(o, "wrap_cvt");
          DX (*b)(double) = (DX (*)(double))dlsym(r, "wrap_cvt");
          double xs[4] = {-3.5, 0.0, 1.25, 2.75};
          for (int i = 0; i < 4; i++) {
            total++; DX x = a(xs[i]), y = b(xs[i]);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad wrap_cvt %g\n", xs[i]); fails++;
            }
          }
        }
        { DX (*a)(double) = (DX (*)(double))dlsym(o, "tail_cvt");
          DX (*b)(double) = (DX (*)(double))dlsym(r, "tail_cvt");
          double xs[4] = {-3.5, 0.0, 1.25, 2.75};
          for (int i = 0; i < 4; i++) {
            total++; DX x = a(xs[i]), y = b(xs[i]);
            if (!eq(x.x, y.x) || x.y != y.y) {
              printf("bad tail_cvt %g\n", xs[i]); fails++;
            }
          }
        }
    }
    printf("struct_ret_round14 %d total %d fail\n", total, fails);
    return fails != 0;
}
"""

EXPECTED = {
    "wrap_call": (2, "br_sse2"),
    "wrap_tail": (2, "br_sse2"),
    "condD2": (3, "br_sse2"),
    "loopD2": (3, "br_sse2"),
    "wrapDXC": (2, "br_sse_int"),
    "wrapDXT": (2, "br_sse_int"),
    "condDX": (3, "br_sse_int"),
    "loopDX": (3, "br_sse_int"),
    "sumcall": (3, "br_sse_int"),
    "condLoopDX": (4, "br_sse_int"),
    "loopCondD2": (3, "br_sse2"),
    "branchD2": (3, "br_sse2"),
    "branchDX": (3, "br_sse_int"),
    "modCallD2": (2, "br_sse2"),
    "modCallDXC": (2, "br_sse_int"),
    "modCallDXT": (2, "br_sse_int"),
    "swapD2": (2, "br_sse2"),
    "rotDX": (2, "br_sse_int"),
    "loopBranchD2": (3, "br_sse2"),
    "switchD2": (3, "br_sse2"),
    "switchDX": (3, "br_sse_int"),
    "dx_cvt": (1, "br_sse_int"),
    "dx_bits": (1, "br_sse_int"),
    "wrap_cvt": (1, "br_sse_int"),
    "tail_cvt": (1, "br_sse_int"),
    "wsin_cond": (1, "double"),
    "wsinf_cond": (1, "float"),
    "wdiff_cond": (2, "double"),
}


def run(cmd, env=None, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          env=env, timeout=timeout)


def count_params(text):
    if not text.strip() or text.strip() == "void":
        return 0
    depth = 0
    n = 1
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            n += 1
    return n


def signatures(text):
    out = {}
    pat = re.compile(
        r"^\s*(?!extern\b)([A-Za-z_][A-Za-z0-9_ *]*?)\s+"
        r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{", re.M)
    for m in pat.finditer(text):
        out[m.group(2)] = (m.group(1).strip(), count_params(m.group(3)),
                           m.group(3).strip())
    return out


def main():
    checks = 0
    failures = []

    def check(cond, msg):
        nonlocal checks
        checks += 1
        if not cond:
            failures.append(msg)

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    with tempfile.TemporaryDirectory(prefix="br_r14sp_") as td:
        d = Path(td)
        src = d / "a.c"
        src.write_text(FIXTURE)
        harness_c = d / "h.c"
        harness_c.write_text(HARNESS)
        harness = d / "h"
        q = run(["gcc", "-O1", "-o", str(harness), str(harness_c), "-ldl", "-lm"])
        check(q.returncode == 0, f"harness compile failed: {q.stderr[:400]}")
        if q.returncode:
            print(f"round14 fixes: {checks} checks / {len(failures)} failed")
            for item in failures:
                print("FAIL:", item)
            return 1

        libs = []
        for opt in ("O0", "O1", "O2", "O3", "Os"):
            lib = d / f"o{opt}.so"
            q = run(["gcc", f"-{opt}", "-fPIC", "-shared",
                     "-fstack-protector-all", "-o", str(lib), str(src), "-lm"])
            check(q.returncode == 0, f"{opt}: gcc fixture failed: {q.stderr[:400]}")
            if q.returncode:
                continue
            em = d / f"em{opt}"
            dec = run([sys.executable, "-m", "binrestore", "dec", str(lib),
                       "--all", "--min-size", "0", "--out", str(em)],
                      env=env, timeout=180)
            check(dec.returncode == 0,
                  f"{opt}: binrestore dec failed: {dec.stderr[:400]}")
            if dec.returncode:
                continue
            cfiles = sorted(em.glob("*.c"))
            check(bool(cfiles), f"{opt}: no generated files")
            text = "\n".join(c.read_text(errors="replace") for c in cfiles)
            sigs = signatures(text)
            for name, (nparams, rtype) in EXPECTED.items():
                sig = sigs.get(name)
                if sig is None:
                    check(False, f"{opt}: missing {name}")
                    continue
                check(sig[1] == nparams and sig[0] == rtype,
                      f"{opt}: {name} signature {sig[0]} {name}({sig[2]}) "
                      f"want {rtype} with {nparams} params")
            objs = []
            compile_ok = True
            for c in cfiles:
                if c.name.startswith((
                        "deregister_tm_clones_", "register_tm_clones_",
                        "__do_global_", "_fini_", "_init_")):
                    continue
                obj = d / f"{opt}_{c.stem}.o"
                q = run(["gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra",
                         "-Werror", "-fPIC", "-I", str(em), "-c", str(c),
                         "-o", str(obj)])
                if q.returncode:
                    compile_ok = False
                    check(False,
                          f"{opt}: strict compile failed {c.name}: "
                          f"{q.stderr.splitlines()[:4]}")
                    break
                objs.append(str(obj))
            check(compile_ok, f"{opt}: generated sources failed strict compile")
            if not compile_ok:
                continue
            rec = d / f"r{opt}.so"
            q = run(["gcc", "-std=gnu11", "-O1", "-fPIC", "-shared",
                     "-Wl,--no-undefined", "-Wl,--allow-multiple-definition",
                     "-I", str(em), "-o", str(rec)] + objs + ["-lm"])
            check(q.returncode == 0, f"{opt}: link failed: {q.stderr[:400]}")
            if q.returncode:
                continue
            libs.extend([str(lib), str(rec)])

        if len(libs) == 10:
            q = run([str(harness)] + libs, timeout=120)
            check(q.returncode == 0, f"harness exit {q.returncode}: {q.stdout[:400]}")
            m = re.search(r"struct_ret_round14 (\d+) total (\d+) fail", q.stdout)
            check(m is not None, f"harness output malformed: {q.stdout[:400]}")
            if m:
                total, fail = int(m.group(1)), int(m.group(2))
                checks += total
                check(fail == 0, f"runtime mismatches: {fail}/{total}")

    print(f"round14 fixes: {checks} checks / {len(failures)} failed")
    for item in failures:
        print("FAIL:", item)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
