"""
Regression checks for round twenty-six SSE4.1/SSE4.2 fixes.

Covers:
  * SSE4.1 packed integer lane min/max, pmulld/pmuldq, packusdw,
    pcmpeqq/pcmpgtq, phminposuw and the twelve pmovsx/pmovzx extensions;
  * blendps/blendpd, blendvps/blendvpd/pblendvb, insertps and
    pinsrb/pinsrd/pinsrq (register and memory source forms);
  * roundps/roundpd and scalar roundss/roundsd, including all immediate
    combinations checked directly against the prelude helpers;
  * dpps/dppd, mpsadbw, ptest (testz/testc/testnzc), crc32 (8/16/32/64-bit
    sources) and popcnt;
  * strict -Wall -Wextra -Werror compilation and runtime comparison against
    the original shared objects across optimization and fast-math flags.
"""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#include <nmmintrin.h>
#include <smmintrin.h>
#include <stdint.h>
#include <xmmintrin.h>

#define SBIN(name, expr) void name(const void *a, const void *b, void *o) { \
    __m128i A = _mm_loadu_si128((const __m128i *)a); \
    __m128i B = _mm_loadu_si128((const __m128i *)b); \
    _mm_storeu_si128((__m128i *)o, (expr)); }
#define SUN(name, expr) void name(const void *a, void *o) { \
    __m128i A = _mm_loadu_si128((const __m128i *)a); \
    _mm_storeu_si128((__m128i *)o, (expr)); }
#define SBINF(name, expr) void name(const void *a, const void *b, void *o) { \
    __m128 A = _mm_loadu_ps((const float *)a); \
    __m128 B = _mm_loadu_ps((const float *)b); \
    _mm_storeu_ps((float *)o, (expr)); }
#define SBINFD(name, expr) void name(const void *a, const void *b, void *o) { \
    __m128d A = _mm_loadu_pd((const double *)a); \
    __m128d B = _mm_loadu_pd((const double *)b); \
    _mm_storeu_pd((double *)o, (expr)); }
#define SBLENDV(name, expr) void name(const void *a, const void *b, \
    const void *m, void *o) { \
    __m128 A = _mm_loadu_ps((const float *)a); \
    __m128 B = _mm_loadu_ps((const float *)b); \
    __m128 M = _mm_loadu_ps((const float *)m); \
    (void)M; _mm_storeu_ps((float *)o, (expr)); }
#define SBLENDVD(name, expr) void name(const void *a, const void *b, \
    const void *m, void *o) { \
    __m128d A = _mm_loadu_pd((const double *)a); \
    __m128d B = _mm_loadu_pd((const double *)b); \
    __m128d M = _mm_loadu_pd((const double *)m); \
    (void)M; _mm_storeu_pd((double *)o, (expr)); }

SBIN(s_pminuw, _mm_min_epu16(A, B))
SBIN(s_pmaxuw, _mm_max_epu16(A, B))
SBIN(s_pminud, _mm_min_epu32(A, B))
SBIN(s_pmaxud, _mm_max_epu32(A, B))
SBIN(s_pminsb, _mm_min_epi8(A, B))
SBIN(s_pmaxsb, _mm_max_epi8(A, B))
SBIN(s_pminsd, _mm_min_epi32(A, B))
SBIN(s_pmaxsd, _mm_max_epi32(A, B))
SBIN(s_pmulld, _mm_mullo_epi32(A, B))
SBIN(s_pmuldq, _mm_mul_epi32(A, B))
SBIN(s_packusdw, _mm_packus_epi32(A, B))
SBIN(s_pcmpeqq, _mm_cmpeq_epi64(A, B))
SBIN(s_pcmpgtq, _mm_cmpgt_epi64(A, B))
SUN(s_phminposuw, _mm_minpos_epu16(A))

SUN(s_pmovsxbw, _mm_cvtepi8_epi16(A))
SUN(s_pmovsxbd, _mm_cvtepi8_epi32(A))
SUN(s_pmovsxbq, _mm_cvtepi8_epi64(A))
SUN(s_pmovsxwd, _mm_cvtepi16_epi32(A))
SUN(s_pmovsxwq, _mm_cvtepi16_epi64(A))
SUN(s_pmovsxdq, _mm_cvtepi32_epi64(A))
SUN(s_pmovzxbw, _mm_cvtepu8_epi16(A))
SUN(s_pmovzxbd, _mm_cvtepu8_epi32(A))
SUN(s_pmovzxbq, _mm_cvtepu8_epi64(A))
SUN(s_pmovzxwd, _mm_cvtepu16_epi32(A))
SUN(s_pmovzxwq, _mm_cvtepu16_epi64(A))
SUN(s_pmovzxdq, _mm_cvtepu32_epi64(A))

void r_pmovsxbw(const void *a, const void *b, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    __m128i B = _mm_loadu_si128((const __m128i *)b);
    __m128i T = _mm_add_epi8(A, B);
    _mm_storeu_si128((__m128i *)o, _mm_cvtepi8_epi16(T));
}
void r_pmovzxdq(const void *a, const void *b, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    __m128i B = _mm_loadu_si128((const __m128i *)b);
    __m128i T = _mm_add_epi32(A, B);
    _mm_storeu_si128((__m128i *)o, _mm_cvtepu32_epi64(T));
}

SBLENDV(s_blendvps, _mm_blendv_ps(A, B, M))
SBLENDVD(s_blendvpd, _mm_blendv_pd(A, B, M))
void s_pblendvb(const void *a, const void *b, const void *m, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    __m128i B = _mm_loadu_si128((const __m128i *)b);
    __m128i M = _mm_loadu_si128((const __m128i *)m);
    _mm_storeu_si128((__m128i *)o, _mm_blendv_epi8(A, B, M));
}

SBINF(s_blendps, _mm_blend_ps(A, B, 0x5))
SBINFD(s_blendpd, _mm_blend_pd(A, B, 2))
SBINF(s_insertps, _mm_insert_ps(A, B, 0x10))
void s_insertps_mem(const void *a, const float *p, void *o) {
    __m128 A = _mm_loadu_ps((const float *)a);
    _mm_storeu_ps((float *)o, _mm_insert_ps(A, _mm_load_ss(p), 0x10));
}

void s_pinsrb(const void *a, int x, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    _mm_storeu_si128((__m128i *)o, _mm_insert_epi8(A, x, 3));
}
void s_pinsrd(const void *a, int x, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    _mm_storeu_si128((__m128i *)o, _mm_insert_epi32(A, x, 2));
}
void s_pinsrq(const void *a, long long x, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    _mm_storeu_si128((__m128i *)o, _mm_insert_epi64(A, x, 1));
}
void s_pinsrbm(const void *a, const unsigned char *p, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    _mm_storeu_si128((__m128i *)o, _mm_insert_epi8(A, *p, 15));
}
void s_pinsrdm(const void *a, const int *p, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    _mm_storeu_si128((__m128i *)o, _mm_insert_epi32(A, *p, 1));
}
void s_pinsrqm(const void *a, const long long *p, void *o) {
    __m128i A = _mm_loadu_si128((const __m128i *)a);
    _mm_storeu_si128((__m128i *)o, _mm_insert_epi64(A, *p, 0));
}

void s_roundps_n(const void *a, void *o) {
    _mm_storeu_ps((float *)o, _mm_round_ps(_mm_loadu_ps((const float *)a),
        _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC));
}
void s_roundps_f(const void *a, void *o) {
    _mm_storeu_ps((float *)o, _mm_round_ps(_mm_loadu_ps((const float *)a),
        _MM_FROUND_TO_NEG_INF | _MM_FROUND_NO_EXC));
}
void s_roundps_c(const void *a, void *o) {
    _mm_storeu_ps((float *)o, _mm_round_ps(_mm_loadu_ps((const float *)a),
        _MM_FROUND_TO_POS_INF | _MM_FROUND_NO_EXC));
}
void s_roundps_t(const void *a, void *o) {
    _mm_storeu_ps((float *)o, _mm_round_ps(_mm_loadu_ps((const float *)a),
        _MM_FROUND_TO_ZERO | _MM_FROUND_NO_EXC));
}
void s_roundpd_n(const void *a, void *o) {
    _mm_storeu_pd((double *)o, _mm_round_pd(_mm_loadu_pd((const double *)a),
        _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC));
}
void s_roundpd_f(const void *a, void *o) {
    _mm_storeu_pd((double *)o, _mm_round_pd(_mm_loadu_pd((const double *)a),
        _MM_FROUND_TO_NEG_INF | _MM_FROUND_NO_EXC));
}
void s_roundpd_c(const void *a, void *o) {
    _mm_storeu_pd((double *)o, _mm_round_pd(_mm_loadu_pd((const double *)a),
        _MM_FROUND_TO_POS_INF | _MM_FROUND_NO_EXC));
}
void s_roundpd_t(const void *a, void *o) {
    _mm_storeu_pd((double *)o, _mm_round_pd(_mm_loadu_pd((const double *)a),
        _MM_FROUND_TO_ZERO | _MM_FROUND_NO_EXC));
}

float s_roundss_f(float x) {
    return _mm_cvtss_f32(_mm_round_ss(_mm_setzero_ps(), _mm_set_ss(x),
        _MM_FROUND_TO_NEG_INF | _MM_FROUND_NO_EXC));
}
double s_roundsd_c(double x) {
    return _mm_cvtsd_f64(_mm_round_sd(_mm_setzero_pd(), _mm_set_sd(x),
        _MM_FROUND_TO_POS_INF | _MM_FROUND_NO_EXC));
}
float s_asm_roundss(float x) {
    float r;
    __asm__("roundss $1, %1, %0" : "=x"(r) : "x"(x));
    return r;
}
double s_asm_roundsd(double x) {
    double r;
    __asm__("roundsd $2, %1, %0" : "=x"(r) : "x"(x));
    return r;
}

SBINF(s_dpps_ff, _mm_dp_ps(A, B, 0xff))
SBINF(s_dpps_55, _mm_dp_ps(A, B, 0x55))
SBINFD(s_dppd_33, _mm_dp_pd(A, B, 0x33))
SBINFD(s_dppd_12, _mm_dp_pd(A, B, 0x12))
SBIN(s_mpsadbw_03, _mm_mpsadbw_epu8(A, B, 3))
SBIN(s_mpsadbw_1c, _mm_mpsadbw_epu8(A, B, 0x1c))

uint32_t s_crc8(const unsigned char *p, uint64_t n) {
    uint32_t c = 0;
    for (uint64_t i = 0; i < n; i++) c = _mm_crc32_u8(c, p[i]);
    return c;
}
uint32_t s_crc16(uint32_t c, const uint16_t *p, int n) {
    for (int i = 0; i < n; i++) c = _mm_crc32_u16(c, p[i]);
    return c;
}
uint32_t s_crc32(uint32_t c, const uint32_t *p, int n) {
    for (int i = 0; i < n; i++) c = _mm_crc32_u32(c, p[i]);
    return c;
}
uint64_t s_crc64(uint64_t c, const uint64_t *p, int n) {
    for (int i = 0; i < n; i++) c = _mm_crc32_u64(c, p[i]);
    return c;
}
int s_pop32(uint32_t x) { return __builtin_popcount(x); }
int s_pop64(uint64_t x) { return __builtin_popcountll(x); }

int s_ptestz(const void *a, const void *b) {
    return _mm_testz_si128(_mm_loadu_si128((const __m128i *)a),
                           _mm_loadu_si128((const __m128i *)b));
}
int s_ptestc(const void *a, const void *b) {
    return _mm_testc_si128(_mm_loadu_si128((const __m128i *)a),
                           _mm_loadu_si128((const __m128i *)b));
}
int s_ptestnzc(const void *a, const void *b) {
    return _mm_testnzc_si128(_mm_loadu_si128((const __m128i *)a),
                             _mm_loadu_si128((const __m128i *)b));
}
int s_ptestz_br(const void *a, const void *b, int x, int y) {
    if (_mm_testz_si128(_mm_loadu_si128((const __m128i *)a),
                        _mm_loadu_si128((const __m128i *)b)))
        return x + 3;
    return y - 5;
}
int s_ptestc_br(const void *a, const void *b, int x, int y) {
    if (_mm_testc_si128(_mm_loadu_si128((const __m128i *)a),
                        _mm_loadu_si128((const __m128i *)b)))
        return x * 2;
    return y * 3;
}
int s_ptestnzc_br(const void *a, const void *b, int x, int y) {
    if (_mm_testnzc_si128(_mm_loadu_si128((const __m128i *)a),
                          _mm_loadu_si128((const __m128i *)b)))
        return x + 7;
    return y - 11;
}
"""

HELPER_ORACLE_HEAD = r"""#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <smmintrin.h>
#include "binrestore_prelude.h"
static uint32_t rng = 991;
static uint32_t rnd(void) { rng = rng * 1664525u + 1013904223u; return rng; }
static float rf(void) {
    float f; uint32_t u = (rnd() & 0x007fffff) | ((rnd() % 40 + 100) << 23);
    memcpy(&f, &u, 4); return (rnd() & 1) ? f : -f;
}
static double rd(void) {
    double d; uint64_t u = ((uint64_t)(rnd() % 60 + 1000) << 52) |
        (((uint64_t)rnd() << 21) & (((uint64_t)1 << 52) - 1));
    memcpy(&d, &u, 8); return (rnd() & 1) ? d : -d;
}
static br_u128 bits128(const void *p) {
    br_u128 x; memcpy(&x, p, 16); return x;
}
static int bad = 0, checks = 0;
static void ckb(const char *what, int imm, const void *a, const void *b, size_t n) {
    checks++;
    if (memcmp(a, b, n) != 0) {
        if (bad < 12) {
            printf("BAD %s imm=%02x\n", what, imm);
            for (size_t i = 0; i < n; i++) printf("%02x", ((const unsigned char *)a)[i]);
            printf("\n");
            for (size_t i = 0; i < n; i++) printf("%02x", ((const unsigned char *)b)[i]);
            printf("\n");
        }
        bad++;
    }
}
int main(void) {
    for (int t = 0; t < 20; t++) {
        float a[4], b[4]; double da[2], db[2];
        for (int i = 0; i < 4; i++) { a[i] = rf(); b[i] = rf(); }
        for (int i = 0; i < 2; i++) { da[i] = rd(); db[i] = rd(); }
        __m128 A = _mm_loadu_ps(a), B = _mm_loadu_ps(b);
        __m128d DA = _mm_loadu_pd(da), DB = _mm_loadu_pd(db);
        __m128i Ai = _mm_loadu_si128((const __m128i *)a);
        __m128i Bi = _mm_loadu_si128((const __m128i *)b);
        float fs = a[0]; double ds = da[0];
        for (int imm = 0; imm < 256; imm++) {
            __m128 rp, rb, ri, rf1, rs; __m128d rd2, rbd, rfd, rsd; __m128i rm;
            switch (imm) {
__SW_DP__
            }
            br_u128 hp = __v_dpps(bits128(&A), bits128(&B), imm);
            br_u128 hpd = __v_dppd(bits128(&DA), bits128(&DB), imm);
            ckb("dpps", imm, &rp, &hp, 16);
            ckb("dppd", imm, &rd2, &hpd, 16);
            switch (imm) {
__SW_MP__
            }
            br_u128 hmp = __v_mpsadbw(bits128(&Ai), bits128(&Bi), imm);
            ckb("mpsadbw", imm, &rm, &hmp, 16);
            switch (imm) {
__SW_BL__
            }
            br_u128 hbl0 = __v_blendps(bits128(&A), bits128(&B), imm);
            br_u128 hbl1 = __v_blendpd(bits128(&DA), bits128(&DB), imm);
            br_u128 hbi = __v_insertps(bits128(&A), bits128(&B), imm);
            ckb("blendps", imm, &rb, &hbl0, 16);
            ckb("blendpd", imm, &rbd, &hbl1, 16);
            ckb("insertps", imm, &ri, &hbi, 16);
            switch (imm) {
__SW_R__
            }
            br_u128 hrp = __v_roundps(bits128(&A), imm);
            br_u128 hrpd = __v_roundpd(bits128(&DA), imm);
            float hss = br_roundssf(fs, imm);
            double hsd = br_roundsdd(ds, imm);
            ckb("roundps", imm, &rf1, &hrp, 16);
            ckb("roundpd", imm, &rfd, &hrpd, 16);
            ckb("roundssf", imm, &rs, &hss, 4);
            ckb("roundsdd", imm, &rsd, &hsd, 8);
        }
    }
    float fe[] = {0.0f, -0.0f, 0.5f, -0.5f, 1.5f, -1.5f, 2.5f, -2.5f,
                  0.49999997f, -0.49999997f, 1.0f, -1.0f,
                  123456.5f, -123456.5f, 1e20f, -1e20f};
    double de[] = {0.0, -0.0, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5,
                   0.49999999999999994, -0.49999999999999994, 1.0, -1.0,
                   123456789.5, -123456789.5, 1e200, -1e200};
    for (int k = 0; k < 16; k++) {
        float fs = fe[k]; double ds = de[k];
        __m128 A = _mm_set1_ps(fs); __m128d DA = _mm_set1_pd(ds);
        __m128 rf1, rs; __m128d rfd, rsd;
        for (int imm = 0; imm < 256; imm++) {
            switch (imm) {
__SW_R__
            }
            float hss = br_roundssf(fs, imm);
            double hsd = br_roundsdd(ds, imm);
            ckb("roundssf-edge", imm, &rs, &hss, 4);
            ckb("roundsdd-edge", imm, &rsd, &hsd, 8);
        }
    }
    printf("helper oracle %d checks %d bad\n", checks, bad);
    return bad != 0;
}
"""

# GCC enforces immediate bit widths for the underlying builtins; mask the
# hardware immediate to the documented width while still testing all 256
# runtime helper paths (the helper itself masks the same fields).
SW_DP = "\n".join(
    f"            case {i}: rp = _mm_dp_ps(A, B, {i}); "
    f"rd2 = _mm_dp_pd(DA, DB, {i}); break;" for i in range(256))
SW_MP = "\n".join(
    f"            case {i}: rm = _mm_mpsadbw_epu8(Ai, Bi, {i}); break;"
    for i in range(256))
SW_BL = "\n".join(
    f"            case {i}: rb = _mm_blend_ps(A, B, {i & 15}); "
    f"rbd = _mm_blend_pd(DA, DB, {i & 3}); "
    f"ri = _mm_insert_ps(A, B, {i}); break;" for i in range(256))
SW_R = "\n".join(
    f"            case {i}: rf1 = _mm_round_ps(A, {i & 15}); "
    f"rfd = _mm_round_pd(DA, {i & 15}); "
    f"rs = _mm_round_ss(_mm_setzero_ps(), _mm_set_ss(fs), {i & 15}); "
    f"rsd = _mm_round_sd(_mm_setzero_pd(), _mm_set_sd(ds), {i & 15}); "
    f"break;" for i in range(256))

SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_',
    '__do_global_', '_fini_', '_init_',
)

VARIANTS = [
    ('O0', ['-O0']),
    ('O1', ['-O1']),
    ('O2', ['-O2']),
    ('O3', ['-O3']),
    ('Os', ['-Os']),
    ('O3-fast', ['-O3', '-ffast-math']),
    ('O3-fast-recip', ['-O3', '-ffast-math', '-mrecip']),
]

EXPECTED_HELPERS = {
    's_pminuw': '__v_pminuw', 's_pmaxuw': '__v_pmaxuw',
    's_pminud': '__v_pminud', 's_pmaxud': '__v_pmaxud',
    's_pminsb': '__v_pminsb', 's_pmaxsb': '__v_pmaxsb',
    's_pminsd': '__v_pminsd', 's_pmaxsd': '__v_pmaxsd',
    's_pmulld': '__v_pmulld', 's_pmuldq': '__v_pmuldq',
    's_packusdw': '__v_packusdw', 's_pcmpeqq': '__v_pcmpeqq',
    's_pcmpgtq': '__v_pcmpgtq', 's_phminposuw': '__v_phminposuw',
    's_pmovsxbw': '__v_pmovsxbw', 's_pmovsxbd': '__v_pmovsxbd',
    's_pmovsxbq': '__v_pmovsxbq', 's_pmovsxwd': '__v_pmovsxwd',
    's_pmovsxwq': '__v_pmovsxwq', 's_pmovsxdq': '__v_pmovsxdq',
    's_pmovzxbw': '__v_pmovzxbw', 's_pmovzxbd': '__v_pmovzxbd',
    's_pmovzxbq': '__v_pmovzxbq', 's_pmovzxwd': '__v_pmovzxwd',
    's_pmovzxwq': '__v_pmovzxwq', 's_pmovzxdq': '__v_pmovzxdq',
    'r_pmovsxbw': '__v_pmovsxbw', 'r_pmovzxdq': '__v_pmovzxdq',
    's_blendvps': '__v_blendvps', 's_blendvpd': '__v_blendvpd',
    's_pblendvb': '__v_pblendvb', 's_blendps': '__v_blendps',
    's_blendpd': '__v_blendpd', 's_insertps': '__v_insertps',
    's_pinsrb': '__v_pinsrb', 's_pinsrd': '__v_pinsrd',
    's_pinsrq': '__v_pinsrq', 's_pinsrbm': '__v_pinsrb',
    's_pinsrdm': '__v_pinsrd', 's_pinsrqm': '__v_pinsrq',
    's_roundps_n': '__v_roundps', 's_roundpd_n': '__v_roundpd',
    's_asm_roundss': 'br_roundssf', 's_asm_roundsd': 'br_roundsdd',
    's_dpps_ff': '__v_dpps', 's_dppd_33': '__v_dppd',
    's_mpsadbw_03': '__v_mpsadbw',
    's_crc16': 'br_crc32c_u16', 's_crc32': 'br_crc32c_u32',
    's_crc64': 'br_crc32c_u64', 's_pop64': '__builtin_popcountll',
}


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def find_func_text(em: Path, name: str) -> str:
    for c in sorted(em.glob(name + '_*.c')):
        return c.read_text(errors='replace')
    return ''


def buf(data: bytes):
    b = (ctypes.c_ubyte * 16)()
    ctypes.memmove(b, data, 16)
    return b


def compare_variant(lib: Path, rec: Path, outdir: Path):
    orig = ctypes.CDLL(str(lib))
    new = ctypes.CDLL(str(rec))
    checks = bad = 0
    rnd = __import__('random').Random(20261226)

    def rb():
        return bytes(rnd.randrange(256) for _ in range(16))

    def check_bytes(name, oo, rr):
        nonlocal checks, bad
        checks += 1
        if bytes(oo) != bytes(rr):
            if bad < 10:
                print('BAD', name, bytes(oo).hex(), bytes(rr).hex())
            bad += 1

    cases = [bytes(16), bytes([255] * 16), bytes(range(16)),
             bytes([0x80] + [0x7f] * 15), bytes([0, 0, 0x80, 0x7f] + [255] * 12)]
    cases += [rb() for _ in range(120)]

    binops = [
        's_pminuw', 's_pmaxuw', 's_pminud', 's_pmaxud',
        's_pminsb', 's_pmaxsb', 's_pminsd', 's_pmaxsd',
        's_pmulld', 's_pmuldq', 's_packusdw', 's_pcmpeqq', 's_pcmpgtq',
    ]
    for name in binops:
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p] * 3
            fn.restype = None
        for i, x in enumerate(cases[:90]):
            y = bytes((x[j] * 37 + 11 + j * 13) & 255 for j in range(16))
            a, b = buf(x), buf(y)
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, b, oo)
            fr(a, b, rr)
            check_bytes(f'{name}:{i}', oo, rr)

    unops = [
        's_phminposuw', 's_pmovsxbw', 's_pmovsxbd', 's_pmovsxbq',
        's_pmovsxwd', 's_pmovsxwq', 's_pmovsxdq', 's_pmovzxbw',
        's_pmovzxbd', 's_pmovzxbq', 's_pmovzxwd', 's_pmovzxwq',
        's_pmovzxdq',
    ]
    for name in unops:
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p] * 2
            fn.restype = None
        for i, x in enumerate(cases[:90]):
            a = buf(x)
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, oo)
            fr(a, rr)
            check_bytes(f'{name}:{i}', oo, rr)

    for name in ('r_pmovsxbw', 'r_pmovzxdq'):
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p] * 3
            fn.restype = None
        for i, x in enumerate(cases[:80]):
            y = rb()
            a, b = buf(x), buf(y)
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, b, oo)
            fr(a, b, rr)
            check_bytes(f'{name}:{i}', oo, rr)

    for name in ('s_blendvps', 's_blendvpd', 's_pblendvb'):
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p] * 4
            fn.restype = None
        for i, x in enumerate(cases[:70]):
            y = rb()
            if i < 8:
                m = [bytes(16), bytes([255] * 16), bytes([0x80] * 16),
                     bytes([0x7f] * 16), bytes(range(16)), bytes(range(16, 32)),
                     bytes([1, 0x80] * 8), bytes([0x80, 0] * 8)][i]
            else:
                m = rb()
            a, b, mm = buf(x), buf(y), buf(m)
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, b, mm, oo)
            fr(a, b, mm, rr)
            check_bytes(f'{name}:{i}', oo, rr)

    for name in ('s_blendps', 's_blendpd', 's_insertps', 's_dpps_ff',
                 's_dpps_55', 's_dppd_33', 's_dppd_12',
                 's_mpsadbw_03', 's_mpsadbw_1c'):
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p] * 3
            fn.restype = None
        for i, x in enumerate(cases[:80]):
            y = rb()
            a, b = buf(x), buf(y)
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, b, oo)
            fr(a, b, rr)
            check_bytes(f'{name}:{i}', oo, rr)

    fo, fr = getattr(orig, 's_insertps_mem'), getattr(new, 's_insertps_mem')
    for fn in (fo, fr):
        fn.argtypes = [ctypes.c_void_p] * 3
        fn.restype = None
    for i, x in enumerate(cases[:50]):
        a = buf(x)
        f = ctypes.c_float(rnd.uniform(-1000.0, 1000.0))
        oo, rr = buf(bytes(16)), buf(bytes(16))
        fo(a, ctypes.byref(f), oo)
        fr(a, ctypes.byref(f), rr)
        check_bytes(f's_insertps_mem:{i}', oo, rr)

    for name, argtype in [('s_pinsrb', ctypes.c_int),
                          ('s_pinsrd', ctypes.c_int),
                          ('s_pinsrq', ctypes.c_longlong)]:
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p, argtype, ctypes.c_void_p]
            fn.restype = None
        for i, x in enumerate(cases[:50]):
            a = buf(x)
            if name == 's_pinsrq':
                val = rnd.getrandbits(64)
                if i == 0:
                    val = -1
                val = ctypes.c_longlong(val).value
            else:
                val = rnd.randrange(-(1 << 31), 1 << 31)
                if i == 0:
                    val = 0x7fffffff
                if i == 1:
                    val = -1
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, val, oo)
            fr(a, val, rr)
            check_bytes(f'{name}:{i}', oo, rr)

    for name, argtype in [('s_pinsrbm', ctypes.c_ubyte),
                          ('s_pinsrdm', ctypes.c_int),
                          ('s_pinsrqm', ctypes.c_longlong)]:
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(argtype),
                           ctypes.c_void_p]
            fn.restype = None
        for i, x in enumerate(cases[:50]):
            a = buf(x)
            if argtype == ctypes.c_longlong:
                val = argtype(rnd.getrandbits(64))
            else:
                val = argtype(rnd.randrange(1 << 31))
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, ctypes.byref(val), oo)
            fr(a, ctypes.byref(val), rr)
            check_bytes(f'{name}:{i}', oo, rr)

    round_cases = [
        bytes(16), bytes([0x80] * 16), bytes([0x40] * 16), bytes([0xc0] * 16),
    ]
    for _ in range(80):
        # Mix small values, halves, large values, NaN/Inf bit patterns.
        words = []
        for _ in range(4):
            k = rnd.randrange(6)
            if k == 0:
                u = rnd.randrange(0, 256)
            elif k == 1:
                u = (rnd.randrange(0, 256) << 8) | 0x80
            elif k == 2:
                u = (rnd.randrange(0, 256) << 8) | 0x3f
            elif k == 3:
                u = 0x7fc00000 | rnd.randrange(0, 256)
            elif k == 4:
                u = 0x7f800000
            else:
                u = rnd.getrandbits(32)
            words.append(u)
        round_cases.append(b''.join(struct.pack('<I', u) for u in words))

    for name in ('s_roundps_n', 's_roundps_f', 's_roundps_c', 's_roundps_t'):
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p] * 2
            fn.restype = None
        for i, x in enumerate(round_cases):
            a = buf(x)
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, oo)
            fr(a, rr)
            check_bytes(f'{name}:{i}', oo, rr)

    dround_cases = []
    for _ in range(80):
        vals = []
        for _ in range(2):
            k = rnd.randrange(6)
            if k == 0:
                u = rnd.randrange(0, 256)
            elif k == 1:
                u = (0x3ff0000000000000 | (rnd.randrange(0, 256) << 45)) + \
                    (1 << 51)
            elif k == 2:
                u = 0x7ff8000000000000 | rnd.getrandbits(20)
            elif k == 3:
                u = 0x7ff0000000000000
            elif k == 4:
                u = rnd.getrandbits(64)
            else:
                u = (rnd.randrange(0, 1 << 20) << 32) | 0x80000000
            vals.append(u & ((1 << 64) - 1))
        dround_cases.append(b''.join(struct.pack('<Q', u) for u in vals))
    for name in ('s_roundpd_n', 's_roundpd_f', 's_roundpd_c', 's_roundpd_t'):
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p] * 2
            fn.restype = None
        for i, x in enumerate(dround_cases):
            a = buf(x)
            oo, rr = buf(bytes(16)), buf(bytes(16))
            fo(a, oo)
            fr(a, rr)
            check_bytes(f'{name}:{i}', oo, rr)

    scalar_cases = [0.0, -0.0, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5,
                    0.49999997, -0.49999997, 123456.5, -123456.5,
                    1e20, -1e20, float('inf'), float('-inf'), float('nan')]
    scalar_cases += [rnd.uniform(-1e6, 1e6) for _ in range(80)]
    for name, ctype in [('s_roundss_f', ctypes.c_float),
                        ('s_asm_roundss', ctypes.c_float),
                        ('s_roundsd_c', ctypes.c_double),
                        ('s_asm_roundsd', ctypes.c_double)]:
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctype]
            fn.restype = ctype
        for i, x in enumerate(scalar_cases):
            if ctype is ctypes.c_float:
                xv = ctype(x)
                o, r = fo(xv), fr(xv)
                h1 = struct.pack('<f', o)
                h2 = struct.pack('<f', r)
            else:
                xv = ctype(x)
                o, r = fo(xv), fr(xv)
                h1 = struct.pack('<d', o)
                h2 = struct.pack('<d', r)
            checks += 1
            if h1 != h2:
                if bad < 10:
                    print('BAD', name, i, h1.hex(), h2.hex())
                bad += 1

    data = bytes(rnd.randrange(256) for _ in range(4096))
    for name in ('s_crc8',):
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_char_p, ctypes.c_uint64]
            fn.restype = ctypes.c_uint32
        for n in [0, 1, 2, 7, 8, 15, 31, 64, 257, 1024, 4096]:
            checks += 1
            if fo(data[:n], n) != fr(data[:n], n):
                print('BAD', name, n, fo(data[:n], n), fr(data[:n], n))
                bad += 1
    for name, ctype, restype, seed in [
            ('s_crc16', ctypes.c_uint16, ctypes.c_uint32, 0x12345678),
            ('s_crc32', ctypes.c_uint32, ctypes.c_uint32, 0xabcdef01),
            ('s_crc64', ctypes.c_uint64, ctypes.c_uint64,
             0x123456789abcdef0)]:
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [restype, ctypes.POINTER(ctype), ctypes.c_int]
            fn.restype = restype
        nbits = ctypes.sizeof(ctype) * 8
        arr = (ctype * 33)(*[rnd.randrange(0, 1 << nbits) for _ in range(33)])
        for n in range(0, 34):
            checks += 1
            a = fo(seed, arr, n)
            b = fr(seed, arr, n)
            if a != b:
                if bad < 10:
                    print('BAD', name, n, hex(a), hex(b))
                bad += 1
    for name, ctype in [('s_pop32', ctypes.c_uint32),
                        ('s_pop64', ctypes.c_uint64)]:
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctype]
            fn.restype = ctypes.c_int
        vals = [0, 1, 2, 3, 0xff, 0x80000000 if ctype is ctypes.c_uint32
                else 0x8000000000000000,
                (1 << ctypes.sizeof(ctype) * 8) - 1]
        vals += [rnd.getrandbits(ctypes.sizeof(ctype) * 8) for _ in range(80)]
        for i, x in enumerate(vals):
            checks += 1
            a = fo(x)
            b = fr(x)
            if a != b:
                if bad < 10:
                    print('BAD', name, i, hex(x), a, b)
                bad += 1

    edge_pairs = [
        (bytes(16), bytes(16)),
        (bytes([255] * 16), bytes(16)),
        (bytes(16), bytes([255] * 16)),
        (bytes([255] * 16), bytes([255] * 16)),
        (bytes(range(16)), bytes(16)),
        (bytes(range(16)), bytes(range(16))),
        (bytes([0x80] + [0] * 15), bytes([255] + [0] * 15)),
        (bytes([0x80] + [0] * 15), bytes([0x80] + [0] * 15)),
    ]
    for _ in range(150):
        edge_pairs.append((rb(), rb()))
    for name in ('s_ptestz', 's_ptestc', 's_ptestnzc'):
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            fn.restype = ctypes.c_int
        for i, (x, y) in enumerate(edge_pairs):
            a, b = buf(x), buf(y)
            va, vb = fo(a, b), fr(a, b)
            checks += 1
            if va != vb:
                if bad < 10:
                    print('BAD', name, i, x.hex(), y.hex(), va, vb)
                bad += 1
    for name in ('s_ptestz_br', 's_ptestc_br', 's_ptestnzc_br'):
        fo, fr = getattr(orig, name), getattr(new, name)
        for fn in (fo, fr):
            fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                           ctypes.c_int, ctypes.c_int]
            fn.restype = ctypes.c_int
        for i, (x, y) in enumerate(edge_pairs[:60]):
            a, b = buf(x), buf(y)
            xv = (i * 37) & 0x7fffffff
            yv = (i * 91 + 5) & 0x7fffffff
            va, vb = fo(a, b, xv, yv), fr(a, b, xv, yv)
            checks += 1
            if va != vb:
                if bad < 10:
                    print('BAD', name, i, x.hex(), y.hex(), va, vb)
                bad += 1

    return checks, bad


def build_helper_oracle(td: Path, prelude_dir: Path):
    src = (HELPER_ORACLE_HEAD
           .replace('__SW_DP__', SW_DP)
           .replace('__SW_MP__', SW_MP)
           .replace('__SW_BL__', SW_BL)
           .replace('__SW_R__', SW_R))
    cfile = td / 'helper_oracle.c'
    exe = td / 'helper_oracle'
    cfile.write_text(src)
    q = run(['gcc', '-std=gnu11', '-O2', '-msse4.1', '-Wall', '-Wextra',
             '-Werror', '-Wno-unused-variable', '-I', str(prelude_dir),
             str(cfile), '-o', str(exe)])
    if q.returncode:
        print('ORACLE COMPILE FAIL', q.stderr[:2000])
        return None
    return exe


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round26_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        oracle_checked = False
        for tag, opts in VARIANTS:
            cc = ['gcc', '-std=gnu11', *opts, '-msse4.2',
                  '-fPIC', '-shared', '-o', str(td / f'{tag}.so'),
                  str(td / 'fixture.c'), '-lm']
            q = run(cc)
            if q.returncode:
                print('FIXTURE COMPILE FAIL', tag, q.stderr[:2000])
                return 1
            lib = td / f'{tag}.so'
            em = td / f'em_{tag}'
            dec = run([sys.executable, '-m', 'binrestore', 'dec',
                       str(lib), '--all', '--min-size', '0',
                       '--out', str(em)],
                      env=env, timeout=300, cwd=ROOT)
            if dec.returncode:
                print('DECOMP FAIL', tag, dec.stderr[:1500])
                return 1
            texts = {c.name: c.read_text(errors='replace')
                     for c in sorted(em.glob('*.c'))}
            for fn, text in texts.items():
                for line in text.splitlines():
                    if 'Unmodeled instruction' in line:
                        print('UNMODELED', tag, fn, line.strip())
                        failed += 1
            for fname, helper in EXPECTED_HELPERS.items():
                text = find_func_text(em, fname)
                if not text:
                    print('MISSING FUNC', tag, fname)
                    failed += 1
                elif helper not in text:
                    print('HELPER MISSING', tag, fname, helper)
                    failed += 1
            objs = []
            for c in sorted(em.glob('*.c')):
                if c.name.startswith(SKIP_PREFIXES):
                    continue
                o = td / f'{tag}_{c.stem}.o'
                q = run(['gcc', '-std=gnu11', '-O1', '-Wall', '-Wextra',
                         '-Werror', '-Wno-builtin-declaration-mismatch',
                         '-fPIC', '-I', str(em), '-c', str(c),
                         '-o', str(o)])
                if q.returncode:
                    print('COMPILE FAIL', tag, c.name, q.stderr[:2000])
                    return 1
                objs.append(str(o))
            rec = td / f'r_{tag}.so'
            q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared',
                     '-Wl,--no-undefined', '-Wl,--allow-multiple-definition',
                     '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
            if q.returncode:
                print('LINK FAIL', tag, q.stderr[:2000])
                return 1
            checks, bad = compare_variant(lib, rec, em)
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
            if not oracle_checked:
                exe = build_helper_oracle(td, em)
                if exe is None:
                    return 1
                q = run([str(exe)], timeout=120)
                print(q.stdout.strip())
                if q.returncode != 0 or not re.search(
                        r'helper oracle \d+ checks 0 bad', q.stdout):
                    failed += 1
                oracle_checked = True
        print('round26 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
