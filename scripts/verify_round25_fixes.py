"""
Regression checks for round twenty-five packed SSE and SSSE3 fixes.

Covers:
  * packed min/max, sqrt, addsub, hsub, rcp, rsqrt and duplicate/shuffle
    moves, including the -O3 -ffast-math paths that previously emitted
    maxpd/maxps/rsqrtps as unmodeled instructions and returned wrong sums;
  * scalar rcpss/rsqrtss and their packed forms, matching the hardware
    approximate estimate bit for bit;
  * SSSE3 byte shuffle, abs, sign, horizontal add/sub (wrapping and
    saturating), multiply-add rounding and lddqu;
  * strict -Wall -Wextra -Werror compilation and runtime comparison against
    the original shared objects across optimization and fast-math flags.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#include <math.h>
#include <pmmintrin.h>
#include <tmmintrin.h>
#include <emmintrin.h>
#include <xmmintrin.h>

#define BIN_PS(name, expr) void name(const float *a, const float *b, float *o) { \
    __m128 A = _mm_loadu_ps(a), B = _mm_loadu_ps(b); _mm_storeu_ps(o, (expr)); }
#define BIN_PD(name, expr) void name(const double *a, const double *b, double *o) { \
    __m128d A = _mm_loadu_pd(a), B = _mm_loadu_pd(b); _mm_storeu_pd(o, (expr)); }
#define UN_PS(name, expr) void name(const float *a, float *o) { \
    __m128 A = _mm_loadu_ps(a); _mm_storeu_ps(o, (expr)); }
#define UN_PD(name, expr) void name(const double *a, double *o) { \
    __m128d A = _mm_loadu_pd(a); _mm_storeu_pd(o, (expr)); }

BIN_PS(v_minps, _mm_min_ps(A, B))
BIN_PS(v_maxps, _mm_max_ps(A, B))
BIN_PD(v_minpd, _mm_min_pd(A, B))
BIN_PD(v_maxpd, _mm_max_pd(A, B))
BIN_PS(v_addsubps, _mm_addsub_ps(A, B))
BIN_PD(v_addsubpd, _mm_addsub_pd(A, B))
BIN_PS(v_hsubps, _mm_hsub_ps(A, B))
BIN_PD(v_hsubpd, _mm_hsub_pd(A, B))
BIN_PS(v_haddps, _mm_hadd_ps(A, B))
BIN_PD(v_haddpd, _mm_hadd_pd(A, B))
UN_PS(v_sqrtps, _mm_sqrt_ps(A))
UN_PD(v_sqrtpd, _mm_sqrt_pd(A))
UN_PS(v_rcpps, _mm_rcp_ps(A))
UN_PS(v_rsqrtps, _mm_rsqrt_ps(A))
UN_PS(v_movsldup, _mm_moveldup_ps(A))
UN_PS(v_movshdup, _mm_movehdup_ps(A))
UN_PD(v_movddup, _mm_loaddup_pd(a))

float v_rcpss(float x) { return _mm_cvtss_f32(_mm_rcp_ss(_mm_set_ss(x))); }
float v_rsqrtss(float x) { return _mm_cvtss_f32(_mm_rsqrt_ss(_mm_set_ss(x))); }

double sum_pos_d(const double *p, int n) {
    double s = 0;
    for (int i = 0; i < n; i++) if (p[i] > 0.0) s += p[i];
    return s;
}
float sum_pos_f(const float *p, int n) {
    float s = 0;
    for (int i = 0; i < n; i++) if (p[i] > 0.0f) s += p[i];
    return s;
}
void sqrt_arr(const double *a, double *o, int n) {
    for (int i = 0; i < n; i++) o[i] = sqrt(a[i]);
}
void sqrtf_arr(const float *a, float *o, int n) {
    for (int i = 0; i < n; i++) o[i] = sqrtf(a[i]);
}
void clamp_d(const double *a, double *o, int n) {
    for (int i = 0; i < n; i++) {
        double x = a[i];
        o[i] = x < -1.0 ? -1.0 : (x > 1.0 ? 1.0 : x);
    }
}
void clamp_f(const float *a, float *o, int n) {
    for (int i = 0; i < n; i++) {
        float x = a[i];
        o[i] = x < -1.0f ? -1.0f : (x > 1.0f ? 1.0f : x);
    }
}
void minmax_d(const double *a, const double *b, double *o, int n) {
    for (int i = 0; i < n; i++) o[i] = fmin(a[i], b[i]) + fmax(a[i], b[i]);
}
void minmax_f(const float *a, const float *b, float *o, int n) {
    for (int i = 0; i < n; i++) o[i] = fminf(a[i], b[i]) + fmaxf(a[i], b[i]);
}

#define SBIN(name, expr) void name(const void *a, const void *b, void *o) { \
    __m128i A = _mm_loadu_si128((const __m128i *)a), \
            B = _mm_loadu_si128((const __m128i *)b); \
    _mm_storeu_si128((__m128i *)o, (expr)); }
#define SUN(name, expr) void name(const void *a, void *o) { \
    __m128i A = _mm_loadu_si128((const __m128i *)a); \
    _mm_storeu_si128((__m128i *)o, (expr)); }

SBIN(s_pshufb, _mm_shuffle_epi8(A, B))
SBIN(s_pmaddubsw, _mm_maddubs_epi16(A, B))
SBIN(s_pmulhrsw, _mm_mulhrs_epi16(A, B))
SBIN(s_phaddw, _mm_hadd_epi16(A, B))
SBIN(s_phaddd, _mm_hadd_epi32(A, B))
SBIN(s_phaddsw, _mm_hadds_epi16(A, B))
SBIN(s_phsubw, _mm_hsub_epi16(A, B))
SBIN(s_phsubd, _mm_hsub_epi32(A, B))
SBIN(s_phsubsw, _mm_hsubs_epi16(A, B))
SBIN(s_psignb, _mm_sign_epi8(A, B))
SBIN(s_psignw, _mm_sign_epi16(A, B))
SBIN(s_psignd, _mm_sign_epi32(A, B))
SBIN(s_palignr, _mm_alignr_epi8(A, B, 5))
SUN(s_pabsb, _mm_abs_epi8(A))
SUN(s_pabsw, _mm_abs_epi16(A))
SUN(s_pabsd, _mm_abs_epi32(A))
void s_lddqu(const void *a, void *o) {
    __m128i r = _mm_lddqu_si128((const __m128i *)a);
    _mm_storeu_si128((__m128i *)o, r);
}
"""

HARNESS = r"""#define _GNU_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

typedef void (*vb_f)(const float *, const float *, float *);
typedef void (*vb_d)(const double *, const double *, double *);
typedef void (*vu_f)(const float *, float *);
typedef void (*vu_d)(const double *, double *);
typedef float (*vs_f)(float);
typedef double (*fs_arr)(const double *, int);
typedef float (*fs_arrf)(const float *, int);
typedef void (*va_d)(const double *, double *, int);
typedef void (*va_f)(const float *, float *, int);
typedef void (*vm_d)(const double *, const double *, double *, int);
typedef void (*vm_f)(const float *, const float *, float *, int);

static int checks, bad;
static void ckf(const char *n, int i, float o, float r) {
    checks++;
    if (isnan(o) && isnan(r)) return;
    uint32_t a, b; memcpy(&a, &o, 4); memcpy(&b, &r, 4);
    if (a != b) { bad++; printf("BAD %s[%d] orig=%a (%08x) rec=%a (%08x)\n", n, i, o, a, r, b); }
}
static void ckd(const char *n, int i, double o, double r) {
    checks++;
    if (isnan(o) && isnan(r)) return;
    uint64_t a, b; memcpy(&a, &o, 8); memcpy(&b, &r, 8);
    if (a != b) { bad++; printf("BAD %s[%d] orig=%a (%016lx) rec=%a (%016lx)\n", n, i, o, (unsigned long)a, r, (unsigned long)b); }
}

typedef void (*sbin_t)(const void *, const void *, void *);
typedef void (*sun_t)(const void *, void *);
int main_ssse3(void *ho, void *hr) {
    const char *bn[] = {"s_pshufb","s_pmaddubsw","s_pmulhrsw","s_phaddw",
        "s_phaddd","s_phaddsw","s_phsubw","s_phsubd","s_phsubsw",
        "s_psignb","s_psignw","s_psignd","s_palignr"};
    const char *un[] = {"s_pabsb","s_pabsw","s_pabsd","s_lddqu"};
    unsigned char base[16] = {0x00,0x01,0x7f,0x80,0xff,0xfe,0x00,0x80,
                              0x7f,0xff,0x80,0x00,0x01,0x80,0x7f,0xff};
    unsigned char ctrl[16] = {0x80,0x00,0x01,0x02,0x0f,0x0e,0x7f,0x8f,
                              0xff,0x03,0x04,0x05,0x06,0x07,0x08,0x09};
    unsigned char a[16], b[16], zero[16], ff[16], eighty[16], sevenf[16];
    memset(zero, 0, 16); memset(ff, 0xff, 16);
    memset(eighty, 0x80, 16); memset(sevenf, 0x7f, 16);
    int cases_n = 6 + 130;
    unsigned char (*ca)[16] = malloc(sizeof(*ca) * cases_n);
    unsigned char (*cb)[16] = malloc(sizeof(*cb) * cases_n);
    int nc = 0;
    memcpy(ca[nc], base, 16); memcpy(cb[nc], ctrl, 16); nc++;
    memcpy(ca[nc], ctrl, 16); memcpy(cb[nc], base, 16); nc++;
    memcpy(ca[nc], zero, 16); memcpy(cb[nc], ff, 16); nc++;
    memcpy(ca[nc], ff, 16); memcpy(cb[nc], ff, 16); nc++;
    memcpy(ca[nc], eighty, 16); memcpy(cb[nc], zero, 16); nc++;
    memcpy(ca[nc], sevenf, 16); memcpy(cb[nc], sevenf, 16); nc++;
    unsigned int st = 0x12345678u;
    while (nc < cases_n) {
        for (int i = 0; i < 16; i++) {
            st = st * 1103515245u + 12345u;
            ca[nc][i] = (unsigned char)(st >> 16);
            st = st * 1103515245u + 12345u;
            cb[nc][i] = (unsigned char)(st >> 16);
        }
        nc++;
    }
    for (int k = 0; k < 13; k++) {
        sbin_t fo = dlsym(ho, bn[k]), fr = dlsym(hr, bn[k]);
        if (!fo || !fr) { printf("missing %s\n", bn[k]); bad++; continue; }
        for (int c = 0; c < nc; c++) {
            unsigned char oo[16], rr[16];
            fo(ca[c], cb[c], oo); fr(ca[c], cb[c], rr);
            checks++;
            if (memcmp(oo, rr, 16) != 0) {
                bad++;
                if (bad <= 10) printf("BAD %s case=%d\n", bn[k], c);
            }
        }
    }
    for (int k = 0; k < 4; k++) {
        sun_t fo = dlsym(ho, un[k]), fr = dlsym(hr, un[k]);
        if (!fo || !fr) { printf("missing %s\n", un[k]); bad++; continue; }
        for (int c = 0; c < nc; c++) {
            unsigned char oo[16], rr[16];
            fo(ca[c], oo); fr(ca[c], rr);
            checks++;
            if (memcmp(oo, rr, 16) != 0) {
                bad++;
                if (bad <= 10) printf("BAD %s case=%d\n", un[k], c);
            }
        }
    }
    free(ca); free(cb);
    return bad;
}

int main(int argc, char **argv) {
    void *ho = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    void *hr = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!ho || !hr) { printf("DLFAIL %s\n", dlerror()); return 2; }
    float fa[16] = {1.0f, -2.0f, 0.0f, -0.0f, NAN, INFINITY, -INFINITY, 3.5f,
                    2.5f, -3.5f, 4.0f, 9.0f, 1e-20f, 1e20f, -1.0f, 0.5f};
    float fb[16] = {-1.0f, 2.0f, 0.0f, 0.0f, 1.0f, 4.0f, 0.0f, 3.5f,
                    NAN, -3.5f, 2.0f, 16.0f, -1e-20f, 1e20f, 1.0f, -0.5f};
    double da[16] = {1.0, -2.0, 0.0, -0.0, NAN, INFINITY, -INFINITY, 3.5,
                     2.5, -3.5, 4.0, 9.0, 1e-200, 1e200, -1.0, 0.5};
    double db[16] = {-1.0, 2.0, 0.0, 0.0, 1.0, 4.0, 0.0, 3.5,
                     NAN, -3.5, 2.0, 16.0, -1e-200, 1e200, 1.0, -0.5};
    const char *bfb[] = {"v_minps","v_maxps","v_addsubps","v_hsubps","v_haddps"};
    for (int k = 0; k < 5; k++) {
        vb_f a = dlsym(ho, bfb[k]), b = dlsym(hr, bfb[k]);
        if (!a || !b) { printf("missing %s\n", bfb[k]); bad++; continue; }
        for (int off = 0; off < 16; off += 4) {
            float o1[4], r1[4], o2[4], r2[4];
            a(fa + off, fb + off, o1); b(fa + off, fb + off, r1);
            for (int i = 0; i < 4; i++) ckf(bfb[k], off + i, o1[i], r1[i]);
            a(fb + off, fa + off, o2); b(fb + off, fa + off, r2);
            for (int i = 0; i < 4; i++) ckf(bfb[k], off + i + 16, o2[i], r2[i]);
        }
    }
    const char *bfd[] = {"v_minpd","v_maxpd","v_addsubpd","v_hsubpd","v_haddpd"};
    for (int k = 0; k < 5; k++) {
        vb_d a = dlsym(ho, bfd[k]), b = dlsym(hr, bfd[k]);
        if (!a || !b) { printf("missing %s\n", bfd[k]); bad++; continue; }
        for (int off = 0; off < 16; off += 2) {
            double o1[2], r1[2], o2[2], r2[2];
            a(da + off, db + off, o1); b(da + off, db + off, r1);
            for (int i = 0; i < 2; i++) ckd(bfd[k], off + i, o1[i], r1[i]);
            a(db + off, da + off, o2); b(db + off, da + off, r2);
            for (int i = 0; i < 2; i++) ckd(bfd[k], off + i + 16, o2[i], r2[i]);
        }
    }
    const char *ufn[] = {"v_sqrtps","v_rcpps","v_rsqrtps","v_movsldup","v_movshdup"};
    for (int k = 0; k < 5; k++) {
        vu_f a = dlsym(ho, ufn[k]), b = dlsym(hr, ufn[k]);
        if (!a || !b) { printf("missing %s\n", ufn[k]); bad++; continue; }
        for (int off = 0; off < 16; off += 4) {
            float o1[4], r1[4];
            a(fa + off, o1); b(fa + off, r1);
            for (int i = 0; i < 4; i++) ckf(ufn[k], off + i, o1[i], r1[i]);
        }
    }
    const char *udn[] = {"v_sqrtpd","v_movddup"};
    for (int k = 0; k < 2; k++) {
        vu_d a = dlsym(ho, udn[k]), b = dlsym(hr, udn[k]);
        if (!a || !b) { printf("missing %s\n", udn[k]); bad++; continue; }
        for (int off = 0; off < 16; off += 2) {
            double o1[2], r1[2];
            a(da + off, o1); b(da + off, r1);
            for (int i = 0; i < 2; i++) ckd(udn[k], off + i, o1[i], r1[i]);
        }
    }
    const char *ssn[] = {"v_rcpss","v_rsqrtss"};
    for (int k = 0; k < 2; k++) {
        vs_f a = dlsym(ho, ssn[k]), b = dlsym(hr, ssn[k]);
        if (!a || !b) { printf("missing %s\n", ssn[k]); bad++; continue; }
        for (int i = 0; i < 16; i++) ckf(ssn[k], i, a(fa[i]), b(fa[i]));
    }
    fs_arr spd = dlsym(ho, "sum_pos_d"), spr = dlsym(hr, "sum_pos_d");
    fs_arrf spf = dlsym(ho, "sum_pos_f"), spfr = dlsym(hr, "sum_pos_f");
    if (!spd || !spr || !spf || !spfr) { printf("missing sum_pos\n"); bad++; }
    else {
        for (int n = 0; n <= 16; n++) {
            ckd("sum_pos_d", n, spd(da, n), spr(da, n));
            ckf("sum_pos_f", n, spf(fa, n), spfr(fa, n));
        }
    }
    const char *arrd[] = {"sqrt_arr","clamp_d"};
    for (int k = 0; k < 2; k++) {
        va_d a = dlsym(ho, arrd[k]), b = dlsym(hr, arrd[k]);
        if (!a || !b) { printf("missing %s\n", arrd[k]); bad++; continue; }
        double o1[16], r1[16];
        a(da, o1, 16); b(da, r1, 16);
        for (int i = 0; i < 16; i++) ckd(arrd[k], i, o1[i], r1[i]);
    }
    const char *arrf[] = {"sqrtf_arr","clamp_f"};
    for (int k = 0; k < 2; k++) {
        va_f a = dlsym(ho, arrf[k]), b = dlsym(hr, arrf[k]);
        if (!a || !b) { printf("missing %s\n", arrf[k]); bad++; continue; }
        float o1[16], r1[16];
        a(fa, o1, 16); b(fa, r1, 16);
        for (int i = 0; i < 16; i++) ckf(arrf[k], i, o1[i], r1[i]);
    }
    {
        vm_d a = dlsym(ho, "minmax_d"), b = dlsym(hr, "minmax_d");
        vm_f af = dlsym(ho, "minmax_f"), bf = dlsym(hr, "minmax_f");
        if (!a || !b || !af || !bf) { printf("missing minmax\n"); bad++; }
        else {
            double o1[16], r1[16]; float of[16], rf[16];
            a(da, db, o1, 16); b(da, db, r1, 16);
            for (int i = 0; i < 16; i++) ckd("minmax_d", i, o1[i], r1[i]);
            af(fa, fb, of, 16); bf(fa, fb, rf, 16);
            for (int i = 0; i < 16; i++) ckf("minmax_f", i, of[i], rf[i]);
        }
    }
    main_ssse3(ho, hr);
    printf("round25 %d checks %d bad\n", checks, bad);
    return bad != 0;
}
"""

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

ALWAYS_HELPERS = {
    'v_minpd': '__v_minpd',
    'v_addsubps': '__v_addsubps',
    'v_hsubpd': '__v_hsubpd',
    'v_rcpps': '__v_rcpps',
    'v_rsqrtps': '__v_rsqrtps',
    'v_movddup': '__v_movddup',
    'v_movsldup': '__v_movsldup',
    'v_movshdup': '__v_movshdup',
    's_pshufb': '__v_pshufb',
    's_pmaddubsw': '__v_pmaddubsw',
    's_pmulhrsw': '__v_pmulhrsw',
    's_phaddsw': '__v_phaddsw',
    's_phsubsw': '__v_phsubsw',
    's_pabsd': '__v_pabsd',
    's_psignw': '__v_psignw',
}

FAST_HELPERS = {
    'sum_pos_d': '__v_maxpd',
    'sum_pos_f': '__v_maxps',
    'sqrt_arr': '__v_sqrtpd',
    'sqrtf_arr': '__v_rsqrtps',
}


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def find_func_text(em: Path, name: str) -> str:
    for c in sorted(em.glob(name + '_*.c')):
        return c.read_text(errors='replace')
    return ''


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round25_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        (td / 'h.c').write_text(HARNESS)
        q = run(['gcc', '-O2', '-o', str(td / 'h'), str(td / 'h.c'),
                 '-ldl', '-lm'])
        if q.returncode:
            print(q.stderr[:3000])
            return 1
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        for tag, opts in VARIANTS:
            cc = ['gcc', '-std=gnu11', *opts, '-msse3', '-mssse3',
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
            unmodeled = []
            for fn, text in texts.items():
                if 'Unmodeled instruction' in text:
                    unmodeled.append(fn)
                    for line in text.splitlines():
                        if 'Unmodeled instruction' in line:
                            print('UNMODELED', tag, fn, line.strip())
                            break
            if unmodeled:
                failed += len(unmodeled)
            for fname, helper in ALWAYS_HELPERS.items():
                text = find_func_text(em, fname)
                if helper not in text:
                    print('HELPER MISSING', tag, fname, helper)
                    failed += 1
            if tag.startswith('O3-fast'):
                for fname, helper in FAST_HELPERS.items():
                    text = find_func_text(em, fname)
                    if helper not in text:
                        print('FAST HELPER MISSING', tag, fname, helper)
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
                     '-Wl,--no-undefined',
                     '-Wl,--allow-multiple-definition',
                     '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
            if q.returncode:
                print('LINK FAIL', tag, q.stderr[:2000])
                return 1
            q = run([str(td / 'h'), str(lib), str(rec)], timeout=120)
            badl = [l for l in q.stdout.splitlines()
                    if l.startswith('BAD') or l.startswith('missing')]
            summary = (q.stdout.strip().splitlines()[-1]
                       if q.stdout.strip() else '')
            print('===', tag, 'rc', q.returncode, 'bad', len(badl),
                  '|', summary)
            for l in badl[:20]:
                print(l)
            if q.stderr:
                print('stderr', q.stderr[:400])
            if q.returncode != 0 or badl or not re.search(r'\b0 bad\b', summary):
                failed += max(1, len(badl))
        print('round25 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
