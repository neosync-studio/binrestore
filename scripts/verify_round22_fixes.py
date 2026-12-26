"""
Regression checks for round twenty-two SSE compare and stack-protector fixes.

Covers:
  * every scalar and packed SSE compare predicate emitted by GCC as its own
    mnemonic (cmpeq/cmplt/cmple/cmpunord/cmpneq/cmpnlt/cmpnle/cmpord for
    ss/sd/ps/pd), including NaN and infinity inputs;
  * a conditional double/float return under -fstack-protector-all where the
    canary check leaves the guard difference in a stack temporary, so the
    epilogue's movapd xmm0, xmmN must define the floating return value rather
    than returning the canary bookkeeping variable.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r'''#include <emmintrin.h>
#include <math.h>
#include <stdint.h>

double nan_cmp(double x, double y) {
    if (isnan(x)) return 1.0;
    if (isnan(y)) return 2.0;
    if (x < y) return -1.0;
    if (x > y) return 1.0;
    return 0.0;
}

float nan_cmpf(float x, float y) {
    if (isnan(x)) return 1.0f;
    if (isnan(y)) return 2.0f;
    if (x < y) return -1.0f;
    if (x > y) return 1.0f;
    return 0.0f;
}

double branch_ret(double x, double y) {
    return x < y ? x * 2.0 - y : y * 0.5 + x;
}

static inline uint64_t sd_bits(__m128d v) {
    return (uint64_t)_mm_cvtsi128_si64(_mm_castpd_si128(v));
}
static inline uint32_t ss_bits(__m128 v) {
    return (uint32_t)_mm_cvtsi128_si32(_mm_castps_si128(v));
}

#define FSD(name, pred) \
    uint64_t cmp_##name##_sd(double a, double b) { \
        return sd_bits(_mm_##pred##_sd(_mm_set_pd(0.0, a), \
                                       _mm_set_pd(0.0, b))); \
    }
#define FSS(name, pred) \
    uint32_t cmp_##name##_ss(float a, float b) { \
        return ss_bits(_mm_##pred##_ss(_mm_set_ps(0.0f, 0.0f, 0.0f, a), \
                                       _mm_set_ps(0.0f, 0.0f, 0.0f, b))); \
    }
#define FPD(name, pred) \
    void cmp_##name##_pd(double a, double b, uint64_t *out) { \
        __m128d r = _mm_##pred##_pd(_mm_set_pd(a, b), \
                                    _mm_set_pd(b, a)); \
        _mm_storeu_si128((__m128i *)out, _mm_castpd_si128(r)); \
    }
#define FPS(name, pred) \
    void cmp_##name##_ps(float a, float b, uint64_t *out) { \
        __m128 r = _mm_##pred##_ps(_mm_set_ps(a, b, a, b), \
                                   _mm_set_ps(b, a, b, a)); \
        _mm_storeu_si128((__m128i *)out, _mm_castps_si128(r)); \
    }

FSD(eq, cmpeq)
FSD(lt, cmplt)
FSD(le, cmple)
FSD(unord, cmpunord)
FSD(neq, cmpneq)
FSD(nlt, cmpnlt)
FSD(nle, cmpnle)
FSD(ord, cmpord)
FSS(eq, cmpeq)
FSS(lt, cmplt)
FSS(le, cmple)
FSS(unord, cmpunord)
FSS(neq, cmpneq)
FSS(nlt, cmpnlt)
FSS(nle, cmpnle)
FSS(ord, cmpord)
FPD(eq, cmpeq)
FPD(lt, cmplt)
FPD(le, cmple)
FPD(unord, cmpunord)
FPD(neq, cmpneq)
FPD(nlt, cmpnlt)
FPD(nle, cmpnle)
FPD(ord, cmpord)
FPS(eq, cmpeq)
FPS(lt, cmplt)
FPS(le, cmple)
FPS(unord, cmpunord)
FPS(neq, cmpneq)
FPS(nlt, cmpnlt)
FPS(nle, cmpnle)
FPS(ord, cmpord)
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>

static int bad, total;

static void chkd(const char *n, double a, double b) {
    total++;
    if (isnan(a) && isnan(b)) return;
    if (isnan(a) != isnan(b) || fabs(a - b) > 1e-8 * fabs(b) + 1e-8) {
        printf("bad %s %.17g %.17g\n", n, a, b);
        bad++;
    }
}

static void chku(const char *n, unsigned long long a,
                 unsigned long long b) {
    total++;
    if (a != b) {
        printf("bad %s %llx %llx\n", n, a, b);
        bad++;
    }
}

int main(int ac, char **av) {
    void *o = dlopen(av[1], RTLD_NOW), *r = dlopen(av[2], RTLD_NOW);
    if (!o || !r) { puts(dlerror()); return 2; }
    double dv[5] = {0.0, -1.5, 3.25, NAN, INFINITY};
    float fv[5] = {0.0f, -1.5f, 3.25f, NAN, INFINITY};
    const char *names[8] = {"eq", "lt", "le", "unord",
                            "neq", "nlt", "nle", "ord"};

    double (*onc)(double, double) = dlsym(o, "nan_cmp");
    double (*rnc)(double, double) = dlsym(r, "nan_cmp");
    float (*oncf)(float, float) = dlsym(o, "nan_cmpf");
    float (*rncf)(float, float) = dlsym(r, "nan_cmpf");
    double (*obr)(double, double) = dlsym(o, "branch_ret");
    double (*rbr)(double, double) = dlsym(r, "branch_ret");
    for (int i = 0; i < 5; i++) {
        for (int j = 0; j < 5; j++) {
            chkd("nan_cmp", onc(dv[i], dv[j]), rnc(dv[i], dv[j]));
            chkd("nan_cmpf", oncf(fv[i], fv[j]), rncf(fv[i], fv[j]));
            if (isfinite(dv[i]) && isfinite(dv[j]))
                chkd("branch_ret", obr(dv[i], dv[j]), rbr(dv[i], dv[j]));
        }
    }

    for (int n = 0; n < 8; n++) {
        char nm[64];
        snprintf(nm, sizeof nm, "cmp_%s_sd", names[n]);
        uint64_t (*osd)(double, double) = dlsym(o, nm);
        uint64_t (*rsd)(double, double) = dlsym(r, nm);
        if (!osd || !rsd) { printf("missing %s\n", nm); return 3; }
        for (int i = 0; i < 5; i++)
            for (int j = 0; j < 5; j++)
                chku(nm, osd(dv[i], dv[j]), rsd(dv[i], dv[j]));

        snprintf(nm, sizeof nm, "cmp_%s_ss", names[n]);
        uint32_t (*oss)(float, float) = dlsym(o, nm);
        uint32_t (*rss)(float, float) = dlsym(r, nm);
        if (!oss || !rss) { printf("missing %s\n", nm); return 3; }
        for (int i = 0; i < 5; i++)
            for (int j = 0; j < 5; j++)
                chku(nm, oss(fv[i], fv[j]), rss(fv[i], fv[j]));

        snprintf(nm, sizeof nm, "cmp_%s_pd", names[n]);
        void (*opd)(double, double, uint64_t *) = dlsym(o, nm);
        void (*rpd)(double, double, uint64_t *) = dlsym(r, nm);
        if (!opd || !rpd) { printf("missing %s\n", nm); return 3; }
        for (int i = 0; i < 5; i++)
            for (int j = 0; j < 5; j++) {
                uint64_t a[2] = {0, 0}, b[2] = {0, 0};
                opd(dv[i], dv[j], a);
                rpd(dv[i], dv[j], b);
                chku(nm, a[0], b[0]);
                chku(nm, a[1], b[1]);
            }

        snprintf(nm, sizeof nm, "cmp_%s_ps", names[n]);
        void (*ops)(float, float, uint64_t *) = dlsym(o, nm);
        void (*rps)(float, float, uint64_t *) = dlsym(r, nm);
        if (!ops || !rps) { printf("missing %s\n", nm); return 3; }
        for (int i = 0; i < 5; i++)
            for (int j = 0; j < 5; j++) {
                uint64_t a[2] = {0, 0}, b[2] = {0, 0};
                ops(fv[i], fv[j], a);
                rps(fv[i], fv[j], b);
                chku(nm, a[0], b[0]);
                chku(nm, a[1], b[1]);
            }
    }

    printf("hunt51-cmp %d total %d fail\n", total, bad);
    return bad ? 1 : 0;
}
'''

API_PREFIXES = (
    'nan_cmp', 'branch_ret', 'cmp_',
)
SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_',
    '__do_global_', '_fini_', '_init_',
)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round22_'))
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
        for ssp in (False, True):
            vname = 'ssp-all' if ssp else 'no-ssp'
            for opt in ('O0', 'O1', 'O2', 'O3', 'Os'):
                tag = f'{vname}_{opt}'
                lib = td / f'{tag}.so'
                cmd = ['gcc', f'-{opt}', '-fPIC', '-shared',
                       '-fstack-protector-all' if ssp
                       else '-fno-stack-protector',
                       '-o', str(lib), str(td / 'fixture.c'), '-lm']
                q = run(cmd)
                if q.returncode:
                    print('FIXTURE COMPILE FAIL', tag, q.stderr[:2000])
                    return 1
                em = td / f'em_{tag}'
                dec = run([sys.executable, '-m', 'binrestore', 'dec',
                           str(lib), '--all', '--min-size', '0',
                           '--out', str(em)],
                          env=env, timeout=180, cwd=ROOT)
                if dec.returncode:
                    print('DECOMP FAIL', tag, dec.stderr[:1500])
                    return 1
                for c in sorted(em.glob('*.c')):
                    if c.name.startswith(API_PREFIXES):
                        text = c.read_text(errors='replace')
                        if 'Unmodeled instruction' in text:
                            print('UNMODELED', tag, c.name)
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
                bad = [l for l in q.stdout.splitlines()
                       if l.startswith('bad') or l.startswith('missing')]
                summary = (q.stdout.strip().splitlines()[-1]
                           if q.stdout.strip() else '')
                print('===', tag, 'rc', q.returncode, 'bad', len(bad),
                      '|', summary)
                for l in bad[:20]:
                    print(l)
                if q.stderr:
                    print('stderr', q.stderr[:400])
                if q.returncode != 0 or bad:
                    failed += max(1, len(bad))
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())