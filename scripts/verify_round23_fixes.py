"""
Regression checks for round twenty-three SSE2 packed integer and SysV
long double stack argument fixes.

Covers:
  * fourteen SSE2 packed integer instructions (packssdw, adds/subs signed and
    unsigned byte/word saturation, mulhi signed/unsigned, pmaddwd, psadbw,
    max signed word and max unsigned byte) through public wrappers that force
    the real hardware instructions;
  * SysV long double and mixed aggregate stack arguments at every optimization
    level with and without -fstack-protector-all, stripped and unstripped,
    including push/pop frame layout scanning, x87 memory reads not treated as
    writes, loop-carried x87 returns, mov rsp, rbp tail epilogues and rep movs
    copied incoming stack aggregates.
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
#include <stdint.h>
#include <string.h>

typedef struct { long double x; } LD1;
typedef struct { long double x; long double y; } LD2;
typedef struct { long double x; int y; } LDI;
typedef struct { long double a; long double b; long double c; } LD3;
typedef struct { double d; long double x; } DL;

long double sum2(LD2 s) { return s.x * 2.0L + s.y; }
LD2 mk2(long double x, long double y) { LD2 s = {x, y}; return s; }
long double w2(long double x, long double y) { LD2 s = mk2(x, y); return sum2(s); }
long double sumdi(LDI s) { return s.x + (long double)s.y; }
LDI mkdi(long double x, int y) { LDI s = {x, y}; return s; }
long double wdi(long double x, int y) { LDI s = mkdi(x, y); return sumdi(s); }
long double sum3(LD3 s) { return s.a + s.b * 2.0L + s.c * 3.0L; }
LD3 mk3(long double a, long double b, long double c) { LD3 s = {a, b, c}; return s; }
long double w3(long double a, long double b, long double c) { LD3 s = mk3(a, b, c); return sum3(s); }
long double fwds(LD3 s) { return sum3(s); }
long double mixl(long double x, int k, long double y, int m) { return x * (long double)k + y * 2.0L + (long double)m; }
long double call_mix(long double x, int k, long double y, int m) { return mixl(x, k, y, m); }
long double fiop(long double x, int k) { return x + (long double)k; }
long double fiop2(long double x, int k) { return x + (long double)k * 3.0L; }
long double fisub(long double x, int k) { return x - (long double)k; }
long double fimul(long double x, int k) { return x * (long double)k; }
long double fidiv(long double x, int k) { return x / (long double)k; }
long double use_dl(DL s) { return (long double)s.d + s.x; }
DL mkdl(double d, long double x) { DL s = {d, x}; return s; }
long double wdl(double d, long double x) { DL s = mkdl(d, x); return use_dl(s); }
long double arrsum(int n, long double *p) { long double s = 0; for (int i = 0; i < n; i++) s += p[i]; return s; }
long double ld_switch(long double x, int k) { switch (k) { case 0: return x + 1.0L; case 1: return x * 2.0L; case 2: return x - 3.0L; default: return -x; } }

static __m128i ld128(const void *p) { return _mm_loadu_si128((const __m128i *)p); }
static void st128(void *p, __m128i v) { _mm_storeu_si128((__m128i *)p, v); }

#define BIN(NAME, INTRIN) \
void f_##NAME(void *out, const void *ap, const void *bp) { \
    st128(out, INTRIN(ld128(ap), ld128(bp))); \
}

BIN(mulhi_epi16, _mm_mulhi_epi16)
BIN(mulhi_epu16, _mm_mulhi_epu16)
BIN(madd_epi16, _mm_madd_epi16)
BIN(sad_epu8, _mm_sad_epu8)
BIN(packs_epi32, _mm_packs_epi32)
BIN(packs_epi16, _mm_packs_epi16)
BIN(adds_epi8, _mm_adds_epi8)
BIN(adds_epu8, _mm_adds_epu8)
BIN(adds_epi16, _mm_adds_epi16)
BIN(adds_epu16, _mm_adds_epu16)
BIN(subs_epi8, _mm_subs_epi8)
BIN(subs_epu8, _mm_subs_epu8)
BIN(subs_epi16, _mm_subs_epi16)
BIN(max_epi16, _mm_max_epi16)
BIN(max_epu8, _mm_max_epu8)
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef long double (*f1ld)(long double, long double);
typedef long double (*fldi)(long double, int);
typedef long double (*fld3)(long double, long double, long double);
typedef long double (*fmix)(long double, int, long double, int);
typedef long double (*fdl)(double, long double);
typedef long double (*farr)(int, long double *);
typedef long double (*fsw)(long double, int);
typedef void (*binfn)(void *, const void *, const void *);

static int checks, bad;

static int eqld(long double a, long double b) {
    if (a == b) return 1;
    long double d = a - b; if (d < 0) d = -d;
    return d <= 1e-15L * (1.0L + (a < 0 ? -a : a) + (b < 0 ? -b : b));
}
static void chk(const char *name, long double got, long double want) {
    checks++;
    if (!eqld(got, want)) { bad++; printf("BAD %s got=%.17Lg want=%.17Lg\n", name, got, want); }
}

int main(int argc, char **argv) {
    void *ho = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    void *hr = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!ho || !hr) { printf("DLFAIL %s\n", dlerror()); return 2; }

    const char *bins[] = {
        "mulhi_epi16", "mulhi_epu16", "madd_epi16", "sad_epu8",
        "packs_epi32", "packs_epi16", "adds_epi8", "adds_epu8",
        "adds_epi16", "adds_epu16", "subs_epi8", "subs_epu8",
        "subs_epi16", "max_epi16", "max_epu8"
    };
    uint64_t pats[8][2] = {
        {0, 0},
        {~0ull, ~0ull},
        {0x8000800080008000ull, 0x7fff7fff7fff7fffull},
        {0xffff0000ffff0000ull, 0x0001ffff0001ffffull},
        {0x80007fff80007fffull, 0x7fff80007fff8000ull},
        {0x0001000200030004ull, 0xfffffffafffffc1bull},
        {0x7fff7fff7fff7fffull, 0x0001000100010001ull},
        {0x8000800080008000ull, 0x8000800080008000ull}
    };
    for (unsigned k = 0; k < sizeof bins / sizeof bins[0]; k++) {
        char nm[64]; snprintf(nm, sizeof nm, "f_%s", bins[k]);
        binfn fo = (binfn)dlsym(ho, nm), fr = (binfn)dlsym(hr, nm);
        if (!fo || !fr) { printf("missing %s\n", nm); return 3; }
        for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++) {
            uint64_t a[2], b[2], x[2], y[2];
            a[0] = pats[i][0]; a[1] = pats[i][1];
            b[0] = pats[j][0]; b[1] = pats[j][1];
            fo(x, a, b); fr(y, a, b);
            checks++;
            if (x[0] != y[0] || x[1] != y[1]) {
                bad++;
                printf("BAD %s p%d p%d %016llx/%016llx vs %016llx/%016llx\n",
                       nm, i, j, (unsigned long long)x[0], (unsigned long long)x[1],
                       (unsigned long long)y[0], (unsigned long long)y[1]);
            }
        }
    }

    f1ld o_w2 = dlsym(ho, "w2"), r_w2 = dlsym(hr, "w2");
    fldi o_wdi = dlsym(ho, "wdi"), r_wdi = dlsym(hr, "wdi");
    fld3 o_w3 = dlsym(ho, "w3"), r_w3 = dlsym(hr, "w3");
    fmix o_cm = dlsym(ho, "call_mix"), r_cm = dlsym(hr, "call_mix");
    fldi o_fa = dlsym(ho, "fiop"), r_fa = dlsym(hr, "fiop");
    fldi o_fb = dlsym(ho, "fiop2"), r_fb = dlsym(hr, "fiop2");
    fldi o_fs = dlsym(ho, "fisub"), r_fs = dlsym(hr, "fisub");
    fldi o_fm = dlsym(ho, "fimul"), r_fm = dlsym(hr, "fimul");
    fldi o_fd = dlsym(ho, "fidiv"), r_fd = dlsym(hr, "fidiv");
    fdl o_wdl = dlsym(ho, "wdl"), r_wdl = dlsym(hr, "wdl");
    farr o_as = dlsym(ho, "arrsum"), r_as = dlsym(hr, "arrsum");
    fsw o_sw = dlsym(ho, "ld_switch"), r_sw = dlsym(hr, "ld_switch");
    fld3 o_fw = dlsym(ho, "fwds"), r_fw = dlsym(hr, "fwds");
    if (!o_w2 || !r_w2 || !o_wdi || !r_wdi || !o_w3 || !r_w3 ||
        !o_cm || !r_cm || !o_fa || !r_fa || !o_fb || !r_fb ||
        !o_fs || !r_fs || !o_fm || !r_fm || !o_fd || !r_fd ||
        !o_wdl || !r_wdl || !o_as || !r_as || !o_sw || !r_sw ||
        !o_fw || !r_fw) {
        printf("missing core symbol\n"); return 3;
    }
    long double xs[] = {-3.5L, 0.0L, 1.25L, 40.0L};
    long double ys[] = {-2.5L, 0.75L, 100.0L};
    int ks[] = {-4, 0, 3, 7};
    for (int i = 0; i < 4; i++) for (int j = 0; j < 3; j++) {
        char nm[64]; snprintf(nm, sizeof nm, "w2[%d,%d]", i, j);
        chk(nm, r_w2(xs[i], ys[j]), o_w2(xs[i], ys[j]));
        snprintf(nm, sizeof nm, "wdl[%d,%d]", i, j);
        chk(nm, r_wdl((double)xs[i], ys[j]), o_wdl((double)xs[i], ys[j]));
        for (int k = 0; k < 4; k++) {
            snprintf(nm, sizeof nm, "wdi[%d,%d]", i, ks[k]);
            chk(nm, r_wdi(xs[i], ks[k]), o_wdi(xs[i], ks[k]));
            snprintf(nm, sizeof nm, "call_mix[%d,%d,%d]", i, j, k);
            chk(nm, r_cm(xs[i], ks[k], ys[j], ks[(k+1)&3]), o_cm(xs[i], ks[k], ys[j], ks[(k+1)&3]));
            snprintf(nm, sizeof nm, "fiop[%d,%d]", i, ks[k]);
            chk(nm, r_fa(xs[i], ks[k]), o_fa(xs[i], ks[k]));
            snprintf(nm, sizeof nm, "fiop2[%d,%d]", i, ks[k]);
            chk(nm, r_fb(xs[i], ks[k]), o_fb(xs[i], ks[k]));
            snprintf(nm, sizeof nm, "fisub[%d,%d]", i, ks[k]);
            chk(nm, r_fs(xs[i], ks[k]), o_fs(xs[i], ks[k]));
            snprintf(nm, sizeof nm, "fimul[%d,%d]", i, ks[k]);
            chk(nm, r_fm(xs[i], ks[k]), o_fm(xs[i], ks[k]));
            if (ks[k] != 0) {
                snprintf(nm, sizeof nm, "fidiv[%d,%d]", i, ks[k]);
                chk(nm, r_fd(xs[i], ks[k]), o_fd(xs[i], ks[k]));
            }
            snprintf(nm, sizeof nm, "ld_switch[%d,%d]", i, ks[k]);
            chk(nm, r_sw(xs[i], ks[k]), o_sw(xs[i], ks[k]));
        }
    }
    for (int i = 0; i < 4; i++) for (int j = 0; j < 3; j++) for (int k = 0; k < 4; k++) {
        char nm[64]; snprintf(nm, sizeof nm, "w3[%d,%d,%d]", i, j, k);
        chk(nm, r_w3(xs[i], ys[j], xs[k]), o_w3(xs[i], ys[j], xs[k]));
        snprintf(nm, sizeof nm, "fwds[%d,%d,%d]", i, j, k);
        chk(nm, r_fw(xs[i], ys[j], xs[k]), o_fw(xs[i], ys[j], xs[k]));
    }
    long double arr[5] = {1.5L, -2.25L, 3.0L, 4.125L, 5.0L};
    for (int n = 0; n <= 5; n++) {
        char nm[64]; snprintf(nm, sizeof nm, "arrsum[%d]", n);
        chk(nm, r_as(n, arr), o_as(n, arr));
    }
    printf("round23 %d checks %d bad\n", checks, bad);
    return bad != 0;
}
'''

SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_',
    '__do_global_', '_fini_', '_init_',
)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round23_'))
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
        variants = []
        for ssp in (False, True):
            for strip in (False, True):
                for opt in ('O0', 'O1', 'O2', 'O3', 'Os'):
                    variants.append((ssp, strip, opt, ()))
        variants.append((False, False, 'Os', ('-fno-omit-frame-pointer',)))
        variants.append((True, False, 'Os', ('-fno-omit-frame-pointer',)))
        for ssp, strip, opt, extra in variants:
            vname = 'ssp-all' if ssp else 'no-ssp'
            sname = 'strip' if strip else 'sym'
            fname = '_fp' if extra else ''
            tag = f'{vname}_{sname}_{opt}{fname}'
            lib = td / f'{tag}.so'
            cmd = ['gcc', f'-{opt}', '-fPIC', '-shared',
                   '-fstack-protector-all' if ssp
                   else '-fno-stack-protector',
                   *extra,
                   '-o', str(lib), str(td / 'fixture.c'), '-lm']
            q = run(cmd)
            if q.returncode:
                print('FIXTURE COMPILE FAIL', tag, q.stderr[:2000])
                return 1
            if strip:
                q = run(['strip', '--strip-all', str(lib)])
                if q.returncode:
                    print('STRIP FAIL', tag, q.stderr[:1000])
                    return 1
            em = td / f'em_{tag}'
            dec = run([sys.executable, '-m', 'binrestore', 'dec',
                       str(lib), '--all', '--min-size', '0',
                       '--out', str(em)],
                      env=env, timeout=240, cwd=ROOT)
            if dec.returncode:
                print('DECOMP FAIL', tag, dec.stderr[:1500])
                return 1
            for c in sorted(em.glob('*.c')):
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
                   if l.startswith('BAD') or l.startswith('missing')]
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
