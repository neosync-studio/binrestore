"""
Regression checks for round nineteen conditional tail dispatch, stripped
pointer-table bounds and tail-called helper discovery fixes.

Covers:
  * -Os conditional array/struct-pointer tail dispatch through a merge-block
    materialized register no longer drops the indirect jump as unmodeled;
  * stripped .data.rel.ro / .data pointer tables adjacent to tables with other
    function-pointer signatures keep the exact table base offset, do not scan
    into neighboring tables, and recover br_sse2 / br_sse_int return ABI;
  * stripped ELF binaries seed tail-called static helpers from .eh_frame FDEs
    and backward tail jumps so generated code has no undefined sub_<addr>
    references; generated startup init_array thunk also links;
  * strict -Werror compilation and runtime differential checks across stripped
    and unstripped shared objects, with and without stack protector, at
    -O0/-O1/-O2/-O3/-Os.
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
#include <math.h>

typedef struct { double a, b; } D2;
typedef struct { double a; long b; } SD;
typedef struct { long a; double b; } IS;
typedef SD (*sdfn)(double, long);
typedef IS (*isfn)(long, double);
typedef D2 (*d2fn)(double, long);

SD mkSD1(double x, long y) { SD r = {x + 1.0, y + 2}; return r; }
SD mkSD2(double x, long y) { SD r = {x - 3.0, y + 7}; return r; }
IS mkIS(long y, double x) { IS r = {y + 3, x + 4.0}; return r; }
D2 mkD2(double x, long y) { D2 r = {x + 1.0, (double)y + 2.0}; return r; }

typedef struct { d2fn f; sdfn g; isfn h; } Ops;
Ops opsA = { mkD2, mkSD1, mkIS };
Ops opsB = { mkD2, mkSD2, mkIS };
sdfn sarrA[2] = { mkSD1, mkSD2 };
sdfn sarrB[2] = { mkSD2, mkSD1 };

SD tail_cond_arr_sd(double x, long y, long i, int c) {
    sdfn *a = c ? sarrA : sarrB;
    return a[i & 1](x, y);
}
IS tail_cond_is(long y, double x, int c) {
    Ops *p = c ? &opsA : &opsB;
    return p->h(y, x);
}
D2 tail_cond_d2(double x, int c) {
    Ops *p = c ? &opsA : &opsB;
    return p->f(x, x + 1.0);
}
SD tail_cond_fp(double x, long y, int c) {
    sdfn f = c ? mkSD1 : mkSD2;
    return f(x, y);
}
double wrap_cond_sd(double x, long y, int c) {
    Ops *p = c ? &opsA : &opsB;
    SD t = p->g(x, y);
    if (t.a < 0.0) return -t.a + (double)t.b;
    return t.a * 2.0 + (double)t.b;
}

static sdfn tab_sd[2] = { mkSD1, mkSD2 };
static isfn tab_is[2] = { mkIS, mkIS };
static d2fn tab_d2[2] = { mkD2, mkD2 };

SD tab_tail_sd(double x, long y, long i) { return tab_sd[i & 1](x, y); }
IS tab_tail_is(long y, double x, long i) { return tab_is[i & 1](y, x); }
D2 tab_tail_d2(double x, long y, long i) { return tab_d2[i & 1](x, y); }
double tab_after_sd(double x, long y, long i) {
    SD t = tab_sd[i & 1](x, y);
    double z = sin(x);
    return t.a * 2.0 + (double)t.b + z;
}
double tab_after_is(long y, double x, long i) {
    IS t = tab_is[i & 1](y, x);
    double z = cos(x);
    return (double)t.a + t.b * 2.0 + z;
}
double tab_after_d2(double x, long y, long i) {
    D2 t = tab_d2[i & 1](x, y);
    double z = sin(x);
    return t.a + t.b * 2.0 + z;
}

__attribute__((noinline)) static long helper_i(long x, long y) {
    return x * 3 + y * 5;
}
__attribute__((noinline)) static double helper_d(double x) {
    return x * 2.0 + 1.0;
}
__attribute__((noinline)) static int helper_s(int x) {
    return x ^ 0x55;
}
long tail_helper_i(long x, long y) { return helper_i(x + 1, y + 2); }
double tail_helper_d(double x) { return helper_d(x); }
int tail_helper_s(int x) { return helper_s(x + 3); }
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

typedef struct { double a, b; } D2;
typedef struct { double a; long b; } SD;
typedef struct { long a; double b; } IS;

static int fails = 0, total = 0;
static void chk(const char *name, double a, double b) {
    total++;
    if (a != b) {
        printf("bad %s orig %.17g rec %.17g\n", name, a, b);
        fails++;
    }
}

int main(int ac, char **av) {
    if (ac < 3) return 2;
    void *ho = dlopen(av[1], RTLD_NOW | RTLD_LOCAL);
    void *hr = dlopen(av[2], RTLD_NOW | RTLD_LOCAL);
    if (!ho || !hr) {
        printf("DLERR %s\n", dlerror());
        return 2;
    }
    double xs[] = {0.5, -1.25, 3.75};
    long ys[] = {0, 5, -3};
    for (int k = 0; k < 3; k++) {
        double x = xs[k];
        long y = ys[k];
        for (int c = 0; c < 2; c++) {
            for (int i = 0; i < 2; i++) {
                SD (*o1)(double, long, long, int) = dlsym(ho, "tail_cond_arr_sd");
                SD (*r1)(double, long, long, int) = dlsym(hr, "tail_cond_arr_sd");
                SD a1 = o1(x, y, i, c), b1 = r1(x, y, i, c);
                chk("tail_cond_arr_sd.a", a1.a, b1.a);
                chk("tail_cond_arr_sd.b", (double)a1.b, (double)b1.b);

                IS (*o2)(long, double, int) = dlsym(ho, "tail_cond_is");
                IS (*r2)(long, double, int) = dlsym(hr, "tail_cond_is");
                IS a2 = o2(y, x, c), b2 = r2(y, x, c);
                chk("tail_cond_is.a", (double)a2.a, (double)b2.a);
                chk("tail_cond_is.b", a2.b, b2.b);

                D2 (*o3)(double, int) = dlsym(ho, "tail_cond_d2");
                D2 (*r3)(double, int) = dlsym(hr, "tail_cond_d2");
                D2 a3 = o3(x, c), b3 = r3(x, c);
                chk("tail_cond_d2.a", a3.a, b3.a);
                chk("tail_cond_d2.b", a3.b, b3.b);

                SD (*o4)(double, long, int) = dlsym(ho, "tail_cond_fp");
                SD (*r4)(double, long, int) = dlsym(hr, "tail_cond_fp");
                SD a4 = o4(x, y, c), b4 = r4(x, y, c);
                chk("tail_cond_fp.a", a4.a, b4.a);
                chk("tail_cond_fp.b", (double)a4.b, (double)b4.b);

                double (*o5)(double, long, int) = dlsym(ho, "wrap_cond_sd");
                double (*r5)(double, long, int) = dlsym(hr, "wrap_cond_sd");
                chk("wrap_cond_sd", o5(x, y, c), r5(x, y, c));

                SD (*o6)(double, long, long) = dlsym(ho, "tab_tail_sd");
                SD (*r6)(double, long, long) = dlsym(hr, "tab_tail_sd");
                SD a6 = o6(x, y, i), b6 = r6(x, y, i);
                chk("tab_tail_sd.a", a6.a, b6.a);
                chk("tab_tail_sd.b", (double)a6.b, (double)b6.b);

                IS (*o7)(long, double, long) = dlsym(ho, "tab_tail_is");
                IS (*r7)(long, double, long) = dlsym(hr, "tab_tail_is");
                IS a7 = o7(y, x, i), b7 = r7(y, x, i);
                chk("tab_tail_is.a", (double)a7.a, (double)b7.a);
                chk("tab_tail_is.b", a7.b, b7.b);

                D2 (*o8)(double, long, long) = dlsym(ho, "tab_tail_d2");
                D2 (*r8)(double, long, long) = dlsym(hr, "tab_tail_d2");
                D2 a8 = o8(x, y, i), b8 = r8(x, y, i);
                chk("tab_tail_d2.a", a8.a, b8.a);
                chk("tab_tail_d2.b", a8.b, b8.b);

                double (*o9)(double, long, long) = dlsym(ho, "tab_after_sd");
                double (*r9)(double, long, long) = dlsym(hr, "tab_after_sd");
                chk("tab_after_sd", o9(x, y, i), r9(x, y, i));

                double (*o10)(long, double, long) = dlsym(ho, "tab_after_is");
                double (*r10)(long, double, long) = dlsym(hr, "tab_after_is");
                chk("tab_after_is", o10(y, x, i), r10(y, x, i));

                double (*o11)(double, long, long) = dlsym(ho, "tab_after_d2");
                double (*r11)(double, long, long) = dlsym(hr, "tab_after_d2");
                chk("tab_after_d2", o11(x, y, i), r11(x, y, i));
            }
        }
        long (*o12)(long, long) = dlsym(ho, "tail_helper_i");
        long (*r12)(long, long) = dlsym(hr, "tail_helper_i");
        chk("tail_helper_i", (double)o12(y, k + 1), (double)r12(y, k + 1));
        double (*o13)(double) = dlsym(ho, "tail_helper_d");
        double (*r13)(double) = dlsym(hr, "tail_helper_d");
        chk("tail_helper_d", o13(x), r13(x));
        int (*o14)(int) = dlsym(ho, "tail_helper_s");
        int (*r14)(int) = dlsym(hr, "tail_helper_s");
        chk("tail_helper_s", (double)o14(k - 3), (double)r14(k - 3));
    }
    printf("round19 %d total %d fail\n", total, fails);
    return fails ? 1 : 0;
}
'''

API_PREFIXES = (
    'tail_cond_', 'wrap_cond_', 'tab_tail_', 'tab_after_',
    'tail_helper_',
)

NOEH_FIXTURE = r'''#include <math.h>
static long helper_fwd(long x, long y);
static double helper_fwd_d(double x);
long tail_fwd(long x, long y) { return helper_fwd(x + 1, y + 2); }
double tail_fwd_d(double x) { return helper_fwd_d(x * 2.0); }
__attribute__((noinline)) static long helper_fwd(long x, long y) {
    return x * 3 + y * 5;
}
__attribute__((noinline)) static double helper_fwd_d(double x) {
    return x * 2.0 + 1.0;
}
'''

NOEH_HARNESS = r'''#include <dlfcn.h>
#include <stdio.h>
int main(int ac, char **av) {
    void *o = dlopen(av[1], RTLD_NOW), *r = dlopen(av[2], RTLD_NOW);
    if (!o || !r) { puts(dlerror()); return 2; }
    long (*oi)(long, long) = dlsym(o, "tail_fwd");
    long (*ri)(long, long) = dlsym(r, "tail_fwd");
    double (*od)(double) = dlsym(o, "tail_fwd_d");
    double (*rd)(double) = dlsym(r, "tail_fwd_d");
    int bad = 0;
    for (long i = 0; i < 4; i++) {
        if (oi(i, i + 1) != ri(i, i + 1)) {
            printf("bad i %ld\n", i);
            bad++;
        }
        double x = i * 0.75 - 1.0;
        if (od(x) != rd(x)) {
            printf("bad d %ld\n", i);
            bad++;
        }
    }
    printf("round19-noeh 8 total %d fail\n", bad);
    return bad ? 1 : 0;
}
'''


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round19_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        (td / 'h.c').write_text(HARNESS)
        q = run(['gcc', '-O1', '-o', str(td / 'h'), str(td / 'h.c'), '-ldl', '-lm'])
        if q.returncode:
            print(q.stderr[:3000])
            return 1
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + env.get('PYTHONPATH', '')
        variants = [('ssp-all', '-fstack-protector-all'),
                    ('no-ssp', '-fno-stack-protector')]
        failed = 0
        for stripped in (False, True):
            mode = 'strip' if stripped else 'sym'
            for vname, vflag in variants:
                for opt in ('O0', 'O1', 'O2', 'O3', 'Os'):
                    tag = f'{mode}_{vname}_{opt}'
                    lib = td / f'{tag}.so'
                    q = run(['gcc', f'-{opt}', '-fPIC', '-shared', vflag,
                             '-o', str(lib), str(td / 'fixture.c'), '-lm'])
                    if q.returncode:
                        print('FIXTURE COMPILE FAIL', tag, q.stderr[:2000])
                        return 1
                    if stripped:
                        q = run(['strip', '--strip-all', str(lib)])
                        if q.returncode:
                            print('STRIP FAIL', tag, q.stderr[:1000])
                            return 1
                    em = td / f'em_{tag}'
                    dec = run([sys.executable, '-m', 'binrestore', 'dec', str(lib),
                               '--all', '--min-size', '0', '--out', str(em)],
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
                        if c.name.startswith(('deregister_tm_clones_',
                                              'register_tm_clones_',
                                              '__do_global_', '_fini_', '_init_')):
                            continue
                        o = td / f'{tag}_{c.stem}.o'
                        q = run(['gcc', '-std=gnu11', '-O1', '-Wall', '-Wextra',
                                 '-Werror', '-Wno-builtin-declaration-mismatch',
                                 '-fPIC', '-I', str(em), '-c', str(c), '-o', str(o)])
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
        ne_src = td / 'noeh.c'
        ne_h = td / 'noeh_h.c'
        ne_bin = td / 'noeh_h'
        ne_src.write_text(NOEH_FIXTURE)
        ne_h.write_text(NOEH_HARNESS)
        q = run(['gcc', '-O1', '-o', str(ne_bin), str(ne_h), '-ldl', '-lm'])
        if q.returncode:
            print('NOEH HARNESS COMPILE FAIL', q.stderr[:1500])
            return 1
        for opt in ('O0', 'O1', 'O2', 'O3', 'Os'):
            tag = f'noeh_strip_{opt}'
            lib = td / f'{tag}.so'
            q = run(['gcc', f'-{opt}', '-fPIC', '-shared',
                     '-fno-asynchronous-unwind-tables', '-fno-toplevel-reorder',
                     '-o', str(lib), str(ne_src), '-lm'])
            if q.returncode:
                print('NOEH FIXTURE COMPILE FAIL', tag, q.stderr[:1500])
                return 1
            q = run(['strip', '--strip-all', str(lib)])
            if q.returncode:
                print('NOEH STRIP FAIL', tag)
                return 1
            em = td / f'em_{tag}'
            dec = run([sys.executable, '-m', 'binrestore', 'dec', str(lib),
                       '--all', '--min-size', '0', '--out', str(em)],
                      env=env, timeout=180, cwd=ROOT)
            if dec.returncode:
                print('NOEH DECOMP FAIL', tag, dec.stderr[:1500])
                return 1
            objs = []
            for c in sorted(em.glob('*.c')):
                o = td / f'{tag}_{c.stem}.o'
                q = run(['gcc', '-std=gnu11', '-O1', '-Wall', '-Wextra',
                         '-Werror', '-Wno-builtin-declaration-mismatch',
                         '-fPIC', '-I', str(em), '-c', str(c), '-o', str(o)])
                if q.returncode:
                    print('NOEH COMPILE FAIL', tag, c.name, q.stderr[:1500])
                    return 1
                objs.append(str(o))
            rec = td / f'r_{tag}.so'
            q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared',
                     '-Wl,--no-undefined', '-Wl,--allow-multiple-definition',
                     '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
            if q.returncode:
                print('NOEH LINK FAIL', tag, q.stderr[:1500])
                return 1
            q = run([str(ne_bin), str(lib), str(rec)], timeout=120)
            out = q.stdout.strip().splitlines()
            bad = [l for l in out if l.startswith('bad')]
            print('===', tag, 'rc', q.returncode, 'bad', len(bad), '|',
                  out[-1] if out else '')
            if q.returncode != 0 or bad:
                for l in bad[:20]:
                    print(l)
                failed += max(1, len(bad))
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
