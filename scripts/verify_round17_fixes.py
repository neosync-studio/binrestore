"""
Regression checks for round seventeen indirect aggregate-return calls and
relocated global function-pointer slots.

Covers:
  * direct function pointer calls returning 16-byte SysV aggregates:
    SSExSSE (two doubles) and INTEGERxSSE in both field orders;
  * function pointer calls through relocated global pointer variables, both
    for aggregate returns and scalar floating-point returns;
  * indirect call target resolution through a GOT slot that points to a data
    pointer variable whose relocation points at a local function;
  * strict -Werror compilation and runtime differential checks across
    -O0/-O1/-O2/-O3/-Os, with and without -fstack-protector-all.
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

FIXTURE = r'''#include <stdint.h>
typedef struct { double a, b; } D2;
typedef struct { double a; long b; } SD;
typedef struct { long a; double b; } IS;

double add1(double x) { return x + 1.25; }
double (*gfp)(double) = add1;
double use_glob(double x) { return gfp(x) + 3.0; }
double use_ind(double x) { double (*p)(double) = add1; return p(x) * 2.0 + 0.5; }

D2 mkD2(double a, double b) { D2 r = {a + 1.0, b + 2.0}; return r; }
D2 (*gd2)(double, double) = mkD2;
D2 use_d2_ind(double x) { D2 (*p)(double,double) = mkD2; D2 t = p(x, x + 1.0); return t; }
double use_d2_ind2(double x) { D2 (*p)(double,double) = mkD2; D2 t = p(x, x + 1.0); return t.a * 3.0 + t.b; }
double use_d2_glob(double x) { D2 t = gd2(x, x + 1.0); return t.a * 5.0 + t.b; }

SD mkSD(double x, long y) { SD r = {x + 1.0, y + 2}; return r; }
SD (*gsd)(double, long) = mkSD;
SD use_sd_ind(double x, long y) { SD (*p)(double,long) = mkSD; SD t = p(x, y + 7); return t; }
double use_sd_ind2(double x, long y) { SD (*p)(double,long) = mkSD; SD t = p(x, y + 7); return t.a * 3.0 + (double)t.b; }
double use_sd_glob(double x, long y) { SD t = gsd(x, y + 7); return t.a * 5.0 + (double)t.b; }

IS mkIS(long y, double x) { IS r = {y + 3, x + 4.0}; return r; }
IS (*gis)(long, double) = mkIS;
IS use_is_ind(long y, double x) { IS (*p)(long,double) = mkIS; IS t = p(y + 9, x); return t; }
double use_is_ind2(long y, double x) { IS (*p)(long,double) = mkIS; IS t = p(y + 9, x); return (double)t.a + t.b * 2.0; }
double use_is_glob(long y, double x) { IS t = gis(y + 9, x); return (double)t.a + t.b * 7.0; }
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdint.h>
#include <math.h>
typedef struct { double a, b; } D2;
typedef struct { double a; long b; } SD;
typedef struct { long a; double b; } IS;
typedef SD (*sd_fn)(double, long);
typedef IS (*is_fn)(long, double);
typedef D2 (*d2_fn)(double, double);
static int fails = 0, total = 0;
static void chk(const char *n, double a, double b) {
    total++;
    if (isnan(a) && isnan(b)) return;
    if (a != b) { printf("bad %s orig %.17g rec %.17g\n", n, a, b); fails++; }
}
#define GF(h, n, t) ((t)dlsym(h, n))
int main(int ac, char **av) {
    void *ho = dlopen(av[1], RTLD_NOW | RTLD_LOCAL);
    void *hr = dlopen(av[2], RTLD_NOW | RTLD_LOCAL);
    if (!ho || !hr) { printf("DLERR %s\n", dlerror()); return 2; }
    long ys[] = {0, 5, -3, 123456789L};
    double xs[] = {0.5, -1.25, 3.75};
    for (int k = 0; k < 4; k++) {
        long y = ys[k];
        double x = xs[k % 3];
        double (*o1)(double) = GF(ho, "use_glob", double (*)(double));
        double (*r1)(double) = GF(hr, "use_glob", double (*)(double));
        chk("use_glob", o1(x), r1(x));
        double (*o2)(double) = GF(ho, "use_ind", double (*)(double));
        double (*r2)(double) = GF(hr, "use_ind", double (*)(double));
        chk("use_ind", o2(x), r2(x));
        d2_fn o3 = GF(ho, "use_d2_ind", d2_fn);
        d2_fn r3 = GF(hr, "use_d2_ind", d2_fn);
        D2 da = o3(x, x + 1.0), db = r3(x, x + 1.0);
        chk("use_d2_ind.a", da.a, db.a); chk("use_d2_ind.b", da.b, db.b);
        double (*o4)(double) = GF(ho, "use_d2_ind2", double (*)(double));
        double (*r4)(double) = GF(hr, "use_d2_ind2", double (*)(double));
        chk("use_d2_ind2", o4(x), r4(x));
        double (*o5)(double) = GF(ho, "use_d2_glob", double (*)(double));
        double (*r5)(double) = GF(hr, "use_d2_glob", double (*)(double));
        chk("use_d2_glob", o5(x), r5(x));
        sd_fn o6 = GF(ho, "use_sd_ind", sd_fn);
        sd_fn r6 = GF(hr, "use_sd_ind", sd_fn);
        SD sa = o6(x, y), sb = r6(x, y);
        chk("use_sd_ind.a", sa.a, sb.a); chk("use_sd_ind.b", (double)sa.b, (double)sb.b);
        double (*o7)(double, long) = GF(ho, "use_sd_ind2", double (*)(double, long));
        double (*r7)(double, long) = GF(hr, "use_sd_ind2", double (*)(double, long));
        chk("use_sd_ind2", o7(x, y), r7(x, y));
        double (*o8)(double, long) = GF(ho, "use_sd_glob", double (*)(double, long));
        double (*r8)(double, long) = GF(hr, "use_sd_glob", double (*)(double, long));
        chk("use_sd_glob", o8(x, y), r8(x, y));
        is_fn o9 = GF(ho, "use_is_ind", is_fn);
        is_fn r9 = GF(hr, "use_is_ind", is_fn);
        IS ia = o9(y, x), ib = r9(y, x);
        chk("use_is_ind.a", (double)ia.a, (double)ib.a); chk("use_is_ind.b", ia.b, ib.b);
        double (*o10)(long, double) = GF(ho, "use_is_ind2", double (*)(long, double));
        double (*r10)(long, double) = GF(hr, "use_is_ind2", double (*)(long, double));
        chk("use_is_ind2", o10(y, x), r10(y, x));
        double (*o11)(long, double) = GF(ho, "use_is_glob", double (*)(long, double));
        double (*r11)(long, double) = GF(hr, "use_is_glob", double (*)(long, double));
        chk("use_is_glob", o11(y, x), r11(y, x));
    }
    printf("round17 %d total %d fail\n", total, fails);
    return fails ? 1 : 0;
}
'''


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round17_'))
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
        for vname, vflag in variants:
            for opt in ('O0', 'O1', 'O2', 'O3', 'Os'):
                lib = td / f'{vname}_{opt}.so'
                q = run(['gcc', f'-{opt}', '-fPIC', '-shared', vflag,
                         '-o', str(lib), str(td / 'fixture.c'), '-lm'])
                if q.returncode:
                    print('FIXTURE COMPILE FAIL', vname, opt, q.stderr[:2000])
                    return 1
                em = td / f'em_{vname}_{opt}'
                dec = run([sys.executable, '-m', 'binrestore', 'dec', str(lib),
                           '--all', '--min-size', '0', '--out', str(em)],
                          env=env, timeout=180, cwd=ROOT)
                if dec.returncode:
                    print('DECOMP FAIL', vname, opt, dec.stderr[:1500])
                    return 1
                use_glob_c = next(em.glob('use_glob_*.c'), None)
                if use_glob_c is not None:
                    src = use_glob_c.read_text()
                    m = re.search(r'double\s+use_glob\s*\(([^)]*)\)', src)
                    if m is None or m.group(1).count(',') != 0:
                        print('SIGNATURE FAIL', vname, opt, use_glob_c.name,
                              m.group(0) if m else 'missing')
                        failed += 1
                objs = []
                for c in sorted(em.glob('*.c')):
                    if c.name.startswith(('deregister_tm_clones_',
                                          'register_tm_clones_',
                                          '__do_global_', '_fini_', '_init_')):
                        continue
                    o = td / f'{vname}_{opt}_{c.stem}.o'
                    q = run(['gcc', '-std=gnu11', '-O1', '-Wall', '-Wextra',
                             '-Werror', '-Wno-builtin-declaration-mismatch',
                             '-fPIC', '-I', str(em), '-c', str(c), '-o', str(o)])
                    if q.returncode:
                        print('COMPILE FAIL', vname, opt, c.name, q.stderr[:2000])
                        return 1
                    objs.append(str(o))
                rec = td / f'r_{vname}_{opt}.so'
                q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared',
                         '-Wl,--no-undefined', '-Wl,--allow-multiple-definition',
                         '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
                if q.returncode:
                    print('LINK FAIL', vname, opt, q.stderr[:2000])
                    return 1
                q = run([str(td / 'h'), str(lib), str(rec)], timeout=120)
                bad = [l for l in q.stdout.splitlines()
                       if l.startswith('bad') or l.startswith('missing')]
                summary = (q.stdout.strip().splitlines()[-1]
                           if q.stdout.strip() else '')
                print('===', vname, opt, 'rc', q.returncode, 'bad', len(bad),
                      '|', summary)
                for l in bad[:30]:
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
