"""
Regression checks for round eighteen indirect aggregate calls through
struct fields, global function-pointer arrays, function-pointer parameters
and tail-jump aggregate returns.

Covers:
  * function pointer loaded from a relocated global struct field;
  * indexed function pointer array global (GOT slot -> data table -> target);
  * indirect calls through function-pointer parameters returning SSExSSE and
    INTEGERxSSE aggregates, both when reading the second lane directly and
    when forwarding the whole aggregate through a tail return;
  * tail-jump indirect aggregate return signatures at -O2/-O3/-Os;
  * calls through one field of a two-field function pointer struct when the
    INTEGER lane is consumed only after a conditional branch;
  * local structs and indexed local function-pointer arrays, including the
    vector-packed stack slot shape that appears at -O3;
  * struct pointers loaded through a global pointer variable and through a
    helper returning a struct pointer, with second-lane use after a branch;
  * strict -Werror compilation and runtime differential checks across
    -O0/-O1/-O2/-O3/-Os, with and without -fstack-protector-all.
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
typedef struct { double a, b; } D2;
typedef struct { double a; long b; } SD;
typedef struct { long a; double b; } IS;
typedef D2 (*d2fn)(double, double);
typedef SD (*sdfn)(double, long);
typedef IS (*isfn)(long, double);
typedef struct { d2fn f; sdfn g; isfn h; } Ops;

double add1(double x) { return x + 1.25; }
double (*gfp)(double) = add1;
D2 mkD2(double x, double y) { D2 r = {x + 1.0, y + 2.0}; return r; }
SD mkSD(double x, long y) { SD r = {x + 1.0, y + 2}; return r; }
IS mkIS(long y, double x) { IS r = {y + 3, x + 4.0}; return r; }

Ops ops = { mkD2, mkSD, mkIS };
d2fn garr[2] = { mkD2, mkD2 };
sdfn sarr[2] = { mkSD, mkSD };

D2 call_field(double x) { return ops.f(x, x + 1.0); }
double call_field2(double x) { D2 t = ops.f(x, x + 1.0); return t.a * 3.0 + t.b; }
SD tail_field_sd(double x) { return ops.g(x, 9); }
IS tail_field_is(long y, double x) { return ops.h(y, x); }
double wrap_field_sd_cond(double x, long y) {
    SD t = ops.g(x, y);
    if (t.a < 0.0) return -t.a + (double)t.b;
    return t.a * 2.0 + (double)t.b;
}
double wrap_field_is_cond(long y, double x) {
    IS t = ops.h(y, x);
    if (t.b < 0.0) return (double)t.a + -t.b;
    return (double)t.a + t.b;
}
Ops *gops = &ops;
Ops *pick(int i) { return i ? &ops : &ops; }
double wrap_d2_globptr(double x) {
    D2 t = gops->f(x, x + 1.0);
    if (t.a < 0.0) return -t.a + t.b;
    return t.a * 2.0 + t.b;
}
double wrap_d2_pick(double x, int i) {
    Ops *p = pick(i);
    D2 t = p->f(x, x + 1.0);
    if (t.a < 0.0) return -t.a + t.b;
    return t.a * 2.0 + t.b;
}
double wrap_sd_globptr(double x, long y) {
    SD t = gops->g(x, y);
    if (t.a < 0.0) return -t.a + (double)t.b;
    return t.a * 2.0 + (double)t.b;
}
double wrap_is_globptr(long y, double x) {
    IS t = gops->h(y, x);
    if (t.b < 0.0) return (double)t.a + -t.b;
    return (double)t.a + t.b;
}
D2 call_garr(double x, long i) { return garr[i & 1](x, x + 1.0); }
double call_garr2(double x, long i) { D2 t = garr[i & 1](x, x + 1.0); return t.a * 5.0 + t.b; }
double call_sarr(double x, long y) { SD t = sarr[y & 1](x, y + 5); return t.a * 2.0 + (double)t.b; }

D2 ret_d2_arg(d2fn p, double x) { return p(x, x + 1.0); }
SD ret_sd_arg(sdfn p, double x, long y) { return p(x, y + 5); }
IS ret_is_arg(isfn p, long y, double x) { return p(y + 5, x); }
double call_d2_arg(d2fn p, double x) { D2 t = p(x, x + 1.0); return t.a * 7.0 + t.b; }
double call_d2_arg_b(d2fn p, double x) { return p(x, x + 1.0).b + 3.0; }
double call_sd_arg(sdfn p, double x, long y) { SD t = p(x, y + 5); return t.a * 3.0 + (double)t.b; }
double call_is_arg(isfn p, long y, double x) { IS t = p(y + 5, x); return (double)t.a + t.b * 2.0; }
double call_is_arg_b(isfn p, long y, double x) { return p(y + 5, x).b * 3.0; }
double local_sd(double x, long y) {
    Ops o = { mkD2, mkSD, mkIS };
    SD t = o.g(x, y);
    if (t.a < 0.0) return -t.a + (double)t.b;
    return t.a * 2.0 + (double)t.b;
}
double local_is(long y, double x) {
    Ops o = { mkD2, mkSD, mkIS };
    IS t = o.h(y, x);
    if (t.b < 0.0) return (double)t.a + -t.b;
    return (double)t.a + t.b;
}
double idx_sd(double x, long y, long i) {
    sdfn a[2] = { mkSD, mkSD };
    SD t = a[i & 1](x, y);
    return t.a * 3.0 + (double)t.b;
}
double idx_is(long y, double x, long i) {
    isfn a[2] = { mkIS, mkIS };
    IS t = a[i & 1](y, x);
    return (double)t.a + t.b * 2.0;
}
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <math.h>
typedef struct { double a, b; } D2;
typedef struct { double a; long b; } SD;
typedef struct { long a; double b; } IS;
typedef D2 (*d2fn)(double, double);
typedef SD (*sdfn)(double, long);
typedef IS (*isfn)(long, double);
typedef D2 (*d2_1fn)(double);
typedef SD (*sd_1fn)(double);
typedef IS (*is_2fn)(long, double);
typedef double (*d_dl_fn)(double, long);
typedef double (*d_ld_fn)(long, double);
typedef double (*d_dll_fn)(double, long, long);
typedef double (*d_ldl_fn)(long, double, long);
typedef D2 (*ret_d2_fn)(d2fn, double);
typedef SD (*ret_sd_fn)(sdfn, double, long);
typedef IS (*ret_is_fn)(isfn, long, double);
static D2 mkD2(double x, double y) { D2 r = {x + 1.0, y + 2.0}; return r; }
static SD mkSD(double x, long y) { SD r = {x + 1.0, y + 2}; return r; }
static IS mkIS(long y, double x) { IS r = {y + 3, x + 4.0}; return r; }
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
    long ys[] = {0, 5, -3};
    double xs[] = {0.5, -1.25, 3.75};
    for (int k = 0; k < 3; k++) {
        long y = ys[k];
        double x = xs[k];
        d2_1fn of = GF(ho, "call_field", d2_1fn);
        d2_1fn rf = GF(hr, "call_field", d2_1fn);
        D2 a = of(x), b = rf(x);
        chk("call_field.a", a.a, b.a); chk("call_field.b", a.b, b.b);
        double (*o1)(double) = GF(ho, "call_field2", double (*)(double));
        double (*r1)(double) = GF(hr, "call_field2", double (*)(double));
        chk("call_field2", o1(x), r1(x));
        sd_1fn osd = GF(ho, "tail_field_sd", sd_1fn);
        sd_1fn rsd = GF(hr, "tail_field_sd", sd_1fn);
        SD s1 = osd(x), s2 = rsd(x);
        chk("tail_field_sd.a", s1.a, s2.a);
        chk("tail_field_sd.b", (double)s1.b, (double)s2.b);
        is_2fn ois = GF(ho, "tail_field_is", is_2fn);
        is_2fn ris = GF(hr, "tail_field_is", is_2fn);
        IS i1 = ois(y, x), i2 = ris(y, x);
        chk("tail_field_is.a", (double)i1.a, (double)i2.a);
        chk("tail_field_is.b", i1.b, i2.b);
        d_dl_fn ows = GF(ho, "wrap_field_sd_cond", d_dl_fn);
        d_dl_fn rws = GF(hr, "wrap_field_sd_cond", d_dl_fn);
        chk("wrap_field_sd_cond", ows(x, y), rws(x, y));
        d_ld_fn owi = GF(ho, "wrap_field_is_cond", d_ld_fn);
        d_ld_fn rwi = GF(hr, "wrap_field_is_cond", d_ld_fn);
        chk("wrap_field_is_cond", owi(y, x), rwi(y, x));
        d2fn og = GF(ho, "call_garr", d2fn), rg = GF(hr, "call_garr", d2fn);
        D2 c = og(x, 1), d = rg(x, 1);
        chk("call_garr.a", c.a, d.a); chk("call_garr.b", c.b, d.b);
        double (*o2)(double, long) = GF(ho, "call_garr2", double (*)(double, long));
        double (*r2)(double, long) = GF(hr, "call_garr2", double (*)(double, long));
        chk("call_garr2", o2(x, 0), r2(x, 0));
        double (*o3)(double, long) = GF(ho, "call_sarr", double (*)(double, long));
        double (*r3)(double, long) = GF(hr, "call_sarr", double (*)(double, long));
        chk("call_sarr", o3(x, y), r3(x, y));
        ret_d2_fn od = GF(ho, "ret_d2_arg", ret_d2_fn);
        ret_d2_fn rd = GF(hr, "ret_d2_arg", ret_d2_fn);
        D2 e = od(mkD2, x), f = rd(mkD2, x);
        chk("ret_d2_arg.a", e.a, f.a); chk("ret_d2_arg.b", e.b, f.b);
        ret_sd_fn os = GF(ho, "ret_sd_arg", ret_sd_fn);
        ret_sd_fn rs = GF(hr, "ret_sd_arg", ret_sd_fn);
        SD g = os(mkSD, x, y), h = rs(mkSD, x, y);
        chk("ret_sd_arg.a", g.a, h.a); chk("ret_sd_arg.b", (double)g.b, (double)h.b);
        ret_is_fn oi = GF(ho, "ret_is_arg", ret_is_fn);
        ret_is_fn ri = GF(hr, "ret_is_arg", ret_is_fn);
        IS u = oi(mkIS, y, x), v = ri(mkIS, y, x);
        chk("ret_is_arg.a", (double)u.a, (double)v.a); chk("ret_is_arg.b", u.b, v.b);
        double (*o4)(d2fn, double) = GF(ho, "call_d2_arg", double (*)(d2fn, double));
        double (*r4)(d2fn, double) = GF(hr, "call_d2_arg", double (*)(d2fn, double));
        chk("call_d2_arg", o4(mkD2, x), r4(mkD2, x));
        double (*o5)(d2fn, double) = GF(ho, "call_d2_arg_b", double (*)(d2fn, double));
        double (*r5)(d2fn, double) = GF(hr, "call_d2_arg_b", double (*)(d2fn, double));
        chk("call_d2_arg_b", o5(mkD2, x), r5(mkD2, x));
        double (*o6)(sdfn, double, long) = GF(ho, "call_sd_arg", double (*)(sdfn, double, long));
        double (*r6)(sdfn, double, long) = GF(hr, "call_sd_arg", double (*)(sdfn, double, long));
        chk("call_sd_arg", o6(mkSD, x, y), r6(mkSD, x, y));
        double (*o7)(isfn, long, double) = GF(ho, "call_is_arg", double (*)(isfn, long, double));
        double (*r7)(isfn, long, double) = GF(hr, "call_is_arg", double (*)(isfn, long, double));
        chk("call_is_arg", o7(mkIS, y, x), r7(mkIS, y, x));
        double (*o8)(isfn, long, double) = GF(ho, "call_is_arg_b", double (*)(isfn, long, double));
        double (*r8)(isfn, long, double) = GF(hr, "call_is_arg_b", double (*)(isfn, long, double));
        chk("call_is_arg_b", o8(mkIS, y, x), r8(mkIS, y, x));
        double (*o13)(double) = GF(ho, "wrap_d2_globptr", double (*)(double));
        double (*r13)(double) = GF(hr, "wrap_d2_globptr", double (*)(double));
        chk("wrap_d2_globptr", o13(x), r13(x));
        double (*o14)(double, int) = GF(ho, "wrap_d2_pick", double (*)(double, int));
        double (*r14)(double, int) = GF(hr, "wrap_d2_pick", double (*)(double, int));
        chk("wrap_d2_pick", o14(x, 1), r14(x, 1));
        double (*o15)(double, long) = GF(ho, "wrap_sd_globptr", double (*)(double, long));
        double (*r15)(double, long) = GF(hr, "wrap_sd_globptr", double (*)(double, long));
        chk("wrap_sd_globptr", o15(x, y), r15(x, y));
        double (*o16)(long, double) = GF(ho, "wrap_is_globptr", double (*)(long, double));
        double (*r16)(long, double) = GF(hr, "wrap_is_globptr", double (*)(long, double));
        chk("wrap_is_globptr", o16(y, x), r16(y, x));
        double (*o9)(double, long) = GF(ho, "local_sd", double (*)(double, long));
        double (*r9)(double, long) = GF(hr, "local_sd", double (*)(double, long));
        chk("local_sd", o9(x, y), r9(x, y));
        double (*o10)(long, double) = GF(ho, "local_is", double (*)(long, double));
        double (*r10)(long, double) = GF(hr, "local_is", double (*)(long, double));
        chk("local_is", o10(y, x), r10(y, x));
        d_dll_fn o11 = GF(ho, "idx_sd", d_dll_fn);
        d_dll_fn r11 = GF(hr, "idx_sd", d_dll_fn);
        chk("idx_sd", o11(x, y, 1), r11(x, y, 1));
        d_ldl_fn o12 = GF(ho, "idx_is", d_ldl_fn);
        d_ldl_fn r12 = GF(hr, "idx_is", d_ldl_fn);
        chk("idx_is", o12(y, x, 0), r12(y, x, 0));
    }
    printf("round18 %d total %d fail\n", total, fails);
    return fails ? 1 : 0;
}
'''


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round18_'))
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
