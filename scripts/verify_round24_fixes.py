"""
Regression checks for round twenty-four floating-point ABI and CFG fixes.

Covers:
  * inherited XMM0 return paths that must seed the missing incoming floating
    parameter (double and float select wrappers with later parameters);
  * SysV long double stack argument gaps when an unused middle long double
    must still reserve its 16-byte stack slot;
  * loop floating-point accumulation and conditional absolute accumulation
    that must stay double returns, including -fstack-protector-all;
  * CFG-based parameter discovery that must not invent scratch XMM arguments
    or drop incoming XMM values read only by a read-modify-write SSE op;
  * scalar incoming XMM0 arguments copied before an unrelated packed 128-bit
    reuse at -O3 must remain scalar.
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

FIXTURE = r'''#include <math.h>
#include <stdint.h>
#include <time.h>

double d_two_args(int c, double a) { return c ? a : 2.0; }
double d_ignored_second(int x, double a, double b) { (void)b; return x ? a : 4.5; }
float f_two_args(int c, float a) { return c ? a : 1.5f; }
long double ld_select3(int c, long double a, long double b, long double d) {
    (void)b;
    return c ? a : d;
}
long double ld_use3(int c, long double a, long double b, long double d) {
    if (c == 0) return a;
    if (c == 1) return b;
    return d;
}
double d_abs(double x) { return fabs(x); }
float f_abs(float x) { return fabsf(x); }
double d_abs_cond(int c, double x) { return c ? fabs(x) : x; }
double d_inherit_sin(int c, double a) { if (c) return a; return sin(a); }
float f_inherit_sinf(int c, float a) { if (c) return a; return sinf(a); }
double d_tail_sin(double x) { return sin(x); }
double d_tail_diff(time_t a, time_t b) { return difftime(a, b); }
double d_call_arr(const double *p, int n) {
    double s = 0;
    for (int i = 0; i < n; i++) s += p[i];
    return s;
}
double d_loop_select(const double *p, int n, double init) {
    double s = init;
    for (int i = 0; i < n; i++) s += (p[i] > 0 ? p[i] : -p[i]);
    return s;
}
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

typedef double (*fd2i)(int, double);
typedef double (*fd3i)(int, double, double);
typedef float (*ff2i)(int, float);
typedef float (*ff1)(float);
typedef double (*fd1)(double);
typedef double (*fd2)(int, double);
typedef float (*ff2)(int, float);
typedef double (*fdiff)(time_t, time_t);
typedef long double (*fld4)(int, long double, long double, long double);
typedef double (*farr)(const double *, int);
typedef double (*floop)(const double *, int, double);

static int checks, bad;

static int eqd(double a, double b) {
    if (a == b) return 1;
    double d = a - b; if (d < 0) d = -d;
    return d <= 1e-12 * (1.0 + (a < 0 ? -a : a) + (b < 0 ? -b : b));
}
static int eqld(long double a, long double b) {
    if (a == b) return 1;
    long double d = a - b; if (d < 0) d = -d;
    return d <= 1e-15L * (1.0L + (a < 0 ? -a : a) + (b < 0 ? -b : b));
}
static void chkd(const char *name, double got, double want) {
    checks++;
    if (!eqd(got, want)) { bad++; printf("BAD %s got=%.17g want=%.17g\n", name, got, want); }
}
static void chkf(const char *name, float got, float want) {
    checks++;
    if (!eqf(got, want)) { bad++; printf("BAD %s got=%.9g want=%.9g\n", name, (double)got, (double)want); }
}
static void chkld(const char *name, long double got, long double want) {
    checks++;
    if (!eqld(got, want)) { bad++; printf("BAD %s got=%.17Lg want=%.17Lg\n", name, got, want); }
}

int main(int argc, char **argv) {
    void *ho = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    void *hr = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!ho || !hr) { printf("DLFAIL %s\n", dlerror()); return 2; }

    fd2i o_d2 = dlsym(ho, "d_two_args"), r_d2 = dlsym(hr, "d_two_args");
    fd3i o_di = dlsym(ho, "d_ignored_second"), r_di = dlsym(hr, "d_ignored_second");
    ff2i o_f2 = dlsym(ho, "f_two_args"), r_f2 = dlsym(hr, "f_two_args");
    fld4 o_ld3 = dlsym(ho, "ld_select3"), r_ld3 = dlsym(hr, "ld_select3");
    fld4 o_ldu = dlsym(ho, "ld_use3"), r_ldu = dlsym(hr, "ld_use3");
    fd1 o_da = dlsym(ho, "d_abs"), r_da = dlsym(hr, "d_abs");
    ff1 o_fa = dlsym(ho, "f_abs"), r_fa = dlsym(hr, "f_abs");
    fd2 o_dc = dlsym(ho, "d_abs_cond"), r_dc = dlsym(hr, "d_abs_cond");
    fd2 o_is = dlsym(ho, "d_inherit_sin"), r_is = dlsym(hr, "d_inherit_sin");
    ff2 o_isf = dlsym(ho, "f_inherit_sinf"), r_isf = dlsym(hr, "f_inherit_sinf");
    fd1 o_ts = dlsym(ho, "d_tail_sin"), r_ts = dlsym(hr, "d_tail_sin");
    fdiff o_td = dlsym(ho, "d_tail_diff"), r_td = dlsym(hr, "d_tail_diff");
    farr o_ca = dlsym(ho, "d_call_arr"), r_ca = dlsym(hr, "d_call_arr");
    floop o_ls = dlsym(ho, "d_loop_select"), r_ls = dlsym(hr, "d_loop_select");
    if (!o_d2 || !r_d2 || !o_di || !r_di || !o_f2 || !r_f2 ||
        !o_ld3 || !r_ld3 || !o_ldu || !r_ldu || !o_da || !r_da ||
        !o_fa || !r_fa || !o_dc || !r_dc || !o_ca || !r_ca ||
        !o_is || !r_is || !o_isf || !r_isf || !o_ts || !r_ts ||
        !o_td || !r_td || !o_ls || !r_ls) {
        printf("missing core symbol\n"); return 3;
    }

    double ds[] = {-3.75, -1.0, 0.0, 1.25, 40.0};
    float fs[] = {-3.75f, -1.0f, 0.0f, 1.25f, 40.0f};
    for (int c = -1; c <= 2; c++) {
        for (int i = 0; i < 5; i++) {
            char nm[64];
            snprintf(nm, sizeof nm, "d_two_args[%d,%d]", c, i);
            chkd(nm, r_d2(c, ds[i]), o_d2(c, ds[i]));
            snprintf(nm, sizeof nm, "d_ignored_second[%d,%d]", c, i);
            chkd(nm, r_di(c, ds[i], ds[(i + 1) % 5]), o_di(c, ds[i], ds[(i + 1) % 5]));
            snprintf(nm, sizeof nm, "f_two_args[%d,%d]", c, i);
            chkf(nm, r_f2(c, fs[i]), o_f2(c, fs[i]));
            snprintf(nm, sizeof nm, "d_abs_cond[%d,%d]", c, i);
            chkd(nm, r_dc(c, ds[i]), o_dc(c, ds[i]));
            snprintf(nm, sizeof nm, "d_inherit_sin[%d,%d]", c, i);
            chkd(nm, r_is(c, ds[i]), o_is(c, ds[i]));
            snprintf(nm, sizeof nm, "f_inherit_sinf[%d,%d]", c, i);
            chkf(nm, r_isf(c, fs[i]), o_isf(c, fs[i]));
        }
        for (int i = 0; i < 5; i++) for (int j = 0; j < 5; j++) for (int k = 0; k < 5; k++) {
            if (i > 1 || (i == 1 && j > 1)) continue;
            long double a = (long double)ds[i];
            long double b = (long double)ds[j] * 2.0L;
            long double d = (long double)ds[k] * 3.0L;
            char nm[64];
            snprintf(nm, sizeof nm, "ld_select3[%d,%d,%d,%d]", c, i, j, k);
            chkld(nm, r_ld3(c, a, b, d), o_ld3(c, a, b, d));
            snprintf(nm, sizeof nm, "ld_use3[%d,%d,%d,%d]", c, i, j, k);
            chkld(nm, r_ldu(c, a, b, d), o_ldu(c, a, b, d));
        }
    }
    for (int i = 0; i < 5; i++) {
        char nm[64];
        snprintf(nm, sizeof nm, "d_abs[%d]", i);
        chkd(nm, r_da(ds[i]), o_da(ds[i]));
        snprintf(nm, sizeof nm, "f_abs[%d]", i);
        chkf(nm, r_fa(fs[i]), o_fa(fs[i]));
        snprintf(nm, sizeof nm, "d_tail_sin[%d]", i);
        chkd(nm, r_ts(ds[i]), o_ts(ds[i]));
    }
    time_t tvals[4][2] = {{100, 40}, {0, 0}, {-5, 7}, {1000000000, 999999999}};
    for (int i = 0; i < 4; i++) {
        char nm[64];
        snprintf(nm, sizeof nm, "d_tail_diff[%d]", i);
        chkd(nm, (double)r_td(tvals[i][0], tvals[i][1]),
             (double)o_td(tvals[i][0], tvals[i][1]));
    }
    double arr[6] = {-1.5, 2.25, -3.0, 4.5, 0.0, -7.125};
    for (int n = 0; n <= 6; n++) {
        char nm[64];
        snprintf(nm, sizeof nm, "d_call_arr[%d]", n);
        chkd(nm, r_ca(arr, n), o_ca(arr, n));
        double inits[] = {-2.5, 0.0, 1.25};
        for (int j = 0; j < 3; j++) {
            snprintf(nm, sizeof nm, "d_loop_select[%d,%d]", n, j);
            chkd(nm, r_ls(arr, n, inits[j]), o_ls(arr, n, inits[j]));
        }
    }
    printf("round24 %d checks %d bad\n", checks, bad);
    return bad != 0;
}
'''

SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_',
    '__do_global_', '_fini_', '_init_',
)


def eqf(a: float, b: float) -> bool:
    if a == b:
        return True
    d = abs(a - b)
    return d <= 1e-6 * (1.0 + abs(a) + abs(b))


# The C harness needs an eqf helper before chkf.
HARNESS = HARNESS.replace(
    'static void chkf(const char *name, float got, float want) {',
    'static int eqf(float a, float b) {\n'
    '    if (a == b) return 1;\n'
    '    float d = a - b; if (d < 0) d = -d;\n'
    '    return d <= 1e-6f * (1.0f + (a < 0 ? -a : a) + (b < 0 ? -b : b));\n'
    '}\n'
    'static void chkf(const char *name, float got, float want) {'
)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def count_params(em: Path, name: str):
    for c in sorted(em.glob(name + '_*.c')):
        text = c.read_text(errors='replace')
        m = re.search(r'^[^\n;]*\b' + re.escape(name) + r'\(([^)]*)\)\s*\{',
                      text, re.M)
        if not m:
            continue
        body = m.group(1).strip()
        if not body:
            return 0, text, m.group(0)
        return body.count(',') + 1, text, m.group(0)
    return None, '', ''


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round24_'))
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
            for opt in ('O0', 'O1', 'O2', 'O3', 'Os'):
                tag = ('ssp-all' if ssp else 'no-ssp') + '_' + opt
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
                          env=env, timeout=240, cwd=ROOT)
                if dec.returncode:
                    print('DECOMP FAIL', tag, dec.stderr[:1500])
                    return 1

                expectations = {
                    'd_two_args': (2, 2),
                    'd_ignored_second': (2, 3),
                    'f_two_args': (2, 2),
                    'ld_select3': (4, 12 if (ssp and opt == 'O0') else 4),
                    'ld_use3': (4, 12 if (ssp and opt == 'O0') else 4),
                    'd_abs': (1, 1),
                    'f_abs': (1, 1),
                    'd_abs_cond': (2, 2),
                    'd_inherit_sin': (2, 2),
                    'f_inherit_sinf': (2, 2),
                    'd_tail_sin': (1, 1),
                    'd_tail_diff': (2, 2),
                    'd_call_arr': (2, 2),
                    'd_loop_select': (3, 3),
                }
                for fname, (lo, hi) in expectations.items():
                    nparams, text, decl = count_params(em, fname)
                    if nparams is None or not (lo <= nparams <= hi):
                        print('SIGNATURE FAIL', tag, fname,
                              'params', nparams, 'decl', decl)
                        failed += 1
                    if 'br_v16' in text and fname == 'd_loop_select':
                        print('VECTOR PARAM FAIL', tag, fname)
                        failed += 1
                    if fname in ('d_tail_sin', 'd_tail_diff') \
                            and nparams is not None and nparams > 2:
                        print('TAIL PHANTOM PARAM FAIL', tag, fname)
                        failed += 1
                    if fname in ('ld_select3', 'ld_use3') \
                            and text.count('long double') < 3:
                        print('LONG DOUBLE FAIL', tag, fname)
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
                if q.returncode != 0 or badl:
                    failed += max(1, len(badl))
        print('round24 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
