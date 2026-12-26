"""
Regression checks for round twenty complex/long-double/128-bit wrapper and
conditional dispatch recovery fixes.

Covers:
  * complex libc entry points (cexp/cexpf and relatives) keep their real
    SysV complex ABI instead of being emitted as scalar double calls;
  * indirect calls returning unsigned __int128 use a 128-bit function-pointer
    cast and preserve both RAX and RDX;
  * two-operand imul reads are included in target argument probing so
    conditional/table u128 helpers resolve consistently;
  * conditional function pointers selected through cmov, if/else merge slots
    and stored table bases recover their targets for both calls and tail
    calls, including stripped binaries;
  * stripped code globals use discovered sub_<addr> names and discovered
    function sizes feed ABI probes (complex helper __muldc3 bounds);
  * XMM parameter width probing ignores calls that run after the incoming
    register was already overwritten (complex float helper spill paths);
  * 80-bit x87 stores into pending outgoing stack slots update the pushed
    argument halves (long double wrapper under stack protector at -Os).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r'''#include <complex.h>
#include <math.h>
typedef long double (*ldfn)(long double, long double);
static long double ldadd(long double x, long double y) { return x + y * 2.0L; }
static long double ldmul(long double x, long double y) { return x * y - 1.0L; }
static ldfn tab_ld[2] = { ldadd, ldmul };
long double tail_ld(long double x, long double y, long i) { return tab_ld[i & 1](x, y); }
long double wrap_ld(long double x, long double y, long i) { long double t = tab_ld[i & 1](x, y); return t + sinl(x); }
long double cond_ld(long double x, long double y, int c) { ldfn f = c ? ldadd : ldmul; return f(x, y); }

typedef double _Complex (*cdfn)(double _Complex, double _Complex);
static double _Complex cdadd(double _Complex a, double _Complex b) { return a + b * 2.0; }
static double _Complex cdmul(double _Complex a, double _Complex b) { return a * b - 1.0; }
static cdfn tab_cd[2] = { cdadd, cdmul };
double _Complex tail_cd(double _Complex a, double _Complex b, long i) { return tab_cd[i & 1](a, b); }
double _Complex wrap_cd(double _Complex a, double _Complex b, long i) { double _Complex t = tab_cd[i & 1](a, b); return t + cexp(a); }
double _Complex cond_cd(double _Complex a, double _Complex b, int c) { cdfn f = c ? cdadd : cdmul; return f(a, b); }

typedef float _Complex (*cffn)(float _Complex, float _Complex);
static float _Complex cfadd(float _Complex a, float _Complex b) { return a + b * 2.0f; }
static float _Complex cfmul(float _Complex a, float _Complex b) { return a * b - 1.0f; }
static cffn tab_cf[2] = { cfadd, cfmul };
float _Complex tail_cf(float _Complex a, float _Complex b, long i) { return tab_cf[i & 1](a, b); }
float _Complex wrap_cf(float _Complex a, float _Complex b, long i) { float _Complex t = tab_cf[i & 1](a, b); return t + cexpf(a); }
float _Complex cond_cf(float _Complex a, float _Complex b, int c) { cffn f = c ? cfadd : cfmul; return f(a, b); }

typedef unsigned __int128 (*u128fn)(unsigned __int128, unsigned __int128);
static unsigned __int128 uadd(unsigned __int128 a, unsigned __int128 b) { return a + b * 3; }
static unsigned __int128 umul(unsigned __int128 a, unsigned __int128 b) { return a * b - 1; }
static u128fn tab_u128[2] = { uadd, umul };
unsigned __int128 tail_u128(unsigned __int128 a, unsigned __int128 b, long i) { return tab_u128[i & 1](a, b); }
unsigned __int128 wrap_u128(unsigned __int128 a, unsigned __int128 b, long i) { unsigned __int128 t = tab_u128[i & 1](a, b); return t + a; }
unsigned __int128 cond_u128(unsigned __int128 a, unsigned __int128 b, int c) { u128fn f = c ? uadd : umul; return f(a, b); }
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <stdint.h>
typedef struct { double re, im; } CD;
typedef struct { float re, im; } CF;
typedef struct { uint64_t lo, hi; } U128;
typedef struct { long double v; } LD;
static int bad, total;
static void chkl(const char *n, long double a, long double b){ total++; if (fabsl(a-b) > 1e-12L*fabsl(b)+1e-12L) { printf("bad %s %.17Lg %.17Lg\n",n,a,b); bad++; } }
static void chkd(const char *n, double a, double b){ total++; if (fabs(a-b) > 1e-9*fabs(b)+1e-9) { printf("bad %s %.17g %.17g\n",n,a,b); bad++; } }
static void chkf(const char *n, float a, float b){ total++; if (fabsf(a-b) > 1e-5f*fabsf(b)+1e-5f) { printf("bad %s %.9g %.9g\n",n,a,b); bad++; } }
static void chku(const char *n, U128 a, U128 b){ total++; if (a.lo!=b.lo || a.hi!=b.hi) { printf("bad %s %llx:%llx %llx:%llx\n",n,(unsigned long long)a.lo,(unsigned long long)a.hi,(unsigned long long)b.lo,(unsigned long long)b.hi); bad++; } }
int main(int ac, char **av){
 void *o=dlopen(av[1],RTLD_NOW), *r=dlopen(av[2],RTLD_NOW); if(!o||!r){puts(dlerror());return 2;}
 for(int i=0;i<2;i++){
  for(int k=0;k<3;k++){ long double x=k*0.5L+0.25L,y=k*0.25L+1.5L;
   LD (*o1)(long double,long double,long)=dlsym(o,"tail_ld"), (*r1)(long double,long double,long)=dlsym(r,"tail_ld"); chkl("tail_ld",o1(x,y,i).v,r1(x,y,i).v);
   LD (*o2)(long double,long double,long)=dlsym(o,"wrap_ld"), (*r2)(long double,long double,long)=dlsym(r,"wrap_ld"); chkl("wrap_ld",o2(x,y,i).v,r2(x,y,i).v);
   LD (*o3)(long double,long double,int)=dlsym(o,"cond_ld"), (*r3)(long double,long double,int)=dlsym(r,"cond_ld"); chkl("cond_ld",o3(x,y,i).v,r3(x,y,i).v);
   CD a={k*0.5+0.1,k*0.25-0.2}, b={k*0.75+1.0,k*0.5+0.3};
   CD (*o4)(CD,CD,long)=dlsym(o,"tail_cd"), (*r4)(CD,CD,long)=dlsym(r,"tail_cd"); CD ra=o4(a,b,i), rb=r4(a,b,i); chkd("tail_cd.re",ra.re,rb.re); chkd("tail_cd.im",ra.im,rb.im);
   CD (*o5)(CD,CD,long)=dlsym(o,"wrap_cd"), (*r5)(CD,CD,long)=dlsym(r,"wrap_cd"); ra=o5(a,b,i); rb=r5(a,b,i); chkd("wrap_cd.re",ra.re,rb.re); chkd("wrap_cd.im",ra.im,rb.im);
   CD (*o6)(CD,CD,int)=dlsym(o,"cond_cd"), (*r6)(CD,CD,int)=dlsym(r,"cond_cd"); ra=o6(a,b,i); rb=r6(a,b,i); chkd("cond_cd.re",ra.re,rb.re); chkd("cond_cd.im",ra.im,rb.im);
   CF fa={(float)(k*0.5+0.1),(float)(k*0.25-0.2)}, fb={(float)(k*0.75+1.0),(float)(k*0.5+0.3)};
   CF (*o7)(CF,CF,long)=dlsym(o,"tail_cf"), (*r7)(CF,CF,long)=dlsym(r,"tail_cf"); CF qa=o7(fa,fb,i), qb=r7(fa,fb,i); chkf("tail_cf.re",qa.re,qb.re); chkf("tail_cf.im",qa.im,qb.im);
   CF (*o8)(CF,CF,long)=dlsym(o,"wrap_cf"), (*r8)(CF,CF,long)=dlsym(r,"wrap_cf"); qa=o8(fa,fb,i); qb=r8(fa,fb,i); chkf("wrap_cf.re",qa.re,qb.re); chkf("wrap_cf.im",qa.im,qb.im);
   CF (*o9)(CF,CF,int)=dlsym(o,"cond_cf"), (*r9)(CF,CF,int)=dlsym(r,"cond_cf"); qa=o9(fa,fb,i); qb=r9(fa,fb,i); chkf("cond_cf.re",qa.re,qb.re); chkf("cond_cf.im",qa.im,qb.im);
   U128 ua={0x123456789abcdefULL + (unsigned)k, 0x1111111111111111ULL * (k+1)}, ub={0x0fedcba987654321ULL - (unsigned)k, 0x2222222222222222ULL * (k+1)};
   U128 (*o10)(U128,U128,long)=dlsym(o,"tail_u128"), (*r10)(U128,U128,long)=dlsym(r,"tail_u128"); U128 ura=o10(ua,ub,i), urb=r10(ua,ub,i); chku("tail_u128",ura,urb);
   U128 (*o11)(U128,U128,long)=dlsym(o,"wrap_u128"), (*r11)(U128,U128,long)=dlsym(r,"wrap_u128"); ura=o11(ua,ub,i); urb=r11(ua,ub,i); chku("wrap_u128",ura,urb);
   U128 (*o12)(U128,U128,int)=dlsym(o,"cond_u128"), (*r12)(U128,U128,int)=dlsym(r,"cond_u128"); ura=o12(ua,ub,i); urb=r12(ua,ub,i); chku("cond_u128",ura,urb);
  }
 }
 printf("round20 %d total %d fail\n", total, bad); return bad?1:0;
}
'''

API_PREFIXES = (
    'tail_ld', 'wrap_ld', 'cond_ld',
    'tail_cd', 'wrap_cd', 'cond_cd',
    'tail_cf', 'wrap_cf', 'cond_cf',
    'tail_u128', 'wrap_u128', 'cond_u128',
)
SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_',
    '__do_global_', '_fini_', '_init_',
)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round20_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        (td / 'h.c').write_text(HARNESS)
        q = run(['gcc', '-O1', '-o', str(td / 'h'), str(td / 'h.c'), '-ldl', '-lm'])
        if q.returncode:
            print(q.stderr[:3000])
            return 1
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + env.get('PYTHONPATH', '')
        failed = 0
        for stripped in (False, True):
            mode = 'strip' if stripped else 'sym'
            for ssp in (False, True):
                vname = 'ssp-all' if ssp else 'no-ssp'
                for opt in ('O0', 'O1', 'O2', 'O3', 'Os'):
                    tag = f'{mode}_{vname}_{opt}'
                    lib = td / f'{tag}.so'
                    cmd = ['gcc', f'-{opt}', '-fPIC', '-shared',
                           '-fstack-protector-all' if ssp else '-fno-stack-protector',
                           '-o', str(lib), str(td / 'fixture.c'), '-lm']
                    q = run(cmd)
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
                        if c.name.startswith(SKIP_PREFIXES):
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
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
