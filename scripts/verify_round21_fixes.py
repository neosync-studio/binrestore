"""
Regression checks for round twenty-one complex/thunk/stack-protector fixes.

Covers:
  * complex libc entry points (cexp/cexpf/cpow/cabs/carg/creal/cimag/clog/
    csqrt/conj) and mixed complex/integer/long-double arguments;
  * complex, long-double and unsigned __int128 stack arguments beyond the
    register capacity;
  * direct code and GOT loads selected by conditional branches or stored in
    function-pointer tables;
  * nested local tail-jump thunks, PLT thunks and indirection through a GOT
    slot for an external libc function;
  * XMM write freezing when a register alias is overwritten while another
    instruction still reads the old complex result;
  * scalar bitwise masks (andpd/andps/xorps family) keep 32/64-bit XMM width
    instead of being widened to 128 bits, preserving double/float returns
    under -fstack-protector-all;
  * weak undefined ELF imports are declared __attribute__((weak)) so stripped
    binaries whose _init references __gmon_start__ still link cleanly.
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

double complex lc_exp(double complex z) { return cexp(z) * 2.0 + z; }
float complex lc_expf(float complex z) { return cexpf(z) * 2.0f + z; }
double complex lc_pow(double complex a, double complex b) { return cpow(a, b) + a - b; }
float complex lc_powf(float complex a, float complex b) { return cpowf(a, b) + a - b; }
double lc_abs(double complex z) { return cabs(z) + carg(z) + creal(z) * 2.0 + cimag(z); }
float lc_absf(float complex z) { return cabsf(z) + cargf(z) + crealf(z) * 2.0f + cimagf(z); }
double complex lc_clog(double complex z) { return clog(z) + csqrt(z) + conj(z); }
float complex lc_clogf(float complex z) { return clogf(z) + csqrtf(z) + conjf(z); }

double complex mix_cd(int a, double complex z, long b, double complex w, double s) {
    double complex r = z * w + z + w;
    return r * (double)a + (double)b + s;
}
float complex mix_cf(int a, float complex z, long b, float complex w, float s) {
    float complex r = z * w + z + w;
    return r * (float)a + (float)b + s;
}
double complex mix_many(int a, double complex z0, double complex z1, double complex z2, double complex z3, double s, int b) {
    return z0 + z1 * 2.0 + z2 * 3.0 + z3 * 4.0 + s + a + b;
}
long double ld_mix(int a, long double x, int b, long double y, double s) {
    return x * 2.0L + y * (long double)(a + b) + (long double)s;
}
unsigned __int128 u_many(unsigned __int128 a, unsigned __int128 b, long c, unsigned __int128 d, unsigned __int128 e) {
    return a ^ (b >> 17) ^ (d << 5) ^ (e >> 3) ^ (unsigned __int128)c;
}

typedef double complex (*mixfn)(int, double complex, long, double complex, double);
double complex mix_one(int a, double complex z, long b, double complex w, double s) { return mix_cd(a, z, b, w, s); }
static double complex mix2(int a, double complex z, long b, double complex w, double s) { return z * 1.5 + w * (double)a + (double)b - s; }
static mixfn tab_mix[2] = { mix_one, mix2 };
double complex tail_mix(int k, int a, double complex z, long b, double complex w, double s) { return tab_mix[k & 1](a, z, b, w, s); }
double complex cond_mix(int c, int a, double complex z, long b, double complex w, double s) { mixfn f = c ? mix_one : mix2; return f(a, z, b, w, s); }

static __attribute__((noinline)) double loc_base(double x) { return x * 3.0 + 1.5; }
static __attribute__((noinline)) double loc_alias1(double x) { return loc_base(x); }
static __attribute__((noinline)) double loc_alias2(double x) { return loc_alias1(x); }
static __attribute__((noinline)) double ext_thunk(double x) { return fabs(x); }
typedef double (*dfn)(double);
static dfn dtab[4] = { loc_base, loc_alias1, loc_alias2, ext_thunk };
double call_dtab(int i, double x) { return dtab[(unsigned)i & 3](x); }
double cond_dtab(int c, double x) { dfn f = c ? loc_alias1 : loc_alias2; return f(x); }
double cond_ext(int c, double x) { dfn f = c ? ext_thunk : fabs; return f(x); }
static __attribute__((noinline)) float ext_thunkf(float x) { return fabsf(x); }
typedef float (*ffn)(float);
float cond_extf(int c, float x) { ffn f = c ? ext_thunkf : fabsf; return f(x); }
double direct_thunk(double x) { return loc_alias2(x); }
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <complex.h>
#include <stdio.h>
#include <stdint.h>
typedef double complex CD;
typedef float complex CF;
typedef struct { uint64_t lo, hi; } U128;
static int bad, total;
static int eqd(double a,double b){ return fabs(a-b) <= 1e-8*fabs(b)+1e-8; }
static int eqf(float a,float b){ return fabsf(a-b) <= 1e-5f*fabsf(b)+1e-5f; }
static void chkc(const char*n,CD a,CD b){ total+=2; if(!eqd(creal(a),creal(b))||!eqd(cimag(a),cimag(b))){printf("bad %s %.17g,%.17g vs %.17g,%.17g\n",n,creal(a),cimag(a),creal(b),cimag(b));bad++;} }
static void chkcf(const char*n,CF a,CF b){ total+=2; if(!eqf(crealf(a),crealf(b))||!eqf(cimagf(a),cimagf(b))){printf("bad %s %.9g,%.9g vs %.9g,%.9g\n",n,crealf(a),cimagf(a),crealf(b),cimagf(b));bad++;} }
static void chkd(const char*n,double a,double b){ total++; if(!eqd(a,b)){printf("bad %s %.17g %.17g\n",n,a,b);bad++;} }
static void chkf(const char*n,float a,float b){ total++; if(!eqf(a,b)){printf("bad %s %.9g %.9g\n",n,a,b);bad++;} }
static void chkl(const char*n,long double a,long double b){ total++; if(fabsl(a-b)>1e-10L*fabsl(b)+1e-10L){printf("bad %s %.17Lg %.17Lg\n",n,a,b);bad++;} }
static void chku(const char*n,U128 a,U128 b){ total++; if(a.lo!=b.lo||a.hi!=b.hi){printf("bad %s %llx:%llx %llx:%llx\n",n,(unsigned long long)a.lo,(unsigned long long)a.hi,(unsigned long long)b.lo,(unsigned long long)b.hi);bad++;} }
int main(int ac,char**av){
 void *o=dlopen(av[1],RTLD_NOW), *r=dlopen(av[2],RTLD_NOW); if(!o||!r){puts(dlerror());return 2;}
 for(int k=0;k<3;k++){
  CD z = (0.4+k*0.3) + I*(0.7-k*0.2); CF zf = (float)creal(z) + I*(float)cimag(z);
  CD w = (-0.9+k*0.25) + I*(0.3+k*0.15); CF wf = (float)creal(w) + I*(float)cimag(w);
  CD (*oe)(CD)=dlsym(o,"lc_exp"), (*re)(CD)=dlsym(r,"lc_exp"); chkc("lc_exp",oe(z),re(z));
  CF (*oef)(CF)=dlsym(o,"lc_expf"), (*ref)(CF)=dlsym(r,"lc_expf"); chkcf("lc_expf",oef(zf),ref(zf));
  CD (*op)(CD,CD)=dlsym(o,"lc_pow"), (*rp)(CD,CD)=dlsym(r,"lc_pow"); chkc("lc_pow",op(z,w),rp(z,w));
  CF (*opf)(CF,CF)=dlsym(o,"lc_powf"), (*rpf)(CF,CF)=dlsym(r,"lc_powf"); chkcf("lc_powf",opf(zf,wf),rpf(zf,wf));
  double (*oa)(CD)=dlsym(o,"lc_abs"), (*ra)(CD)=dlsym(r,"lc_abs"); chkd("lc_abs",oa(z),ra(z));
  float (*oaf)(CF)=dlsym(o,"lc_absf"), (*raf)(CF)=dlsym(r,"lc_absf"); chkf("lc_absf",oaf(zf),raf(zf));
  CD (*ocl)(CD)=dlsym(o,"lc_clog"), (*rcl)(CD)=dlsym(r,"lc_clog"); chkc("lc_clog",ocl(z),rcl(z));
  CF (*oclf)(CF)=dlsym(o,"lc_clogf"), (*rclf)(CF)=dlsym(r,"lc_clogf"); chkcf("lc_clogf",oclf(zf),rclf(zf));
  int a=k-1; long b=k*3+2; double s=0.25*k-0.5; float sf=(float)s;
  CD (*om)(int,CD,long,CD,double)=dlsym(o,"mix_cd"), (*rm)(int,CD,long,CD,double)=dlsym(r,"mix_cd"); chkc("mix_cd",om(a,z,b,w,s),rm(a,z,b,w,s));
  CF (*omf)(int,CF,long,CF,float)=dlsym(o,"mix_cf"), (*rmf)(int,CF,long,CF,float)=dlsym(r,"mix_cf"); chkcf("mix_cf",omf(a,zf,b,wf,sf),rmf(a,zf,b,wf,sf));
  CD (*omm)(int,CD,CD,CD,CD,double,int)=dlsym(o,"mix_many"), (*rmm)(int,CD,CD,CD,CD,double,int)=dlsym(r,"mix_many"); chkc("mix_many",omm(a,z,w,z,w,s,b),rmm(a,z,w,z,w,s,b));
  long double (*olm)(int,long double,int,long double,double)=dlsym(o,"ld_mix"), (*rlm)(int,long double,int,long double,double)=dlsym(r,"ld_mix"); chkl("ld_mix",olm(a,0.5L+k,b,1.25L+k*0.5L,s),rlm(a,0.5L+k,b,1.25L+k*0.5L,s));
  U128 (*oum)(U128,U128,long,U128,U128)=dlsym(o,"u_many"), (*rum)(U128,U128,long,U128,U128)=dlsym(r,"u_many");
  U128 ua={0x1111111111111111ULL*(k+1),0x2222222222222222ULL*(k+2)}, ub={0x3333333333333333ULL+k,0x4444444444444444ULL+k}, ud={0x5555555555555555ULL+k,0x6666666666666666ULL+k}, ue={0x7777777777777777ULL+k,0x8888888888888888ULL+k}; chku("u_many",oum(ua,ub,b,ud,ue),rum(ua,ub,b,ud,ue));
  for(int cc=0;cc<2;cc++){
   CD (*ot)(int,int,CD,long,CD,double)=dlsym(o,"tail_mix"), (*rt)(int,int,CD,long,CD,double)=dlsym(r,"tail_mix"); chkc("tail_mix",ot(cc,a,z,b,w,s),rt(cc,a,z,b,w,s));
   CD (*oc)(int,int,CD,long,CD,double)=dlsym(o,"cond_mix"), (*rc)(int,int,CD,long,CD,double)=dlsym(r,"cond_mix"); chkc("cond_mix",oc(cc,a,z,b,w,s),rc(cc,a,z,b,w,s));
   for(int ii=-5;ii<8;ii++){
    double x=-2.3+ii*0.7;
    double (*od)(int,double)=dlsym(o,"call_dtab"), (*rd)(int,double)=dlsym(r,"call_dtab"); chkd("call_dtab",od(ii,x),rd(ii,x));
   }
   double (*ocd)(int,double)=dlsym(o,"cond_dtab"), (*rcd)(int,double)=dlsym(r,"cond_dtab"); chkd("cond_dtab",ocd(cc,-1.25),rcd(cc,-1.25));
   double (*oce)(int,double)=dlsym(o,"cond_ext"), (*rce)(int,double)=dlsym(r,"cond_ext"); chkd("cond_ext",oce(cc,-2.5),rce(cc,-2.5));
   double (*odt)(double)=dlsym(o,"direct_thunk"), (*rdt)(double)=dlsym(r,"direct_thunk"); chkd("direct_thunk",odt(-3.75),rdt(-3.75));
   float (*ocef)(int,float)=dlsym(o,"cond_extf"), (*rcef)(int,float)=dlsym(r,"cond_extf"); chkf("cond_extf",ocef(cc,-2.5f),rcef(cc,-2.5f));
  }
 }
 printf("hunt50 %d total %d fail\n",total,bad); return bad?1:0;
}
'''

API_PREFIXES = (
    'lc_exp', 'lc_abs', 'lc_clog', 'mix_cd', 'mix_cf', 'mix_many',
    'ld_mix', 'u_many', 'tail_mix', 'cond_mix', 'call_dtab',
    'cond_dtab', 'cond_ext', 'cond_extf', 'direct_thunk',
)
SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_',
    '__do_global_', '_fini_', '_init_',
)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round21_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        (td / 'h.c').write_text(HARNESS)
        q = run(['gcc', '-O2', '-o', str(td / 'h'), str(td / 'h.c'), '-ldl', '-lm'])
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
