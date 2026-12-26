"""
Regression checks for round sixteen stack-canary float-return probes and
register-exhausted SysV aggregate arguments.

Covers:
  * direct calls from stack-protector-all float/double wrappers to local
    callees whose epilogue compares the fs:0x28 canary in RAX; the canary
    scratch write must not overwrite the probe's XMM0 return classification;
  * secondary wrappers that add to the recovered float result, which catches
    dropped call results and wrong cross-file return prototypes;
  * mixed and register-exhausted SysV aggregate arguments (16-byte INTEGER+SSE
    structs after all integer registers are used, two-integer structs after
    five integer arguments, two-SSE structs after all eight XMM registers,
    nine float arguments spilling to the stack);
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
#include <stdarg.h>
typedef struct { long a; double b; } LD;
typedef struct { double a; double b; } D2;
typedef struct { double a; long b; } DL;
typedef struct { long a, b; } L2;
typedef struct { float a, b, c; } F3;
typedef struct { long a; long b; long c; } L3;

double exLD(long a,long b,long c,long d,long e, LD v, double z) {
    return v.a * 3 + v.b * z + a + b + c + d + e;
}
double exLD6(long a,long b,long c,long d,long e,long f, LD v, double z) {
    return v.a * 3 + v.b * z + a + b + c + d + e + f;
}
double exL2(long a,long b,long c,long d,long e, L2 v) {
    return v.a * 5 + v.b * 7 + a + b + c + d + e;
}
double exD2(double a,double b,double c,double d,double e,double f,double g,double h, D2 v) {
    return v.a * 5 + v.b * 7 + a + b + c + d + e + f + g + h;
}
double wLD(long x) {
    LD v = {x + 1, x * 0.5 + 2.0};
    return exLD(1,2,3,4,5,v,1.5);
}
double wLD6(long x) {
    LD v = {x + 1, x * 0.5 + 2.0};
    return exLD6(1,2,3,4,5,6,v,1.5);
}
double wL2(long x) {
    L2 v = {x + 1, x + 9};
    return exL2(1,2,3,4,5,v);
}
double wD2(double x) {
    D2 v = {x + 1.0, x + 9.0};
    return exD2(1.0,2.0,3.0,4.0,5.0,6.0,7.0,8.0,v);
}
double callwD2(double x) { return wD2(x) + 1.0; }
double callwLD6(long x) { return wLD6(x) + 1.0; }
double callwLD(long x) { return wLD(x) + 1.0; }
double callwL2(long x) { return wL2(x) + 1.0; }
float exF(float a,float b,float c,float d,float e,float f,float g,float h,float i) {
    return a*b + c*d + e*f + g*h + i;
}
float wF(float x) { return exF(x, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f); }
float callwF(float x) { return wF(x) + 1.0f; }
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdint.h>
#include <math.h>
typedef struct { long a; double b; } LD;
typedef struct { long a, b; } L2;
typedef struct { double a; double b; } D2;
static int fails=0,total=0;
static void BAD(const char*f,const char*w,double a,double b){ printf("BAD %s %s orig %.17g rec %.17g\n",f,w,a,b); fails++; }
static void chk(const char*f,const char*w,double a,double b){ total++; if (isnan(a)&&isnan(b)) return; if (a!=b) BAD(f,w,a,b); }
#define GET(h,n) dlsym(h,n)
int main(int ac,char**av){
 void *ho=dlopen(av[1],RTLD_NOW|RTLD_LOCAL), *hr=dlopen(av[2],RTLD_NOW|RTLD_LOCAL);
 if(!ho||!hr){printf("DLERR %s\n",dlerror());return 2;}
 double (*o_exLD)(long,long,long,long,long,LD,double)=GET(ho,"exLD");
 double (*r_exLD)(long,long,long,long,long,LD,double)=GET(hr,"exLD");
 double (*o_exLD6)(long,long,long,long,long,long,LD,double)=GET(ho,"exLD6");
 double (*r_exLD6)(long,long,long,long,long,long,LD,double)=GET(hr,"exLD6");
 double (*o_exL2)(long,long,long,long,long,L2)=GET(ho,"exL2");
 double (*r_exL2)(long,long,long,long,long,L2)=GET(hr,"exL2");
 double (*o_exD2)(double,double,double,double,double,double,double,double,D2)=GET(ho,"exD2");
 double (*r_exD2)(double,double,double,double,double,double,double,double,D2)=GET(hr,"exD2");
 double (*o_wLD)(long)=GET(ho,"wLD"); double (*r_wLD)(long)=GET(hr,"wLD");
 double (*o_wLD6)(long)=GET(ho,"wLD6"); double (*r_wLD6)(long)=GET(hr,"wLD6");
 double (*o_wL2)(long)=GET(ho,"wL2"); double (*r_wL2)(long)=GET(hr,"wL2");
 double (*o_wD2)(double)=GET(ho,"wD2"); double (*r_wD2)(double)=GET(hr,"wD2");
 double (*o_cwD2)(double)=GET(ho,"callwD2"); double (*r_cwD2)(double)=GET(hr,"callwD2");
 double (*o_cwLD6)(long)=GET(ho,"callwLD6"); double (*r_cwLD6)(long)=GET(hr,"callwLD6");
 double (*o_cwLD)(long)=GET(ho,"callwLD"); double (*r_cwLD)(long)=GET(hr,"callwLD");
 double (*o_cwL2)(long)=GET(ho,"callwL2"); double (*r_cwL2)(long)=GET(hr,"callwL2");
 float (*o_exF)(float,float,float,float,float,float,float,float,float)=GET(ho,"exF");
 float (*r_exF)(float,float,float,float,float,float,float,float,float)=GET(hr,"exF");
 float (*o_wF)(float)=GET(ho,"wF"); float (*r_wF)(float)=GET(hr,"wF");
 float (*o_callwF)(float)=GET(ho,"callwF"); float (*r_callwF)(float)=GET(hr,"callwF");
 for(int k=0;k<3;k++){
   long x = k? -7+2*k : 13+k;
   double d = k? -1.25+0.5*k : 2.5+k;
   LD v={x+1, d+2}; L2 v2={x+1,x+9}; D2 v3={d+1,d+9};
   chk("exLD","x", o_exLD(1,2,3,4,5,v,d), r_exLD(1,2,3,4,5,v,d));
   chk("exLD6","x", o_exLD6(1,2,3,4,5,6,v,d), r_exLD6(1,2,3,4,5,6,v,d));
   chk("exL2","x", o_exL2(1,2,3,4,5,v2), r_exL2(1,2,3,4,5,v2));
   chk("exD2","x", o_exD2(1,2,3,4,5,6,7,8,v3), r_exD2(1,2,3,4,5,6,7,8,v3));
   chk("wLD","x", o_wLD(x), r_wLD(x));
   chk("wLD6","x", o_wLD6(x), r_wLD6(x));
   chk("wL2","x", o_wL2(x), r_wL2(x));
   chk("wD2","x", o_wD2(d), r_wD2(d));
   chk("callwD2","x", o_cwD2(d), r_cwD2(d));
   chk("callwLD6","x", o_cwLD6(x), r_cwLD6(x));
   chk("callwLD","x", o_cwLD(x), r_cwLD(x));
   chk("callwL2","x", o_cwL2(x), r_cwL2(x));
   chk("exF","x", o_exF(1,2,3,4,5,6,7,8,9), r_exF(1,2,3,4,5,6,7,8,9));
   chk("wF","x", o_wF((float)d), r_wF((float)d));
   chk("callwF","x", o_callwF((float)d), r_callwF((float)d));
 }
 printf("round16 %d total %d fail\n", total, fails);
 return fails?1:0;
}
'''


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round16_'))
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
