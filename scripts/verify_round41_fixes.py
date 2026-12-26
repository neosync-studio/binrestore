"""
Regression checks for round forty-one scalar/vector parameter and return fixes.

The libc compile sweep found three code-generation defects:
  * a SysV XMM parameter first inferred as scalar double later seeded as a
    128-bit vector parameter (or the reverse) left both views in the
    signature, so a br_v16 parameter was passed to br_f64_to_bits or a
    scalar call, which does not compile;
  * cast calls and direct self calls passed a br_v16 parameter where the
    callee prototype expected uint64_t (and vice versa);
  * a vector return inferred from a tail call skipped the normal ret-block
    rewrite, leaving scalar returns in a br_v16 function; and a vector
    return pass could accept a function with an extra non-ret return path.

The fixture builds mixed scalar/variadic calls, indirect calls taking a
vector parameter, vector-return functions with a tail-call path, and a
recursive mixed-register function under five optimization variants.  Every
generated C file must compile with strict -Werror and link cleanly.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r'''
#include <stdint.h>
#include <stdarg.h>
#include <math.h>

typedef unsigned char v16 __attribute__((vector_size(16)));

__attribute__((noinline))
double use8(double x) { return x * 1.25 + 0.5; }

__attribute__((noinline))
double vsum(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double s = 0.0;
    for (int i = 0; i < n; i++) s += va_arg(ap, double);
    va_end(ap);
    return s;
}

__attribute__((noinline))
double mixv(double a, double b) {
    double t = use8(a);
    return vsum(3, a, b, t);
}

typedef uint64_t (*fp2)(uint64_t, uint64_t);

__attribute__((noinline))
uint64_t call_with_vec(fp2 f, uint64_t x, v16 v) {
    if (x == 0) return 0;
    return f(x, (uint64_t)v[0]);
}

__attribute__((noinline))
v16 idv(v16 x) { return x + (v16){1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; }

__attribute__((noinline))
v16 retvec(int n, v16 x) {
    if (n > 3) return idv(x);
    return x;
}

__attribute__((noinline))
uint64_t selfv(uint64_t n, v16 v, double d) {
    volatile uint64_t k = n + (uint64_t)v[0] + (uint64_t)d;
    if (n > 20) return k;
    v16 w = v + (v16){1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1};
    return selfv(n + 1, w, d + 1.0) ^ k;
}
'''

VARIANTS = [('O0', '-O0'), ('O1', '-O1'), ('O2', '-O2'),
            ('O3', '-O3'), ('Os', '-Os')]
SKIP_PREFIXES = ()


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round41_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        checks = 0
        compiled = 0
        for tag, opt in VARIANTS:
            lib = td / f'orig_{tag}.so'
            q = run(['gcc', '-std=gnu11', opt, '-fPIC', '-shared',
                     '-o', str(lib), str(td / 'fixture.c')])
            if q.returncode:
                print('FIXTURE COMPILE FAIL', tag, q.stderr[:2000])
                return 1
            em = td / f'em_{tag}'
            dec = run([sys.executable, '-m', 'binrestore', 'dec',
                       str(lib), '--all', '--min-size', '0',
                       '--out', str(em)], env=env, timeout=300, cwd=ROOT)
            if dec.returncode:
                print('DECOMP FAIL', tag, dec.stderr[:2000])
                return 1
            cs = sorted(em.glob('*.c'))
            for c in cs:
                text = c.read_text(errors='replace')
                if 'Unmodeled instruction' in text:
                    print('UNMODELED', tag, c.name)
                    failed += 1
            objs = []
            for c in cs:
                if c.name.startswith(SKIP_PREFIXES):
                    continue
                o = td / f'{tag}_{c.stem}.o'
                q = run(['gcc', '-std=gnu11', '-O1', '-Wall', '-Wextra',
                         '-Werror', '-Wno-builtin-declaration-mismatch',
                         '-fPIC', '-I', str(em), '-c', str(c),
                         '-o', str(o)])
                checks += 1
                if q.returncode:
                    print('COMPILE FAIL', tag, c.name, q.stderr[:3000])
                    failed += 1
                    continue
                compiled += 1
                objs.append(str(o))
            rec = td / f'rec_{tag}.so'
            q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared',
                     '-Wl,--no-undefined', '-Wl,--allow-multiple-definition',
                     '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
            if q.returncode:
                print('LINK FAIL', tag, q.stderr[:3000])
                failed += 1
                continue
            orig = ctypes.CDLL(str(lib))
            new = ctypes.CDLL(str(rec))
            for so in (orig, new):
                so.use8.argtypes = [ctypes.c_double]
                so.use8.restype = ctypes.c_double
            for x in (0.0, 1.0, -2.5, 3.75, 100.125):
                a = orig.use8(x)
                b = new.use8(x)
                checks += 1
                if a != b:
                    print('DIFF use8', tag, x, a, b)
                    failed += 1
            print(f'=== {tag} generated={len(cs)} compiled={len(objs)} '
                  f'fail={failed}')
        print(f'round41 checks={checks} compiled={compiled} failures={failed}')
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
