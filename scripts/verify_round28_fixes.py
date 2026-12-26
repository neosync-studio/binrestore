"""
Regression checks for round twenty-eight scalar float conversion fixes.

Covers:
  * cvtsd2si / cvtss2si (round according to the default SSE rounding mode)
    for 32-bit and 64-bit destinations, including register and memory source
    forms and the integer-indefinite result for NaN, infinity and out-of-range
    values;
  * cvttsd2si / cvttss2si truncation with the same saturation semantics rather
    than an unchecked C cast (which turns 32-bit results into unsigned
    conversions and leaves 64-bit out-of-range values undefined);
  * strict -Wall -Wextra -Werror compilation and runtime differential checks
    against the original shared objects across -O0, -O1, -O2, -Os and -O3.
"""

from __future__ import annotations

import ctypes
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#include <emmintrin.h>
#include <stdint.h>

int rnd_sd_i32(double x) { return _mm_cvtsd_si32(_mm_set_sd(x)); }
long long rnd_sd_i64(double x) { return _mm_cvtsd_si64(_mm_set_sd(x)); }
int rnd_ss_i32(float x) { return _mm_cvtss_si32(_mm_set_ss(x)); }
long long rnd_ss_i64(float x) { return _mm_cvtss_si64(_mm_set_ss(x)); }
int trunc_sd_i32(double x) { return _mm_cvttsd_si32(_mm_set_sd(x)); }
long long trunc_sd_i64(double x) { return _mm_cvttsd_si64(_mm_set_sd(x)); }
int trunc_ss_i32(float x) { return _mm_cvttss_si32(_mm_set_ss(x)); }
long long trunc_ss_i64(float x) { return _mm_cvttss_si64(_mm_set_ss(x)); }

int rnd_sdmem_i32(const double *p) { return _mm_cvtsd_si32(_mm_load_sd(p)); }
long long rnd_sdmem_i64(const double *p) { return _mm_cvtsd_si64(_mm_load_sd(p)); }
int rnd_ssmem_i32(const float *p) { return _mm_cvtss_si32(_mm_load_ss(p)); }
long long rnd_ssmem_i64(const float *p) { return _mm_cvtss_si64(_mm_load_ss(p)); }
int trunc_sdmem_i32(const double *p) { return _mm_cvttsd_si32(_mm_load_sd(p)); }
long long trunc_sdmem_i64(const double *p) { return _mm_cvttsd_si64(_mm_load_sd(p)); }
int trunc_ssmem_i32(const float *p) { return _mm_cvttss_si32(_mm_load_ss(p)); }
long long trunc_ssmem_i64(const float *p) { return _mm_cvttss_si64(_mm_load_ss(p)); }

int rnd_chain_i32(double x) {
    int r = _mm_cvtsd_si32(_mm_set_sd(x));
    return r ^ 0x5a5a;
}
long long rnd_chain_i64(double x) {
    long long r = _mm_cvtsd_si64(_mm_set_sd(x));
    return r ^ 0x12345678LL;
}
int trunc_chain_i32(double x) {
    int r = _mm_cvttsd_si32(_mm_set_sd(x));
    return r ^ 0x3333;
}
long long trunc_chain_i64(double x) {
    long long r = _mm_cvttsd_si64(_mm_set_sd(x));
    return r ^ 0x55aa55aaLL;
}
"""

I32_D = ['rnd_sd_i32', 'trunc_sd_i32',
         'rnd_chain_i32', 'trunc_chain_i32']
I64_D = ['rnd_sd_i64', 'trunc_sd_i64',
         'rnd_chain_i64', 'trunc_chain_i64']
I32_S = ['rnd_ss_i32', 'trunc_ss_i32']
I64_S = ['rnd_ss_i64', 'trunc_ss_i64']
I32_DMEM = ['rnd_sdmem_i32', 'trunc_sdmem_i32']
I64_DMEM = ['rnd_sdmem_i64', 'trunc_sdmem_i64']
I32_SMEM = ['rnd_ssmem_i32', 'trunc_ssmem_i32']
I64_SMEM = ['rnd_ssmem_i64', 'trunc_ssmem_i64']

SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_',
    '__do_global_', '_fini_', '_init_',
)
VARIANTS = [
    ('O0', ['-O0']),
    ('O1', ['-O1']),
    ('O2', ['-O2']),
    ('Os', ['-Os']),
    ('O3', ['-O3']),
]

EXPECTED_HELPERS = {
    'rnd_sd_i32': ['br_rnd_i32'],
    'rnd_sd_i64': ['br_rnd_i64'],
    'rnd_ss_i32': ['br_rnd_i32'],
    'rnd_ss_i64': ['br_rnd_i64'],
    'trunc_sd_i32': ['br_trunc_i32'],
    'trunc_sd_i64': ['br_trunc_i64'],
    'trunc_ss_i32': ['br_trunc_i32'],
    'trunc_ss_i64': ['br_trunc_i64'],
    'rnd_sdmem_i32': ['br_rnd_i32'],
    'rnd_sdmem_i64': ['br_rnd_i64'],
    'trunc_sdmem_i32': ['br_trunc_i32'],
    'trunc_sdmem_i64': ['br_trunc_i64'],
}


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def find_func_text(em: Path, name: str) -> str:
    for c in sorted(em.glob('*.c')):
        lines = c.read_text(errors='replace').splitlines()
        if lines and re.search(r'//\s*\S+\s+' + re.escape(name) + r'\s+@',
                               lines[0]):
            return c.read_text(errors='replace')
    return ''


def double_values(rnd: random.Random):
    vals = [
        0.0, -0.0, 0.4, -0.4, 0.5, -0.5, 1.5, 2.5, -1.5, -2.5,
        1.9, -1.9, 2147483647.0, 2147483647.4, 2147483647.5,
        2147483647.6, 2147483647.9, -2147483648.0, -2147483648.4,
        -2147483648.5, -2147483648.6, -2147483648.9, -2147483649.0,
        2147483648.0, 3000000000.0, -3000000000.0, 9007199254740992.0,
        -9007199254740992.0, 9223372036854774784.0,
        9223372036854775808.0, -9223372036854775808.0,
        -9223372036854777856.0, 1e18, -1e18, 1e30, -1e30,
        float('inf'), float('-inf'), float('nan'), -float('nan'),
    ]
    while len(vals) < 440:
        bits = rnd.getrandbits(64)
        vals.append(struct.unpack('<d', struct.pack('<Q', bits))[0])
    return vals


def float_values(rnd: random.Random):
    vals = [
        0.0, -0.0, 0.4, -0.4, 0.5, -0.5, 1.5, 2.5, -1.5, -2.5,
        1.9, -1.9, 16777216.0, 2147483520.0, 2147483648.0,
        -2147483648.0, -2147483904.0, 3000000000.0, -3000000000.0,
        1e20, -1e20, float('inf'), float('-inf'), float('nan'),
        -float('nan'),
    ]
    while len(vals) < 360:
        bits = rnd.getrandbits(32)
        vals.append(struct.unpack('<f', struct.pack('<I', bits))[0])
    return vals


def compare_variant(orig_path: Path, rec_path: Path, rnd: random.Random):
    orig = ctypes.CDLL(str(orig_path))
    new = ctypes.CDLL(str(rec_path))
    checks = bad = 0

    def check(label, oo, rr):
        nonlocal checks, bad
        checks += 1
        if oo != rr:
            if bad < 16:
                print('BAD', label, oo, rr)
            bad += 1

    dvals = double_values(rnd)
    fvals = float_values(rnd)

    for name in I32_D:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_double]
            f.restype = ctypes.c_int
        for v in dvals:
            check(f'{name}({v!r})', fo(v), fn(v))
    for name in I64_D:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_double]
            f.restype = ctypes.c_int64
        for v in dvals:
            check(f'{name}({v!r})', fo(v), fn(v))
    for name in I32_DMEM:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p]
            f.restype = ctypes.c_int
        for v in dvals:
            c = ctypes.c_double(v)
            check(f'{name}({v!r})', fo(ctypes.byref(c)),
                  fn(ctypes.byref(c)))
    for name in I64_DMEM:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p]
            f.restype = ctypes.c_int64
        for v in dvals:
            c = ctypes.c_double(v)
            check(f'{name}({v!r})', fo(ctypes.byref(c)),
                  fn(ctypes.byref(c)))
    for name in I32_S:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_float]
            f.restype = ctypes.c_int
        for v in fvals:
            check(f'{name}({v!r})', fo(v), fn(v))
    for name in I64_S:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_float]
            f.restype = ctypes.c_int64
        for v in fvals:
            check(f'{name}({v!r})', fo(v), fn(v))
    for name in I32_SMEM:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p]
            f.restype = ctypes.c_int
        for v in fvals:
            c = ctypes.c_float(v)
            check(f'{name}({v!r})', fo(ctypes.byref(c)),
                  fn(ctypes.byref(c)))
    for name in I64_SMEM:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p]
            f.restype = ctypes.c_int64
        for v in fvals:
            c = ctypes.c_float(v)
            check(f'{name}({v!r})', fo(ctypes.byref(c)),
                  fn(ctypes.byref(c)))
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round28_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        for tag, opts in VARIANTS:
            lib = td / f'orig_{tag}.so'
            q = run(['gcc', '-std=gnu11', *opts, '-msse2', '-fPIC',
                     '-shared', '-o', str(lib), str(td / 'fixture.c')])
            if q.returncode:
                print('FIXTURE COMPILE FAIL', tag, q.stderr[:2000])
                return 1
            em = td / f'em_{tag}'
            dec = run([sys.executable, '-m', 'binrestore', 'dec',
                       str(lib), '--all', '--min-size', '0',
                       '--out', str(em)],
                      env=env, timeout=300, cwd=ROOT)
            if dec.returncode:
                print('DECOMP FAIL', tag, dec.stderr[:1500])
                return 1
            for c in sorted(em.glob('*.c')):
                text = c.read_text(errors='replace')
                for line in text.splitlines():
                    if 'Unmodeled instruction' in line:
                        print('UNMODELED', tag, c.name, line.strip())
                        failed += 1
            for fname, helpers in EXPECTED_HELPERS.items():
                text = find_func_text(em, fname)
                if not text:
                    print('MISSING FUNC', tag, fname)
                    failed += 1
                    continue
                for helper in helpers:
                    if helper not in text:
                        print('HELPER MISSING', tag, fname, helper)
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
            rec = td / f'rec_{tag}.so'
            q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared',
                     '-Wl,--no-undefined', '-Wl,--allow-multiple-definition',
                     '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
            if q.returncode:
                print('LINK FAIL', tag, q.stderr[:2000])
                return 1
            checks, bad = compare_variant(
                lib, rec, random.Random(20261228 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round28 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
