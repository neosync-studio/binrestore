"""
Regression checks for round thirty ternary signedness emission fixes.

Generated C used to classify every Binary expression as unsigned even when
both operands were explicitly signed (for example a signed cast combined with
a signed constant).  A ternary produced for a return value then mixed an
unsigned constant arm with a signed arithmetic arm, which fails strict
compilation with -Werror=sign-compare.  These checks cover signed/unsigned
constant and arithmetic ternaries plus runtime differential behavior across
-O0, -O1, -O2, -Os and -O3.
"""

from __future__ import annotations

import ctypes
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#include <emmintrin.h>
#include <stdint.h>

long long tern_rnd_i64(double x) {
    long long r = _mm_cvtsd_si64(_mm_set_sd(x));
    return (r == (-9223372036854775807LL - 1)) ? 987654321LL
                                               : (r ^ 0x12345678LL);
}
int tern_rnd_i32(double x) {
    int r = _mm_cvtsd_si32(_mm_set_sd(x));
    return (r == (-2147483647 - 1)) ? 12345 : (r ^ 0x5a5a);
}
long long tern_signed_imm(long long x) {
    return (x == 0) ? 987654321LL : (x ^ 0x12345678LL);
}
uint64_t tern_mixed_unsigned(uint64_t x) {
    return (x & 1) ? 0x12345678ULL : (x ^ 0x0f0f0f0f0f0f0f0fULL);
}
int tern_signed_int(int x) {
    return (x < 0) ? 123456 : (x ^ 0x55aa);
}
"""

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


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def find_func_text(em: Path, name: str) -> str:
    for c in sorted(em.glob('*.c')):
        lines = c.read_text(errors='replace').splitlines()
        if lines and re.search(r'//\s*\S+\s+' + re.escape(name) + r'\s+@',
                               lines[0]):
            return c.read_text(errors='replace')
    return ''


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

    dvals = [0.0, -0.0, 0.4, -0.4, 1.9, -1.9, 123456.7, -123456.7,
             4294967296.0, -4294967296.0, 1e15, -1e15,
             2147483647.5, -2147483648.0, -2147483649.0,
             9223372036854775808.0, -9223372036854775808.0,
             1e30, -1e30, float('inf'), float('-inf'), float('nan')]
    while len(dvals) < 260:
        dvals.append(rnd.uniform(-1e12, 1e12))
    i64vals = [0, 1, -1, 12345678, -12345678, 0x7fffffff, -0x80000000,
               9223372036854775807, -9223372036854775808,
               0x123456789abcdef]
    for _ in range(200):
        i64vals.append(rnd.randint(-(1 << 63), (1 << 63) - 1))
    u64vals = [0, 1, 2, 3, 0x12345678, (1 << 64) - 1, 1 << 63]
    for _ in range(200):
        u64vals.append(rnd.getrandbits(64))
    i32vals = [0, 1, -1, 0x7fffffff, -0x80000000, 123456, -123456, 0x55aa]
    for _ in range(200):
        i32vals.append(rnd.randint(-(1 << 31), (1 << 31) - 1))

    for name in ('tern_rnd_i64', 'tern_rnd_i32'):
        fo, fn = getattr(orig, name), getattr(new, name)
        rt = ctypes.c_int64 if name.endswith('64') else ctypes.c_int
        for f in (fo, fn):
            f.argtypes = [ctypes.c_double]
            f.restype = rt
        for v in dvals:
            check(f'{name}({v!r})', fo(v), fn(v))
    for name in ('tern_signed_imm',):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_int64]
            f.restype = ctypes.c_int64
        for v in i64vals:
            check(f'{name}({v!r})', fo(v), fn(v))
    for name in ('tern_mixed_unsigned',):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_uint64]
            f.restype = ctypes.c_uint64
        for v in u64vals:
            check(f'{name}({v!r})', fo(v), fn(v))
    for name in ('tern_signed_int',):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_int]
            f.restype = ctypes.c_int
        for v in i32vals:
            check(f'{name}({v!r})', fo(v), fn(v))
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round30_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        names = ('tern_rnd_i64', 'tern_rnd_i32', 'tern_signed_imm',
                 'tern_mixed_unsigned', 'tern_signed_int')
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
            for fname in names:
                if not find_func_text(em, fname):
                    print('MISSING FUNC', tag, fname)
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
                lib, rec, random.Random(20261230 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round30 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())