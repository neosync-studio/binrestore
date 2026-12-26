"""
Regression checks for round twenty-nine bit-scan and x87 truncation fixes.

Covers:
  * tzcnt carry flag (CF = source == 0) for 32-bit and 64-bit operands,
    exposed through setcc and jcc;
  * lzcnt result and CF/ZF flags for 32-bit and 64-bit operands, previously
    left unmodeled;
  * fisttp 32-bit and 64-bit truncating x87 stores (fisttpl / fisttpll),
    previously left unmodeled;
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

BASE_FIXTURE = r"""#include <stdint.h>

uint32_t tz32(uint32_t x) { uint32_t r; __asm__ volatile("tzcnt %1, %0" : "=r"(r) : "r"(x)); return r; }
uint64_t tz64(uint64_t x) { uint64_t r; __asm__ volatile("tzcnt %1, %0" : "=r"(r) : "r"(x)); return r; }
uint32_t lz32(uint32_t x) { uint32_t r; __asm__ volatile("lzcnt %1, %0" : "=r"(r) : "r"(x)); return r; }
uint64_t lz64(uint64_t x) { uint64_t r; __asm__ volatile("lzcnt %1, %0" : "=r"(r) : "r"(x)); return r; }

int fisttp32(const double *p) {
    int r;
    __asm__ volatile("fldl (%1)\n\tfisttpl %0" : "=m"(r) : "r"(p) : "st");
    return r;
}
long long fisttp64(const double *p) {
    long long r;
    __asm__ volatile("fldl (%1)\n\tfisttpll %0" : "=m"(r) : "r"(p) : "st");
    return r;
}
"""

SET_T = r"""int {name}({argtype} x) {{
    int out;
    __asm__ volatile("{mnem} %{inreg}, %%{dst}\n\t{setcc} %%al\n\tmovzbl %%al, %k0"
        : "=&r"(out) : "r"(x) : "rax", "cc");
    return out;
}}
"""

JCC_T = r"""int {name}({argtype} x) {{
    int out;
    __asm__ volatile("{mnem} %{inreg}, %%{dst}\n\tj{cc} 1f\n\txorl %k0, %k0\n\tjmp 2f\n1:\tmovl $1, %k0\n2:"
        : "=&r"(out) : "r"(x) : "rax", "cc");
    return out;
}}
"""

FILE_CODES = {
    'tz64': ('uint64_t', '1', 'rax'),
    'tz32': ('uint32_t', 'k1', 'eax'),
    'lz64': ('uint64_t', '1', 'rax'),
    'lz32': ('uint32_t', 'k1', 'eax'),
}
MNEMS = {'tz64': 'tzcnt', 'tz32': 'tzcnt', 'lz64': 'lzcnt', 'lz32': 'lzcnt'}
SETCCS = [('c', 'setc'), ('nc', 'setnc'), ('z', 'sete'),
          ('nz', 'setne'), ('b', 'setb'), ('ae', 'setae')]
JCCS = ['c', 'nc', 'z', 'nz']


def build_fixture():
    parts = [BASE_FIXTURE]
    set_names = []
    jcc_names = []
    for kind, (argtype, inreg, dst) in FILE_CODES.items():
        port = 32 if kind.endswith('32') else 64
        for cc, setcc in SETCCS:
            name = f'{kind}_set_{cc}'
            set_names.append((name, port))
            parts.append(SET_T.format(name=name, argtype=argtype,
                                      mnem=MNEMS[kind], inreg=inreg,
                                      dst=dst, setcc=setcc))
        for cc in JCCS:
            name = f'{kind}_j{cc}'
            jcc_names.append((name, port))
            parts.append(JCC_T.format(name=name, argtype=argtype,
                                      mnem=MNEMS[kind], inreg=inreg,
                                      dst=dst, cc=cc))
    return '\n'.join(parts), set_names, jcc_names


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

EXPECTED = {
    'tz32': ['__ctz32'],
    'tz64': ['__ctz64'],
    'lz32': ['__clz32'],
    'lz64': ['__clz64'],
    'fisttp32': ['br_x87_fistp_32'],
    'fisttp64': ['br_x87_fistp_64'],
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


def uint32_values(rnd: random.Random):
    vals = [0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 0x7f, 0x80, 0xff,
            0x100, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe,
            0xffffffff]
    while len(vals) < 220:
        vals.append(rnd.getrandbits(32))
    return vals


def uint64_values(rnd: random.Random):
    vals = [0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 0x7f, 0x80,
            0xff, 0x100, 0x7fffffff, 0x80000000, 0xffffffff,
            0x7fffffffffffffff, 0x8000000000000000,
            0xffffffffffffffff]
    while len(vals) < 220:
        vals.append(rnd.getrandbits(64))
    return vals


def double_values():
    return [0.0, -0.0, 0.5, -0.5, 1.5, -1.5, 1.9, -1.9, 2.9, -2.9,
            2147483647.0, 2147483647.9, 2147483648.0, -2147483648.9,
            -2147483649.0, 3000000000.0, -3000000000.0,
            9223372036854774784.0, 9223372036854775808.0,
            -9223372036854775808.0, -9223372036854777856.0,
            1e18, -1e18, 1e30, -1e30, float('inf'), float('-inf'),
            float('nan'), -float('nan')]


def compare_variant(orig_path: Path, rec_path: Path, rnd: random.Random,
                    set_names, jcc_names):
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

    u32s = uint32_values(rnd)
    u64s = uint64_values(rnd)
    dvals = double_values()

    for name, port in (('tz32', 32), ('lz32', 32),
                       ('tz64', 64), ('lz64', 64)):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_uint32 if port == 32 else ctypes.c_uint64]
            f.restype = ctypes.c_uint32 if port == 32 else ctypes.c_uint64
        for v in (u32s if port == 32 else u64s):
            check(f'{name}({v:#x})', fo(v), fn(v))

    for name, port in set_names + jcc_names:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_uint32 if port == 32 else ctypes.c_uint64]
            f.restype = ctypes.c_int
        for v in (u32s if port == 32 else u64s):
            check(f'{name}({v:#x})', fo(v), fn(v))

    for name, restype in (('fisttp32', ctypes.c_int),
                          ('fisttp64', ctypes.c_int64)):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p]
            f.restype = restype
        for v in dvals:
            c = ctypes.c_double(v)
            check(f'{name}({v!r})', fo(ctypes.byref(c)),
                  fn(ctypes.byref(c)))
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round29_'))
    try:
        fixture, set_names, jcc_names = build_fixture()
        (td / 'fixture.c').write_text(fixture)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        for tag, opts in VARIANTS:
            lib = td / f'orig_{tag}.so'
            q = run(['gcc', '-std=gnu11', *opts, '-fno-stack-protector',
                     '-fPIC', '-shared', '-o', str(lib),
                     str(td / 'fixture.c')])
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
            for fname, helpers in EXPECTED.items():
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
                lib, rec, random.Random(20261229 + len(tag)),
                set_names, jcc_names)
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round29 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
