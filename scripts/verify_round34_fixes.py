"""
Regression checks for round thirty-four unsigned zero comparisons.

An emitter rule rewrote every unsigned expression compared with < 0 or >= 0
as a signed sign-bit test.  That made sub/cmp/adc/sbb borrow checks against
zero report the high bit instead of the always-false/always-true relation.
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

FIXTURE = r"""#include <stdint.h>

#define FLAG_FN(name, insn, cc) \
int name(uint64_t x) { \
    int out; \
    __asm__ volatile(insn "\n\t" cc " %%al\n\tmovzbl %%al, %0" \
        : "=r"(out) : "r"(x) : "rax", "cc"); \
    return out; \
}

FLAG_FN(cmp0_ult64, "cmpq $0, %1", "setb")
FLAG_FN(cmp0_uge64, "cmpq $0, %1", "setae")
FLAG_FN(sub0_cf64, "subq $0, %1", "setc")

int cmp0_jb64(uint64_t x) {
    int out;
    __asm__ volatile("cmpq $0, %1\n\tjb 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out) : "r"(x) : "cc");
    return out;
}
int cmp0_jae64(uint64_t x) {
    int out;
    __asm__ volatile("cmpq $0, %1\n\tjae 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out) : "r"(x) : "cc");
    return out;
}
int sub0_jb64(uint64_t x) {
    int out;
    __asm__ volatile("subq $0, %1\n\tjb 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out) : "r"(x) : "cc");
    return out;
}

int cmp0_ult32(uint32_t x) {
    int out;
    __asm__ volatile("cmpl $0, %1\n\tsetb %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int cmp0_ult16(uint16_t x) {
    int out;
    __asm__ volatile("cmpw $0, %1\n\tsetb %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int cmp0_ult8(uint8_t x) {
    int out;
    __asm__ volatile("cmpb $0, %1\n\tsetb %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "q"(x) : "rax", "cc");
    return out;
}
int sub0_cf32(uint32_t x) {
    int out;
    __asm__ volatile("subl $0, %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int cmp0_js64(uint64_t x) {
    int out;
    __asm__ volatile("cmpq $0, %1\n\tsets %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int cmp0_js32(uint32_t x) {
    int out;
    __asm__ volatile("cmpl $0, %1\n\tsets %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
"""

SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_',
    '__do_global_', '_fini_', '_init_',
)
VARIANTS = [
    ('O0', ['-O0']), ('O1', ['-O1']), ('O2', ['-O2']),
    ('Os', ['-Os']), ('O3', ['-O3']),
]
FUNCS = [
    ('cmp0_ult64', 'uint64_t'),
    ('cmp0_uge64', 'uint64_t'),
    ('cmp0_jb64', 'uint64_t'),
    ('cmp0_jae64', 'uint64_t'),
    ('sub0_cf64', 'uint64_t'),
    ('sub0_jb64', 'uint64_t'),
    ('cmp0_ult32', 'uint32_t'),
    ('cmp0_ult16', 'uint16_t'),
    ('cmp0_ult8', 'uint8_t'),
    ('sub0_cf32', 'uint32_t'),
    ('cmp0_js64', 'uint64_t'),
    ('cmp0_js32', 'uint32_t'),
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
            if bad < 24:
                print('BAD', label, oo, rr)
            bad += 1

    vals = {
        'uint8_t': [0, 1, 0x7f, 0x80, 0xff] + [rnd.randrange(256) for _ in range(20)],
        'uint16_t': [0, 1, 0x7fff, 0x8000, 0xffff]
                    + [rnd.randrange(1 << 16) for _ in range(20)],
        'uint32_t': [0, 1, 0x7fffffff, 0x80000000, 0xffffffff]
                    + [rnd.getrandbits(32) for _ in range(20)],
        'uint64_t': [0, 1, 0x7fffffffffffffff, 0x8000000000000000,
                     0xffffffffffffffff, 0xffffffff, 0x100000000]
                    + [rnd.getrandbits(64) for _ in range(20)],
    }
    ct = {'uint8_t': ctypes.c_uint8, 'uint16_t': ctypes.c_uint16,
          'uint32_t': ctypes.c_uint32, 'uint64_t': ctypes.c_uint64}
    for name, kind in FUNCS:
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ct[kind]]
            f.restype = ctypes.c_int
        for v in vals[kind]:
            check(f'{name}({v:#x})', fo(v), fn(v))
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round34_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        for tag, opts in VARIANTS:
            lib = td / f'orig_{tag}.so'
            q = run(['gcc', '-std=gnu11', *opts, '-fPIC',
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
            for name, _ in FUNCS:
                if not find_func_text(em, name):
                    print('MISSING FUNC', tag, name)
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
            rec = td / f'rec_{tag}.so'
            q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared',
                     '-Wl,--no-undefined', '-Wl,--allow-multiple-definition',
                     '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
            if q.returncode:
                print('LINK FAIL', tag, q.stderr[:2000])
                return 1
            checks, bad = compare_variant(lib, rec, random.Random(20261234 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round34 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
