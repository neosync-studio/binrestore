"""
Regression checks for round thirty-two unary overflow flag fixes.

Covers:
  * OF for inc, dec and neg across 8, 16, 32 and 64-bit operands, exposed
    through seto and jo; previously the lifter left OF unset for these
    instructions, so the generated code lost the input and returned 0;
  * preservation of CF across inc/dec and CF/OF behavior of neg;
  * strict -Wall -Wextra -Werror compilation and runtime differential checks
    against the original shared objects across -O0, -O1, -O2, -Os and -O3.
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

int inc_ovf8(uint8_t x) {
    int out;
    __asm__ volatile("incb %b1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "q"(x) : "rax", "cc");
    return out;
}
int dec_ovf8(uint8_t x) {
    int out;
    __asm__ volatile("decb %b1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "q"(x) : "rax", "cc");
    return out;
}
int neg_ovf8(uint8_t x) {
    int out;
    __asm__ volatile("negb %b1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "q"(x) : "rax", "cc");
    return out;
}
int inc_ovf16(uint16_t x) {
    int out;
    __asm__ volatile("incw %w1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int dec_ovf16(uint16_t x) {
    int out;
    __asm__ volatile("decw %w1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int neg_ovf16(uint16_t x) {
    int out;
    __asm__ volatile("negw %w1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int inc_ovf32(uint32_t x) {
    int out;
    __asm__ volatile("incl %1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int dec_ovf32(uint32_t x) {
    int out;
    __asm__ volatile("decl %1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int neg_ovf32(uint32_t x) {
    int out;
    __asm__ volatile("negl %1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int inc_ovf64(uint64_t x) {
    int out;
    __asm__ volatile("incq %1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int dec_ovf64(uint64_t x) {
    int out;
    __asm__ volatile("decq %1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int neg_ovf64(uint64_t x) {
    int out;
    __asm__ volatile("negq %1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int neg_cf32(uint32_t x) {
    int out;
    __asm__ volatile("negl %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int neg_cf64(uint64_t x) {
    int out;
    __asm__ volatile("negq %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
int inc_cf_preserve(uint64_t x, uint64_t y) {
    int out;
    __asm__ volatile("cmpq %2, %1\n\tincq %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(x) : "r"(y) : "rax", "cc");
    return out;
}
int dec_cf_preserve(uint64_t x, uint64_t y) {
    int out;
    __asm__ volatile("cmpq %2, %1\n\tdecq %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(x) : "r"(y) : "rax", "cc");
    return out;
}
int add_jo64(uint64_t x) {
    int out;
    __asm__ volatile("addq $1, %1\n\tjo 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out) : "r"(x) : "cc");
    return out;
}
int sub_jo64(uint64_t x) {
    int out;
    __asm__ volatile("subq $1, %1\n\tjo 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out) : "r"(x) : "cc");
    return out;
}
int inc_jo32(uint32_t x) {
    int out;
    __asm__ volatile("incl %1\n\tjo 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out) : "r"(x) : "cc");
    return out;
}
int dec_jo64(uint64_t x) {
    int out;
    __asm__ volatile("decq %1\n\tjo 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out) : "r"(x) : "cc");
    return out;
}
int neg_jo32(uint32_t x) {
    int out;
    __asm__ volatile("negl %1\n\tjo 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out) : "r"(x) : "cc");
    return out;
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
FUNCS = [
    ('inc_ovf8', 'uint8_t'), ('dec_ovf8', 'uint8_t'),
    ('neg_ovf8', 'uint8_t'),
    ('inc_ovf16', 'uint16_t'), ('dec_ovf16', 'uint16_t'),
    ('neg_ovf16', 'uint16_t'),
    ('inc_ovf32', 'uint32_t'), ('dec_ovf32', 'uint32_t'),
    ('neg_ovf32', 'uint32_t'), ('inc_jo32', 'uint32_t'),
    ('neg_jo32', 'uint32_t'),
    ('inc_ovf64', 'uint64_t'), ('dec_ovf64', 'uint64_t'),
    ('neg_ovf64', 'uint64_t'), ('dec_jo64', 'uint64_t'),
    ('neg_cf32', 'uint32_t'), ('neg_cf64', 'uint64_t'),
    ('inc_cf_preserve', 'uint64_t', 'uint64_t'),
    ('dec_cf_preserve', 'uint64_t', 'uint64_t'),
    ('add_jo64', 'uint64_t'), ('sub_jo64', 'uint64_t'),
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
        'uint8_t': [0, 1, 2, 0x7f, 0x80, 0x81, 0xfe, 0xff]
                   + [rnd.randrange(256) for _ in range(40)],
        'uint16_t': [0, 1, 2, 0x7fff, 0x8000, 0x8001, 0xfffe, 0xffff]
                    + [rnd.randrange(1 << 16) for _ in range(40)],
        'uint32_t': [0, 1, 2, 0x7fffffff, 0x80000000, 0x80000001,
                     0xfffffffe, 0xffffffff]
                    + [rnd.getrandbits(32) for _ in range(40)],
        'uint64_t': [0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000,
                     0x8000000000000001, 0xfffffffffffffffe,
                     0xffffffffffffffff,
                     0x7fffffff, 0x80000000, 0x100000000]
                    + [rnd.getrandbits(64) for _ in range(40)],
    }
    ct = {
        'uint8_t': ctypes.c_uint8,
        'uint16_t': ctypes.c_uint16,
        'uint32_t': ctypes.c_uint32,
        'uint64_t': ctypes.c_uint64,
    }
    for item in FUNCS:
        name, kind = item[0], item[1]
        kinds = (kind,) if len(item) == 2 else (kind, item[2])
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ct[k] for k in kinds]
            f.restype = ctypes.c_int
        if len(kinds) == 1:
            for v in vals[kind]:
                check(f'{name}({v:#x})', fo(v), fn(v))
        else:
            for v in vals[kind][:16]:
                for w in vals[kinds[1]][:10]:
                    check(f'{name}({v:#x},{w:#x})', fo(v, w), fn(v, w))
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round32_'))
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
            for item in FUNCS:
                fname = item[0]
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
                lib, rec, random.Random(20261232 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round32 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())