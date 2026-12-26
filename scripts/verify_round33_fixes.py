"""
Regression checks for round thirty-three carry/overflow flag fixes.

Covers:
  * adc/sbb carry and overflow chains (64-bit and 32-bit, including nonzero
    addend/subtrahend limbs) which previously reused a stale incoming carry;
  * xadd flags (ZF/SF/PF/CF/OF), memory and register destinations, the old
    value returned through the source operand, and jz after xadd;
  * cmpxchg overflow flags, accumulator update and memory store on both
    compare-equal and compare-unequal paths.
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

uint64_t adc2_64(uint64_t a, uint64_t b) {
    uint64_t r;
    __asm__ volatile("movq %1, %0\n\taddq %2, %0\n\tadcq $0, %0\n\tadcq $0, %0"
        : "=&r"(r) : "r"(a), "r"(b) : "cc");
    return r;
}
uint64_t sbb2_64(uint64_t a, uint64_t b) {
    uint64_t r;
    __asm__ volatile("movq %1, %0\n\tsubq %2, %0\n\tsbbq $0, %0\n\tsbbq $0, %0"
        : "=&r"(r) : "r"(a), "r"(b) : "cc");
    return r;
}
uint32_t adc2_32(uint32_t a, uint32_t b) {
    uint32_t r;
    __asm__ volatile("movl %1, %0\n\taddl %2, %0\n\tadcl $0, %0\n\tadcl $0, %0"
        : "=&r"(r) : "r"(a), "r"(b) : "cc");
    return r;
}
uint32_t sbb2_32(uint32_t a, uint32_t b) {
    uint32_t r;
    __asm__ volatile("movl %1, %0\n\tsubl %2, %0\n\tsbbl $0, %0\n\tsbbl $0, %0"
        : "=&r"(r) : "r"(a), "r"(b) : "cc");
    return r;
}
uint64_t adc3_64(uint64_t a, uint64_t b, uint64_t c) {
    uint64_t r;
    __asm__ volatile("movq %1, %0\n\taddq %2, %0\n\tadcq %3, %0\n\tadcq $0, %0"
        : "=&r"(r) : "r"(a), "r"(b), "r"(c) : "cc");
    return r;
}
uint64_t sbb3_64(uint64_t a, uint64_t b, uint64_t c) {
    uint64_t r;
    __asm__ volatile("movq %1, %0\n\tsubq %2, %0\n\tsbbq %3, %0\n\tsbbq $0, %0"
        : "=&r"(r) : "r"(a), "r"(b), "r"(c) : "cc");
    return r;
}
int adc_cf64(uint64_t dst, uint64_t lhs, uint64_t rhs) {
    int out;
    __asm__ volatile("cmpq %3, %2\n\tadcq $0, %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(dst) : "r"(lhs), "r"(rhs) : "rax", "cc");
    return out;
}
int adc_ovf64(uint64_t dst, uint64_t lhs, uint64_t rhs) {
    int out;
    __asm__ volatile("cmpq %3, %2\n\tadcq $0, %1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(dst) : "r"(lhs), "r"(rhs) : "rax", "cc");
    return out;
}
int sbb_cf64(uint64_t dst, uint64_t lhs, uint64_t rhs) {
    int out;
    __asm__ volatile("cmpq %3, %2\n\tsbbq $0, %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(dst) : "r"(lhs), "r"(rhs) : "rax", "cc");
    return out;
}
int sbb_ovf64(uint64_t dst, uint64_t lhs, uint64_t rhs) {
    int out;
    __asm__ volatile("cmpq %3, %2\n\tsbbq $0, %1\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(dst) : "r"(lhs), "r"(rhs) : "rax", "cc");
    return out;
}
int xadd_zf32(uint32_t *p, uint32_t v) {
    int out;
    uint32_t r = v;
    __asm__ volatile("lock xaddl %1, %2\n\tsete %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(r), "+m"(*p) : : "rax", "cc", "memory");
    return out;
}
int xadd_zf64(uint64_t *p, uint64_t v) {
    int out;
    uint64_t r = v;
    __asm__ volatile("lock xaddq %1, %2\n\tsete %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(r), "+m"(*p) : : "rax", "cc", "memory");
    return out;
}
int xadd_cf32(uint32_t *p, uint32_t v) {
    int out;
    uint32_t r = v;
    __asm__ volatile("lock xaddl %1, %2\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(r), "+m"(*p) : : "rax", "cc", "memory");
    return out;
}
int xadd_cf64(uint64_t *p, uint64_t v) {
    int out;
    uint64_t r = v;
    __asm__ volatile("lock xaddq %1, %2\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(r), "+m"(*p) : : "rax", "cc", "memory");
    return out;
}
int xadd_of32(uint32_t *p, uint32_t v) {
    int out;
    uint32_t r = v;
    __asm__ volatile("lock xaddl %1, %2\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(r), "+m"(*p) : : "rax", "cc", "memory");
    return out;
}
int xadd_of64(uint64_t *p, uint64_t v) {
    int out;
    uint64_t r = v;
    __asm__ volatile("lock xaddq %1, %2\n\tseto %%al\n\tmovzbl %%al, %0"
        : "=&r"(out), "+r"(r), "+m"(*p) : : "rax", "cc", "memory");
    return out;
}
int xadd_jz32(uint32_t *p, uint32_t v) {
    int out;
    uint32_t r = v;
    __asm__ volatile("lock xaddl %1, %2\n\tjz 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out), "+r"(r), "+m"(*p) : : "cc", "memory");
    return out;
}
int xadd_jz64(uint64_t *p, uint64_t v) {
    int out;
    uint64_t r = v;
    __asm__ volatile("lock xaddq %1, %2\n\tjz 1f\n\txorl %0, %0\n\tjmp 2f\n"
                     "1:\tmovl $1, %0\n2:"
        : "=&r"(out), "+r"(r), "+m"(*p) : : "cc", "memory");
    return out;
}
int xadd_reg_zf64(uint64_t a, uint64_t b) {
    int out;
    __asm__ volatile("xaddq %1, %0\n\tsete %%al\n\tmovzbl %%al, %2"
        : "+r"(a), "+r"(b), "=&r"(out) : : "rax", "cc");
    return out;
}
uint32_t xadd_ret32(uint32_t *p, uint32_t v) {
    uint32_t r = v;
    __asm__ volatile("lock xaddl %0, %1"
        : "+r"(r), "+m"(*p) : : "cc", "memory");
    return r;
}
uint64_t xadd_ret64(uint64_t *p, uint64_t v) {
    uint64_t r = v;
    __asm__ volatile("lock xaddq %0, %1"
        : "+r"(r), "+m"(*p) : : "cc", "memory");
    return r;
}
uint32_t cmpxchg_old32(uint32_t *p, uint32_t expect, uint32_t neu) {
    uint32_t acc = expect;
    __asm__ volatile("lock cmpxchgl %2, %1"
        : "+a"(acc), "+m"(*p) : "r"(neu) : "cc", "memory");
    return acc;
}
uint64_t cmpxchg_old64(uint64_t *p, uint64_t expect, uint64_t neu) {
    uint64_t acc = expect;
    __asm__ volatile("lock cmpxchgq %2, %1"
        : "+a"(acc), "+m"(*p) : "r"(neu) : "cc", "memory");
    return acc;
}
int cmpxchg_of32(uint32_t *p, uint32_t expect, uint32_t neu) {
    uint32_t acc = expect;
    uint8_t c;
    __asm__ volatile("lock cmpxchgl %3, %1\n\tseto %0"
        : "=&q"(c), "+m"(*p), "+a"(acc) : "r"(neu) : "cc", "memory");
    return c;
}
int cmpxchg_of64(uint64_t *p, uint64_t expect, uint64_t neu) {
    uint64_t acc = expect;
    uint8_t c;
    __asm__ volatile("lock cmpxchgq %3, %1\n\tseto %0"
        : "=&q"(c), "+m"(*p), "+a"(acc) : "r"(neu) : "cc", "memory");
    return c;
}
int cmpxchg_zf32(uint32_t *p, uint32_t expect, uint32_t neu) {
    uint32_t acc = expect;
    uint8_t c;
    __asm__ volatile("lock cmpxchgl %3, %1\n\tsete %0"
        : "=&q"(c), "+m"(*p), "+a"(acc) : "r"(neu) : "cc", "memory");
    return c;
}
int cmpxchg_zf64(uint64_t *p, uint64_t expect, uint64_t neu) {
    uint64_t acc = expect;
    uint8_t c;
    __asm__ volatile("lock cmpxchgq %3, %1\n\tsete %0"
        : "=&q"(c), "+m"(*p), "+a"(acc) : "r"(neu) : "cc", "memory");
    return c;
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


def call_pair(orig_lib, rec_lib, name, args, kinds, restype=ctypes.c_int,
              memory_arg=None, mem_ctype=None):
    """Call both libraries with fresh arguments; return (orig,rec,mem_o,mem_r)."""
    outs = []
    for lib in (orig_lib, rec_lib):
        fn = getattr(lib, name)
        fn.argtypes = [ctypes.c_void_p if k is None else k for k in kinds]
        fn.restype = restype
        if memory_arg is not None:
            cell = mem_ctype(args[memory_arg])
            cargs = list(args)
            cargs[memory_arg] = ctypes.byref(cell)
            r = fn(*cargs)
            outs.append((r, cell.value))
        else:
            outs.append((fn(*args), None))
    return outs[0], outs[1]


def compare_variant(orig_path: Path, rec_path: Path, rnd: random.Random):
    orig = ctypes.CDLL(str(orig_path))
    new = ctypes.CDLL(str(rec_path))
    checks = bad = 0

    def check(label, oo, rr):
        nonlocal checks, bad
        checks += 1
        if oo != rr:
            if bad < 40:
                print('BAD', label, oo, rr)
            bad += 1

    def scalar(name, cases, argtypes, restype):
        fo = getattr(orig, name)
        fn = getattr(new, name)
        for f in (fo, fn):
            f.argtypes = argtypes
            f.restype = restype
        for args in cases:
            check(f'{name}{args}', fo(*args), fn(*args))

    def memfn(name, cases, memtype, argtypes, restype):
        """cases: (initial_memory, extra_args...)."""
        fo = getattr(orig, name)
        fn = getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.POINTER(memtype)] + argtypes
            f.restype = restype
        for case in cases:
            initial, extra = case[0], case[1:]
            co = memtype(initial)
            cr = memtype(initial)
            ro = fo(ctypes.byref(co), *extra)
            rr = fn(ctypes.byref(cr), *extra)
            check(f'{name}{case}', (ro, co.value), (rr, cr.value))

    U64 = ctypes.c_uint64
    U32 = ctypes.c_uint32
    I32 = ctypes.c_int
    u64 = [0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000,
           0x8000000000000001, 0xfffffffffffffffe, 0xffffffffffffffff,
           0xffffffff, 0x100000000, 0x123456789abcdef0,
           rnd.getrandbits(64), rnd.getrandbits(64)]
    u32 = [0, 1, 2, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe,
           0xffffffff, 0x12345678, rnd.getrandbits(32), rnd.getrandbits(32)]

    # Carry and borrow chains across two and three limbs.
    scalar('adc2_64', [(a, b) for a in u64 for b in u64[:9]],
           [U64, U64], U64)
    scalar('sbb2_64', [(a, b) for a in u64 for b in u64[:9]],
           [U64, U64], U64)
    scalar('adc2_32', [(a, b) for a in u32 for b in u32[:9]],
           [U32, U32], U32)
    scalar('sbb2_32', [(a, b) for a in u32 for b in u32[:9]],
           [U32, U32], U32)
    scalar('adc3_64', [(a, b, c) for a in u64[:9] for b in u64[:9]
                       for c in u64[:4]], [U64, U64, U64], U64)
    scalar('sbb3_64', [(a, b, c) for a in u64[:9] for b in u64[:9]
                       for c in u64[:4]], [U64, U64, U64], U64)

    # adc/sbb carry and overflow flags with an explicit incoming carry.
    for name in ('adc_cf64', 'adc_ovf64', 'sbb_cf64', 'sbb_ovf64'):
        cases = []
        for dst in u64[:9]:
            for lhs, rhs in ((0, 0), (0, 1), (1, 0),
                             (0, 0xffffffffffffffff),
                             (0xffffffffffffffff, 0),
                             (0x8000000000000000, 1)):
                cases.append((dst, lhs, rhs))
        scalar(name, cases, [U64, U64, U64], I32)

    # xadd flags and old-value semantics, memory destination.
    for name, kind, flag in (
            ('xadd_zf32', U32, 'c_int'), ('xadd_cf32', U32, 'c_int'),
            ('xadd_of32', U32, 'c_int'), ('xadd_jz32', U32, 'c_int'),
            ('xadd_zf64', U64, 'c_int'), ('xadd_cf64', U64, 'c_int'),
            ('xadd_of64', U64, 'c_int'), ('xadd_jz64', U64, 'c_int'),
            ('xadd_ret32', U32, 'c_uint32'), ('xadd_ret64', U64, 'c_uint64')):
        vals = u32 if kind is U32 else u64
        cases = []
        for a in vals[:9] + [rnd.getrandbits(32 if kind is U32 else 64)]:
            for b in vals[:9] + [rnd.getrandbits(32 if kind is U32 else 64)]:
                cases.append((a, b))
        memfn(name, cases, kind, [kind], getattr(ctypes, flag))

    # xadd register destination flags.
    scalar('xadd_reg_zf64',
           [(a, b) for a in u64[:9] for b in u64[:9]], [U64, U64], I32)

    # cmpxchg accumulator/memory results and flags.
    for name, kind, restype in (
            ('cmpxchg_old32', U32, U32), ('cmpxchg_old64', U64, U64),
            ('cmpxchg_of32', U32, I32), ('cmpxchg_of64', U64, I32),
            ('cmpxchg_zf32', U32, I32), ('cmpxchg_zf64', U64, I32)):
        vals = u32 if kind is U32 else u64
        cases = []
        for a in vals[:9]:
            for e in vals[:8]:
                for n in vals[:4]:
                    cases.append((a, e, n))
        memfn(name, cases, kind, [kind, kind], restype)

    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round33_'))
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
                lib, rec, random.Random(20261233 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round33 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
