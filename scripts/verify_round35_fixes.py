"""
Regression checks for round thirty-five return-pair inference.

A dead reload into RDX before a lock xadd instruction (the compiler emits it
for the "+m" operand) was mistaken for the high half of a 128-bit return
value.  Functions returning a 32-bit old value were emitted as
unsigned __int128 with the pointer argument shifted into the high 64 bits.
Genuine 128-bit integer returns, 16-byte integer aggregates, and structs
whose high field is a pointer must still be recovered as the RAX:RDX pair.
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

int xadd16_dead(uint16_t *p, uint16_t v) {
    uint16_t r = v;
    __asm__ volatile("lock xaddw %0, %1"
        : "+r"(r), "+m"(*p) : : "cc", "memory");
    return (int)r;
}
int xadd32_dead(uint32_t *p, uint32_t v) {
    uint32_t r = v;
    __asm__ volatile("lock xaddl %0, %1"
        : "+r"(r), "+m"(*p) : : "cc", "memory");
    return (int)r;
}
int xadd64_dead(uint64_t *p, uint64_t v) {
    uint64_t r = v;
    __asm__ volatile("lock xaddq %0, %1"
        : "+r"(r), "+m"(*p) : : "cc", "memory");
    return (int)(r != 0);
}
uint32_t xadd32_plain(uint32_t *p, uint32_t v) {
    uint32_t r = v;
    __asm__ volatile("lock xaddl %0, %1"
        : "+r"(r), "+m"(*p) : : "cc", "memory");
    return r;
}
uint64_t xadd64_plain(uint64_t *p, uint64_t v) {
    uint64_t r = v;
    __asm__ volatile("lock xaddq %0, %1"
        : "+r"(r), "+m"(*p) : : "cc", "memory");
    return r;
}

__attribute__((noinline))
unsigned __int128 i128_mk(long lo, long hi) {
    return ((unsigned __int128)(unsigned long)hi << 64) |
           (unsigned long)lo;
}
typedef struct { uint64_t a, b; } U2;
__attribute__((noinline))
U2 mku2(uint64_t a, uint64_t b) { return (U2){a + 7, b ^ 0x55}; }

typedef struct { uint64_t a; uint8_t *p; } SP;
__attribute__((noinline))
SP sp_f(uint8_t *p) { *p += 1; return (SP){7, p}; }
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


class Pair(ctypes.Structure):
    _fields_ = [('lo', ctypes.c_uint64), ('hi', ctypes.c_uint64)]


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def find_func_text(em: Path, name: str) -> str:
    for c in sorted(em.glob('*.c')):
        lines = c.read_text(errors='replace').splitlines()
        if lines and re.search(r'//\s*\S+\s+' + re.escape(name) + r'\s+@',
                               lines[0]):
            return c.read_text(errors='replace')
    return ''


def func_signature(em: Path, name: str) -> str:
    text = find_func_text(em, name)
    for line in text.splitlines():
        s = line.strip()
        if s.startswith('//') or s.startswith('#') or not s:
            continue
        if re.search(r'\b' + re.escape(name) + r'\s*\(', s):
            return s
    return ''


def compare_variant(orig_path: Path, rec_path: Path, em: Path,
                    rnd: random.Random):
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

    for name in ('xadd16_dead', 'xadd32_dead', 'xadd64_dead',
                 'xadd32_plain', 'xadd64_plain'):
        sig = func_signature(em, name)
        check(f'{name} signature present', bool(sig), True)
        check(f'{name} not inferred as u128', 'unsigned __int128' in sig,
              False)
    for name in ('i128_mk', 'mku2', 'sp_f'):
        sig = func_signature(em, name)
        check(f'{name} signature present', bool(sig), True)
        check(f'{name} inferred as u128', 'unsigned __int128' in sig, True)

    U32 = ctypes.c_uint32
    U64 = ctypes.c_uint64
    I32 = ctypes.c_int
    u32 = [0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff,
           0x12345678, rnd.getrandbits(32)]
    u64 = [0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000,
           0xffffffffffffffff, 0x123456789abcdef0, rnd.getrandbits(64)]

    def memfn(name, cases, memtype, restype):
        fo = getattr(orig, name)
        fn = getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.POINTER(memtype), memtype]
            f.restype = restype
        for a, b in cases:
            co = memtype(a)
            cr = memtype(a)
            ro = fo(ctypes.byref(co), b)
            rr = fn(ctypes.byref(cr), b)
            check(f'{name}{a, b}', (ro, co.value), (rr, cr.value))

    U16 = ctypes.c_uint16
    u16 = [0, 1, 2, 0x7fff, 0x8000, 0xffff, 0x1234, rnd.getrandbits(16)]
    memfn('xadd16_dead', [(a, b) for a in u16 for b in u16], U16, I32)
    for name in ('xadd32_dead', 'xadd32_plain'):
        memfn(name, [(a, b) for a in u32 for b in u32], U32, I32)
    for name in ('xadd64_dead', 'xadd64_plain'):
        memfn(name, [(a, b) for a in u64 for b in u64], U64,
              I32 if name == 'xadd64_dead' else U64)

    def pair_ret(lib, name, argtypes, args):
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = Pair
        r = fn(*args)
        return (r.lo, r.hi)

    for lo in (0, 1, 7, 0xffffffffffffffff, 0x123456789abcdef0,
               rnd.getrandbits(64)):
        for hi in (0, 1, 0x7fffffffffffffff, 0xffffffffffffffff,
                   0x55, rnd.getrandbits(64)):
            oo = pair_ret(orig, 'i128_mk', [ctypes.c_long, ctypes.c_long],
                          (lo if lo < (1 << 63) else lo - (1 << 64),
                           hi if hi < (1 << 63) else hi - (1 << 64)))
            rr = pair_ret(new, 'i128_mk', [ctypes.c_long, ctypes.c_long],
                          (lo if lo < (1 << 63) else lo - (1 << 64),
                           hi if hi < (1 << 63) else hi - (1 << 64)))
            check(f'i128_mk{lo, hi}', oo, rr)
            oo = pair_ret(orig, 'mku2', [U64, U64], (lo, hi))
            rr = pair_ret(new, 'mku2', [U64, U64], (lo, hi))
            check(f'mku2{lo, hi}', oo, rr)

    for a in u32 + [rnd.getrandbits(32)]:
        bo = ctypes.c_uint8(a & 0xff)
        br = ctypes.c_uint8(a & 0xff)
        oo = pair_ret(orig, 'sp_f', [ctypes.c_void_p],
                      (ctypes.addressof(bo),))
        rr = pair_ret(new, 'sp_f', [ctypes.c_void_p],
                      (ctypes.addressof(br),))
        check(f'sp_f return{a}',
              (oo[0], oo[1] == ctypes.addressof(bo), bo.value),
              (rr[0], rr[1] == ctypes.addressof(br), br.value))
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round35_'))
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
                lib, rec, em, random.Random(20261235 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round35 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())