"""
Regression checks for round thirty-six cmpxchg8b / cmpxchg16b modeling.

Both instructions were unmodeled, so a function whose only compare-exchange
was one of them returned whatever value the lifter happened to keep in RAX
or a stale zero.  The handler now snapshots the 64/128-bit memory operand,
compares it with EDX:EAX / RDX:RAX, conditionally writes ECX:EBX / RCX:RBX,
updates RAX/RDX with the loaded memory pair on mismatch, and models ZF for
sete / je branches.  Scalar sete results after cmpxchg16b must not be
misinferred as unsigned __int128 returns.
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
typedef struct { uint64_t lo, hi; } U128;

uint64_t cas8(uint64_t *p, uint32_t elo, uint32_t ehi,
              uint32_t nlo, uint32_t nhi, int *ok) {
    uint32_t alo = elo, ahi = ehi;
    unsigned char eq;
    __asm__ volatile("lock cmpxchg8b %1\n\tsete %0"
        : "=q"(eq), "+m"(*p), "+a"(alo), "+d"(ahi)
        : "b"(nlo), "c"(nhi) : "cc", "memory");
    *ok = eq;
    return ((uint64_t)ahi << 32) | alo;
}
int cas8_branch(uint64_t *p, uint32_t elo, uint32_t ehi,
                uint32_t nlo, uint32_t nhi) {
    uint32_t alo = elo, ahi = ehi;
    __asm__ volatile("lock cmpxchg8b %0\n\tjz 1f\n\tmovl $0, %%eax\n\tjmp 2f\n"
                     "1:\tmovl $1, %%eax\n2:"
        : "+m"(*p), "+a"(alo), "+d"(ahi)
        : "b"(nlo), "c"(nhi) : "cc", "memory");
    return (int)(((uint64_t)ahi << 32) | alo) != 0;
}
uint32_t cas8_onlylo(uint64_t *p, uint32_t elo, uint32_t ehi,
                     uint32_t nlo, uint32_t nhi) {
    uint32_t alo = elo, ahi = ehi;
    __asm__ volatile("lock cmpxchg8b %0"
        : "+m"(*p), "+a"(alo), "+d"(ahi)
        : "b"(nlo), "c"(nhi) : "cc", "memory");
    (void)ahi;
    return alo;
}
U128 cas16(U128 *p, uint64_t elo, uint64_t ehi,
           uint64_t nlo, uint64_t nhi, int *ok) {
    uint64_t alo = elo, ahi = ehi;
    unsigned char eq;
    __asm__ volatile("lock cmpxchg16b %1\n\tsete %0"
        : "=q"(eq), "+m"(*p), "+a"(alo), "+d"(ahi)
        : "b"(nlo), "c"(nhi) : "cc", "memory");
    *ok = eq;
    U128 r = {alo, ahi};
    return r;
}
int cas16_stack(uint64_t mlo, uint64_t mhi, uint64_t elo, uint64_t ehi,
                uint64_t nlo, uint64_t nhi, uint64_t *out) {
    _Alignas(16) U128 x = {mlo, mhi};
    uint64_t alo = elo, ahi = ehi;
    unsigned char eq;
    __asm__ volatile("lock cmpxchg16b %1\n\tsete %0"
        : "=q"(eq), "+m"(x), "+a"(alo), "+d"(ahi)
        : "b"(nlo), "c"(nhi) : "cc", "memory");
    out[0] = x.lo;
    out[1] = x.hi;
    return (int)eq;
}
int cas16_ok(U128 *p, uint64_t elo, uint64_t ehi,
             uint64_t nlo, uint64_t nhi) {
    uint64_t alo = elo, ahi = ehi;
    unsigned char eq;
    __asm__ volatile("lock cmpxchg16b %1\n\tsete %0"
        : "=q"(eq), "+m"(*p), "+a"(alo), "+d"(ahi)
        : "b"(nlo), "c"(nhi) : "cc", "memory");
    return (int)eq;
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


def aligned16():
    buf = ctypes.create_string_buffer(48)
    addr = ctypes.addressof(buf)
    aligned = (addr + 15) & ~15
    return buf, aligned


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

    for name in ('cas8', 'cas8_branch', 'cas8_onlylo', 'cas16_ok'):
        sig = func_signature(em, name)
        check(f'{name} signature present', bool(sig), True)
        check(f'{name} not inferred as u128', 'unsigned __int128' in sig,
              False)
    sig = func_signature(em, 'cas16')
    check('cas16 signature present', bool(sig), True)
    check('cas16 inferred as u128', 'unsigned __int128' in sig, True)

    U32 = ctypes.c_uint32
    U64 = ctypes.c_uint64
    I32 = ctypes.c_int

    vals32 = [0, 1, 2, 0x7fffffff, 0x80000000, 0xfffffffe,
              0xffffffff, rnd.getrandbits(32)]
    vals64 = [0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000,
              0xffffffffffffffff, 0x123456789abcdef0,
              rnd.getrandbits(64)]

    def pack32(lo, hi):
        return ((hi & 0xffffffff) << 32) | (lo & 0xffffffff)

    for p_lo, p_hi in ((vals32[0], vals32[1]), (vals32[2], vals32[3]),
                       (vals32[4], vals32[5]), (vals32[6], vals32[7])):
        for e_lo, e_hi in ((p_lo, p_hi), (p_lo ^ 1, p_hi),
                           (p_lo, p_hi ^ 0x80000000)):
            for n_lo, n_hi in ((p_lo + 1, p_hi + 2),
                               (vals32[7], vals32[6]),
                               (0, 0)):
                cell0 = pack32(p_lo, p_hi)
                outs = []
                for lib in (orig, new):
                    fn = lib.cas8
                    fn.argtypes = [ctypes.POINTER(U64), U32, U32, U32, U32,
                                   ctypes.POINTER(I32)]
                    fn.restype = U64
                    cell = U64(cell0)
                    ok = I32(-1)
                    r = fn(ctypes.byref(cell), e_lo, e_hi, n_lo, n_hi,
                           ctypes.byref(ok))
                    outs.append((r, cell.value, ok.value))
                check(f'cas8 {cell0:x} {e_lo:x} {e_hi:x}',
                      outs[0], outs[1])

                outs = []
                for lib in (orig, new):
                    fn = lib.cas8_branch
                    fn.argtypes = [ctypes.POINTER(U64), U32, U32, U32, U32]
                    fn.restype = I32
                    cell = U64(cell0)
                    r = fn(ctypes.byref(cell), e_lo, e_hi, n_lo, n_hi)
                    outs.append((r, cell.value))
                check(f'cas8_branch {cell0:x}', outs[0], outs[1])

                outs = []
                for lib in (orig, new):
                    fn = lib.cas8_onlylo
                    fn.argtypes = [ctypes.POINTER(U64), U32, U32, U32, U32]
                    fn.restype = U32
                    cell = U64(cell0)
                    r = fn(ctypes.byref(cell), e_lo, e_hi, n_lo, n_hi)
                    outs.append((r, cell.value))
                check(f'cas8_onlylo {cell0:x}', outs[0], outs[1])

    m64_pairs = [(0, 0), (1, 2), (0xffffffffffffffff, 0),
                 (0x8000000000000000, 0x7fffffffffffffff),
                 (vals64[6], vals64[5]), (vals64[7], vals64[4])]
    for mlo, mhi in m64_pairs:
        for dlo, dhi in ((0, 0), (1, 0), (0, 1),
                         (0xffffffffffffffff, 0),
                         (rnd.getrandbits(64), rnd.getrandbits(64))):
            elo, ehi = mlo ^ dlo, mhi ^ dhi
            for nlo, nhi in ((mlo + 1, mhi + 2),
                             (0x1111111111111111, 0x2222222222222222)):
                outs = []
                for lib in (orig, new):
                    keep, addr = aligned16()
                    ctypes.c_uint64.from_address(addr).value = mlo
                    ctypes.c_uint64.from_address(addr + 8).value = mhi
                    fn = lib.cas16
                    fn.argtypes = [ctypes.c_void_p, U64, U64, U64, U64,
                                   ctypes.POINTER(I32)]
                    fn.restype = Pair
                    ok = I32(-1)
                    r = fn(addr, elo, ehi, nlo, nhi, ctypes.byref(ok))
                    outs.append((r.lo, r.hi,
                                 ctypes.c_uint64.from_address(addr).value,
                                 ctypes.c_uint64.from_address(addr + 8).value,
                                 ok.value))
                check(f'cas16 {mlo:x}/{mhi:x} exp={elo:x}/{ehi:x}',
                      outs[0], outs[1])

                outs = []
                for lib in (orig, new):
                    keep, addr = aligned16()
                    ctypes.c_uint64.from_address(addr).value = mlo
                    ctypes.c_uint64.from_address(addr + 8).value = mhi
                    fn = lib.cas16_ok
                    fn.argtypes = [ctypes.c_void_p, U64, U64, U64, U64]
                    fn.restype = I32
                    r = fn(addr, elo, ehi, nlo, nhi)
                    outs.append((r, ctypes.c_uint64.from_address(addr).value,
                                 ctypes.c_uint64.from_address(addr + 8).value))
                check(f'cas16_ok {mlo:x}/{mhi:x}', outs[0], outs[1])

                outs = []
                for lib in (orig, new):
                    fn = lib.cas16_stack
                    fn.argtypes = [U64, U64, U64, U64, U64, U64,
                                   ctypes.POINTER(U64)]
                    fn.restype = I32
                    out = (U64 * 2)()
                    r = fn(mlo, mhi, elo, ehi, nlo, nhi, out)
                    outs.append((r, out[0], out[1]))
                check(f'cas16_stack {mlo:x}/{mhi:x}', outs[0], outs[1])

    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round36_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        for tag, opts in VARIANTS:
            lib = td / f'orig_{tag}.so'
            q = run(['gcc', '-std=gnu11', *opts, '-mcx16', '-fPIC',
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
                lib, rec, em, random.Random(20261236 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round36 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())