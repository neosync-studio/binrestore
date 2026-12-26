"""
Regression checks for round thirty-seven AES-NI / PCLMULQDQ modeling.

These instructions used to fall through to the unmodeled path, leaving the
destination XMM register unchanged or undefined.  The lifter now emits calls
to portable helpers that implement the exact AES round transforms, inverse
mix-columns, keygen assist and carry-less 64x64 multiply.  The fixture covers
register and memory operands, every PCLMUL selection immediate, keygen
immediates, chained AES rounds and a flags-consuming branch.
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

FIXTURE = r"""#include <immintrin.h>
#include <stdint.h>
typedef union { uint64_t qw[2]; unsigned char b[16]; } U;
static __m128i ld(const U *p) { return _mm_loadu_si128((const __m128i *)p); }
static void st(U *p, __m128i v) { _mm_storeu_si128((__m128i *)p, v); }
void aesenc_f(const U *a, const U *b, U *o) { st(o, _mm_aesenc_si128(ld(a), ld(b))); }
void aesenclast_f(const U *a, const U *b, U *o) { st(o, _mm_aesenclast_si128(ld(a), ld(b))); }
void aesdec_f(const U *a, const U *b, U *o) { st(o, _mm_aesdec_si128(ld(a), ld(b))); }
void aesdeclast_f(const U *a, const U *b, U *o) { st(o, _mm_aesdeclast_si128(ld(a), ld(b))); }
void aesimc_f(const U *a, const U *b, U *o) { (void)b; st(o, _mm_aesimc_si128(ld(a))); }
void aeskg1_f(const U *a, const U *b, U *o) { (void)b; st(o, _mm_aeskeygenassist_si128(ld(a), 0x01)); }
void aeskg27_f(const U *a, const U *b, U *o) { (void)b; st(o, _mm_aeskeygenassist_si128(ld(a), 0x1b)); }
void aeskgff_f(const U *a, const U *b, U *o) { (void)b; st(o, _mm_aeskeygenassist_si128(ld(a), 0xff)); }
void pclmul00_f(const U *a, const U *b, U *o) { st(o, _mm_clmulepi64_si128(ld(a), ld(b), 0x00)); }
void pclmul01_f(const U *a, const U *b, U *o) { st(o, _mm_clmulepi64_si128(ld(a), ld(b), 0x01)); }
void pclmul10_f(const U *a, const U *b, U *o) { st(o, _mm_clmulepi64_si128(ld(a), ld(b), 0x10)); }
void pclmul11_f(const U *a, const U *b, U *o) { st(o, _mm_clmulepi64_si128(ld(a), ld(b), 0x11)); }
void aesenc_mem_f(const U *a, const U *b, U *o) {
    __m128i x = ld(a);
    __asm__ volatile("aesenc %1, %0" : "+x"(x) : "m"(*(const __m128i *)b));
    st(o, x);
}
void pclmul_mem_f(const U *a, const U *b, U *o) {
    __m128i x = ld(a);
    __asm__ volatile("pclmulqdq $0x10, %1, %0" : "+x"(x) : "m"(*(const __m128i *)b));
    st(o, x);
}
void aeskg_mem_f(const U *a, const U *b, U *o) {
    (void)b;
    __m128i x = ld(a), r;
    __asm__ volatile("aeskeygenassist $0x6c, %1, %0" : "=x"(r) : "m"(*(const __m128i *)a));
    st(o, r);
}
void aes_chain_f(const U *a, const U *b, const U *c, U *o) {
    __m128i x = _mm_aesenc_si128(ld(a), ld(b));
    x = _mm_aesenclast_si128(x, ld(c));
    st(o, x);
}
int aes_branch_f(const U *a, const U *b, U *o) {
    __m128i x = _mm_aesenc_si128(ld(a), ld(b));
    int nz = !_mm_testz_si128(x, x);
    st(o, x);
    return nz ? (int)(a->b[0] ^ 0x5a) : 0;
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
THREE_ARG = [
    'aesenc_f', 'aesenclast_f', 'aesdec_f', 'aesdeclast_f', 'aesimc_f',
    'aeskg1_f', 'aeskg27_f', 'aeskgff_f',
    'pclmul00_f', 'pclmul01_f', 'pclmul10_f', 'pclmul11_f',
    'aesenc_mem_f', 'pclmul_mem_f', 'aeskg_mem_f',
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


def make_cases(rng):
    cases = [
        (bytes(16), bytes(16)),
        (bytes([0xff]) * 16, bytes([0xff]) * 16),
        (bytes(range(16)), bytes(range(16, 32))),
        (bytes(range(15, -1, -1)), bytes([0x1b] * 16)),
    ]
    for _ in range(20):
        a = bytes(rng.getrandbits(8) for _ in range(16))
        b = bytes(rng.getrandbits(8) for _ in range(16))
        cases.append((a, b))
    return cases


def call3(fn, a, b, out):
    fn(ctypes.byref(a), ctypes.byref(b), ctypes.byref(out))


def compare_variant(orig_path: Path, rec_path: Path, em: Path, rng):
    orig = ctypes.CDLL(str(orig_path))
    new = ctypes.CDLL(str(rec_path))
    checks = 0
    bad = 0

    def check(label, got, exp):
        nonlocal checks, bad
        checks += 1
        if got != exp:
            bad += 1
            if bad <= 12:
                print(f'  BAD {label}: got={got} exp={exp}')

    cases = make_cases(rng)
    for name in THREE_ARG:
        fo = getattr(orig, name)
        fn = getattr(new, name)
        fo.restype = None
        fn.restype = None
        for idx, (ab, bb) in enumerate(cases):
            a = (ctypes.c_ubyte * 16)(*ab)
            b = (ctypes.c_ubyte * 16)(*bb)
            ro = (ctypes.c_ubyte * 16)()
            rn = (ctypes.c_ubyte * 16)()
            call3(fo, a, b, ro)
            call3(fn, a, b, rn)
            check(f'{name}#{idx}', bytes(rn), bytes(ro))

    fo = orig.aes_chain_f
    fn = new.aes_chain_f
    fo.restype = None
    fn.restype = None
    for idx, (ab, bb) in enumerate(cases[:12]):
        cb = bytes((ab[i] ^ bb[(i * 3) % 16] ^ (i * 7)) & 0xff
                   for i in range(16))
        a = (ctypes.c_ubyte * 16)(*ab)
        b = (ctypes.c_ubyte * 16)(*bb)
        c = (ctypes.c_ubyte * 16)(*cb)
        ro = (ctypes.c_ubyte * 16)()
        rn = (ctypes.c_ubyte * 16)()
        fo(ctypes.byref(a), ctypes.byref(b), ctypes.byref(c), ctypes.byref(ro))
        fn(ctypes.byref(a), ctypes.byref(b), ctypes.byref(c), ctypes.byref(rn))
        check(f'aes_chain_f#{idx}', bytes(rn), bytes(ro))

    fo = orig.aes_branch_f
    fn = new.aes_branch_f
    fo.restype = ctypes.c_int
    fn.restype = ctypes.c_int
    for idx, (ab, bb) in enumerate(cases[:16]):
        a = (ctypes.c_ubyte * 16)(*ab)
        b = (ctypes.c_ubyte * 16)(*bb)
        ro = (ctypes.c_ubyte * 16)()
        rn = (ctypes.c_ubyte * 16)()
        qo = fo(ctypes.byref(a), ctypes.byref(b), ctypes.byref(ro))
        qn = fn(ctypes.byref(a), ctypes.byref(b), ctypes.byref(rn))
        check(f'aes_branch_f#{idx}.ret', qn, qo)
        check(f'aes_branch_f#{idx}.out', bytes(rn), bytes(ro))

    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round37_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        for tag, opts in VARIANTS:
            lib = td / f'orig_{tag}.so'
            q = run(['gcc', '-std=gnu11', *opts, '-maes', '-mpclmul',
                     '-msse4.1', '-fPIC', '-shared',
                     '-o', str(lib), str(td / 'fixture.c')])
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
            for name, helper in (
                ('aesenc_f', '__v_aesenc('),
                ('aesenclast_f', '__v_aesenclast('),
                ('aesdec_f', '__v_aesdec('),
                ('aesdeclast_f', '__v_aesdeclast('),
                ('aesimc_f', '__v_aesimc('),
                ('aeskg1_f', '__v_aeskeygenassist('),
                ('pclmul00_f', '__v_pclmulqdq('),
                ('pclmul_mem_f', '__v_pclmulqdq('),
                ('aeskg_mem_f', '__v_aeskeygenassist('),
            ):
                if helper not in find_func_text(em, name):
                    print('MISSING HELPER CALL', tag, name, helper)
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
                lib, rec, em, random.Random(20261237 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round37 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())