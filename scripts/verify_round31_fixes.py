"""
Regression checks for round thirty-one bit-test instruction fixes.

Covers:
  * bt/bts/btr/btc register and memory forms with immediate bit offsets larger
    than the operand width (the imm8 is taken modulo the operand width);
  * variable bit offsets for register operands (masked to the width) and for
    memory operands (signed bit offset adjusts the address in byte units and
    selects the bit inside the addressed word, including offsets spanning
    adjacent words and negative offsets);
  * memory stores previously dropped for bts/btr/btc through a pointer
    parameter, plus global and stack memory operands;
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

uint64_t g_word;

int bt_reg65(uint64_t x) {
    int out;
    __asm__ volatile("btq $65, %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x) : "rax", "cc");
    return out;
}
uint64_t bts_reg65(uint64_t x) {
    __asm__ volatile("btsq $65, %0" : "+r"(x) : : "cc");
    return x;
}
uint64_t btr_reg65(uint64_t x) {
    __asm__ volatile("btrq $65, %0" : "+r"(x) : : "cc");
    return x;
}
uint64_t btc_reg65(uint64_t x) {
    __asm__ volatile("btcq $65, %0" : "+r"(x) : : "cc");
    return x;
}
int bt_reg_var(uint64_t x, uint64_t i) {
    int out;
    __asm__ volatile("btq %2, %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(x), "r"(i) : "rax", "cc");
    return out;
}
uint64_t bts_reg_var(uint64_t x, uint64_t i) {
    __asm__ volatile("btsq %1, %0" : "+r"(x) : "r"(i) : "cc");
    return x;
}
uint64_t btr_reg_var(uint64_t x, uint64_t i) {
    __asm__ volatile("btrq %1, %0" : "+r"(x) : "r"(i) : "cc");
    return x;
}
uint64_t btc_reg_var(uint64_t x, uint64_t i) {
    __asm__ volatile("btcq %1, %0" : "+r"(x) : "r"(i) : "cc");
    return x;
}

int bt_mem65(const uint64_t *p) {
    int out;
    __asm__ volatile("btq $65, (%1)\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(p) : "rax", "cc");
    return out;
}
void bts_mem65(uint64_t *p) {
    __asm__ volatile("btsq $65, (%0)" : : "r"(p) : "memory", "cc");
}
void btr_mem65(uint64_t *p) {
    __asm__ volatile("btrq $65, (%0)" : : "r"(p) : "memory", "cc");
}
void btc_mem65(uint64_t *p) {
    __asm__ volatile("btcq $65, (%0)" : : "r"(p) : "memory", "cc");
}
int bt_mem_var(const uint64_t *p, long i) {
    int out;
    __asm__ volatile("btq %2, (%1)\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(p), "r"(i) : "rax", "cc");
    return out;
}
void bts_mem_var(uint64_t *p, long i) {
    __asm__ volatile("btsq %1, (%0)" : : "r"(p), "r"(i) : "memory", "cc");
}
void btr_mem_var(uint64_t *p, long i) {
    __asm__ volatile("btrq %1, (%0)" : : "r"(p), "r"(i) : "memory", "cc");
}
void btc_mem_var(uint64_t *p, long i) {
    __asm__ volatile("btcq %1, (%0)" : : "r"(p), "r"(i) : "memory", "cc");
}

int bt_mem_var32(const uint32_t *p, int i) {
    int out;
    __asm__ volatile("btl %2, (%1)\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "r"(p), "r"(i) : "rax", "cc");
    return out;
}
void bts_mem_var32(uint32_t *p, int i) {
    __asm__ volatile("btsl %1, (%0)" : : "r"(p), "r"(i) : "memory", "cc");
}
void btr_mem_var32(uint32_t *p, int i) {
    __asm__ volatile("btrl %1, (%0)" : : "r"(p), "r"(i) : "memory", "cc");
}
void btc_mem_var32(uint32_t *p, int i) {
    __asm__ volatile("btcl %1, (%0)" : : "r"(p), "r"(i) : "memory", "cc");
}

void reset_word(uint64_t v) { g_word = v; }
uint64_t get_word(void) { return g_word; }
void bts_word65(void) {
    __asm__ volatile("btsq $65, %0" : "+m"(g_word) : : "cc");
}

uint64_t bts_stack65(void) {
    uint64_t x = 0;
    __asm__ volatile("btsq $65, %0" : "+m"(x) : : "cc");
    return x;
}
int bt_stack65(void) {
    uint64_t x = 2;
    int out;
    __asm__ volatile("btq $65, %1\n\tsetc %%al\n\tmovzbl %%al, %0"
        : "=r"(out) : "m"(x) : "rax", "cc");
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
NAMES = (
    'bt_reg65', 'bts_reg65', 'btr_reg65', 'btc_reg65',
    'bt_reg_var', 'bts_reg_var', 'btr_reg_var', 'btc_reg_var',
    'bt_mem65', 'bts_mem65', 'btr_mem65', 'btc_mem65',
    'bt_mem_var', 'bts_mem_var', 'btr_mem_var', 'btc_mem_var',
    'bt_mem_var32', 'bts_mem_var32', 'btr_mem_var32', 'btc_mem_var32',
    'reset_word', 'get_word', 'bts_word65', 'bts_stack65', 'bt_stack65',
)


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

    u64_vals = [0, 1, 2, 3, 0x8000000000000000, (1 << 64) - 1,
                0xaaaaaaaaaaaaaaaa, 0x5555555555555555]
    while len(u64_vals) < 120:
        u64_vals.append(rnd.getrandbits(64))
    idx64 = [0, 1, 2, 31, 32, 33, 63, 64, 65, 127, 128, 129,
             1023, (1 << 64) - 1, (1 << 64) - 63]
    while len(idx64) < 80:
        idx64.append(rnd.choice([-1, -2, -64, -65]) & ((1 << 64) - 1))

    for name in ('bt_reg65', 'bts_reg65', 'btr_reg65', 'btc_reg65'):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_uint64]
            f.restype = ctypes.c_int if name == 'bt_reg65' else ctypes.c_uint64
        for v in u64_vals:
            check(f'{name}({v:#x})', fo(v), fn(v))
    for name in ('bt_reg_var', 'bts_reg_var', 'btr_reg_var', 'btc_reg_var'):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            f.restype = ctypes.c_int if name == 'bt_reg_var' else ctypes.c_uint64
        for v in u64_vals[:40]:
            for i in idx64[:40]:
                check(f'{name}({v:#x},{i:#x})', fo(v, i), fn(v, i))

    buf_n = 24
    ptr_off = 8
    for name in ('bt_mem65',):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p]
            f.restype = ctypes.c_int
        for v in u64_vals[:60]:
            b = (ctypes.c_uint64 * buf_n)()
            b[ptr_off] = v
            p = ctypes.addressof(b) + ptr_off * 8
            check(f'{name}({v:#x})', fo(p), fn(p))
    for name in ('bts_mem65', 'btr_mem65', 'btc_mem65'):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p]
            f.restype = None
        for v in u64_vals[:60]:
            init = [rnd.getrandbits(64) for _ in range(buf_n)]
            init[ptr_off] = v
            bo = (ctypes.c_uint64 * buf_n)(*init)
            bn = (ctypes.c_uint64 * buf_n)(*init)
            po = ctypes.addressof(bo) + ptr_off * 8
            pn = ctypes.addressof(bn) + ptr_off * 8
            fo(po)
            fn(pn)
            check(f'{name}({v:#x})', list(bo), list(bn))
    mem_idx = [-512, -257, -256, -129, -128, -65, -64,
               -63, -33, -32, -2, -1, 0, 1, 2, 31, 32, 33, 63,
               64, 65, 127, 128, 129, 255, 256, 511, 512, 513, 1023]
    for name in ('bt_mem_var',):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p, ctypes.c_long]
            f.restype = ctypes.c_int
        for i in mem_idx:
            init = [rnd.getrandbits(64) for _ in range(buf_n)]
            bo = (ctypes.c_uint64 * buf_n)(*init)
            bn = (ctypes.c_uint64 * buf_n)(*init)
            po = ctypes.addressof(bo) + ptr_off * 8
            pn = ctypes.addressof(bn) + ptr_off * 8
            check(f'{name}({i})', fo(po, i), fn(pn, i))
    for name in ('bts_mem_var', 'btr_mem_var', 'btc_mem_var'):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p, ctypes.c_long]
            f.restype = None
        for i in mem_idx:
            init = [rnd.getrandbits(64) for _ in range(buf_n)]
            bo = (ctypes.c_uint64 * buf_n)(*init)
            bn = (ctypes.c_uint64 * buf_n)(*init)
            po = ctypes.addressof(bo) + ptr_off * 8
            pn = ctypes.addressof(bn) + ptr_off * 8
            fo(po, i)
            fn(pn, i)
            check(f'{name}({i})', list(bo), list(bn))

    buf32_n = 32
    ptr32_off = 12
    idx32 = [-131, -129, -128, -65, -64, -33, -32, -31, -2, -1,
             0, 1, 2, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256]
    for name in ('bt_mem_var32',):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p, ctypes.c_int]
            f.restype = ctypes.c_int
        for i in idx32:
            init = [rnd.getrandbits(32) for _ in range(buf32_n)]
            bo = (ctypes.c_uint32 * buf32_n)(*init)
            bn = (ctypes.c_uint32 * buf32_n)(*init)
            po = ctypes.addressof(bo) + ptr32_off * 4
            pn = ctypes.addressof(bn) + ptr32_off * 4
            check(f'{name}({i})', fo(po, i), fn(pn, i))
    for name in ('bts_mem_var32', 'btr_mem_var32', 'btc_mem_var32'):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = [ctypes.c_void_p, ctypes.c_int]
            f.restype = None
        for i in idx32:
            init = [rnd.getrandbits(32) for _ in range(buf32_n)]
            bo = (ctypes.c_uint32 * buf32_n)(*init)
            bn = (ctypes.c_uint32 * buf32_n)(*init)
            po = ctypes.addressof(bo) + ptr32_off * 4
            pn = ctypes.addressof(bn) + ptr32_off * 4
            fo(po, i)
            fn(pn, i)
            check(f'{name}({i})', list(bo), list(bn))

    for lib, suffix in ((orig, 'o'), (new, 'n')):
        lib.reset_word.argtypes = [ctypes.c_uint64]
        lib.reset_word.restype = None
        lib.get_word.argtypes = []
        lib.get_word.restype = ctypes.c_uint64
        lib.bts_word65.argtypes = []
        lib.bts_word65.restype = None
    for v in u64_vals[:40]:
        orig.reset_word(v)
        new.reset_word(v)
        orig.bts_word65()
        new.bts_word65()
        check(f'bts_word65({v:#x})', orig.get_word(), new.get_word())

    for name in ('bts_stack65',):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = []
            f.restype = ctypes.c_uint64
        check(name, fo(), fn())
    for name in ('bt_stack65',):
        fo, fn = getattr(orig, name), getattr(new, name)
        for f in (fo, fn):
            f.argtypes = []
            f.restype = ctypes.c_int
        check(name, fo(), fn())
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round31_'))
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
            for fname in NAMES:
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
                lib, rec, random.Random(20261231 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round31 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())