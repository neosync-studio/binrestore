"""
Regression checks for round thirty-nine shift flags.

SHL/SAL/SHR/SAR mask the count to 5 bits (6 for 64-bit operands).
A masked count of zero leaves every flag unchanged.  For nonzero counts
CF is the last bit shifted out, ZF/SF/PF come from the result, and OF is
defined only for count one (SHL: MSB(result)^CF, SHR: MSB(source),
SAR: zero).  Previously:
  * variable-count shifts left CF and OF unmodelled, so setc/seto became
    no-ops and kept stale bytes;
  * a variable count that masked to zero still overwrote ZF/SF/PF from the
    unchanged destination;
  * immediate shift counts did not mask, and OF above count one turned
    seto into a no-op;
  * 8/16-bit shifts could generate C shifts by the full masked count.
"""

from __future__ import annotations

import ctypes
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

HEADER = r"""#include <stdint.h>
typedef struct {
    uint64_t val, cf, of, zf, sf, pf;
} R;

static void put(R *o, uint64_t v, unsigned char c, unsigned char of,
                unsigned char z, unsigned char s, unsigned char p)
{
    o->val = v; o->cf = c; o->of = of; o->zf = z; o->sf = s; o->pf = p;
}

#define INIT_CMP1 "xorl %%r10d, %%r10d\n\tcmpq $1, %%r10\n\t"
#define CAP "setc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
"""


def dyn_fn(name: str, ctype: str, mnem: str, mem: bool = False) -> str:
    operand = '%0'
    constraint = '"+m"(y)' if mem else '"+a"(y)'
    return f"""
void {name}(uint64_t a, uint64_t n, R *o) {{
    {ctype} y = ({ctype})a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "{mnem} %%cl, {operand}\\n\\t" CAP
        : {constraint}, "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}}
"""


def imm_fn(name: str, ctype: str, mnem: str, imm: int,
           mem: bool = False) -> str:
    operand = '%0'
    constraint = '"+m"(y)' if mem else '"+a"(y)'
    return f"""
void {name}(uint64_t a, uint64_t n, R *o) {{
    (void)n;
    {ctype} y = ({ctype})a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "{mnem} ${imm}, {operand}\\n\\t" CAP
        : {constraint}, "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}}
"""


WIDTHS = [
    (64, 'uint64_t'),
    (32, 'uint32_t'),
    (16, 'uint16_t'),
    (8, 'uint8_t'),
]
MNEMS = ['shl', 'sal', 'shr', 'sar']
SUFFIX = {64: 'q', 32: 'l', 16: 'w', 8: 'b'}
MASK = {64: 0x3f, 32: 0x1f, 16: 0x1f, 8: 0x1f}

# function -> (width, kind, mnemonic) where kind is dyn or imm
FUNCS: dict[str, tuple[int, str, str]] = {}
PARTS = [HEADER]
for w, ctype in WIDTHS:
    for m in MNEMS:
        name = f'{m}{w}'
        FUNCS[name] = (w, 'dyn', m)
        PARTS.append(dyn_fn(name, ctype, m + SUFFIX[w]))
        name_mem = f'{m}{w}_mem'
        FUNCS[name_mem] = (w, 'dyn', m)
        PARTS.append(dyn_fn(name_mem, ctype, m + SUFFIX[w], mem=True))
        imms = {
            64: [0, 1, 2, 5, 31, 63],
            32: [0, 1, 2, 5, 31],
            16: [0, 1, 2, 5, 15, 16, 17],
            8: [0, 1, 2, 5, 7, 8, 9],
        }[w]
        for imm in imms:
            iname = f'{m}{w}_i{imm}'
            FUNCS[iname] = (w, 'imm', m)
            PARTS.append(imm_fn(iname, ctype, m + SUFFIX[w], imm))
        for imm in (0, 1, 5):
            iname = f'{m}{w}_mem_i{imm}'
            FUNCS[iname] = (w, 'imm', m)
            PARTS.append(imm_fn(iname, ctype, m + SUFFIX[w], imm,
                                mem=True))

FIXTURE = ''.join(PARTS)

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


class R(ctypes.Structure):
    _fields_ = [('val', ctypes.c_uint64), ('cf', ctypes.c_uint64),
                ('of', ctypes.c_uint64), ('zf', ctypes.c_uint64),
                ('sf', ctypes.c_uint64), ('pf', ctypes.c_uint64)]


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def parse_name(name: str):
    if '_i' in name:
        tail = name.rsplit('_i', 1)[1]
        imm = int(tail.split('_')[0])
        return None, 'imm', imm, '_mem' in name
    return None, 'dyn', None, '_mem' in name

def cases_for(w: int, kind: str, imm, rng):
    mask = MASK[w]
    if kind == 'dyn':
        counts = {
            64: [0, 1, 2, 5, 31, 63, 64, 65, 127],
            32: [0, 1, 2, 5, 31, 32, 33, 63],
            16: [0, 1, 2, 5, 15, 16, 17, 31, 32, 33],
            8: [0, 1, 2, 5, 7, 8, 9, 15, 31, 32, 33],
        }[w]
    else:
        counts = [imm]
    if w == 64:
        vals = [0, 1, 2, 0x8000000000000000,
                0xffffffffffffffff, 0x0123456789abcdef,
                0x7fffffffffffffff]
    elif w == 32:
        vals = [0, 1, 2, 0x80000000, 0xffffffff, 0x89abcdef,
                0x7fffffff]
    elif w == 16:
        vals = [0, 1, 2, 0x8000, 0x8001, 0xffff, 0x7fff, 0xa55a]
    else:
        vals = [0, 1, 2, 0x80, 0x81, 0xff, 0x7f, 0xa5]
    out = [(v, n) for v in vals for n in counts]
    for _ in range(8):
        out.append((rng.getrandbits(w), rng.choice(counts)))
    return out


def compare_variant(orig_path: Path, rec_path: Path, em: Path, rng):
    orig = ctypes.CDLL(str(orig_path))
    new = ctypes.CDLL(str(rec_path))
    checks = 0
    bad = 0
    for name, (w, kind, mnem) in FUNCS.items():
        fo = getattr(orig, name)
        fn = getattr(new, name)
        fo.restype = None
        fn.restype = None
        base, knd, imm, mem = parse_name(name)
        for idx, (a, n) in enumerate(cases_for(w, kind, imm, rng)):
            ro = R()
            rn = R()
            fo(ctypes.c_uint64(a), ctypes.c_uint64(n), ctypes.byref(ro))
            fn(ctypes.c_uint64(a), ctypes.c_uint64(n), ctypes.byref(rn))
            eff = (n if kind == 'dyn' else imm) & MASK[w]
            fields = ['val', 'cf', 'zf', 'sf', 'pf']
            if eff in (0, 1):
                fields.append('of')
            for f in fields:
                checks += 1
                g = getattr(rn, f)
                e = getattr(ro, f)
                if g != e:
                    bad += 1
                    if bad <= 25:
                        print(f'  BAD {name}#{idx}.{f}: a={a:#x} n={n} '
                              f'got={g} exp={e}')
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round39_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        for tag, opts in VARIANTS:
            lib = td / f'orig_{tag}.so'
            q = run(['gcc', '-std=gnu11', *opts, '-fPIC', '-shared',
                     '-o', str(lib), str(td / 'fixture.c')])
            if q.returncode:
                print('FIXTURE COMPILE FAIL', tag, q.stderr[:3000])
                return 1
            em = td / f'em_{tag}'
            dec = run([sys.executable, '-m', 'binrestore', 'dec',
                       str(lib), '--all', '--min-size', '0',
                       '--out', str(em)],
                      env=env, timeout=300, cwd=ROOT)
            if dec.returncode:
                print('DECOMP FAIL', tag, dec.stderr[:2000])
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
                    print('COMPILE FAIL', tag, c.name, q.stderr[:3000])
                    return 1
                objs.append(str(o))
            rec = td / f'rec_{tag}.so'
            q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared',
                     '-Wl,--no-undefined', '-Wl,--allow-multiple-definition',
                     '-I', str(em), '-o', str(rec)] + objs + ['-lm'])
            if q.returncode:
                print('LINK FAIL', tag, q.stderr[:3000])
                return 1
            checks, bad = compare_variant(
                lib, rec, em, random.Random(20261239 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round39 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())