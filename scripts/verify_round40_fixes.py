"""
Regression checks for round forty integer flags, branches and atomics.

The pressure suite found several flag-model defects:
  * memory-destination ADD/SUB/INC/DEC/NEG lost OF while logical memory
    operations kept the stale previous OF;
  * CMP/SUB setcc SF used a signed comparison instead of the sign bit of the
    subtraction result;
  * setl/setg/setle/setge and their jcc forms ignored SF^OF and overflowed
    in addition/subtraction overflow cases;
  * 64-bit CMP followed by SBB was forced into a 128-bit compare and
    corrupted CF/PF/SF/ZF;
  * narrow zero-flag tests let C integer promotion hide truncation;
  * constant boolean NOT and (x | nonzero) == 0 folded to wrong values or
    triggered -Werror=tautological-compare/type-limits.

The fixture covers all sixteen setcc conditions in two output batches,
conditional branches after reg/memory arithmetic, XADD/CMPXCHG values and
flags, and BT/BTS/BTR/BTC memory bit offsets including negative indices.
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

WIDTHS = {
    8: ('uint8_t', 'b', '%b'),
    16: ('uint16_t', 'w', '%w'),
    32: ('uint32_t', 'l', '%k'),
    64: ('uint64_t', 'q', '%q'),
}
FLAGS_A = [
    ('cf', 'setc'), ('of', 'seto'), ('zf', 'setz'), ('sf', 'sets'),
    ('pf', 'setp'), ('l', 'setl'), ('g', 'setg'), ('le', 'setle'),
    ('ge', 'setge'),
]
FLAGS_B = [
    ('ub', 'setb'), ('uae', 'setae'), ('ube', 'setbe'), ('ua', 'seta'),
    ('ns', 'setns'), ('ne', 'setne'), ('no', 'setno'), ('np', 'setnp'),
]
P0 = 'xorl %%r11d, %%r11d\\n\\tcmpq $0, %%r11\\n\\t'
P1 = 'xorl %%r11d, %%r11d\\n\\tcmpq $1, %%r11\\n\\t'
JCC_CONDS = ['l', 'g', 'le', 'ge', 's', 'e', 'b', 'a']
JCC_REGS = ['add', 'sub', 'adc', 'sbb', 'and', 'cmp', 'test',
            'inc', 'dec', 'neg']
JCC_16 = ['add', 'adc', 'sbb', 'cmp', 'inc', 'dec', 'neg']
JCC_MEM = ['add', 'sub', 'inc', 'dec', 'neg']

PARTS: list[str] = []
FUNCS: dict[str, tuple] = {}


def cc_struct(name: str, flags) -> str:
    fields = ' '.join(f'uint64_t {f};' for f, _ in flags)
    params = ''.join(f', unsigned char {f}' for f, _ in flags)
    body = ''.join(f'o->{f}={f};' for f, _ in flags)
    return (f'typedef struct {{ uint64_t val; {fields} }} {name};\n'
            f'static void put{name}({name} *o, uint64_t v{params})'
            f'{{o->val=v;{body}}}\n')


def build_header() -> str:
    return ('#include <stdint.h>\n' + cc_struct('RA', FLAGS_A)
            + cc_struct('RB', FLAGS_B)
            + 'typedef struct { uint64_t val, flag; } RJ;\n'
            + 'typedef struct { uint64_t dst, src, cf, of, zf, sf, pf; } XR;\n'
            + 'typedef struct { uint64_t ax, dst, cf, of, zf, sf, pf; } CR;\n'
            + 'typedef struct { uint64_t cf; } BR;\n')


def flag_fn(prefix, name, w, op, form, pre, flags):
    ctype, suf, mod = WIDTHS[w]
    nflag = len(flags)
    setters = '\\n\\t'.join(
        f'{ins} %{i + 1}' for i, (_, ins) in enumerate(flags))
    srcs = ' : '
    decl = f'{ctype} y=({ctype})a;'
    if op in ('inc', 'dec', 'neg', 'not'):
        asm = f'"{pre}{op}{suf} %0\\n\\t{setters}"'
        cons = '"+m"(y)' if form == 'mem' else '"+a"(y)'
        outs = cons + ', ' + ', '.join(f'"=&q"({f})' for f, _ in flags)
    elif form == 'imm':
        imm = 1 if op != 'imul' else -3
        asm = f'"{pre}{op}{suf} ${imm}, %0\\n\\t{setters}"'
        outs = '"+a"(y), ' + ', '.join(f'"=&q"({f})' for f, _ in flags)
    else:
        idx = 1 + nflag
        asm = f'"{pre}{op}{suf} {mod}{idx}, %0\\n\\t{setters}"'
        cons = '"+m"(y)' if form == 'mem' else '"+a"(y)'
        outs = cons + ', ' + ', '.join(f'"=&q"({f})' for f, _ in flags)
        srcs = ' : "q"(b)'
    flvars = ' '.join(f'unsigned char {f};' for f, _ in flags)
    flargs = ''.join(f', {f}' for f, _ in flags)
    body = (f'void {name}(uint64_t a, uint64_t b, {prefix} *o){{ (void)b; '
            f'{decl} {flvars} __asm__ volatile({asm} : {outs}{srcs} : '
            f'"cc", "r11"); put{prefix}(o, (uint64_t)y{flargs}); }}')
    PARTS.append(body)


def flag_cases(batch: str):
    flags = FLAGS_A if batch == 'A' else FLAGS_B
    prefix = 'RA' if batch == 'A' else 'RB'
    pfx = 'fa_' if batch == 'A' else 'fb_'
    cases: list[tuple[str, str, str]] = []
    for op in ('inc', 'dec'):
        for form in ('reg', 'mem'):
            for pre in (P0, P1):
                cases.append((op, form, pre))
    for form in ('reg', 'mem'):
        cases.append(('neg', form, P0))
    for pre in (P0, P1):
        cases.append(('not', 'reg', pre))
    for op in ('add', 'sub'):
        for form in ('reg', 'mem', 'imm'):
            cases.append((op, form, P0))
    for op in ('adc', 'sbb'):
        for form in ('reg', 'mem', 'imm'):
            for pre in (P0, P1):
                cases.append((op, form, pre))
    for op in ('and', 'or', 'xor'):
        for form in ('reg', 'mem'):
            cases.append((op, form, P0))
    for op in ('cmp', 'test'):
        for form in ('reg', 'mem', 'imm'):
            cases.append((op, form, P0))
    for w in WIDTHS:
        for op, form, pre in cases:
            tag = 'c1' if pre == P1 else 'c0'
            name = f'{pfx}{op}_{w}_{form}_{tag}'
            flag_fn(prefix, name, w, op, form, pre, flags)
            FUNCS[name] = ('flag', batch, w, op, form)
    if batch == 'A':
        for w in (16, 32, 64):
            for form in ('reg', 'imm'):
                name = f'fa_imul_{w}_{form}'
                flag_fn('RA', name, w, 'imul', form, '', flags)
                FUNCS[name] = ('flag', batch, w, 'imul', form)


def jcc_fn(name, w, op, form, cc, pre):
    ctype, suf, mod = WIDTHS[w]
    isbin = op not in ('inc', 'dec', 'neg')
    if isbin:
        dst = '%0' if form == 'mem' else mod + '0'
        opstr = f'{op}{suf} {mod}2, {dst}'
        outs = ('"+m"(y), "=&q"(fl)' if form == 'mem'
                else '"+a"(y), "=&q"(fl)')
        ins = '"q"(b)'
    else:
        dst = '%0' if form == 'mem' else mod + '0'
        opstr = f'{op}{suf} {dst}'
        outs = ('"+m"(y), "=&q"(fl)' if form == 'mem'
                else '"+a"(y), "=&q"(fl)')
        ins = ''
    asm = (f'"{pre}{opstr}\\n\\tj{cc} 1f\\n\\tmovl $0, %k1\\n\\t'
           f'jmp 2f\\n\\t1:\\n\\tmovl $1, %k1\\n\\t2:"')
    PARTS.append(
        f'void {name}(uint64_t a, uint64_t b, RJ *o){{ (void)b; '
        f'{ctype} y=({ctype})a; uint64_t fl=0; __asm__ volatile({asm} : '
        f'{outs} : {ins} : "cc", "r11"); o->val=(uint64_t)y; '
        f'o->flag=fl; }}')


def pre_for(op: str) -> str:
    if op in ('adc', 'sbb'):
        return P0
    if op in ('inc', 'dec'):
        return P1
    return ''


def jcc_cases():
    for w in (8, 32, 64):
        for op in JCC_REGS:
            pre = pre_for(op)
            for cc in JCC_CONDS:
                name = f'jc_{op}_{w}_reg_{cc}'
                jcc_fn(name, w, op, 'reg', cc, pre)
                FUNCS[name] = ('jcc', w, op, 'reg')
    for op in JCC_16:
        pre = pre_for(op)
        for cc in JCC_CONDS:
            name = f'jc_{op}_16_reg_{cc}'
            jcc_fn(name, 16, op, 'reg', cc, pre)
            FUNCS[name] = ('jcc', 16, op, 'reg')
    for op in ('adc', 'sbb'):
        for cc in JCC_CONDS:
            for w in (8, 32, 64):
                nm = f'jc_{op}_{w}_c1_reg_{cc}'
                jcc_fn(nm, w, op, 'reg', cc, P1)
                FUNCS[nm] = ('jcc', w, op, 'reg')
    for w in (8, 64):
        for op in JCC_MEM:
            pre = pre_for(op)
            for cc in JCC_CONDS:
                name = f'jc_{op}_{w}_mem_{cc}'
                jcc_fn(name, w, op, 'mem', cc, pre)
                FUNCS[name] = ('jcc', w, op, 'mem')


def extra_cases():
    setters = ('setc %b{c}\\n\\tseto %b{z}\\n\\tsetz %b{f}\\n\\t'
               'sets %b{s}\\n\\tsetp %b{p}')
    for w, ctype, suf, mod in [
            (8, 'uint8_t', 'b', '%b'), (16, 'uint16_t', 'w', '%w'),
            (32, 'uint32_t', 'l', '%k'), (64, 'uint64_t', 'q', '%q')]:
        s_xreg = setters.format(c=2, z=3, f=4, s=5, p=6)
        s_xmem = setters.format(c=2, z=3, f=4, s=5, p=6)
        s_creg = setters.format(c=2, z=3, f=4, s=5, p=6)
        s_cmem = setters.format(c=2, z=3, f=4, s=5, p=6)
        PARTS.append(
            f'void xa_{w}_reg(uint64_t a,uint64_t b,XR*o){{ '
            f'uint64_t y=a,s=b,cf=0,of=0,zf=0,sf=0,pf=0; __asm__ volatile('
            f'"xadd{suf} {mod}1, {mod}0\\n\\t{s_xreg}" : "+a"(y), "+q"(s), '
            f'"=&q"(cf), "=&q"(of), "=&q"(zf), "=&q"(sf), "=&q"(pf) : : '
            f'"cc"); o->dst=y;o->src=s;o->cf=cf;o->of=of;o->zf=zf;'
            f'o->sf=sf;o->pf=pf; }}')
        PARTS.append(
            f'void xa_{w}_mem({ctype}*p,uint64_t b,XR*o){{ '
            f'uint64_t s=b,cf=0,of=0,zf=0,sf=0,pf=0; __asm__ volatile('
            f'"xadd{suf} {mod}1, %0\\n\\t{s_xmem}" : "+m"(*p), "+q"(s), '
            f'"=&q"(cf), "=&q"(of), "=&q"(zf), "=&q"(sf), "=&q"(pf) : : '
            f'"cc"); o->dst=*p;o->src=s;o->cf=cf;o->of=of;o->zf=zf;'
            f'o->sf=sf;o->pf=pf; }}')
        PARTS.append(
            f'void cm_{w}_reg(uint64_t acc,uint64_t dstv,uint64_t srcv,'
            f'CR*o){{ uint64_t ax=acc,y=dstv,cf=0,of=0,zf=0,sf=0,pf=0; '
            f'__asm__ volatile("cmpxchg{suf} {mod}7, {mod}1\\n\\t{s_creg}" '
            f': "+a"(ax), "+q"(y), "=&q"(cf), "=&q"(of), "=&q"(zf), '
            f'"=&q"(sf), "=&q"(pf) : "q"(srcv) : "cc"); o->ax=ax;'
            f'o->dst=y;o->cf=cf;o->of=of;o->zf=zf;o->sf=sf;o->pf=pf; }}')
        PARTS.append(
            f'void cm_{w}_mem(uint64_t acc,{ctype}*p,uint64_t srcv,CR*o)'
            f'{{ uint64_t ax=acc,cf=0,of=0,zf=0,sf=0,pf=0; __asm__ '
            f'volatile("cmpxchg{suf} {mod}7, %1\\n\\t{s_cmem}" : "+a"(ax), '
            f'"+m"(*p), "=&q"(cf), "=&q"(of), "=&q"(zf), "=&q"(sf), '
            f'"=&q"(pf) : "q"(srcv) : "cc"); o->ax=ax;o->dst=*p;'
            f'o->cf=cf;o->of=of;o->zf=zf;o->sf=sf;o->pf=pf; }}')
        for op in ('xadd', 'cmpxchg'):
            for form in ('reg', 'mem'):
                FUNCS[f'{"xa" if op == "xadd" else "cm"}_{w}_{form}'] = (
                    op, w, form)


def bt_cases():
    for ow, otype, osuf, omod in [
            (16, 'uint16_t', 'w', '%w'), (32, 'uint32_t', 'l', '%k'),
            (64, 'uint64_t', 'q', '%q')]:
        itype = {16: 'int16_t', 32: 'int32_t', 64: 'int64_t'}[ow]
        for op in ('bt', 'bts', 'btr', 'btc'):
            PARTS.append(
                f'void bt_{op}_m{ow}({otype}*p,{itype} idx,BR*o){{ '
                f'uint64_t cf=0; __asm__ volatile("{op}{osuf} {omod}2, (%1)'
                f'\\n\\tsetc %b0" : "=&q"(cf) : "r"(p), "r"(idx) : '
                f'"cc", "memory"); o->cf=cf; }}')
            PARTS.append(
                f'void bt_{op}_r{ow}({otype} val,{itype} idx,BR*o){{ '
                f'{otype} y=val; uint64_t cf=0; __asm__ volatile('
                f'"{op}{osuf} {omod}2, %0\\n\\tsetc %b1" : "+r"(y), '
                f'"=&q"(cf) : "r"(idx) : "cc"); o->cf=cf; }}')
            FUNCS[f'bt_{op}_m{ow}'] = ('bt_mem', ow)
            FUNCS[f'bt_{op}_r{ow}'] = ('bt_reg', ow)


build_header()
FLAG_CASES = []
for batch in ('A', 'B'):
    flag_cases(batch)
jcc_cases()
extra_cases()
bt_cases()
FIXTURE = '\n'.join([build_header()] + PARTS)


class RA(ctypes.Structure):
    _fields_ = [('val', ctypes.c_uint64)] + [
        (f, ctypes.c_uint64) for f, _ in FLAGS_A]


class RB(ctypes.Structure):
    _fields_ = [('val', ctypes.c_uint64)] + [
        (f, ctypes.c_uint64) for f, _ in FLAGS_B]


class RJ(ctypes.Structure):
    _fields_ = [('val', ctypes.c_uint64), ('flag', ctypes.c_uint64)]


class XR(ctypes.Structure):
    _fields_ = [('dst', ctypes.c_uint64), ('src', ctypes.c_uint64),
                ('cf', ctypes.c_uint64), ('of', ctypes.c_uint64),
                ('zf', ctypes.c_uint64), ('sf', ctypes.c_uint64),
                ('pf', ctypes.c_uint64)]


class CR(ctypes.Structure):
    _fields_ = [('ax', ctypes.c_uint64), ('dst', ctypes.c_uint64),
                ('cf', ctypes.c_uint64), ('of', ctypes.c_uint64),
                ('zf', ctypes.c_uint64), ('sf', ctypes.c_uint64),
                ('pf', ctypes.c_uint64)]


class BR(ctypes.Structure):
    _fields_ = [('cf', ctypes.c_uint64)]


SKIP_PREFIXES = (
    'deregister_tm_clones_', 'register_tm_clones_', '__do_global_',
    '_fini_', '_init_',
)
VARIANTS = [
    ('O0', ['-O0']), ('O1', ['-O1']), ('O2', ['-O2']),
    ('Os', ['-Os']), ('O3', ['-O3']),
]
EDGES = {
    8: [0, 1, 2, 0x7f, 0x80, 0x81, 0xff],
    16: [0, 1, 2, 0x7fff, 0x8000, 0x8001, 0xffff],
    32: [0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff, 0x12345678],
    64: [0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000,
         0xffffffffffffffff, 0x0123456789abcdef],
}
ALL_FLAGS = [f for f, _ in FLAGS_A], [f for f, _ in FLAGS_B]


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def compare_flags(orig, new, rng):
    checks = bad = 0

    def chk(name, field, g, e, vals):
        nonlocal checks, bad
        checks += 1
        if g != e:
            bad += 1
            if bad <= 20:
                print(f'  BAD {name}.{field} vals={vals} got={g} exp={e}')

    for name, meta in FUNCS.items():
        if meta[0] != 'flag':
            continue
        _, batch, w, op, form = meta
        flags = FLAGS_A if batch == 'A' else FLAGS_B
        R = RA if batch == 'A' else RB
        fo = getattr(orig, name)
        fn = getattr(new, name)
        fo.restype = fn.restype = None
        vals = EDGES[w]
        for _ in range(20):
            a = rng.choice(vals) if rng.random() < 0.65 else rng.getrandbits(w)
            b = rng.choice(vals) if rng.random() < 0.65 else rng.getrandbits(w)
            ro = R()
            rn = R()
            fo(ctypes.c_uint64(a), ctypes.c_uint64(b), ctypes.byref(ro))
            fn(ctypes.c_uint64(a), ctypes.c_uint64(b), ctypes.byref(rn))
            chk(name, 'val', rn.val, ro.val, (hex(a), hex(b)))
            if op == 'imul':
                fields = ['cf', 'of']
            else:
                fields = [f for f, _ in flags]
            for f in fields:
                chk(name, f, getattr(rn, f) & 1, getattr(ro, f) & 1,
                    (hex(a), hex(b)))
    return checks, bad


def compare_jcc(orig, new, rng):
    checks = bad = 0
    for name, meta in FUNCS.items():
        if meta[0] != 'jcc':
            continue
        _, w, op, form = meta
        fo = getattr(orig, name)
        fn = getattr(new, name)
        fo.restype = fn.restype = None
        vals = EDGES[w]
        for _ in range(12):
            a = rng.choice(vals) if rng.random() < 0.65 else rng.getrandbits(w)
            b = rng.choice(vals) if rng.random() < 0.65 else rng.getrandbits(w)
            ro = RJ()
            rn = RJ()
            fo(ctypes.c_uint64(a), ctypes.c_uint64(b), ctypes.byref(ro))
            fn(ctypes.c_uint64(a), ctypes.c_uint64(b), ctypes.byref(rn))
            for f in ('val', 'flag'):
                checks += 1
                if getattr(rn, f) != getattr(ro, f):
                    bad += 1
                    if bad <= 20:
                        print(f'  BAD {name}.{f} a={a:#x} b={b:#x} '
                              f'got={getattr(rn, f)} exp={getattr(ro, f)}')
    return checks, bad


def compare_extra(orig, new, rng):
    checks = bad = 0
    ptrtypes = {8: ctypes.POINTER(ctypes.c_uint8),
                16: ctypes.POINTER(ctypes.c_uint16),
                32: ctypes.POINTER(ctypes.c_uint32),
                64: ctypes.POINTER(ctypes.c_uint64)}
    masks = {w: (1 << w) - 1 for w in WIDTHS}
    for name, meta in FUNCS.items():
        if meta[0] not in ('xadd', 'cmpxchg'):
            continue
        op, w, form = meta
        fo = getattr(orig, name)
        fn = getattr(new, name)
        fo.restype = fn.restype = None
        vals = EDGES[w]
        mask = masks[w]
        for it in range(50):
            v = [rng.choice(vals) if rng.random() < 0.75
                 else rng.getrandbits(w) for _ in range(3)]
            if op == 'cmpxchg':
                acc, dst, src = v[0], v[1] & mask, v[2] & mask
                if it % 3 == 0:
                    dst = acc & mask
                elif it % 3 == 1:
                    dst = (acc + 1) & mask
                if form == 'reg':
                    ro, rn = CR(), CR()
                    fo(ctypes.c_uint64(acc), ctypes.c_uint64(dst),
                       ctypes.c_uint64(src), ctypes.byref(ro))
                    fn(ctypes.c_uint64(acc), ctypes.c_uint64(dst),
                       ctypes.c_uint64(src), ctypes.byref(rn))
                    pairs = [('ax', ro.ax, rn.ax), ('dst', ro.dst, rn.dst)]
                else:
                    bo, bn = ctypes.c_uint64(dst), ctypes.c_uint64(dst)
                    ro, rn = CR(), CR()
                    fo(ctypes.c_uint64(acc), ctypes.cast(
                        ctypes.byref(bo), ptrtypes[w]),
                       ctypes.c_uint64(src), ctypes.byref(ro))
                    fn(ctypes.c_uint64(acc), ctypes.cast(
                        ctypes.byref(bn), ptrtypes[w]),
                       ctypes.c_uint64(src), ctypes.byref(rn))
                    pairs = [('ax', ro.ax, rn.ax),
                             ('dst', bo.value & mask, bn.value & mask)]
                pairs += [(f, getattr(ro, f) & 1, getattr(rn, f) & 1)
                          for f in ('cf', 'of', 'zf', 'sf', 'pf')]
            else:
                a, b = v[0] & mask, v[1] & mask
                ro, rn = XR(), XR()
                if form == 'reg':
                    fo(ctypes.c_uint64(a), ctypes.c_uint64(b),
                       ctypes.byref(ro))
                    fn(ctypes.c_uint64(a), ctypes.c_uint64(b),
                       ctypes.byref(rn))
                else:
                    bo, bn = ctypes.c_uint64(a), ctypes.c_uint64(a)
                    fo(ctypes.cast(ctypes.byref(bo), ptrtypes[w]),
                       ctypes.c_uint64(b), ctypes.byref(ro))
                    fn(ctypes.cast(ctypes.byref(bn), ptrtypes[w]),
                       ctypes.c_uint64(b), ctypes.byref(rn))
                    ro.dst = bo.value & mask
                    rn.dst = bn.value & mask
                pairs = [('dst', ro.dst, rn.dst), ('src', ro.src, rn.src)]
                pairs += [(f, getattr(ro, f) & 1, getattr(rn, f) & 1)
                          for f in ('cf', 'of', 'zf', 'sf', 'pf')]
            for f, e, g in pairs:
                checks += 1
                if g != e:
                    bad += 1
                    if bad <= 20:
                        print(f'  BAD {name}.{f} vals={[hex(x) for x in v]} '
                              f'got={g:#x} exp={e:#x}')
    return checks, bad


def compare_bt(orig, new, rng):
    checks = bad = 0
    for name, meta in FUNCS.items():
        if meta[0] not in ('bt_mem', 'bt_reg'):
            continue
        kind, ow = meta
        fo = getattr(orig, name)
        fn = getattr(new, name)
        fo.restype = fn.restype = None
        ctype = {16: ctypes.c_uint16, 32: ctypes.c_uint32,
                 64: ctypes.c_uint64}[ow]
        itype = {16: ctypes.c_int16, 32: ctypes.c_int32,
                 64: ctypes.c_int64}[ow]
        edge_idx = [0, 1, 2, ow - 1, ow, ow + 1, -1, -2, -3,
                    -(ow - 1), -ow, -(ow + 1), -33, -65, -129,
                    31, 63, 127, 129, -127]
        for it in range(40):
            idx = (rng.choice(edge_idx) if it < 20
                   else rng.randrange(-200, 201))
            buf = (ctypes.c_ubyte * 160)()
            for i in range(160):
                buf[i] = rng.randrange(256)
            b1 = (ctypes.c_ubyte * 160).from_buffer_copy(buf)
            b2 = (ctypes.c_ubyte * 160).from_buffer_copy(buf)
            p1 = ctypes.cast(ctypes.byref(b1, 64), ctypes.POINTER(ctype))
            p2 = ctypes.cast(ctypes.byref(b2, 64), ctypes.POINTER(ctype))
            ro, rn = BR(), BR()
            if kind == 'bt_mem':
                fo(p1, itype(idx), ctypes.byref(ro))
                fn(p2, itype(idx), ctypes.byref(rn))
                eqbuf = bytes(b1) == bytes(b2)
            else:
                val = int.from_bytes(bytes(buf[64:64 + ow // 8]), 'little')
                fo(ctype(val), itype(idx), ctypes.byref(ro))
                fn(ctype(val), itype(idx), ctypes.byref(rn))
                eqbuf = True
            checks += 2
            if (ro.cf & 1) != (rn.cf & 1):
                bad += 1
                if bad <= 20:
                    print(f'  BAD {name}.cf idx={idx} got={rn.cf & 1} '
                          f'exp={ro.cf & 1}')
            if not eqbuf:
                bad += 1
                if bad <= 20:
                    d = next(i for i in range(160) if b1[i] != b2[i])
                    print(f'  BAD {name}.buf idx={idx} diff@{d} '
                          f'got={b2[d]:#x} exp={b1[d]:#x}')
    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round40_'))
    try:
        (td / 'fixture.c').write_text(FIXTURE)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        total_checks = 0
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
                       '--out', str(em)], env=env, timeout=600, cwd=ROOT)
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
            orig = ctypes.CDLL(str(lib))
            new = ctypes.CDLL(str(rec))
            rng = random.Random(20261240 + len(tag))
            checks = 0
            for fn in (compare_flags, compare_jcc, compare_extra, compare_bt):
                c, b = fn(orig, new, rng)
                checks += c
                failed += b
            total_checks += checks
            print(f'=== {tag} checks={checks} cumulative_fail={failed}')
        print(f'round40 total checks={total_checks} failures={failed}')
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())