"""
Regression checks for round twenty-seven SSE4.2 string compare and move fixes.

Covers:
  * pcmpistri/pcmpestri index and flags modeling, including all condition-code
    consumers (setcc and jcc) and signed/unsigned, byte/word, four compare
    modes, polarity overrides and least/most-significant index selection;
  * pcmpistrm/pcmpestrm mask output and flags, including vector XMM0 return
    recovery when the first source lives in XMM1;
  * movntdqa stream load as a full 128-bit source and maskmovdqu masked byte
    stores, including an in-place destination that aliases the data vector;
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

IMMS = [0x00, 0x01, 0x02, 0x04, 0x06, 0x08, 0x09, 0x0a, 0x0c, 0x0e,
        0x10, 0x18, 0x20, 0x30, 0x40, 0x48, 0x4a, 0x5a, 0x6c, 0x7f]
CCS = ["c", "nc", "z", "nz", "s", "ns", "o", "no", "a", "be",
       "ae", "b", "g", "ge", "l", "le", "p", "np"]
SETCC = {"c": "setc", "nc": "setnc", "z": "sete", "nz": "setne",
         "s": "sets", "ns": "setns", "o": "seto", "no": "setno",
         "a": "seta", "be": "setbe", "ae": "setae", "b": "setb",
         "g": "setg", "ge": "setge", "l": "setl", "le": "setle",
         "p": "setp", "np": "setnp"}

BASE_SOURCE = r"""#include <nmmintrin.h>
#include <smmintrin.h>
#include <stdint.h>

int estri(const void*a,int la,const void*b,int lb){
    return _mm_cmpestri(_mm_loadu_si128((const __m128i*)a),la,
        _mm_loadu_si128((const __m128i*)b),lb,
        _SIDD_UBYTE_OPS|_SIDD_CMP_EQUAL_EACH|_SIDD_LEAST_SIGNIFICANT);
}
__m128i estrm(const void*a,int la,const void*b,int lb){
    return _mm_cmpestrm(_mm_loadu_si128((const __m128i*)a),la,
        _mm_loadu_si128((const __m128i*)b),lb,
        _SIDD_UBYTE_OPS|_SIDD_CMP_EQUAL_EACH|_SIDD_LEAST_SIGNIFICANT);
}
int istri(const void*a,const void*b){
    return _mm_cmpistri(_mm_loadu_si128((const __m128i*)a),
        _mm_loadu_si128((const __m128i*)b),
        _SIDD_UBYTE_OPS|_SIDD_CMP_EQUAL_EACH|_SIDD_LEAST_SIGNIFICANT);
}
__m128i istrm(const void*a,const void*b){
    return _mm_cmpistrm(_mm_loadu_si128((const __m128i*)a),
        _mm_loadu_si128((const __m128i*)b),
        _SIDD_UBYTE_OPS|_SIDD_CMP_EQUAL_EACH|_SIDD_LEAST_SIGNIFICANT);
}
void stream_load(const void*a,void*o){
    __m128i v=_mm_stream_load_si128((__m128i*)a);
    _mm_storeu_si128((__m128i*)o,v);
}
void stream_add(const void*a,const void*b,void*o){
    __m128i A=_mm_stream_load_si128((__m128i*)a);
    __m128i B=_mm_loadu_si128((const __m128i*)b);
    _mm_storeu_si128((__m128i*)o,_mm_add_epi8(A,B));
}
void maskmove(const void*a,const void*b,void*o){
    _mm_maskmoveu_si128(_mm_loadu_si128((const __m128i*)a),
        _mm_loadu_si128((const __m128i*)b),(char*)o);
}
void maskmove_inplace(void*a,const void*b){
    _mm_maskmoveu_si128(_mm_loadu_si128((const __m128i*)a),
        _mm_loadu_si128((const __m128i*)b),(char*)a);
}
"""

ISTRI_SET = """int __NAME__(const void*a,const void*b){
    int out;
    __asm__ volatile(
        "movdqu (%1), %%xmm0\\n\\t"
        "pcmpistri $__IMM__, (%2), %%xmm0\\n\\t"
        "__SETCC__ %%al\\n\\t"
        "movzbl %%al, %k0"
        : "=&a"(out) : "D"(a), "S"(b) : "xmm0", "rcx", "cc");
    return out;
}
"""
ISTRI_BR = """int __NAME__(const void*a,const void*b){
    int out;
    __asm__ volatile(
        "movdqu (%1), %%xmm0\\n\\t"
        "pcmpistri $__IMM__, (%2), %%xmm0\\n\\t"
        "__JCC__ 1f\\n\\t"
        "xorl %k0, %k0\\n\\t"
        "jmp 2f\\n\\t"
        "1:\\n\\t"
        "movl $1, %k0\\n\\t"
        "2:\\n\\t"
        : "=&r"(out) : "D"(a), "S"(b) : "xmm0", "rcx", "cc");
    return out;
}
"""
ESTRI_SET = """int __NAME__(const void*a,int la,const void*b,int lb){
    int out;
    __asm__ volatile(
        "movdqu (%1), %%xmm0\\n\\t"
        "movl %k2, %%eax\\n\\t"
        "movl %k3, %%edx\\n\\t"
        "pcmpestri $__IMM__, (%4), %%xmm0\\n\\t"
        "__SETCC__ %%al\\n\\t"
        "movzbl %%al, %k0"
        : "=&r"(out) : "D"(a), "r"(la), "r"(lb), "S"(b)
        : "xmm0", "rax", "rdx", "rcx", "cc");
    return out;
}
"""
ESTRI_BR = """int __NAME__(const void*a,int la,const void*b,int lb){
    int out;
    __asm__ volatile(
        "movdqu (%1), %%xmm0\\n\\t"
        "movl %k2, %%eax\\n\\t"
        "movl %k3, %%edx\\n\\t"
        "pcmpestri $__IMM__, (%4), %%xmm0\\n\\t"
        "__JCC__ 1f\\n\\t"
        "xorl %k0, %k0\\n\\t"
        "jmp 2f\\n\\t"
        "1:\\n\\t"
        "movl $1, %k0\\n\\t"
        "2:\\n\\t"
        : "=&r"(out) : "D"(a), "r"(la), "r"(lb), "S"(b)
        : "xmm0", "rax", "rdx", "rcx", "cc");
    return out;
}
"""
ESTRM_SET = """int __NAME__(const void*a,int la,const void*b,int lb){
    int out;
    __asm__ volatile(
        "movdqu (%1), %%xmm0\\n\\t"
        "movl %k2, %%eax\\n\\t"
        "movl %k3, %%edx\\n\\t"
        "pcmpestrm $__IMM__, (%4), %%xmm0\\n\\t"
        "__SETCC__ %%cl\\n\\t"
        "movzbl %%cl, %k0"
        : "=&r"(out) : "D"(a), "r"(la), "r"(lb), "S"(b)
        : "xmm0", "rax", "rdx", "rcx", "cc");
    return out;
}
"""
ISTRM_REV = """__m128i __NAME__(const void*a,const void*b){
    __m128i res;
    __asm__ volatile(
        "movdqu (%1), %%xmm1\\n\\t"
        "pcmpistrm $__IMM__, (%2), %%xmm1\\n\\t"
        "movdqa %%xmm0, %0"
        : "=x"(res) : "D"(a), "S"(b) : "xmm0", "xmm1", "cc");
    return res;
}
"""
ESTRM_REV = """__m128i __NAME__(const void*a,int la,const void*b,int lb){
    __m128i res;
    __asm__ volatile(
        "movdqu (%1), %%xmm1\\n\\t"
        "movl %k2, %%eax\\n\\t"
        "movl %k3, %%edx\\n\\t"
        "pcmpestrm $__IMM__, (%4), %%xmm1\\n\\t"
        "movdqa %%xmm0, %0"
        : "=x"(res) : "D"(a), "r"(la), "r"(lb), "S"(b)
        : "xmm0", "xmm1", "rax", "rdx", "cc");
    return res;
}
"""


def build_fixture() -> tuple[str, list[str], list[str], list[str]]:
    parts = [BASE_SOURCE]
    names: list[str] = []
    vec_names: list[str] = []
    flag2_names: list[str] = []
    flag4_names: list[str] = []
    for imm in IMMS:
        h = f'{imm:02x}'
        names += [f'istri_{h}', f'estri_{h}', f'istrm_{h}', f'estrm_{h}']
        parts.append(f'''int istri_{h}(const void*a,const void*b){{
    return _mm_cmpistri(_mm_loadu_si128((const __m128i*)a),
        _mm_loadu_si128((const __m128i*)b), {imm});
}}
int estri_{h}(const void*a,int la,const void*b,int lb){{
    return _mm_cmpestri(_mm_loadu_si128((const __m128i*)a),la,
        _mm_loadu_si128((const __m128i*)b),lb, {imm});
}}
void istrm_{h}(const void*a,const void*b,void*o){{
    _mm_storeu_si128((__m128i*)o,_mm_cmpistrm(
        _mm_loadu_si128((const __m128i*)a),
        _mm_loadu_si128((const __m128i*)b), {imm}));
}}
void estrm_{h}(const void*a,int la,const void*b,int lb,void*o){{
    _mm_storeu_si128((__m128i*)o,_mm_cmpestrm(
        _mm_loadu_si128((const __m128i*)a),la,
        _mm_loadu_si128((const __m128i*)b),lb, {imm}));
}}
''')
    instr = {
        'istr_c': '_mm_cmpistrc', 'istr_a': '_mm_cmpistra',
        'istr_o': '_mm_cmpistro', 'istr_s': '_mm_cmpistrs',
        'istr_z': '_mm_cmpistrz', 'estr_c': '_mm_cmpestrc',
        'estr_a': '_mm_cmpestra', 'estr_o': '_mm_cmpestro',
        'estr_s': '_mm_cmpestrs', 'estr_z': '_mm_cmpestrz',
    }
    for imm in (0x08, 0x4a):
        h = f'{imm:02x}'
        for tag, fn in instr.items():
            nm = f'intr_{tag}_{h}'
            names.append(nm)
            if tag.startswith('istr'):
                flag2_names.append(nm)
                parts.append(f'''int {nm}(const void*a,const void*b){{
    __m128i va=_mm_loadu_si128((const __m128i*)a);
    __m128i vb=_mm_loadu_si128((const __m128i*)b);
    return {fn}(va, vb, {imm});
}}
''')
            else:
                flag4_names.append(nm)
                parts.append(f'''int {nm}(const void*a,int la,const void*b,int lb){{
    __m128i va=_mm_loadu_si128((const __m128i*)a);
    __m128i vb=_mm_loadu_si128((const __m128i*)b);
    return {fn}(va, la, vb, lb, {imm});
}}
''')
    for cc in CCS:
        for kind, tmpl, arity in (
                ('istri_set', ISTRI_SET, 2),
                ('istri_br', ISTRI_BR, 2),
                ('estri_set', ESTRI_SET, 4),
                ('estrm_set', ESTRM_SET, 4)):
            nm = f'{kind}_08_{cc}'
            names.append(nm)
            if arity == 2:
                flag2_names.append(nm)
            else:
                flag4_names.append(nm)
            parts.append(tmpl.replace('__NAME__', nm)
                         .replace('__IMM__', '8')
                         .replace('__SETCC__', SETCC[cc])
                         .replace('__JCC__', 'j' + cc))
    for cc in ('c', 'nc', 'z', 'nz', 's', 'ns', 'a', 'be'):
        nm = f'estri_br_4a_{cc}'
        names.append(nm)
        flag4_names.append(nm)
        parts.append(ESTRI_BR.replace('__NAME__', nm)
                     .replace('__IMM__', str(0x4a))
                     .replace('__JCC__', 'j' + cc))
    for imm in (0x08, 0x4a, 0x30):
        h = f'{imm:02x}'
        nm = f'istrm_rev_{h}'
        names.append(nm)
        vec_names.append(nm)
        parts.append(ISTRM_REV.replace('__NAME__', nm)
                     .replace('__IMM__', str(imm)))
        nm = f'estrm_rev_{h}'
        names.append(nm)
        vec_names.append(nm)
        parts.append(ESTRM_REV.replace('__NAME__', nm)
                     .replace('__IMM__', str(imm)))
    return '\n'.join(parts), names, vec_names, (flag2_names, flag4_names)


def build_shim(vec_names: list[str]) -> str:
    lines = ['#include <nmmintrin.h>', '#include <stdint.h>', '']
    lines.append('extern __m128i istrm(const void*, const void*);')
    lines.append('extern __m128i estrm(const void*, int, const void*, int);')
    for n in vec_names:
        if n.startswith('istrm_'):
            lines.append(f'extern __m128i {n}(const void*, const void*);')
        else:
            lines.append(
                f'extern __m128i {n}(const void*, int, const void*, int);')
    lines.append('''
void shim_istrm(const void *a, const void *b, void *o) {
    _mm_storeu_si128((__m128i *)o, istrm(a, b));
}
void shim_estrm(const void *a, int la, const void *b, int lb, void *o) {
    _mm_storeu_si128((__m128i *)o, estrm(a, la, b, lb));
}
''')
    for n in vec_names:
        if n.startswith('estrm_'):
            lines.append(f'void shim_{n}(const void *a, int la, const void *b, '
                         f'int lb, void *o) {{'
                         f' _mm_storeu_si128((__m128i *)o, {n}(a, la, b, lb)); }}')
        else:
            lines.append(f'void shim_{n}(const void *a, const void *b, void *o) {{'
                         f' _mm_storeu_si128((__m128i *)o, {n}(a, b)); }}')
    return '\n'.join(lines)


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


def buf(data: bytes | None = None):
    if data is None:
        return (ctypes.c_ubyte * 16)()
    return (ctypes.c_ubyte * 16)(*data)


def rawbuf(data: bytes | None = None):
    return bytes(buf(data))


def compare_variant(lib: Path, rec: Path, outdir: Path, names: list[str],
                    vec_names: list[str], flag2_names: list[str],
                    flag4_names: list[str], imm_names: list[str],
                    rnd: random.Random):
    orig = ctypes.CDLL(str(lib))
    new = ctypes.CDLL(str(rec))
    checks = bad = 0

    def check_int(label, oo, rr):
        nonlocal checks, bad
        checks += 1
        if oo != rr:
            if bad < 12:
                print('BAD', label, oo, rr)
            bad += 1

    def check_bytes(label, oo, rr):
        nonlocal checks, bad
        checks += 1
        if bytes(oo) != bytes(rr):
            if bad < 12:
                print('BAD', label, bytes(oo).hex(), bytes(rr).hex())
            bad += 1

    def rand16():
        if rnd.random() < 0.65:
            return bytes(rnd.randrange(0, 12) for _ in range(16))
        return bytes(rnd.randrange(256) for _ in range(16))

    edge = [
        bytes(16), bytes([0] * 16), bytes(range(16)),
        bytes([0, 0, 0, 0, 0, 0, 0, 0] + list(range(8))),
        bytes([1, 2, 3, 0, 1, 2, 3, 4] + [0] * 8),
        bytes([255] * 16), bytes([0x80] + [0] * 15),
        bytes([0, 0xff, 0x7f, 0x80] * 4),
        b'abc\0def\0ghi\0jkl\0', b'\0' * 8 + b'abcd' + b'\0' * 4,
    ]
    lens = [0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, -1, -4, -8, -16, -17,
            -100, 2147483647, -2147483648]

    def fn_attr(lib_, name):
        return getattr(lib_, name)

    # Index-only intrinsics and mask-store wrappers over all immediates.
    for imm in IMMS:
        h = f'{imm:02x}'
        o_i = fn_attr(orig, f'istri_{h}')
        n_i = fn_attr(new, f'istri_{h}')
        for f in (o_i, n_i):
            f.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            f.restype = ctypes.c_int
        o_e = fn_attr(orig, f'estri_{h}')
        n_e = fn_attr(new, f'estri_{h}')
        for f in (o_e, n_e):
            f.argtypes = [ctypes.c_void_p, ctypes.c_int,
                          ctypes.c_void_p, ctypes.c_int]
            f.restype = ctypes.c_int
        o_m = fn_attr(orig, f'istrm_{h}')
        n_m = fn_attr(new, f'istrm_{h}')
        for f in (o_m, n_m):
            f.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            f.restype = None
        o_em = fn_attr(orig, f'estrm_{h}')
        n_em = fn_attr(new, f'estrm_{h}')
        for f in (o_em, n_em):
            f.argtypes = [ctypes.c_void_p, ctypes.c_int,
                          ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
            f.restype = None
        cases = [(x, (bytes((x[j] + 3 * (j % 5)) & 255 for j in range(16))))
                 for x in edge]
        cases += [(bytes(rand16()), bytes(rand16())) for _ in range(60)]
        for idx, (x, y) in enumerate(cases):
            la = lens[idx % len(lens)] if idx < len(lens) else (
                rnd.randrange(-25, 26))
            lb = lens[(idx * 7 + 3) % len(lens)] if idx < len(lens) else (
                rnd.randrange(-25, 26))
            ax, by = buf(x), buf(y)
            check_int(f'istri_{h}', o_i(ax, by), n_i(ax, by))
            check_int(f'estri_{h} {la} {lb}',
                      o_e(ax, la, by, lb), n_e(ax, la, by, lb))
            ox, nx = buf(), buf()
            o_m(ax, by, ox)
            n_m(ax, by, nx)
            check_bytes(f'istrm_{h}', ox, nx)
            ox, nx = buf(), buf()
            o_em(ax, la, by, lb, ox)
            n_em(ax, la, by, lb, nx)
            check_bytes(f'estrm_{h} {la} {lb}', ox, nx)

    # Flags consumed by setcc/jcc and by the intrinsic flag wrappers.
    def run_flag2(name):
        o = fn_attr(orig, name)
        n = fn_attr(new, name)
        for f in (o, n):
            f.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            f.restype = ctypes.c_int
        for i in range(90):
            x = edge[i % len(edge)] if i < len(edge) else rand16()
            y = edge[(i + 3) % 4] if i < 12 else rand16()
            ax, by = buf(x), buf(y)
            check_int(name, o(ax, by), n(ax, by))

    def run_flag4(name):
        o = fn_attr(orig, name)
        n = fn_attr(new, name)
        for f in (o, n):
            f.argtypes = [ctypes.c_void_p, ctypes.c_int,
                          ctypes.c_void_p, ctypes.c_int]
            f.restype = ctypes.c_int
        for i in range(90):
            x = edge[i % len(edge)] if i < len(edge) else rand16()
            y = edge[(i + 2) % 5] if i < 12 else rand16()
            la = lens[i % len(lens)] if i < len(lens) else rnd.randrange(-25, 26)
            lb = lens[(i * 3 + 5) % len(lens)] if i < len(lens) else rnd.randrange(-25, 26)
            ax, by = buf(x), buf(y)
            check_int(f'{name} {la} {lb}', o(ax, la, by, lb),
                      n(ax, la, by, lb))

    for name in flag2_names:
        run_flag2(name)
    for name in flag4_names:
        run_flag4(name)

    # Vector-returning pcmpistrm/pcmpestrm wrappers via a C shim.
    for name in ['istrm', 'estrm'] + vec_names:
        wname = 'shim_' + name
        o = fn_attr(orig, wname)
        n = fn_attr(new, wname)
        if name == 'estrm' or name.startswith('estrm_'):
            for f in (o, n):
                f.argtypes = [ctypes.c_void_p, ctypes.c_int,
                              ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
                f.restype = None
            for i in range(70):
                x = edge[i % len(edge)] if i < len(edge) else rand16()
                y = edge[(i + 1) % len(edge)] if i < len(edge) else rand16()
                la = lens[i % len(lens)] if i < len(lens) else rnd.randrange(-25, 26)
                lb = lens[(i * 5 + 1) % len(lens)] if i < len(lens) else rnd.randrange(-25, 26)
                ax, by = buf(x), buf(y)
                ox, nx = buf(), buf()
                o(ax, la, by, lb, ox)
                n(ax, la, by, lb, nx)
                check_bytes(f'{name} {la} {lb}', ox, nx)
        else:
            for f in (o, n):
                f.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
                f.restype = None
            for i in range(70):
                x = edge[i % len(edge)] if i < len(edge) else rand16()
                y = edge[(i + 1) % len(edge)] if i < len(edge) else rand16()
                ax, by = buf(x), buf(y)
                ox, nx = buf(), buf()
                o(ax, by, ox)
                n(ax, by, nx)
                check_bytes(name, ox, nx)

    # movntdqa and maskmovdqu.
    for label, args_kind in (('stream_load', 'ld'), ('stream_add', 'add')):
        o = fn_attr(orig, label)
        n = fn_attr(new, label)
        if args_kind == 'ld':
            for f in (o, n):
                f.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
                f.restype = None
            for i in range(120):
                x = edge[i % len(edge)] if i < len(edge) else rand16()
                ax = buf(x)
                ox, nx = buf(), buf()
                o(ax, ox)
                n(ax, nx)
                check_bytes(label, ox, nx)
        else:
            for f in (o, n):
                f.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                              ctypes.c_void_p]
                f.restype = None
            for i in range(120):
                x = edge[i % len(edge)] if i < len(edge) else rand16()
                y = edge[(i + 2) % len(edge)] if i < len(edge) else rand16()
                ax, by = buf(x), buf(y)
                ox, nx = buf(), buf()
                o(ax, by, ox)
                n(ax, by, nx)
                check_bytes(label, ox, nx)
    o = fn_attr(orig, 'maskmove')
    n = fn_attr(new, 'maskmove')
    for f in (o, n):
        f.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        f.restype = None
    for i in range(240):
        x = edge[i % len(edge)] if i < len(edge) else rand16()
        y = edge[(i + 3) % len(edge)] if i < len(edge) else rand16()
        ax, by = buf(x), buf(y)
        sentinel = bytes((0x5a + i + j) & 255 for j in range(16))
        ox, nx = buf(sentinel), buf(sentinel)
        o(ax, by, ox)
        n(ax, by, nx)
        check_bytes('maskmove', ox, nx)
    o = fn_attr(orig, 'maskmove_inplace')
    n = fn_attr(new, 'maskmove_inplace')
    for f in (o, n):
        f.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        f.restype = None
    for i in range(240):
        x = edge[i % len(edge)] if i < len(edge) else rand16()
        y = edge[(i + 4) % len(edge)] if i < len(edge) else rand16()
        ox, nx = buf(x), buf(x)
        by = buf(y)
        o(ox, by)
        n(nx, by)
        check_bytes('maskmove_inplace', ox, nx)
    return checks, bad


def find_func_text(em: Path, name: str) -> str:
    for c in sorted(em.glob('*.c')):
        first = c.read_text(errors='replace').splitlines()[:1]
        if first and re.search(r'//\s*\S+\s+' + re.escape(name) + r'\s+@',
                               first[0]):
            return c.read_text(errors='replace')
    return ''


EXPECTED_HELPERS = {
    'estri': ['br_pcmpestri_meta', 'uint32_t estri('],
    'istri': ['br_pcmpistri_meta', 'uint32_t istri('],
    'istrm': ['br_pcmpistrm_mask', 'br_pcmpistrm_flags', 'br_v16 istrm('],
    'estrm': ['br_pcmpestrm_mask', 'br_pcmpestrm_flags', 'br_v16 estrm('],
    'maskmove': ['br_maskmovdqu_store('],
    'maskmove_inplace': ['br_maskmovdqu_store('],
    'stream_add': ['__v_paddb'],
    'stream_load': ['br_frame_store'],
}


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round27_'))
    try:
        fixture, names, vec_names, flags = build_fixture()
        flag2_names, flag4_names = flags
        (td / 'fixture.c').write_text(fixture)
        (td / 'shim.c').write_text(build_shim(vec_names))
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT / 'src') + os.pathsep + \
            env.get('PYTHONPATH', '')
        failed = 0
        for tag, opts in VARIANTS:
            cc = ['gcc', '-std=gnu11', *opts, '-msse4.2',
                  '-fPIC', '-shared', '-o', str(td / f'orig_{tag}.so'),
                  str(td / 'fixture.c'), str(td / 'shim.c'), '-lm']
            q = run(cc)
            if q.returncode:
                print('FIXTURE COMPILE FAIL', tag, q.stderr[:2000])
                return 1
            lib = td / f'orig_{tag}.so'
            orig = ctypes.CDLL(str(lib))
            # Load same fixture object files for the generated library.
            orig_objs = []
            for src_name in ('fixture.c', 'shim.c'):
                o = td / f'orig_{tag}_{src_name}.o'
                q = run(['gcc', '-std=gnu11', *opts, '-msse4.2',
                         '-fPIC', '-I', str(td), '-c',
                         str(td / src_name), '-o', str(o)])
                if q.returncode:
                    print('ORIG OBJ COMPILE FAIL', tag, q.stderr[:2000])
                    return 1
                orig_objs.append(str(o))
            # Rebuild fixture shared object from those objects so the record
            # library can reuse the exact same shim object.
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
            for fname, helper_list in EXPECTED_HELPERS.items():
                text = find_func_text(em, fname)
                if not text:
                    print('MISSING FUNC', tag, fname)
                    failed += 1
                    continue
                for helper in helper_list:
                    if helper not in text:
                        print('HELPER MISSING', tag, fname, helper)
                        failed += 1
            for fname in ('istrm', 'estrm'):
                text = find_func_text(em, fname)
                if text and re.search(
                        r'br_v16 ' + fname + r'\([^)]*br_v16', text):
                    print('EXTRA VECTOR PARAM', tag, fname)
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
            # Rec shim compiled against the generated headers would clash
            # with different typedef names; compile the same C shim source
            # with the same prototypes and link it to the generated objects.
            shim_o = td / f'{tag}_rec_shim.o'
            q = run(['gcc', '-std=gnu11', '-O1', '-Wall', '-Wextra',
                     '-Werror', '-Wno-builtin-declaration-mismatch',
                     '-fPIC', '-I', str(em), '-c',
                     str(td / 'shim.c'), '-o', str(shim_o)])
            if q.returncode:
                print('REC SHIM COMPILE FAIL', tag, q.stderr[:2000])
                return 1
            rec = td / f'rec_{tag}.so'
            q = run(['gcc', '-std=gnu11', '-O1', '-fPIC', '-shared',
                     '-Wl,--no-undefined', '-Wl,--allow-multiple-definition',
                     '-I', str(em), '-o', str(rec), str(shim_o)]
                    + objs + ['-lm'])
            if q.returncode:
                print('LINK FAIL', tag, q.stderr[:2000])
                return 1
            checks, bad = compare_variant(
                lib, rec, em, names, vec_names, flag2_names,
                flag4_names, [], random.Random(20261227 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round27 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
