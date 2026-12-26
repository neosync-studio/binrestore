"""
Regression checks for round thirty-eight rotate / double-shift flags and
the shld/shrd 128-bit return heuristic.

ROL/ROR/RCL/RCR only update CF and OF and must not clobber the previous
ZF/SF/PF.  SHLD/SHRD update CF, OF (count 1), SF, ZF and PF.  Previously:
  * rol/ror left CF/OF stale or reset them to zero;
  * rcl/rcr read the incoming CF but never wrote the new CF/OF;
  * shld/shrd did not update flags at all;
  * any function containing shld/shrd was marked as strong evidence for an
    unsigned __int128 return, so a scalar function with a dead RDX write
    was emitted with the wrong ABI.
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
typedef struct {
    uint64_t val, cf, of, zf, sf, pf;
} R;

static void put(R *o, uint64_t v, unsigned char c, unsigned char of,
                unsigned char z, unsigned char s, unsigned char p)
{
    o->val = v; o->cf = c; o->of = of; o->zf = z; o->sf = s; o->pf = p;
}

#define INIT_CMP1 "xorl %%r10d, %%r10d\n\tcmpq $1, %%r10\n\t"
#define INIT_ZERO "xorl %%r10d, %%r10d\n\t"

void rol64(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rolq %%cl, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void ror64(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rorq %%cl, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rol32(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; uint32_t y = (uint32_t)a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "roll %%cl, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void ror32(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; uint32_t y = (uint32_t)a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rorl %%cl, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rol16(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; uint16_t y = (uint16_t)a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rolw %%cl, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void ror16(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; uint16_t y = (uint16_t)a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rorw %%cl, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rol8(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; uint8_t y = (uint8_t)a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rolb %%cl, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void ror8(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; uint8_t y = (uint8_t)a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rorb %%cl, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rol64_i1(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rolq $1, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void ror64_i1(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rorq $1, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rol64_i5(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rolq $5, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void ror64_i5(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rorq $5, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shld64(uint64_t a, uint64_t b, uint64_t n, R *o) {
    uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shldq %%cl, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src), "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shrd64(uint64_t a, uint64_t b, uint64_t n, R *o) {
    uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shrdq %%cl, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src), "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shld32(uint64_t a, uint64_t b, uint64_t n, R *o) {
    uint32_t y = (uint32_t)a, src = (uint32_t)b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shldl %%cl, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src), "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shrd32(uint64_t a, uint64_t b, uint64_t n, R *o) {
    uint32_t y = (uint32_t)a, src = (uint32_t)b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shrdl %%cl, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src), "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shld16(uint64_t a, uint64_t b, uint64_t n, R *o) {
    uint16_t y = (uint16_t)a, src = (uint16_t)b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shldw %%cl, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src), "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shrd16(uint64_t a, uint64_t b, uint64_t n, R *o) {
    uint16_t y = (uint16_t)a, src = (uint16_t)b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shrdw %%cl, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src), "c"(n) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shld64_i1(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)n; uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shldq $1, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shrd64_i1(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)n; uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shrdq $1, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shld64_i5(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)n; uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shldq $5, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shrd64_i5(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)n; uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shrdq $5, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shld64_i0(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)n; uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shldq $0, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shrd64_i0(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)n; uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shrdq $0, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rcl64_c1(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rclq $1, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rcr64_c1(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rcrq $1, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rcl64_c0(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_ZERO "rclq $1, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rcr64_c0(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint64_t y = a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_ZERO "rcrq $1, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+r"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rcl32_c1(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint32_t y = (uint32_t)a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rcll $1, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void rcr32_c1(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)b; (void)n; uint32_t y = (uint32_t)a;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "rcrl $1, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+a"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shld64_mem(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)n; uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shldq $1, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+m"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
void shrd64_mem(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)n; uint64_t y = a, src = b;
    unsigned char c, of, z, s, p;
    __asm__ volatile(INIT_CMP1 "shrdq $1, %6, %0\n\tsetc %1\n\tseto %2\n\tsetz %3\n\tsets %4\n\tsetp %5"
        : "+m"(y), "=&q"(c), "=&q"(of), "=&q"(z), "=&q"(s), "=&q"(p)
        : "r"(src) : "r10", "cc");
    put(o, y, c, of, z, s, p);
}
uint64_t shld_scalar(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)o;
    unsigned char c;
    __asm__("shldq %%cl, %2, %0\n\tsetc %1"
        : "+r"(a), "=q"(c) : "r"(b), "c"(n) : "cc");
    return (a & 0xff) | ((uint64_t)c << 8);
}
uint64_t shrd_scalar(uint64_t a, uint64_t b, uint64_t n, R *o) {
    (void)o;
    unsigned char c;
    __asm__("shrdq %%cl, %2, %0\n\tsetc %1"
        : "+r"(a), "=q"(c) : "r"(b), "c"(n) : "cc");
    return (a & 0xff) | ((uint64_t)c << 8);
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
# function -> (width, undefined_of_when_count_not_0_or_1)
FLAG_FUNCS = {
    'rol64': (64, True), 'ror64': (64, True),
    'rol32': (32, True), 'ror32': (32, True),
    'rol16': (16, True), 'ror16': (16, True),
    'rol8': (8, True), 'ror8': (8, True),
    'rol64_i1': (64, False), 'ror64_i1': (64, False),
    'rol64_i5': (64, False), 'ror64_i5': (64, False),
    'shld64': (64, True), 'shrd64': (64, True),
    'shld32': (32, True), 'shrd32': (32, True),
    'shld16': (16, True), 'shrd16': (16, True),
    'shld64_i1': (64, False), 'shrd64_i1': (64, False),
    'shld64_i5': (64, False), 'shrd64_i5': (64, False),
    'shld64_i0': (64, False), 'shrd64_i0': (64, False),
    'rcl64_c1': (64, False), 'rcr64_c1': (64, False),
    'rcl64_c0': (64, False), 'rcr64_c0': (64, False),
    'rcl32_c1': (32, False), 'rcr32_c1': (32, False),
    'shld64_mem': (64, False), 'shrd64_mem': (64, False),
}
IMM_FUNCS = {k for k in FLAG_FUNCS if '_i' in k or k.startswith(('rcl', 'rcr'))}
SHLD_FUNCS = {k for k in FLAG_FUNCS if k.startswith(('shld', 'shrd'))}


class R(ctypes.Structure):
    _fields_ = [('val', ctypes.c_uint64), ('cf', ctypes.c_uint64),
                ('of', ctypes.c_uint64), ('zf', ctypes.c_uint64),
                ('sf', ctypes.c_uint64), ('pf', ctypes.c_uint64)]


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def find_func_text(em: Path, name: str) -> str:
    for c in sorted(em.glob('*.c')):
        lines = c.read_text(errors='replace').splitlines()
        if lines and re.search(r'//\s*\S+\s+' + re.escape(name) + r'\s+@',
                               lines[0]):
            return c.read_text(errors='replace')
    return ''


def flag_cases(name, rng):
    width = FLAG_FUNCS[name][0]
    counts = {
        64: [0, 1, 2, 5, 31, 63, 64],
        32: [0, 1, 2, 5, 31, 32],
        16: [0, 1, 2, 5, 15],
        8: [0, 1, 2, 5, 7],
    }[width]
    if name in IMM_FUNCS:
        counts = [0]
    if name in SHLD_FUNCS:
        counts = [0, 1, 5, 31, 63] if width == 64 else (
            [0, 1, 5, 31] if width == 32 else [0, 1, 5, 15])
        if name in IMM_FUNCS:
            counts = [0]
    if width == 64:
        base_a = [0, 1, 2, 0x8000000000000001, 0xffffffffffffffff,
                  0x0123456789abcdef, 0x8000000000000000]
        base_b = [0x1122334455667788, 0, 0xffffffffffffffff,
                  0x0123456789abcdef]
    elif width == 32:
        base_a = [0, 1, 0x80000001, 0xffffffff, 0x89abcdef]
        base_b = [0x55667788, 0, 0xffffffff, 0x12345678]
    elif width == 16:
        base_a = [0, 1, 0x8001, 0xffff, 0xabcd]
        base_b = [0x7788, 0, 0xffff, 0x1234]
    else:
        base_a = [0, 1, 0x80, 0xff, 0xab]
        base_b = [0x88, 0, 0xff, 0x34]
    cases = []
    if name in IMM_FUNCS:
        for a in base_a:
            cases.append((a, base_b[0], 0))
    else:
        for i, a in enumerate(base_a):
            b = base_b[i % len(base_b)]
            for n in counts:
                cases.append((a, b, n))
        for _ in range(6):
            a = rng.getrandbits(width)
            b = rng.getrandbits(width)
            n = rng.choice(counts)
            cases.append((a, b, n))
    return cases


def effective_count(name, n, width):
    if '_i1' in name:
        return 1
    if '_i5' in name:
        return 5
    if '_i0' in name or 'mem' in name:
        return 0 if '_i0' in name else 1
    if name.startswith(('rcl', 'rcr')):
        return 1
    return n % width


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
            if bad <= 15:
                print(f'  BAD {label}: got={got} exp={exp}')

    for name, (width, undef_of) in FLAG_FUNCS.items():
        fo = getattr(orig, name)
        fn = getattr(new, name)
        fo.restype = None
        fn.restype = None
        for idx, (a, b, n) in enumerate(flag_cases(name, rng)):
            ro = R()
            rn = R()
            fo(ctypes.c_uint64(a), ctypes.c_uint64(b), ctypes.c_uint64(n),
               ctypes.byref(ro))
            fn(ctypes.c_uint64(a), ctypes.c_uint64(b), ctypes.c_uint64(n),
               ctypes.byref(rn))
            check(f'{name}#{idx}.val', rn.val, ro.val)
            check(f'{name}#{idx}.cf', rn.cf, ro.cf)
            eff = effective_count(name, n, width)
            if eff in (0, 1):
                check(f'{name}#{idx}.of', rn.of, ro.of)
            check(f'{name}#{idx}.zf', rn.zf, ro.zf)
            check(f'{name}#{idx}.sf', rn.sf, ro.sf)
            check(f'{name}#{idx}.pf', rn.pf, ro.pf)

    for name in ('shld_scalar', 'shrd_scalar'):
        fo = getattr(orig, name)
        fn = getattr(new, name)
        fo.restype = ctypes.c_uint64
        fn.restype = ctypes.c_uint64
        text = find_func_text(em, name)
        sig = ''
        for line in text.splitlines():
            s = line.strip()
            if s and not s.startswith(('//', '#')) and re.search(
                    r'\b' + name + r'\s*\(', s):
                sig = s
                break
        checks += 1
        if 'unsigned __int128' in sig or 'uint64_t' not in sig:
            bad += 1
            print(f'  BAD {name} signature: {sig!r}')
        for idx, (a, b, n) in enumerate(flag_cases('shld64', rng)[:20]):
            qo = fo(ctypes.c_uint64(a), ctypes.c_uint64(b), ctypes.c_uint64(n),
                    None)
            qn = fn(ctypes.c_uint64(a), ctypes.c_uint64(b), ctypes.c_uint64(n),
                    None)
            check(f'{name}#{idx}', qn, qo)

    return checks, bad


def main():
    td = Path(tempfile.mkdtemp(prefix='br_round38_'))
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
                lib, rec, em, random.Random(20261238 + len(tag)))
            print(f'=== {tag} checks={checks} bad={bad}')
            if bad:
                failed += max(1, bad)
        print('round38 total failures:', failed)
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())