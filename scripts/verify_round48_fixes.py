"""
Regression checks for round forty-eight fixes.

Covers:
  * 16/32-bit div and idiv truncate both dividend halves (DX:AX / EDX:EAX)
    to the operand width before dividing;
  * 16-bit div/idiv write only AX/DX, preserving bits 16-63 of RAX/RDX;
  * 8-bit div/idiv write only AX and leave RDX untouched;
  * 16/32-bit shld/shrd truncate both dst and src to the operand width for
    immediate and CL counts, including carry/overflow flag calculations;
  * div/idiv read an incoming RDX as the implicit high half of the dividend
    even when RDX was never written explicitly, so the third argument is
    recovered; byte division does not consume RDX and must not invent one;
  * call-target argument inference does not treat byte div/idiv as defining
    RDX, so a callee that divides before reading RDX still receives a3;
  * byte mul/imul writes the 16-bit product to AX while preserving RAX bits
    16-63 and leaving RDX untouched, with 8-bit overflow flags and call-site
    argument inference;
  * 128-bit return probing and raw scan recognize implicit RDX writes of
    16/32/64-bit single-operand mul/imul regardless of the explicit operand
    register, while byte mul/imul with %dl/%dh operands never marks RDX as
    written;
  * 16-bit mul/imul write AX/DX partially and preserve bits 16-63 of
    RAX/RDX, while 32-bit mul/imul zero-extend EAX/EDX into RAX/RDX.
"""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""
.text
.globl div16_u
.type div16_u,@function
div16_u:
    mov %edi, %eax
    xor %edx, %edx
    mov %esi, %ecx
    div %cx
    ret
.size div16_u, .-div16_u

.globl rem16_u
.type rem16_u,@function
rem16_u:
    mov %edi, %eax
    xor %edx, %edx
    mov %esi, %ecx
    div %cx
    mov %rdx, %rax
    ret
.size rem16_u, .-rem16_u

.globl div16_rax
.type div16_rax,@function
div16_rax:
    mov %rdi, %rax
    xor %edx, %edx
    mov %rsi, %rcx
    div %cx
    ret
.size div16_rax, .-div16_rax

.globl rem16_rax
.type rem16_rax,@function
rem16_rax:
    mov %rdi, %rax
    xor %edx, %edx
    mov %rsi, %rcx
    div %cx
    mov %rdx, %rax
    ret
.size rem16_rax, .-rem16_rax

.globl div16_dx_quot
.type div16_dx_quot,@function
div16_dx_quot:
    mov %rdx, %rcx
    mov %rdi, %rax
    mov %rsi, %rdx
    div %cx
    ret
.size div16_dx_quot, .-div16_dx_quot

.globl div16_dx_rem
.type div16_dx_rem,@function
div16_dx_rem:
    mov %rdx, %rcx
    mov %rdi, %rax
    mov %rsi, %rdx
    div %cx
    mov %rdx, %rax
    ret
.size div16_dx_rem, .-div16_dx_rem

.globl idiv16_dx_quot
.type idiv16_dx_quot,@function
idiv16_dx_quot:
    mov %rdx, %rcx
    mov %rdi, %rax
    mov %rsi, %rdx
    idiv %cx
    ret
.size idiv16_dx_quot, .-idiv16_dx_quot

.globl idiv16_dx_rem
.type idiv16_dx_rem,@function
idiv16_dx_rem:
    mov %rdx, %rcx
    mov %rdi, %rax
    mov %rsi, %rdx
    idiv %cx
    mov %rdx, %rax
    ret
.size idiv16_dx_rem, .-idiv16_dx_rem

.globl div32_rax
.type div32_rax,@function
div32_rax:
    mov %rdi, %rax
    xor %edx, %edx
    mov %rsi, %rcx
    div %ecx
    ret
.size div32_rax, .-div32_rax

.globl rem32_rax
.type rem32_rax,@function
rem32_rax:
    mov %rdi, %rax
    xor %edx, %edx
    mov %rsi, %rcx
    div %ecx
    mov %rdx, %rax
    ret
.size rem32_rax, .-rem32_rax

.globl div32_dx_quot
.type div32_dx_quot,@function
div32_dx_quot:
    mov %rdx, %rcx
    mov %rdi, %rax
    mov %rsi, %rdx
    div %ecx
    ret
.size div32_dx_quot, .-div32_dx_quot

.globl div32_dx_rem
.type div32_dx_rem,@function
div32_dx_rem:
    mov %rdx, %rcx
    mov %rdi, %rax
    mov %rsi, %rdx
    div %ecx
    mov %rdx, %rax
    ret
.size div32_dx_rem, .-div32_dx_rem

.globl idiv32_dx_quot
.type idiv32_dx_quot,@function
idiv32_dx_quot:
    mov %rdx, %rcx
    mov %rdi, %rax
    mov %rsi, %rdx
    idiv %ecx
    ret
.size idiv32_dx_quot, .-idiv32_dx_quot

.globl idiv32_dx_rem
.type idiv32_dx_rem,@function
idiv32_dx_rem:
    mov %rdx, %rcx
    mov %rdi, %rax
    mov %rsi, %rdx
    idiv %ecx
    mov %rdx, %rax
    ret
.size idiv32_dx_rem, .-idiv32_dx_rem

.globl idiv32_cdq_quot
.type idiv32_cdq_quot,@function
idiv32_cdq_quot:
    mov %rdi, %rax
    mov %rsi, %rcx
    cdq
    idiv %ecx
    ret
.size idiv32_cdq_quot, .-idiv32_cdq_quot

.globl idiv32_cdq_rem
.type idiv32_cdq_rem,@function
idiv32_cdq_rem:
    mov %rdi, %rax
    mov %rsi, %rcx
    cdq
    idiv %ecx
    mov %rdx, %rax
    ret
.size idiv32_cdq_rem, .-idiv32_cdq_rem

.globl idiv16_zero_quot
.type idiv16_zero_quot,@function
idiv16_zero_quot:
    mov %edi, %eax
    xor %edx, %edx
    mov %esi, %ecx
    idiv %cx
    ret
.size idiv16_zero_quot, .-idiv16_zero_quot

.globl idiv16_zero_rem
.type idiv16_zero_rem,@function
idiv16_zero_rem:
    mov %edi, %eax
    xor %edx, %edx
    mov %esi, %ecx
    idiv %cx
    mov %rdx, %rax
    ret
.size idiv16_zero_rem, .-idiv16_zero_rem

.globl idiv32_zero_quot
.type idiv32_zero_quot,@function
idiv32_zero_quot:
    mov %rdi, %rax
    xor %edx, %edx
    mov %rsi, %rcx
    idiv %ecx
    ret
.size idiv32_zero_quot, .-idiv32_zero_quot

.globl idiv32_zero_rem
.type idiv32_zero_rem,@function
idiv32_zero_rem:
    mov %rdi, %rax
    xor %edx, %edx
    mov %rsi, %rcx
    idiv %ecx
    mov %rdx, %rax
    ret
.size idiv32_zero_rem, .-idiv32_zero_rem

.globl div8_rax
.type div8_rax,@function
div8_rax:
    mov %rdi, %rax
    mov %rsi, %rcx
    div %cl
    ret
.size div8_rax, .-div8_rax

.globl idiv8_rax
.type idiv8_rax,@function
idiv8_rax:
    mov %rdi, %rax
    mov %rsi, %rcx
    idiv %cl
    ret
.size idiv8_rax, .-idiv8_rax

.globl shld16_imm
.type shld16_imm,@function
shld16_imm:
    mov %rdi, %rax
    mov %rsi, %rdx
    shld $3, %dx, %ax
    ret
.size shld16_imm, .-shld16_imm

.globl shrd16_imm
.type shrd16_imm,@function
shrd16_imm:
    mov %rdi, %rax
    mov %rsi, %rdx
    shrd $3, %dx, %ax
    ret
.size shrd16_imm, .-shrd16_imm

.globl shld32_imm
.type shld32_imm,@function
shld32_imm:
    mov %rdi, %rax
    mov %rsi, %rdx
    shld $3, %edx, %eax
    ret
.size shld32_imm, .-shld32_imm

.globl shrd32_imm
.type shrd32_imm,@function
shrd32_imm:
    mov %rdi, %rax
    mov %rsi, %rdx
    shrd $3, %edx, %eax
    ret
.size shrd32_imm, .-shrd32_imm

.globl shld16_cl
.type shld16_cl,@function
shld16_cl:
    mov %rdi, %rax
    mov %edx, %ecx
    shld %cl, %si, %ax
    ret
.size shld16_cl, .-shld16_cl

.globl shrd16_cl
.type shrd16_cl,@function
shrd16_cl:
    mov %rdi, %rax
    mov %edx, %ecx
    shrd %cl, %si, %ax
    ret
.size shrd16_cl, .-shrd16_cl

.globl shld32_cl
.type shld32_cl,@function
shld32_cl:
    mov %rdi, %rax
    mov %edx, %ecx
    shld %cl, %esi, %eax
    ret
.size shld32_cl, .-shld32_cl

.globl shrd32_cl
.type shrd32_cl,@function
shrd32_cl:
    mov %rdi, %rax
    mov %edx, %ecx
    shrd %cl, %esi, %eax
    ret
.size shrd32_cl, .-shrd32_cl

.globl shld16_imm_flags
.type shld16_imm_flags,@function
shld16_imm_flags:
    mov %rdi, %rax
    mov %rsi, %rdx
    shld $1, %dx, %ax
    setc %cl
    seto %dl
    movzbl %cl, %ecx
    movzbl %dl, %edx
    lea (%rcx,%rdx,2), %eax
    ret
.size shld16_imm_flags, .-shld16_imm_flags

.globl shrd16_imm_flags
.type shrd16_imm_flags,@function
shrd16_imm_flags:
    mov %rdi, %rax
    mov %rsi, %rdx
    shrd $1, %dx, %ax
    setc %cl
    seto %dl
    movzbl %cl, %ecx
    movzbl %dl, %edx
    lea (%rcx,%rdx,2), %eax
    ret
.size shrd16_imm_flags, .-shrd16_imm_flags

.globl shld32_imm_flags
.type shld32_imm_flags,@function
shld32_imm_flags:
    mov %rdi, %rax
    mov %rsi, %rdx
    shld $1, %edx, %eax
    setc %cl
    seto %dl
    movzbl %cl, %ecx
    movzbl %dl, %edx
    lea (%rcx,%rdx,2), %eax
    ret
.size shld32_imm_flags, .-shld32_imm_flags

.globl shrd32_imm_flags
.type shrd32_imm_flags,@function
shrd32_imm_flags:
    mov %rdi, %rax
    mov %rsi, %rdx
    shrd $1, %edx, %eax
    setc %cl
    seto %dl
    movzbl %cl, %ecx
    movzbl %dl, %edx
    lea (%rcx,%rdx,2), %eax
    ret
.size shrd32_imm_flags, .-shrd32_imm_flags

.globl shld16_cl_flags
.type shld16_cl_flags,@function
shld16_cl_flags:
    mov %rdi, %rax
    mov %edx, %ecx
    shld %cl, %si, %ax
    setc %cl
    movzbl %cl, %eax
    ret
.size shld16_cl_flags, .-shld16_cl_flags

.globl shrd16_cl_flags
.type shrd16_cl_flags,@function
shrd16_cl_flags:
    mov %rdi, %rax
    mov %edx, %ecx
    shrd %cl, %si, %ax
    setc %cl
    movzbl %cl, %eax
    ret
.size shrd16_cl_flags, .-shrd16_cl_flags

.globl shld32_cl_flags
.type shld32_cl_flags,@function
shld32_cl_flags:
    mov %rdi, %rax
    mov %edx, %ecx
    shld %cl, %esi, %eax
    setc %cl
    movzbl %cl, %eax
    ret
.size shld32_cl_flags, .-shld32_cl_flags

.globl shrd32_cl_flags
.type shrd32_cl_flags,@function
shrd32_cl_flags:
    mov %rdi, %rax
    mov %edx, %ecx
    shrd %cl, %esi, %eax
    setc %cl
    movzbl %cl, %eax
    ret
.size shrd32_cl_flags, .-shrd32_cl_flags

.globl div16_implicit_dx
.type div16_implicit_dx,@function
div16_implicit_dx:
    mov %rdi, %rax
    mov $0xffff, %ecx
    div %cx
    ret
.size div16_implicit_dx, .-div16_implicit_dx

.globl rem16_implicit_dx
.type rem16_implicit_dx,@function
rem16_implicit_dx:
    mov %rdi, %rax
    mov $0xffff, %ecx
    div %cx
    mov %rdx, %rax
    ret
.size rem16_implicit_dx, .-rem16_implicit_dx

.globl idiv16_implicit_dx
.type idiv16_implicit_dx,@function
idiv16_implicit_dx:
    mov %rdi, %rax
    mov $7, %ecx
    idiv %cx
    ret
.size idiv16_implicit_dx, .-idiv16_implicit_dx

.globl idiv16_implicit_rem
.type idiv16_implicit_rem,@function
idiv16_implicit_rem:
    mov %rdi, %rax
    mov $7, %ecx
    idiv %cx
    mov %rdx, %rax
    ret
.size idiv16_implicit_rem, .-idiv16_implicit_rem

.globl div32_implicit_dx
.type div32_implicit_dx,@function
div32_implicit_dx:
    mov %rdi, %rax
    mov $0x10000, %ecx
    div %ecx
    ret
.size div32_implicit_dx, .-div32_implicit_dx

.globl rem32_implicit_dx
.type rem32_implicit_dx,@function
rem32_implicit_dx:
    mov %rdi, %rax
    mov $0x10000, %ecx
    div %ecx
    mov %rdx, %rax
    ret
.size rem32_implicit_dx, .-rem32_implicit_dx

.globl div64_implicit_dx
.type div64_implicit_dx,@function
div64_implicit_dx:
    mov %rdi, %rax
    mov $0x100, %ecx
    div %rcx
    ret
.size div64_implicit_dx, .-div64_implicit_dx

.globl div8_no_dx
.type div8_no_dx,@function
div8_no_dx:
    mov %rdi, %rax
    mov $7, %ecx
    div %cl
    ret
.size div8_no_dx, .-div8_no_dx

.globl idiv8_no_dx
.type idiv8_no_dx,@function
idiv8_no_dx:
    mov %rdi, %rax
    mov $7, %ecx
    idiv %cl
    ret
.size idiv8_no_dx, .-idiv8_no_dx

.globl f_div8_rdx
.type f_div8_rdx,@function
f_div8_rdx:
    mov %rdi, %rax
    mov %esi, %ecx
    div %cl
    mov %rdx, %rax
    ret
.size f_div8_rdx, .-f_div8_rdx

.globl caller_div8
.type caller_div8,@function
caller_div8:
    mov $0x10, %edi
    mov $2, %esi
    movabsq $0x1122334455667788, %rdx
    call f_div8_rdx@PLT
    ret
.size caller_div8, .-caller_div8

.globl f_idiv8_rdx
.type f_idiv8_rdx,@function
f_idiv8_rdx:
    mov %rdi, %rax
    mov %esi, %ecx
    idiv %cl
    mov %rdx, %rax
    ret
.size f_idiv8_rdx, .-f_idiv8_rdx

.globl caller_idiv8
.type caller_idiv8,@function
caller_idiv8:
    mov $0x10, %edi
    mov $2, %esi
    movabsq $0x1122334455667788, %rdx
    call f_idiv8_rdx@PLT
    ret
.size caller_idiv8, .-caller_idiv8

.globl mul8_ax
.type mul8_ax,@function
mul8_ax:
    mov %rdi, %rax
    mov %esi, %ecx
    mul %cl
    movzwl %ax, %eax
    ret
.size mul8_ax, .-mul8_ax

.globl imul8_ax
.type imul8_ax,@function
imul8_ax:
    mov %rdi, %rax
    mov %esi, %ecx
    imul %cl
    movzwl %ax, %eax
    ret
.size imul8_ax, .-imul8_ax

.globl mul8_preserve_rax
.type mul8_preserve_rax,@function
mul8_preserve_rax:
    mov %rdi, %rax
    mov %esi, %ecx
    mul %cl
    ret
.size mul8_preserve_rax, .-mul8_preserve_rax

.globl imul8_preserve_rax
.type imul8_preserve_rax,@function
imul8_preserve_rax:
    mov %rdi, %rax
    mov %esi, %ecx
    imul %cl
    ret
.size imul8_preserve_rax, .-imul8_preserve_rax

.globl mul8_then_rdx
.type mul8_then_rdx,@function
mul8_then_rdx:
    mov %rdi, %rax
    mov %esi, %ecx
    mul %cl
    mov %rdx, %rax
    ret
.size mul8_then_rdx, .-mul8_then_rdx

.globl caller_mul8
.type caller_mul8,@function
caller_mul8:
    mov $0x10, %edi
    mov $0x21, %esi
    movabsq $0x1122334455667788, %rdx
    call mul8_then_rdx@PLT
    ret
.size caller_mul8, .-caller_mul8

.globl mul8_flags
.type mul8_flags,@function
mul8_flags:
    mov %rdi, %rax
    mov %esi, %ecx
    mul %cl
    setc %cl
    seto %dl
    movzbl %cl, %ecx
    movzbl %dl, %edx
    lea (%rcx,%rdx,2), %eax
    ret
.size mul8_flags, .-mul8_flags

.globl imul8_flags
.type imul8_flags,@function
imul8_flags:
    mov %rdi, %rax
    mov %esi, %ecx
    imul %cl
    setc %cl
    seto %dl
    movzbl %cl, %ecx
    movzbl %dl, %edx
    lea (%rcx,%rdx,2), %eax
    ret
.size imul8_flags, .-imul8_flags

.globl mul64_rcx
.type mul64_rcx,@function
mul64_rcx:
    mov %rdi, %rax
    mov %rsi, %rcx
    mul %rcx
    ret
.size mul64_rcx, .-mul64_rcx

.globl caller_mul64
.type caller_mul64,@function
caller_mul64:
    call mul64_rcx@PLT
    ret
.size caller_mul64, .-caller_mul64

.globl imul64_rcx
.type imul64_rcx,@function
imul64_rcx:
    mov %rdi, %rax
    mov %rsi, %rcx
    imul %rcx
    ret
.size imul64_rcx, .-imul64_rcx

.globl caller_imul64
.type caller_imul64,@function
caller_imul64:
    call imul64_rcx@PLT
    ret
.size caller_imul64, .-caller_imul64

.globl mul64_rdx
.type mul64_rdx,@function
mul64_rdx:
    mov %rdi, %rax
    mov %rsi, %rdx
    mul %rdx
    ret
.size mul64_rdx, .-mul64_rdx

.globl caller_mul64_rdx
.type caller_mul64_rdx,@function
caller_mul64_rdx:
    call mul64_rdx@PLT
    ret
.size caller_mul64_rdx, .-caller_mul64_rdx

.globl mul8_dl
.type mul8_dl,@function
mul8_dl:
    mov %rdi, %rax
    mul %dl
    ret
.size mul8_dl, .-mul8_dl

.globl caller_mul8_dl
.type caller_mul8_dl,@function
caller_mul8_dl:
    mov $0x10, %edi
    movabsq $0x1122334455667788, %rdx
    call mul8_dl@PLT
    ret
.size caller_mul8_dl, .-caller_mul8_dl

.globl imul8_dl
.type imul8_dl,@function
imul8_dl:
    mov %rdi, %rax
    imul %dl
    ret
.size imul8_dl, .-imul8_dl

.globl caller_imul8_dl
.type caller_imul8_dl,@function
caller_imul8_dl:
    mov $0x10, %edi
    movabsq $0x1122334455667788, %rdx
    call imul8_dl@PLT
    ret
.size caller_imul8_dl, .-caller_imul8_dl

.globl mul8_dh
.type mul8_dh,@function
mul8_dh:
    mov %rdi, %rax
    mul %dh
    ret
.size mul8_dh, .-mul8_dh

.globl caller_mul8_dh
.type caller_mul8_dh,@function
caller_mul8_dh:
    mov $0x10, %edi
    movabsq $0x1122334455667788, %rdx
    call mul8_dh@PLT
    ret
.size caller_mul8_dh, .-caller_mul8_dh

.globl imul8_dh
.type imul8_dh,@function
imul8_dh:
    mov %rdi, %rax
    imul %dh
    ret
.size imul8_dh, .-imul8_dh

.globl caller_imul8_dh
.type caller_imul8_dh,@function
caller_imul8_dh:
    mov $0x10, %edi
    movabsq $0x1122334455667788, %rdx
    call imul8_dh@PLT
    ret
.size caller_imul8_dh, .-caller_imul8_dh

.globl mul16_dx
.type mul16_dx,@function
mul16_dx:
    mov %rdi, %rax
    mov %rsi, %rdx
    mul %dx
    ret
.size mul16_dx, .-mul16_dx

.globl caller_mul16_dx
.type caller_mul16_dx,@function
caller_mul16_dx:
    mov $0x1234, %edi
    mov $0x5678, %esi
    call mul16_dx@PLT
    ret
.size caller_mul16_dx, .-caller_mul16_dx

.globl imul16_dx
.type imul16_dx,@function
imul16_dx:
    mov %rdi, %rax
    mov %rsi, %rdx
    imul %dx
    ret
.size imul16_dx, .-imul16_dx

.globl caller_imul16_dx
.type caller_imul16_dx,@function
caller_imul16_dx:
    mov $0x1234, %edi
    mov $0x5678, %esi
    call imul16_dx@PLT
    ret
.size caller_imul16_dx, .-caller_imul16_dx

.globl mul32_edx
.type mul32_edx,@function
mul32_edx:
    mov %rdi, %rax
    mov %rsi, %rdx
    mul %edx
    ret
.size mul32_edx, .-mul32_edx

.globl caller_mul32_edx
.type caller_mul32_edx,@function
caller_mul32_edx:
    mov $0x12345678, %edi
    mov $0x9abcdef0, %esi
    call mul32_edx@PLT
    ret
.size caller_mul32_edx, .-caller_mul32_edx

.globl imul32_edx
.type imul32_edx,@function
imul32_edx:
    mov %rdi, %rax
    mov %rsi, %rdx
    imul %edx
    ret
.size imul32_edx, .-imul32_edx

.globl caller_imul32_edx
.type caller_imul32_edx,@function
caller_imul32_edx:
    mov $0x12345678, %edi
    mov $0x9abcdef0, %esi
    call imul32_edx@PLT
    ret
.size caller_imul32_edx, .-caller_imul32_edx
"""

CASES = {
    "div16_u": [
        (0xbbc50d48cd081c62, 0xfff),
        (0x1122334455661234, 0x20),
        (0xffffffffffffffff, 0x1234),
        (0x123456780000ffff, 1),
    ],
    "rem16_u": [
        (0xffffffffffffffff, 0xa03637d63668e2ee),
        (0xbbc50d48cd081c62, 0xfff),
        (0x123456780000ffff, 1),
        (0x1111222233334444, 0xffff),
    ],
    "div16_rax": [
        (0xbbc50d48cd081c62, 0xfff),
        (0xffffffffffffffff, 0x1234),
        (0x123456780000ffff, 1),
        (0x1111222233334444, 0xffff),
    ],
    "rem16_rax": [
        (0xbbc50d48cd081c62, 0xfff),
        (0xffffffffffffffff, 0x1234),
        (0x123456780000ffff, 1),
        (0x1111222233334444, 0xffff),
    ],
    "div16_dx_quot": [
        (0x1111222233331234, 0xdeadbeef00001111, 0x2000),
        (0xffff0000ffffffff, 0x123400000001, 0x8000),
    ],
    "div16_dx_rem": [
        (0x1111222233331234, 0xdeadbeef00001111, 0x2000),
        (0xffff0000ffffffff, 0x123400000001, 0x8000),
    ],
    "idiv16_dx_quot": [
        (0x111122223333fffb, 0xdeadbeef0000ffff, 2),
        (0x1111ffff00000007, 0x123400000000, 3),
        (0x111100000000fff9, 0xdeadbeef0000ffff, 5),
    ],
    "idiv16_dx_rem": [
        (0x111122223333fffb, 0xdeadbeef0000ffff, 2),
        (0x1111ffff00000007, 0x123400000000, 3),
        (0x111100000000fff9, 0xdeadbeef0000ffff, 5),
    ],
    "div32_rax": [
        (0xfffffffeedc0ffee, 0x12345),
        (0xbbbbbbbbcccccccc, 0xfffffff1),
        (0x123456789abcdef0, 2),
    ],
    "rem32_rax": [
        (0xfffffffeedc0ffee, 0x12345),
        (0xbbbbbbbbcccccccc, 0xfffffff1),
        (0x123456789abcdef0, 2),
    ],
    "div32_dx_quot": [
        (0x1111222233334444, 0xdeadbeef00000001, 0x10000000),
        (0xffffffffffffffff, 0x1234567800000002, 0x80000000),
    ],
    "div32_dx_rem": [
        (0x1111222233334444, 0xdeadbeef00000001, 0x10000000),
        (0xffffffffffffffff, 0x1234567800000002, 0x80000000),
    ],
    "idiv32_dx_quot": [
        (0x11223344fffffffb, 0xdeadbeefffffffff, 2),
        (0x112233447fffffff, 0x1234567800000001, 0x100),
    ],
    "idiv32_dx_rem": [
        (0x11223344fffffffb, 0xdeadbeefffffffff, 2),
        (0x112233447fffffff, 0x1234567800000001, 0x100),
    ],
    "idiv32_cdq_quot": [
        (0x12345678fffffffb, 2),
        (0x0000000000000007, 0xfffffffd),
        (0xffffffff80000000, 3),
    ],
    "idiv32_cdq_rem": [
        (0x12345678fffffffb, 2),
        (0x0000000000000007, 0xfffffffd),
        (0xffffffff80000000, 3),
    ],
    "idiv16_zero_quot": [
        (0x1122334455668000, 2),
        (0x112233445566ffff, 3),
        (0x1122334455667fff, 3),
    ],
    "idiv16_zero_rem": [
        (0x1122334455668000, 2),
        (0x112233445566ffff, 3),
        (0x1122334455667fff, 3),
    ],
    "idiv32_zero_quot": [
        (0x1122334480000000, 2),
        (0x11223344ffffffff, 3),
        (0x112233447fffffff, 3),
    ],
    "idiv32_zero_rem": [
        (0x1122334480000000, 2),
        (0x11223344ffffffff, 3),
        (0x112233447fffffff, 3),
    ],
    "div8_rax": [
        (0x1122334455661234, 0x20),
        (0xffffffffffff00ff, 1),
        (0x123456789abc0fff, 0x20),
    ],
    "idiv8_rax": [
        (0x112233445566fffb, 2),
        (0x11223344556600f9, 5),
        (0x112233445566ff80, 1),
    ],
    "shld16_imm": [
        (0xdeadbeef1234abcd, 0xfeedface9876dcba),
        (0x20, 0x363d995ce6a58cf6),
        (0x79, 0x80000000),
    ],
    "shrd16_imm": [
        (0xdeadbeef1234abcd, 0xfeedface9876dcba),
        (0x20, 0x363d995ce6a58cf6),
        (0x79, 0x80000000),
    ],
    "shld32_imm": [
        (0xdeadbeef1234abcd, 0xfeedface9876dcba),
        (0x20, 0x363d995ce6a58cf6),
        (0x79, 0x80000000),
    ],
    "shrd32_imm": [
        (0xdeadbeef1234abcd, 0xfeedface9876dcba),
        (0x20, 0x363d995ce6a58cf6),
        (0x79, 0x80000000),
    ],
    "shld16_cl": [
        (0x1122334455661234, 0xdeadbeef00008cf6, 1),
        (0xffffffffffff0020, 0x12340000ffff8cf6, 5),
        (0x800000000000aa55, 0xdeadbeefcafe7f01, 15),
        (0x20, 0x363d995ce6a58cf6, 13),
    ],
    "shrd16_cl": [
        (0x1122334455661234, 0xdeadbeef00008cf6, 1),
        (0xffffffffffff0020, 0x12340000ffff8cf6, 5),
        (0x800000000000aa55, 0xdeadbeefcafe7f01, 15),
        (0x20, 0x363d995ce6a58cf6, 13),
    ],
    "shld32_cl": [
        (0x1122334455661234, 0xdeadbeef00008cf6, 1),
        (0xffffffffffff0020, 0x12340000ffff8cf6, 7),
        (0x800000000000aa55, 0xdeadbeefcafe7f01, 17),
        (0x20, 0x363d995ce6a58cf6, 31),
    ],
    "shrd32_cl": [
        (0x1122334455661234, 0xdeadbeef00008cf6, 1),
        (0xffffffffffff0020, 0x12340000ffff8cf6, 7),
        (0x800000000000aa55, 0xdeadbeefcafe7f01, 17),
        (0x20, 0x363d995ce6a58cf6, 31),
    ],
    "shld16_imm_flags": [
        (0xdeadbeef1234abcd, 0xfeedface9876dcba),
        (0x20, 0x363d995ce6a58cf6),
        (0x0, 0x80000000),
        (0xffff, 0xffff),
    ],
    "shrd16_imm_flags": [
        (0xdeadbeef1234abcd, 0xfeedface9876dcba),
        (0x20, 0x363d995ce6a58cf6),
        (0x0, 0x80000000),
        (0xffff, 0xffff),
    ],
    "shld32_imm_flags": [
        (0xdeadbeef1234abcd, 0xfeedface9876dcba),
        (0x20, 0x363d995ce6a58cf6),
        (0x0, 0x80000000),
        (0xffffffff, 0xffffffff),
    ],
    "shrd32_imm_flags": [
        (0xdeadbeef1234abcd, 0xfeedface9876dcba),
        (0x20, 0x363d995ce6a58cf6),
        (0x0, 0x80000000),
        (0xffffffff, 0xffffffff),
    ],
    "shld16_cl_flags": [
        (0x1122334455661234, 0xdeadbeef00008cf6, 1),
        (0xffffffffffff0020, 0x12340000ffff8cf6, 5),
        (0x800000000000aa55, 0xdeadbeefcafe7f01, 15),
        (0x20, 0x363d995ce6a58cf6, 13),
    ],
    "shrd16_cl_flags": [
        (0x1122334455661234, 0xdeadbeef00008cf6, 1),
        (0xffffffffffff0020, 0x12340000ffff8cf6, 5),
        (0x800000000000aa55, 0xdeadbeefcafe7f01, 15),
        (0x20, 0x363d995ce6a58cf6, 13),
    ],
    "shld32_cl_flags": [
        (0x1122334455661234, 0xdeadbeef00008cf6, 1),
        (0xffffffffffff0020, 0x12340000ffff8cf6, 7),
        (0x800000000000aa55, 0xdeadbeefcafe7f01, 17),
        (0x20, 0x363d995ce6a58cf6, 31),
    ],
    "shrd32_cl_flags": [
        (0x1122334455661234, 0xdeadbeef00008cf6, 1),
        (0xffffffffffff0020, 0x12340000ffff8cf6, 7),
        (0x800000000000aa55, 0xdeadbeefcafe7f01, 17),
        (0x20, 0x363d995ce6a58cf6, 31),
    ],
    "div16_implicit_dx": [
        (0x0, 0x0, 0x1),
        (0x1234, 0x0, 0x1),
        (0xffff, 0x0, 0x2),
        (0x1234567800001234, 0xaaaa, 0xdeadbeef00000001),
    ],
    "rem16_implicit_dx": [
        (0x0, 0x0, 0x1),
        (0x1234, 0x0, 0x1),
        (0xffff, 0x0, 0x2),
        (0x1234567800001234, 0xaaaa, 0xdeadbeef00000001),
    ],
    "idiv16_implicit_dx": [
        (0x0, 0x0, 0x1),
        (0x1234, 0x0, 0x1),
        (0xff00, 0x0, 0xffff),
        (0x111122223333ff00, 0xaaaa, 0xdeadbeef0000ffff),
    ],
    "idiv16_implicit_rem": [
        (0x0, 0x0, 0x1),
        (0x1234, 0x0, 0x1),
        (0xff00, 0x0, 0xffff),
        (0x111122223333ff00, 0xaaaa, 0xdeadbeef0000ffff),
    ],
    "div32_implicit_dx": [
        (0x1234, 0x0, 0x1),
        (0xffffffff, 0x0, 0x1),
        (0x1234567800001234, 0xaaaa, 0xdeadbeef00000001),
    ],
    "rem32_implicit_dx": [
        (0x1234, 0x0, 0x1),
        (0xffffffff, 0x0, 0x1),
        (0x1234567800001234, 0xaaaa, 0xdeadbeef00000001),
    ],
    "div64_implicit_dx": [
        (0x1234, 0x0, 0x1),
        (0xffffffffffffffff, 0x0, 0x1),
        (0xdeadbeefcafebabe, 0xaaaa, 0x2),
    ],
    "div8_no_dx": [
        (0x0123,),
        (0x1234567800000500,),
    ],
    "idiv8_no_dx": [
        (0x0123,),
        (0x112233445566ff00,),
    ],
    "caller_div8": [()],
    "caller_idiv8": [()],
    "mul8_ax": [
        (0x12345678000000ff, 0x05),
        (0x000000000000ff80, 0x02),
        (0xaaaaaaaaaaaa0011, 0x0000000000000011),
    ],
    "imul8_ax": [
        (0x1234567800000080, 0xff),
        (0x00000000000000ff, 0x05),
        (0xaaaaaaaaaaaa007f, 0x7f),
    ],
    "mul8_preserve_rax": [
        (0x11223344556600ff, 0x02),
        (0xdeadbeefcafeff80, 0x10),
        (0x8000000000000001, 0xff),
    ],
    "imul8_preserve_rax": [
        (0x11223344556600ff, 0x05),
        (0xdeadbeefcafe0080, 0xff),
        (0x800000000000007f, 0x7f),
    ],
    "mul8_then_rdx": [
        (0x10, 0x21, 0x1122334455667788),
        (0xffffffffffffffff, 0xffffffffffffffff, 0xdeadbeefcafebabe),
    ],
    "caller_mul8": [()],
    "mul8_flags": [
        (0xff, 0x02),
        (0x10, 0x02),
        (0x80, 0x02),
        (0x7f, 0x01),
    ],
    "imul8_flags": [
        (0xff, 0x05),
        (0x10, 0x02),
        (0x80, 0xff),
        (0x7f, 0x01),
    ],
    "mul8_dl": [
        (0x11223344556600ff, 0x1234, 0x1122334455667788),
        (0xdeadbeefcafeff80, 0xaaaa, 0xdeadbeefcafebabe),
    ],
    "imul8_dl": [
        (0x1122334455660080, 0x1234, 0x1122334455667788),
        (0xdeadbeefcafe007f, 0xaaaa, 0xdeadbeefcafebabe),
    ],
    "mul8_dh": [
        (0x11223344556600ff, 0x1234, 0x1122334455667788),
        (0xdeadbeefcafeff80, 0xaaaa, 0xdeadbeefcafebabe),
    ],
    "imul8_dh": [
        (0x1122334455660080, 0x1234, 0x1122334455667788),
        (0xdeadbeefcafe007f, 0xaaaa, 0xdeadbeefcafebabe),
    ],
    "caller_mul8_dl": [(0x1234, 0x5678), (0xffffffffffffffff, 2)],
    "caller_imul8_dl": [(0x1234, 0x5678), (0xffffffffffffffff, 2)],
    "caller_mul8_dh": [(0x1234, 0x5678), (0xffffffffffffffff, 2)],
    "caller_imul8_dh": [(0x1234, 0x5678), (0xffffffffffffffff, 2)],
}

CASES128 = {
    "mul64_rcx": [
        (0x123456789abcdef0, 0xfedcba9876543210),
        (0xffffffffffffffff, 0xffffffffffffffff),
    ],
    "caller_mul64": [
        (0x123456789abcdef0, 0xfedcba9876543210),
        (0x8000000000000001, 0x1000000000000003),
    ],
    "mul16_dx": [
        (0x20, 0x363d995ce6a58cf6),
        (0xbbc50d48cd081c62, 0x8000000000000000),
        (0x1234, 0x5678),
    ],
    "caller_mul16_dx": [()],
    "imul16_dx": [
        (0xa, 0x76d11649ece8bda3),
        (0xffffffffffffffff, 0x8000000000000001),
        (0x1234, 0x5678),
    ],
    "caller_imul16_dx": [()],
    "mul32_edx": [
        (0x28, 0x40f683689a241836),
        (0xffffffff, 0xe0b907805ed3cb0b),
        (0xffffffff, 0xffffffff),
    ],
    "caller_mul32_edx": [()],
    "imul32_edx": [
        (0x20, 0x46e8526a57d42547),
        (0xffffffff, 0x80000000),
        (0x80000000, 0x80000000),
    ],
    "caller_imul32_edx": [()],
    "imul64_rcx": [
        (0xfffffffffffffff0, 0x123456789abcdef0),
        (0x8000000000000000, 2),
    ],
    "caller_imul64": [
        (0xfffffffffffffff0, 0x123456789abcdef0),
        (0x7fffffffffffffff, 0xfffffffffffffffd),
    ],
    "mul64_rdx": [
        (0x123456789abcdef0, 0xfedcba9876543210),
        (0xffffffffffffffff, 0xffffffffffffffff),
    ],
    "caller_mul64_rdx": [
        (0x123456789abcdef0, 0xfedcba9876543210),
        (0x8000000000000001, 0x1000000000000003),
    ],
}

SKIP_PREFIXES = (
    "deregister_tm_clones_", "register_tm_clones_",
    "__do_global_", "_fini_", "_init_",
)

CTYPE = {
    "uint64_t": ctypes.c_uint64,
    "int64_t": ctypes.c_int64,
    "uint32_t": ctypes.c_uint32,
    "int32_t": ctypes.c_int32,
    "uint16_t": ctypes.c_uint16,
    "int16_t": ctypes.c_int16,
}


class U128(ctypes.Structure):
    _fields_ = [("lo", ctypes.c_uint64), ("hi", ctypes.c_uint64)]


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def call(fn, args):
    return int(fn(*[ctypes.c_uint64(a) for a in args]))


def call128(fn, args):
    r = fn(*[ctypes.c_uint64(a) for a in args])
    return (int(r.lo), int(r.hi))


def main() -> int:
    checks = []
    cc = shutil.which("gcc") or shutil.which("cc")
    if cc is None:
        print("round48 checks=1 failures=1")
        print("FAIL no C compiler available")
        return 1
    with tempfile.TemporaryDirectory(prefix="round48_") as td:
        td = Path(td)
        src = td / "fixture.S"
        src.write_text(FIXTURE, encoding="utf-8")
        orig = td / "orig.so"
        r = run([cc, "-shared", "-fPIC", "-o", str(orig), str(src)])
        checks.append(("fixture assembles", r.returncode == 0))
        if r.returncode:
            print(r.stderr[:2000])
            print("round48 checks=1 failures=1")
            return 1

        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + \
            env.get("PYTHONPATH", "")
        rec_dir = td / "rec"
        r = run([sys.executable, "-m", "binrestore", "dec", str(orig),
                 "--all", "--min-size", "0", "--out", str(rec_dir)],
                cwd=ROOT, env=env, timeout=300)
        checks.append(("fixture decompiles", r.returncode == 0))
        if r.returncode:
            print(r.stderr[-2000:])
            print(f"round48 checks={len(checks)} failures={len(checks)}")
            return 1

        texts = {}
        objs = []
        compile_ok = True
        for c in sorted(rec_dir.glob("*.c")):
            if c.name == "binrestore_globals.c" or \
                    c.name.startswith(SKIP_PREFIXES):
                continue
            text = c.read_text(encoding="utf-8", errors="replace")
            if "Unmodeled instruction" in text:
                compile_ok = False
                print("UNMODELED", c.name)
            texts[c.name] = text
            obj = td / (c.stem + ".o")
            r = run([cc, "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                     "-Wno-builtin-declaration-mismatch", "-fPIC",
                     "-I", str(rec_dir), "-c", str(c), "-o", str(obj)])
            if r.returncode:
                compile_ok = False
                print("COMPILE FAIL", c.name, r.stderr[:2000])
            else:
                objs.append(str(obj))
        checks.append(("generated functions compile with -Werror", compile_ok))
        if not compile_ok:
            print("round48 checks=1 failures=1")
            return 1

        rec = td / "rec.so"
        r = run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared",
                 "-Wl,--no-undefined", "-o", str(rec)] + objs + ["-lm"])
        checks.append(("generated functions link", r.returncode == 0))
        if r.returncode:
            print(r.stderr[:2000])
            print(f"round48 checks={len(checks)} failures=1")
            return 1

        all_text = "\n".join(texts.values())
        sigs = {}
        sig_nparams = {}
        for m in re.finditer(
                r"^(u?int(?:16|32|64)_t)\s+(\w+)\s*\(([^)]*)\)", all_text, re.M):
            sigs[m.group(2)] = m.group(1)
            params = [x.strip() for x in m.group(3).split(",") if x.strip()]
            sig_nparams[m.group(2)] = len(params)
        int128_sigs = {}
        int128_nparams = {}
        for m in re.finditer(
                r"^(unsigned __int128|__int128)\s+(\w+)\s*\(([^)]*)\)",
                all_text, re.M):
            int128_sigs[m.group(2)] = m.group(1)
            params = [x.strip() for x in m.group(3).split(",") if x.strip()]
            int128_nparams[m.group(2)] = len(params)

        implicit_dx = (
            "div16_implicit_dx", "rem16_implicit_dx",
            "idiv16_implicit_dx", "idiv16_implicit_rem",
            "div32_implicit_dx", "rem32_implicit_dx",
            "div64_implicit_dx",
        )
        for name in implicit_dx:
            checks.append((f"{name} keeps the implicit RDX argument",
                           sig_nparams.get(name) == 3))
        for name in ("div8_no_dx", "idiv8_no_dx"):
            checks.append((f"{name} does not invent an RDX argument",
                           sig_nparams.get(name) == 1))
        checks.append(("mul8_then_rdx keeps the implicit RDX argument",
                       sig_nparams.get("mul8_then_rdx") == 3))
        for name in ("mul8_ax", "imul8_ax"):
            body = "\n".join(t for n, t in texts.items()
                             if n.startswith(name + "_"))
            checks.append((f"{name} returns the 32-bit AX product",
                           sigs.get(name) == "uint32_t"
                           and "__mulhi" not in body
                           and "unsigned __int128" not in body))
        for name, callee in (("caller_div8", "f_div8_rdx"),
                             ("caller_idiv8", "f_idiv8_rdx"),
                             ("caller_mul8", "mul8_then_rdx")):
            body = "\n".join(t for n, t in texts.items()
                             if n.startswith(name + "_"))
            checks.append((f"{name} forwards the RDX argument",
                           re.search(r"\b" + callee + r"\([^)]*"
                                     r"0x1122334455667788", body) is not None))
        for name in ("mul64_rcx", "caller_mul64", "imul64_rcx",
                     "caller_imul64", "mul64_rdx", "caller_mul64_rdx",
                     "mul16_dx", "caller_mul16_dx",
                     "imul16_dx", "caller_imul16_dx",
                     "mul32_edx", "caller_mul32_edx",
                     "imul32_edx", "caller_imul32_edx"):
            checks.append((f"{name} is declared unsigned __int128",
                           int128_sigs.get(name) == "unsigned __int128"))
        for name in ("mul8_dl", "imul8_dl", "mul8_dh", "imul8_dh",
                     "caller_mul8_dl", "caller_imul8_dl",
                     "caller_mul8_dh", "caller_imul8_dh"):
            body = "\n".join(t for n, t in texts.items()
                             if n.startswith(name + "_"))
            checks.append((f"{name} stays 64-bit",
                           sigs.get(name) == "uint64_t"
                           and name not in int128_sigs
                           and "unsigned __int128" not in body))
        for name, callee in (("caller_mul8_dl", "mul8_dl"),
                             ("caller_imul8_dl", "imul8_dl"),
                             ("caller_mul8_dh", "mul8_dh"),
                             ("caller_imul8_dh", "imul8_dh")):
            body = "\n".join(t for n, t in texts.items()
                             if n.startswith(name + "_"))
            checks.append((f"{name} forwards the RDX argument",
                           re.search(r"\b" + callee + r"\([^)]*"
                                     r"0x1122334455667788", body) is not None))

        u16 = "\n".join(t for n, t in texts.items()
                        if n.startswith("div16_u_"))
        checks.append(("div16_u truncates the dividend to 16 bits",
                       "div16_u" in sigs and "(uint16_t)" in u16))
        d16 = "\n".join(t for n, t in texts.items()
                        if n.startswith("div16_u_"))
        d32 = "\n".join(t for n, t in texts.items()
                        if n.startswith("div32_rax_"))
        s16 = "\n".join(t for n, t in texts.items()
                        if n.startswith("shld16_imm_"))
        s32 = "\n".join(t for n, t in texts.items()
                        if n.startswith("shld32_imm_"))
        c16 = "\n".join(t for n, t in texts.items()
                        if n.startswith("shld16_cl_"))
        c32 = "\n".join(t for n, t in texts.items()
                        if n.startswith("shld32_cl_"))
        checks.append(("div16_u preserves RAX bits 16-63",
                       "0xffffffffffff0000ull" in d16))
        checks.append(("div32_rax truncates the dividend to 32 bits",
                       "(uint32_t)a1" in d32))
        checks.append(("shld16_imm truncates dst and src",
                       "(uint16_t)a1" in s16 and "(uint16_t)a2" in s16))
        checks.append(("shld32_imm truncates dst and src",
                       "(uint32_t)a1" in s32 and "(uint32_t)a2" in s32))
        checks.append(("shld16_cl truncates dst and src",
                       "(uint16_t)a1" in c16 and "(uint16_t)a2" in c16))
        checks.append(("shld32_cl truncates dst and src",
                       "(uint32_t)a1" in c32 and "(uint32_t)a2" in c32))

        orig_lib = ctypes.CDLL(str(orig))
        rec_lib = ctypes.CDLL(str(rec))
        for name, cases in CASES.items():
            checks.append((f"{name} recovered", name in sigs))
            if name not in sigs:
                continue
            ofn = getattr(orig_lib, name)
            ofn.restype = ctypes.c_uint64
            ofn.argtypes = [ctypes.c_uint64] * len(cases[0])
            rfn = getattr(rec_lib, name)
            rfn.restype = CTYPE.get(sigs[name], ctypes.c_uint64)
            rfn.argtypes = [ctypes.c_uint64] * len(cases[0])
            bad = []
            for idx, args in enumerate(cases):
                try:
                    want = call(ofn, args)
                except Exception as exc:  # noqa: BLE001
                    bad.append((idx, args, f"orig exception {exc}"))
                    continue
                try:
                    got = call(rfn, args)
                except Exception as exc:  # noqa: BLE001
                    bad.append((idx, args, f"rec exception {exc}"))
                    continue
                if want != got:
                    bad.append((idx, args, f"orig={want:#x} rec={got:#x}"))
            checks.append((f"{name} matches original on {len(cases)} cases",
                           not bad))
            for idx, args, detail in bad[:4]:
                print(f"  {name}#{idx} args={tuple(hex(a) for a in args)} {detail}")

        for name, cases in CASES128.items():
            checks.append((f"{name} takes {len(cases[0])} arguments",
                           int128_nparams.get(name) == len(cases[0])))
            if int128_nparams.get(name) != len(cases[0]):
                continue
            ofn = getattr(orig_lib, name)
            ofn.restype = U128
            ofn.argtypes = [ctypes.c_uint64] * len(cases[0])
            rfn = getattr(rec_lib, name)
            rfn.restype = U128
            rfn.argtypes = [ctypes.c_uint64] * len(cases[0])
            bad = []
            for idx, args in enumerate(cases):
                try:
                    want = call128(ofn, args)
                except Exception as exc:  # noqa: BLE001
                    bad.append((idx, args, f"orig exception {exc}"))
                    continue
                try:
                    got = call128(rfn, args)
                except Exception as exc:  # noqa: BLE001
                    bad.append((idx, args, f"rec exception {exc}"))
                    continue
                if want != got:
                    bad.append((idx, args,
                                f"orig={want[1]:#x}{want[0]:016x} "
                                f"rec={got[1]:#x}{got[0]:016x}"))
            checks.append((f"{name} preserves the 128-bit result on "
                           f"{len(cases)} cases", not bad))
            for idx, args, detail in bad[:4]:
                print(f"  {name}#{idx} args={tuple(hex(a) for a in args)} {detail}")

    failed = sum(1 for _, ok in checks if not ok)
    for label, ok in checks:
        if not ok:
            print("FAIL " + label)
    print(f"round48 checks={len(checks)} failures={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
