"""
binrestore.disasm
=================
A thin wrapper around capstone that normalises raw output into one shape,
so the lifting layer never talks to capstone directly.

Normalisation matters because:
    * eax / ax / al all map to RAX -- one variable per real register instead
      of three spellings of the same thing
    * memory operands become base + index*scale + disp
    * instruction length and raw bytes are kept for cross references
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import capstone

from .loader import Image


_REG64 = {
    "eax": "RAX", "ebx": "RBX", "ecx": "RCX", "edx": "RDX",
    "esi": "RSI", "edi": "RDI", "ebp": "RBP", "esp": "RSP",
    "eip": "RIP",
    "ax": "RAX", "bx": "RBX", "cx": "RCX", "dx": "RDX",
    "si": "RSI", "di": "RDI", "bp": "RBP", "sp": "RSP",
    "al": "RAX", "bl": "RBX", "cl": "RCX", "dl": "RDX",
    "sil": "RSI", "dil": "RDI", "bpl": "RBP", "spl": "RSP",
    "ah": "RAX", "bh": "RBX", "ch": "RCX", "dh": "RDX",
    "rax": "RAX", "rbx": "RBX", "rcx": "RCX", "rdx": "RDX",
    "rsi": "RSI", "rdi": "RDI", "rbp": "RBP", "rsp": "RSP",
    "rip": "RIP",
}
for _i in range(8, 16):
    _REG64[f"r{_i}d"] = f"R{_i}"
    _REG64[f"r{_i}w"] = f"R{_i}"
    _REG64[f"r{_i}b"] = f"R{_i}"
    _REG64[f"r{_i}"] = f"R{_i}"

for _i in range(31):
    _REG64[f"x{_i}"] = f"X{_i}"
    _REG64[f"w{_i}"] = f"X{_i}"

WIDTH_OF_REG = {
    "al": 8, "bl": 8, "cl": 8, "dl": 8, "sil": 8, "dil": 8, "bpl": 8, "spl": 8,
    "ah": 8, "bh": 8, "ch": 8, "dh": 8, "r8b": 8, "r9b": 8, "r10b": 8, "r11b": 8,
    "r12b": 8, "r13b": 8, "r14b": 8, "r15b": 8, "w0": 32,
    "ax": 16, "bx": 16, "cx": 16, "dx": 16, "si": 16, "di": 16, "bp": 16, "sp": 16,
    "r8w": 16, "r9w": 16, "r10w": 16, "r11w": 16, "r12w": 16, "r13w": 16,
    "r14w": 16, "r15w": 16,
    "eax": 32, "ebx": 32, "ecx": 32, "edx": 32, "esi": 32, "edi": 32,
    "ebp": 32, "esp": 32, "r8d": 32, "r9d": 32, "r10d": 32, "r11d": 32,
    "r12d": 32, "r13d": 32, "r14d": 32, "r15d": 32,
}

RET_REG_X64 = "RAX"
STACK_REG = "RSP"
FRAME_REG = "RBP"


FOLDED_PREFIXES = ("notrack",)


def _bare_mnem(mnem: str) -> str:
    """Mnemonic without the CET prefix Capstone folds into it.

    A binary built with -fcf-protection spells an indirect branch
    notrack jmp. The branch is an ordinary indirect jump; leaving the prefix
    in the mnemonic made every consumer miss it, including the control-flow
    splitter, which then treated the dispatch as an ordinary fall through.
    lock and rep stay: the lifter reads them for their own meaning.
    """
    text = (mnem or "").lower()
    parts = text.split()
    if len(parts) > 1 and parts[0] in FOLDED_PREFIXES:
        return parts[-1]
    return text


def canon_reg(name: str, bits: int = 64) -> str:
    """Upper-case name of the register the operand really writes."""
    low = name.lower()
    if low in _REG64:
        return _REG64[low]
    return name.upper()


def reg_width(name: str) -> int:
    """Width in bits the register is normally written with."""
    return WIDTH_OF_REG.get(name.lower(), 64)


@dataclass
class MemRef:
    base: str = ""
    index: str = ""
    scale: int = 1
    disp: int = 0
    width: int = 64
    rip_relative: bool = False

    def describe(self) -> str:
        """Render the memory operand as base + index*scale + displacement."""
        parts = []
        if self.base:
            parts.append(self.base)
        if self.index:
            parts.append(f"{self.index}*{self.scale}" if self.scale != 1 else self.index)
        body = " + ".join(parts) if parts else ""
        if self.disp:
            if body:
                body += f" {'+' if self.disp > 0 else '-'} {abs(self.disp):#x}"
            else:
                body = f"{self.disp:#x}"
        return f"[{body}]"


@dataclass
class Operand:
    kind: str
    reg: str = ""
    imm: int = 0
    mem: Optional[MemRef] = None
    width: int = 64
    hi8: bool = False


@dataclass
class Insn:
    addr: int
    size: int
    mnem: str
    op_str: str
    raw: bytes
    ops: List[Operand] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)
    is_data: bool = False

    @property
    def end(self) -> int:
        """End address: one past the last byte of the instruction."""
        return self.addr + self.size

    def __str__(self):
        """Assembly form: address, mnemonic, operands."""
        return f"0x{self.addr:x}: {self.mnem:<8} {self.op_str}"


JCC_MNEMS = {
    "jo", "jno", "js", "jns", "je", "jz", "jne", "jnz", "jb", "jnae", "jc",
    "jnb", "jae", "jnc", "jbe", "jna", "ja", "jnbe", "jl", "jnge", "jge", "jnl",
    "jle", "jng", "jg", "jnle", "jp", "jpe", "jnp", "jpo", "jcxz", "jecxz",
}
COND_INVERSE = {
    "je": "!=", "jz": "!=", "jne": "==", "jnz": "==",
    "jb": ">=", "jnae": ">=", "jc": ">=", "jae": "<", "jnb": "<", "jnc": "<",
    "jbe": ">", "jna": ">", "ja": "<=", "jnbe": "<=",
    "jl": ">=", "jnge": ">=", "jge": "<", "jnl": "<",
    "jle": ">", "jng": ">", "jg": "<=", "jnle": "<=",
    "js": ">0", "jns": "<=0",
    "jo": "", "jno": "", "jp": "", "jnp": "",
}


class Disassembler:
    """Lazy disassembler with an instruction cache."""

    def __init__(self, image: Image):
        """Build a capstone handle for the image's architecture and mode."""
        self.image = image
        arch = capstone.CS_ARCH_X86
        if image.arch.startswith("arm64"):
            arch = capstone.CS_ARCH_ARM64
        elif image.arch.startswith("arm"):
            arch = capstone.CS_ARCH_ARM
        mode = capstone.CS_MODE_64 if image.bits == 64 else capstone.CS_MODE_32
        self._md = capstone.Cs(arch, mode)
        self._md.detail = True
        self._md.skipdata = True
        self._md_lite = capstone.Cs(arch, mode)
        self._md_lite.detail = False
        self._md_lite.skipdata = True
        self._cache: Dict[int, Insn] = {}
        self.arch = image.arch

    def decode_one(self, va: int) -> Optional[Insn]:
        """Decode one instruction at a VA, or None when it is not code."""
        if va in self._cache:
            return self._cache[va]
        if not self.image.is_executable(va):
            return None
        buf = self.image.read(va, 15)
        if not buf:
            return None
        for cs_insn in self._md.disasm(buf, va, count=1):
            insn = self._convert(cs_insn)
            if insn:
                self._cache[va] = insn
                return insn
        return None

    def decode_lite(self, va: int) -> Optional[Tuple[str, int, bool]]:
        """Decode one instruction without its operands.

        Returns (mnemonic, size, is_data). Discovery only needs to know where
        the instruction ends and whether the bytes are data rather than code, and
        building the operand list for every candidate costs more than the answer
        is worth. The handle carries the same skipdata setting as _md, so a
        byte sequence that is not code comes back as a pseudo instruction with
        is_data set, exactly as decode_one would report it.
        """
        if not self.image.is_executable(va):
            return None
        buf = self.image.read(va, 15)
        if not buf:
            return None
        for cs_insn in self._md_lite.disasm(buf, va, count=1):
            return (_bare_mnem(cs_insn.mnemonic), cs_insn.size, cs_insn.id == 0)
        return None

    def scan_direct_calls(self, data: bytes, base: int, tick=None,
                          chunk_size: int = 16384):
        """Yield direct call targets from an executable byte range.

        The scan streams fixed-size windows through a no-detail disassembler so
        neither the Capstone instruction array nor the operand cache grows with
        the section. A window that ends in the middle of an instruction resumes
        at the last complete instruction, preserving the same linear sweep as
        decoding one instruction at a time.
        """
        if not data:
            return
        total = len(data)
        pos = 0
        while pos < total:
            end = min(pos + chunk_size, total)
            buf = data[pos:end]
            last = None
            for addr, size, mnem, _ in self._md_lite.disasm_lite(buf, base + pos):
                last = addr + size
                if tick is not None:
                    tick()
                if mnem != "call" and mnem != "notrack call":
                    continue
                off = addr - base
                raw = data[off:off + size]
                if len(raw) >= 5 and raw[-5] == 0xE8:
                    rel = int.from_bytes(raw[-4:], "little", signed=True)
                    yield addr + size + rel
            if last is None:
                pos += 1
            else:
                pos = last - base

    def decode_range(self, start: int, size: int) -> List[Insn]:
        """Decode a byte range, stopping at the first bad byte."""
        buf = self.image.read(start, size)
        if not buf:
            return []
        out: List[Insn] = []
        for cs_insn in self._md.disasm(buf, start):
            insn = self._convert(cs_insn)
            if insn:
                self._cache[insn.addr] = insn
                out.append(insn)
        return out

    def _convert(self, cs_insn) -> Optional[Insn]:
        """Translate a capstone instruction into the local Operand/Insn form."""
        try:
            ops: List[Operand] = []
            for op in cs_insn.operands:
                if op.type == capstone.x86.X86_OP_REG:
                    name = cs_insn.reg_name(op.reg)
                    ops.append(Operand(
                        kind="reg", reg=canon_reg(name),
                        width=reg_width(name) or 64,
                        hi8=name.lower() in ("ah", "bh", "ch", "dh"),
                    ))
                elif op.type == capstone.x86.X86_OP_IMM:
                    ops.append(Operand(kind="imm", imm=op.imm, width=op.size * 8 or 64))
                elif op.type == capstone.x86.X86_OP_MEM:
                    base = cs_insn.reg_name(op.mem.base) if op.mem.base else ""
                    index = cs_insn.reg_name(op.mem.index) if op.mem.index else ""
                    mem = MemRef(
                        base=canon_reg(base) if base else "",
                        index=canon_reg(index) if index else "",
                        scale=op.mem.scale or 1,
                        disp=op.mem.disp,
                        width=(op.size or 8) * 8,
                        rip_relative=(canon_reg(base) == "RIP") if base else False,
                    )
                    ops.append(Operand(kind="mem", mem=mem, width=mem.width))
            groups = []
            try:
                for g in cs_insn.groups:
                    groups.append(cs_insn.group_name(g))
            except MemoryError:
                raise
            except Exception:
                pass
            return Insn(
                addr=cs_insn.address,
                size=cs_insn.size,
                mnem=_bare_mnem(cs_insn.mnemonic),
                op_str=cs_insn.op_str,
                raw=bytes(cs_insn.bytes),
                ops=ops,
                groups=groups,
                is_data=(cs_insn.id == 0),
            )
        except MemoryError:
            raise
        except Exception:
            return Insn(
                addr=cs_insn.address,
                size=cs_insn.size,
                mnem=_bare_mnem(cs_insn.mnemonic),
                op_str=cs_insn.op_str,
                raw=bytes(cs_insn.bytes),
                ops=[],
                is_data=(cs_insn.id == 0),
            )

    def is_terminator(self, insn: Insn) -> bool:
        """True for instructions that end a basic block."""
        m = insn.mnem
        return m in ("ret", "retf", "iret", "jmp", "ljmp", "hlt", "ud2") or m in JCC_MNEMS

    def branch_target(self, insn: Insn) -> Optional[int]:
        """Target address of a direct jump or call."""
        if insn.mnem in JCC_MNEMS or insn.mnem in ("jmp", "call"):
            if insn.ops and insn.ops[0].kind == "imm":
                return insn.ops[0].imm
        return None


PADDING = {0xCC, 0x90, 0x00, 0x66}
