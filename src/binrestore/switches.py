"""
binrestore.switches
===================
Recover the dense `switch` dispatch.

MSVC and clang agree on the shape: one compare against the top case, an
unsigned jump past the table, a load of a 32-bit offset, an add of the table
base and an indirect jump. The table itself lives in `.rdata` and holds offsets
relative to its own base, which is why the emitted code adds the base back
before jumping -- a 64-bit absolute table would not need that.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from .disasm import Insn, canon_reg
from .loader import Image


@dataclass
class JumpTable:
    """One recovered dispatch: where the table is, how many entries, where they lead."""

    base: int
    targets: List[int]
    index_reg: str
    load_addr: int
    jmp_addr: int
    entry_width: int = 4
    relative: bool = True

    @property
    def count(self) -> int:
        """Number of entries the table covers."""
        return len(self.targets)


NOT_A_WRITE = frozenset({
    "cmp", "test", "push", "pop", "jmp", "call", "nop", "hlt", "ret",
    "bt", "bts", "btr", "btc", "ucomiss", "ucomisd", "comiss", "comisd",
    "ptest", "prefetch", "prefetchnta", "prefetcht0",
})

MAX_CASES = 4096

_ALIAS = {
    "eax": "RAX", "ax": "RAX", "al": "RAX", "ah": "RAX",
    "ebx": "RBX", "bx": "RBX", "bl": "RBX", "bh": "RBX",
    "ecx": "RCX", "cx": "RCX", "cl": "RCX", "ch": "RCX",
    "edx": "RDX", "dx": "RDX", "dl": "RDX", "dh": "RDX",
    "esi": "RSI", "si": "RSI", "sil": "RSI",
    "edi": "RDI", "di": "RDI", "dil": "RDI",
    "ebp": "RBP", "bp": "RBP", "bpl": "RBP",
    "esp": "RSP", "sp": "RSP", "spl": "RSP",
}

_SUBWORD = re.compile(r"^(r(?:[89]|1[0-5]))(d|w|b)$")


def parent(reg: str) -> str:
    """64-bit register a narrower name belongs to: `eax` -> `RAX`, `r8d` -> `R8`."""
    low = (reg or "").lower()
    if low in _ALIAS:
        return _ALIAS[low]
    match = _SUBWORD.match(low)
    if match:
        return match.group(1).upper()
    return canon_reg(reg)


def _writes(insn: Insn, reg: str) -> bool:
    """Does this instruction write any part of the 64-bit register `reg`?"""
    if not insn.ops:
        return False
    first = insn.ops[0]
    if first.kind != "reg" or parent(first.reg) != reg:
        return False
    return (insn.mnem or "").lower() not in NOT_A_WRITE


def _last_write(insns: List[Insn], addr: int, reg: str) -> Optional[Insn]:
    """The last instruction before `addr` that writes `reg`.

    The list is in decode order, not address order, while a function is still
    being discovered, so this scans everything before `addr` instead of
    stopping at the first instruction past it.
    """
    found = None
    for insn in insns:
        if insn.addr >= addr:
            continue
        if not _writes(insn, reg):
            continue
        if found is None or insn.addr > found.addr:
            found = insn
    return found


def _value_of(insns: List[Insn], addr: int, reg: str) -> Optional[int]:
    """Absolute address the register holds at `addr`, when a lea/mov put it there."""
    depth = 0
    cur = addr
    while depth < 3:
        depth += 1
        insn = _last_write(insns, cur, reg)
        if insn is None:
            return None
        m = (insn.mnem or "").lower()
        if m in ("lea", "mov", "movabs") and len(insn.ops) == 2:
            src = insn.ops[1]
            if src.kind == "imm":
                return src.imm
            if src.kind == "mem" and src.mem is not None and src.mem.rip_relative:
                return insn.end + src.mem.disp
            return None
        if m == "add" and len(insn.ops) == 2 and insn.ops[1].kind == "imm":
            inner = _value_of(insns, insn.addr, reg)
            return None if inner is None else inner + insn.ops[1].imm
        return None
    return None


def _case_count(insns: List[Insn], addr: int, reg: str) -> Optional[int]:
    """Entries implied by the guard on the dispatch index.

    Two guards bound a table index. `switch (x)` where `x` is a comparison
    result compiles to `cmp idx, n` and a jump past the table for anything
    above it. `switch (x & 7)` needs no compare at all -- the mask is already
    the bound, so clang and gcc emit `and idx, 7` and index straight into an
    eight-entry table. Only a mask of the form 2^k - 1 describes a dense table;
    any other `and` leaves a sparse index whose table size cannot be read off
    the instruction, and guessing it would invent cases.

    Optimised code often copies the index through a temporary register or a
    stack slot before the compare (`mov [rbp-0x10], rax; mov rcx, [rbp-0x10]`).
    The guard then names a different register than the table load. Follow
    register and frame-slot copies inside the same linear window, but do not
    cross a branch; this is deliberately weaker than a general data-flow pass.
    """
    window = sorted((i for i in insns if i.addr < addr), key=lambda i: i.addr)[-64:]
    group = _value_groups(window)
    index = _group_key(group, parent(reg))
    for insn in reversed(window):
        mnem = (insn.mnem or "").lower()
        if mnem not in ("cmp", "sub", "and"):
            continue
        if len(insn.ops) < 2 or insn.ops[0].kind != "reg" or insn.ops[1].kind != "imm":
            continue
        if _group_key(group, parent(insn.ops[0].reg)) != index:
            continue
        bound = insn.ops[1].imm
        if mnem == "and" and (bound < 1 or bound & (bound + 1)):
            return None
        count = bound + 1
        if 1 < count <= MAX_CASES:
            return count
        return None
    return None


def _group_key(group: Dict[str, str], reg: str) -> str:
    """Find the representative of a register in a small copy group."""
    seen = set()
    cur = reg
    while cur in group and cur not in seen:
        seen.add(cur)
        cur = group[cur]
    return cur


def _value_groups(insns: List[Insn]) -> Dict[str, str]:
    """Union copies of a value through registers and simple frame slots."""
    group: Dict[str, str] = {}
    slot_owner: Dict[tuple, str] = {}

    def find(name: str) -> str:
        """Representative of one register or slot group."""
        cur = name
        while cur in group and group[cur] != cur:
            cur = group[cur]
        return cur

    def union(left: str, right: str) -> None:
        """Merge two value groups."""
        a, b = find(left), find(right)
        if a != b:
            group[b] = a

    for insn in insns:
        mnem = (insn.mnem or "").lower()
        if mnem not in ("mov", "lea") or len(insn.ops) < 2:
            continue
        dst, src = insn.ops[0], insn.ops[1]
        if dst.kind == "reg":
            dst_reg = parent(dst.reg)
            if src.kind == "reg":
                union(dst_reg, parent(src.reg))
            elif (src.kind == "mem" and src.mem is not None
                  and not src.mem.index and src.mem.base
                  and parent(src.mem.base) in ("RBP", "RSP")):
                key = (parent(src.mem.base), src.mem.disp)
                owner = slot_owner.setdefault(key, dst_reg)
                union(dst_reg, owner)
        elif (dst.kind == "mem" and dst.mem is not None
              and not dst.mem.index and dst.mem.base
              and parent(dst.mem.base) in ("RBP", "RSP")
              and src.kind == "reg"):
            key = (parent(dst.mem.base), dst.mem.disp)
            owner = slot_owner.setdefault(key, parent(src.reg))
            union(owner, parent(src.reg))
    return group


def _entries(image: Image, read_at: int, count: int, width: int,
             base: int) -> Optional[List[int]]:
    """Read `count` table entries at `read_at`, each an offset from `base`."""
    raw = image.read(read_at, count * width)
    if raw is None or len(raw) < count * width:
        return None
    out: List[int] = []
    for i in range(count):
        chunk = raw[i * width:(i + 1) * width]
        value = int.from_bytes(chunk, "little", signed=False)
        target = base + value
        if not image.is_executable(target):
            signed = int.from_bytes(chunk, "little", signed=True)
            alt = base + signed
            if image.is_executable(alt):
                target = alt
        out.append(target)
    return out


def _plausible(image: Image, targets: List[int]) -> bool:
    """A real dispatch lands mostly inside executable code."""
    if len(set(targets)) < 2:
        return False
    good = sum(1 for t in targets if image.is_executable(t))
    return good * 10 >= len(targets) * 9


def _readonly_table(image: Image, table_at: int) -> bool:
    """Only trust a table in a mapped, non-writable section."""
    section = image.section_of(table_at)
    return bool(section and not section.writable)


def bare_mnem(mnem: str) -> str:
    """Mnemonic without the legacy prefixes Capstone folds into it.

    A CET-enabled binary spells an indirect jump `notrack jmp`, and a `lock`
    prefix reaches the mnemonic the same way. Every dispatch check wants the
    instruction itself, not the prefix.
    """
    parts = (mnem or "").lower().split()
    return parts[-1] if parts else ""


def resolve(insns: List[Insn], jmp: Insn, image: Image) -> Optional[JumpTable]:
    """Recover the jump table behind an indirect `jmp`, or None when it is not one."""
    if bare_mnem(jmp.mnem) not in ("jmp", "ljmp") or not jmp.ops:
        return None
    op = jmp.ops[0]

    if op.kind == "reg":
        return _resolve_relative(insns, jmp, parent(op.reg), image)
    if op.kind == "mem" and op.mem is not None:
        return _resolve_absolute(insns, jmp, image)
    return None


def _resolve_relative(insns: List[Insn], jmp: Insn, reg: str,
                      image: Image) -> Optional[JumpTable]:
    """`mov t, [base + idx*w + disp]; add base, t; jmp base` -- offsets, not addresses."""
    add = _last_write(insns, jmp.addr, reg)
    if add is None or (add.mnem or "").lower() != "add" or len(add.ops) < 2:
        return None
    if add.ops[0].kind != "reg" or add.ops[1].kind != "reg":
        return None
    pair = (parent(add.ops[0].reg), parent(add.ops[1].reg))
    if reg not in pair:
        return None
    for offset_reg in pair:
        load = _last_write(insns, add.addr, offset_reg)
        if load is None or (load.mnem or "").lower() not in ("movsxd", "movslq", "mov"):
            continue
        if len(load.ops) < 2 or load.ops[1].kind != "mem" or load.ops[1].mem is None:
            continue
        mem = load.ops[1].mem
        if not mem.index or mem.scale not in (2, 4, 8) or not mem.base:
            continue
        base_reg = parent(mem.base)
        if base_reg == offset_reg:
            continue
        width = mem.scale
        base = _value_of(insns, load.addr, base_reg)
        if base is None:
            continue
        table_at = base + mem.disp
        if not _readonly_table(image, table_at):
            continue
        index_reg = parent(mem.index)
        count = _case_count(insns, load.addr, index_reg)
        if count is None:
            continue
        targets = _entries(image, table_at, count, width, base)
        if targets is None or not _plausible(image, targets):
            continue
        return JumpTable(base=table_at, targets=targets, index_reg=index_reg,
                         load_addr=load.addr, jmp_addr=jmp.addr,
                         entry_width=width, relative=True)
    return None


def _resolve_absolute(insns: List[Insn], jmp: Insn, image: Image) -> Optional[JumpTable]:
    """`jmp [base + idx*8]` -- the table holds absolute addresses."""
    mem = jmp.ops[0].mem
    if mem is None or not mem.index or mem.scale not in (4, 8):
        return None
    base = None
    if mem.base:
        base = _value_of(insns, jmp.addr, parent(mem.base))
    if base is None and mem.rip_relative:
        base = jmp.end + mem.disp
    if base is None:
        return None
    table_at = base + mem.disp
    if not _readonly_table(image, table_at):
        return None
    index_reg = parent(mem.index)
    count = _case_count(insns, jmp.addr, index_reg)
    if count is None:
        return None
    if mem.scale == 4:
        targets = _entries(image, table_at, count, 4, base)
    else:
        raw = image.read(table_at, count * 8)
        if raw is None or len(raw) < count * 8:
            return None
        targets = [int.from_bytes(raw[i * 8:(i + 1) * 8], "little") for i in range(count)]
    if targets is None or not _plausible(image, targets):
        return None
    return JumpTable(base=base, targets=targets, index_reg=index_reg,
                     load_addr=jmp.addr, jmp_addr=jmp.addr,
                     entry_width=mem.scale, relative=mem.scale == 4)
