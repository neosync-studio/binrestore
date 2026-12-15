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
from typing import Dict, List, Optional, Tuple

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
    signed: bool = True
    index_addr: int = 0
    confidence: str = "exact"

    @property
    def count(self) -> int:
        """Number of entries the table covers."""
        return len(self.targets)

    @property
    def site(self) -> int:
        """Address of the indirect jump that performs the dispatch."""
        return self.jmp_addr

    @property
    def index(self) -> str:
        """Register that carries the case index when the dispatch starts."""
        return self.index_reg

    @property
    def entry_size(self) -> int:
        """Width in bytes of one table entry."""
        return self.entry_width

    @property
    def cases(self) -> int:
        """Number of dispatch arms; same as `count`."""
        return len(self.targets)


NOT_A_WRITE = frozenset({
    "cmp", "test", "push", "pop", "jmp", "call", "nop", "hlt", "ret",
    "bt", "bts", "btr", "btc", "ucomiss", "ucomisd", "comiss", "comisd",
    "ptest", "prefetch", "prefetchnta", "prefetcht0",
})

MAX_CASES = 65536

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
    The guard then names a different register than the table load, and gcc
    compares a global or a frame slot directly (`cmp [rip+x], 4`). Follow
    register, frame-slot and global copies inside the same linear window, but
    do not cross a branch; this is deliberately weaker than a general
    data-flow pass. `MAX_CASES` bounds how many entries one guard may claim:
    a misread compare must not make the reader fetch megabytes of image data.
    """
    window = sorted((i for i in insns if i.addr < addr), key=lambda i: i.addr)[-64:]
    group = _value_groups(window)
    index = _group_key(group, parent(reg))
    for insn in reversed(window):
        mnem = (insn.mnem or "").lower()
        if mnem not in ("cmp", "sub", "and"):
            continue
        if len(insn.ops) < 2 or insn.ops[1].kind != "imm":
            continue
        key = _operand_key(insn, insn.ops[0])
        if key is None or _group_key(group, key) != index:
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


def _slot_key(mem, end: int) -> Optional[str]:
    """Name a memory location whose value is tracked through copies."""
    if mem.index:
        return None
    if mem.rip_relative:
        return "@%x" % (end + mem.disp)
    if mem.base and parent(mem.base) in ("RBP", "RSP"):
        return "@%s%+d" % (parent(mem.base), mem.disp)
    return None


def _operand_key(insn: Insn, op) -> Optional[str]:
    """Group key of an operand: its register, or the slot or global it reads."""
    if op.kind == "reg":
        return parent(op.reg)
    if op.kind == "mem" and op.mem is not None:
        return _slot_key(op.mem, insn.end)
    return None


def _value_groups(insns: List[Insn]) -> Dict[str, str]:
    """Union copies of a value through registers, frame slots and globals."""
    group: Dict[str, str] = {}

    def find(name: str) -> str:
        """Representative of one value group."""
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
        if mnem not in ("mov", "lea", "movzx", "movsx", "movsxd") or len(insn.ops) < 2:
            continue
        dst, src = insn.ops[0], insn.ops[1]
        if dst.kind == "reg":
            dst_reg = parent(dst.reg)
            if src.kind == "reg":
                if mnem == "lea":
                    continue
                union(dst_reg, parent(src.reg))
            elif src.kind == "mem" and src.mem is not None:
                if mnem == "lea" and src.mem.rip_relative:
                    continue
                key = _slot_key(src.mem, insn.end)
                if key is not None:
                    union(dst_reg, key)
        elif dst.kind == "mem" and dst.mem is not None and src.kind == "reg":
            key = _slot_key(dst.mem, insn.end)
            if key is not None:
                union(parent(src.reg), key)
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


def _load_write(insns: List[Insn], addr: int, reg: str) -> Optional[Insn]:
    """The instruction that produced `reg` at `addr`, looking through widening."""
    insn = _last_write(insns, addr, reg)
    if insn is None:
        return None
    mnem = (insn.mnem or "").lower()
    if mnem in ("cdqe", "cwde"):
        return _last_write(insns, insn.addr, reg)
    if mnem in ("movsxd", "movsx") and len(insn.ops) >= 2 and insn.ops[1].kind == "reg":
        return _last_write(insns, insn.addr, parent(insn.ops[1].reg))
    return insn


def _scaled_index(insns: List[Insn], addr: int,
                  reg: str) -> Optional[Tuple[str, int, int]]:
    """Recover `reg = index * scale` from the instruction that defined it.

    gcc indexes a table by first scaling the case value with a bare `lea`
    (`lea rdx, [rax*4]`) or a shift, then adding the table base inside the
    load. Returns the unscaled register, the scale and the defining address.
    """
    insn = _last_write(insns, addr, reg)
    if insn is None:
        return None
    mnem = (insn.mnem or "").lower()
    if mnem == "lea" and len(insn.ops) >= 2 and insn.ops[1].kind == "mem":
        mem = insn.ops[1].mem
        if (mem is not None and mem.index and not mem.base and mem.disp == 0
                and mem.scale in (2, 4, 8)):
            return parent(mem.index), mem.scale, insn.addr
        return None
    if mnem in ("shl", "sal") and len(insn.ops) >= 2 and insn.ops[1].kind == "imm":
        shift = insn.ops[1].imm
        if shift in (1, 2, 3):
            return parent(insn.ops[0].reg), 1 << shift, insn.addr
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
        load = _load_write(insns, add.addr, offset_reg)
        if load is None or (load.mnem or "").lower() not in ("movsxd", "movslq", "mov"):
            continue
        if len(load.ops) < 2 or load.ops[1].kind != "mem" or load.ops[1].mem is None:
            continue
        mem = load.ops[1].mem
        if not mem.index or not mem.base:
            continue
        signed = (load.mnem or "").lower() in ("movsxd", "movslq")
        index_addr = 0
        if mem.scale == 1:
            base = _value_of(insns, load.addr, parent(mem.index))
            scaled = _scaled_index(insns, load.addr, parent(mem.base))
            if base is None or scaled is None:
                continue
            index_reg, width, index_addr = scaled
            other = pair[0] if pair[1] == offset_reg else pair[1]
            add_base = _value_of(insns, add.addr, other)
            if add_base is not None:
                base = add_base
            signed = True
        else:
            base_reg = parent(mem.base)
            if base_reg == offset_reg or mem.scale not in (2, 4, 8):
                continue
            base = _value_of(insns, load.addr, base_reg)
            if base is None:
                continue
            index_reg = parent(mem.index)
            width = mem.scale
        table_at = base + mem.disp
        if not _readonly_table(image, table_at):
            continue
        count = _case_count(insns, load.addr, index_reg)
        if count is None:
            continue
        targets = _entries(image, table_at, count, width, base)
        if targets is None or not _plausible(image, targets):
            continue
        confidence = "exact" if all(image.is_executable(t) for t in targets) else "partial"
        return JumpTable(base=table_at, targets=targets, index_reg=index_reg,
                         load_addr=load.addr, jmp_addr=jmp.addr,
                         entry_width=width, relative=True, signed=signed,
                         index_addr=index_addr, confidence=confidence)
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
    confidence = "exact" if all(image.is_executable(t) for t in targets) else "partial"
    return JumpTable(base=base, targets=targets, index_reg=index_reg,
                     load_addr=jmp.addr, jmp_addr=jmp.addr,
                     entry_width=mem.scale, relative=mem.scale == 4,
                     signed=mem.scale == 4, confidence=confidence)
