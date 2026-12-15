"""
Jump-table recovery: the gcc `base=Reg` layout and guard-matching gaps.

Three shapes are exercised with synthetic instruction streams and a stub
image, so the checks do not depend on a compiler being installed:

1. gcc -O0 -fPIC: the case index is scaled by a bare `lea` into a temporary,
   the load adds the table base from another register with scale 1, the
   32-bit offset is sign-extended by `cdqe`, the base is added back and the
   dispatch is `jmp rax`. The guard compares a frame slot, not a register.
   The table has 20000 entries, which used to be rejected twice over: the
   layout was unknown and MAX_CASES was 4096.
2. clang: the guard compares a global directly (`cmp dword ptr [rip+x], 4`)
   and the index was loaded from that same global a few instructions later.
3. clang: the index is zero-extended into the dispatch register by `movzx`,
   so the guard names the narrower source register (`cmp r9b, 0x48`) while
   the table load uses the widened copy.

The negative checks make sure a guard that cannot be tied to the index --
dropping the `movzx`, or loading the index from a different global -- still
returns None instead of inventing a table.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore import switches as sw
from binrestore.disasm import Insn, MemRef, Operand

TEXT_LO = 0x1000
TEXT_HI = 0x2000
TABLE_AT = 0x2000
SLOT_GLOBAL = 0x3000
OTHER_GLOBAL = 0x3100


class StubSection:
    """One section of the stub image; only writability matters here."""

    def __init__(self, writable: bool):
        self.writable = writable


class StubImage:
    """Minimal image surface switches.resolve touches."""

    def __init__(self, table: bytes):
        self.table = table
        self.text = StubSection(writable=False)
        self.ro = StubSection(writable=False)

    def read(self, addr: int, size: int):
        if TABLE_AT <= addr < TABLE_AT + len(self.table):
            start = addr - TABLE_AT
            return self.table[start:start + size]
        return None

    def section_of(self, addr: int):
        if TEXT_LO <= addr < TABLE_AT:
            return self.text
        if TABLE_AT <= addr < SLOT_GLOBAL:
            return self.ro
        return None

    def is_executable(self, addr: int) -> bool:
        return TEXT_LO <= addr < TEXT_HI


def reg(name: str, width: int = 64) -> Operand:
    """Register operand."""
    return Operand(kind="reg", reg=name, width=width)


def imm(value: int, width: int = 32) -> Operand:
    """Immediate operand."""
    return Operand(kind="imm", imm=value, width=width)


def mem(base: str = "", index: str = "", scale: int = 1, disp: int = 0,
        rip: bool = False, width: int = 32) -> Operand:
    """Memory operand; `rip` marks an address relative to the next instruction."""
    return Operand(kind="mem", width=width,
                   mem=MemRef(base=base, index=index, scale=scale, disp=disp,
                              width=width, rip_relative=rip))


def insn(addr: int, size: int, mnem: str, *ops: Operand) -> Insn:
    """One decoded instruction."""
    return Insn(addr=addr, size=size, mnem=mnem, op_str="", raw=b"", ops=list(ops))


def rip_to(addr: int, size: int, target: int, width: int = 64) -> Operand:
    """RIP-relative memory operand reaching `target` from an instruction at `addr`."""
    return mem(base="RIP", disp=target - (addr + size), rip=True, width=width)


def table_bytes(targets):
    """Encode relative offsets for `targets`, each stored as a signed 32-bit value."""
    return b"".join(
        (t - TABLE_AT).to_bytes(4, "little", signed=True) for t in targets
    )


def gcc_shape(guard: int) -> list:
    """gcc -O0 -fPIC switch: `lea idx*4` -> load -> cdqe -> add base -> jmp."""
    return [
        insn(0x1000, 1, "push", reg("RBP")),
        insn(0x1001, 3, "mov", reg("RBP"), reg("RSP")),
        insn(0x1004, 7, "mov", mem(base="RBP", disp=-4), reg("RDI", 32)),
        insn(0x100b, 7, "cmp", mem(base="RBP", disp=-4), imm(guard)),
        insn(0x1012, 6, "ja", imm(0x1fff)),
        insn(0x1018, 3, "mov", reg("RAX", 32), mem(base="RBP", disp=-4)),
        insn(0x101b, 4, "lea", reg("RDX"), mem(index="RAX", scale=4)),
        insn(0x101f, 7, "lea", reg("RAX"), rip_to(0x101f, 7, TABLE_AT)),
        insn(0x1026, 3, "mov", reg("RAX", 32), mem(base="RDX", index="RAX")),
        insn(0x1029, 1, "cdqe"),
        insn(0x102a, 7, "lea", reg("RDX"), rip_to(0x102a, 7, TABLE_AT)),
        insn(0x1031, 3, "add", reg("RAX"), reg("RDX")),
        insn(0x1034, 2, "jmp", reg("RAX")),
    ]


def global_guard_shape(index_from: int = SLOT_GLOBAL) -> list:
    """clang switch guarded on a global, index reloaded from the same global."""
    return [
        insn(0x1000, 7, "cmp", rip_to(0x1000, 7, SLOT_GLOBAL, 32), imm(4)),
        insn(0x1007, 2, "ja", imm(0x10f0)),
        insn(0x1009, 7, "lea", reg("RDX"), rip_to(0x1009, 7, TABLE_AT)),
        insn(0x1010, 6, "mov", reg("RAX", 32), rip_to(0x1010, 6, index_from, 32)),
        insn(0x1016, 4, "movsxd", reg("RAX"), mem(base="RDX", index="RAX", scale=4)),
        insn(0x101a, 3, "add", reg("RAX"), reg("RDX")),
        insn(0x101d, 2, "jmp", reg("RAX")),
    ]


def movzx_shape() -> list:
    """clang switch whose guard names the narrow register widened by movzx."""
    return [
        insn(0x1000, 3, "lea", reg("R9", 32), mem(base="RDX", disp=-0x30)),
        insn(0x1003, 4, "cmp", reg("R9B", 8), imm(0x48)),
        insn(0x1007, 2, "ja", imm(0x10f0)),
        insn(0x1009, 4, "movzx", reg("R8", 32), reg("R9", 8)),
        insn(0x100d, 7, "lea", reg("RBX"), rip_to(0x100d, 7, TABLE_AT)),
        insn(0x1014, 5, "movsxd", reg("R8"), mem(base="RBX", index="R8", scale=4)),
        insn(0x1019, 3, "add", reg("R8"), reg("RBX")),
        insn(0x101c, 2, "jmp", reg("R8")),
    ]


def main() -> int:
    """Run every check and report the count."""
    checks = []

    cases = 20000
    targets = [0x1100 + (i % 32) for i in range(cases)]
    image = StubImage(table_bytes(targets))
    insns = gcc_shape(cases - 1)
    table = sw.resolve(insns, insns[-1], image)
    checks.append(("gcc shape resolves", table is not None))
    if table is not None:
        checks.append(("20000 cases are kept", table.count == cases))
        checks.append(("all targets map back", table.targets == targets))
        checks.append(("site is the indirect jump", table.site == 0x1034))
        checks.append(("base is the table address", table.base == TABLE_AT))
        checks.append(("index is the unscaled register", table.index == "RAX"))
        checks.append(("index_addr points at the scaling lea", table.index_addr == 0x101b))
        checks.append(("entry size is 4", table.entry_size == 4))
        checks.append(("offsets are signed and relative",
                       table.signed and table.relative))
        checks.append(("confidence is exact", table.confidence == "exact"))
        checks.append(("MAX_CASES admits 20000", sw.MAX_CASES >= cases))

    five = [0x1200, 0x1210, 0x1220, 0x1230, 0x1240]
    image_g = StubImage(table_bytes(five))
    insns_g = global_guard_shape()
    table_g = sw.resolve(insns_g, insns_g[-1], image_g)
    checks.append(("global-slot guard resolves", table_g is not None))
    if table_g is not None:
        checks.append(("global-slot guard count is 5", table_g.count == 5))
        checks.append(("global-slot guard targets match", table_g.targets == five))
        checks.append(("global-slot guard index is RAX", table_g.index_reg == "RAX"))
        checks.append(("global-slot guard has no index_addr", table_g.index_addr == 0))

    insns_g_bad = global_guard_shape(index_from=OTHER_GLOBAL)
    checks.append(("a foreign global does not match the guard",
                   sw.resolve(insns_g_bad, insns_g_bad[-1], image_g) is None))

    wide = [0x1300 + (i % 8) for i in range(73)]
    image_z = StubImage(table_bytes(wide))
    insns_z = movzx_shape()
    table_z = sw.resolve(insns_z, insns_z[-1], image_z)
    checks.append(("movzx guard resolves", table_z is not None))
    if table_z is not None:
        checks.append(("movzx guard count is 73", table_z.count == 73))
        checks.append(("movzx guard targets match", table_z.targets == wide))
        checks.append(("movzx guard index is R8", table_z.index_reg == "R8"))

    no_movzx = [i for i in insns_z if i.mnem != "movzx"]
    checks.append(("without movzx the guard is unmatched",
                   sw.resolve(no_movzx, no_movzx[-1], image_z) is None))

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())