"""
binrestore.funcs
================
Function discovery.

Strategy, strongest evidence first:
  1. symbol / export tables      -> names and exact addresses
  2. entry point                 -> always a function
  3. recursive descent over call targets -> recovers internal functions
  4. prologue heuristic scan     -> catches what the previous passes missed

This way a stripped release build still yields most real function boundaries.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .disasm import JCC_MNEMS, Disassembler, Insn, PADDING
from .loader import Image
from .naming import c_ident
from .switches import resolve

MAX_INSNS = 500000
DEADLINE_STRIDE = 64


class DiscoveryTimeout(TimeoutError):
    """Raised when function discovery runs past the caller's budget."""


@dataclass
class Function:
    start: int
    name: str
    display_name: str = ""
    insns: List[Insn] = field(default_factory=list)
    calls: List[Tuple[int, int]] = field(default_factory=list)
    kind: str = "func"
    guess: bool = False
    truncated: bool = False

    @property
    def end(self) -> int:
        """End address of the function, from its last instruction."""
        return self.insns[-1].end if self.insns else self.start

    @property
    def size(self) -> int:
        """Byte length of the function."""
        return self.end - self.start

    def __repr__(self):
        """Debug form: name, start address and instruction count."""
        return f"<Function {self.name} @0x{self.start:x} {len(self.insns)} insn>"


class FunctionFinder:
    def __init__(self, image: Image, dis: Disassembler):
        """Start a finder for one image; nothing is claimed yet."""
        self.image = image
        self.dis = dis
        self.claimed: Set[int] = set()
        self.functions: Dict[int, Function] = {}
        self._call_targets: Set[int] = set()
        self._symbol_starts: Set[int] = set()
        self.deadline: Optional[float] = None
        self._steps = 0

    def _tick(self) -> None:
        """Count one step and stop the scan once the budget is gone."""
        if self.deadline is None:
            return
        self._steps += 1
        if self._steps % DEADLINE_STRIDE:
            return
        if time.time() > self.deadline:
            self._steps = 0
            raise DiscoveryTimeout("timeout exceeded during function discovery")

    def discover(self, max_funcs: int = 4000, heuristics: bool = True) -> List[Function]:
        """Run every discovery pass and return the functions in address order."""
        self._symbol_starts = {
            addr for addr in self.image.symbols
            if self.image.is_executable(addr)
        }
        self._symbol_starts.update(
            addr for addr in self.image.exports
            if self.image.is_executable(addr)
        )
        seeds = self._collect_seeds()
        for addr, name, kind in seeds:
            self._tick()
            if len(self.functions) >= max_funcs:
                break
            self._descend(addr, name, kind)

        if heuristics:
            for target in sorted(self._call_targets):
                self._tick()
                if len(self.functions) >= max_funcs:
                    break
                if target in self.functions or not self.image.is_executable(target):
                    continue
                self._descend(target, "", "func", guess=True)

            for start in self._prologue_scan():
                self._tick()
                if len(self.functions) >= max_funcs:
                    break
                if start in self.functions or start in self.claimed:
                    continue
                self._descend(start, "", "func", guess=True)

        return sorted(self.functions.values(), key=lambda f: f.start)

    def _collect_seeds(self) -> List[Tuple[int, str, str]]:
        """Collect starting points: symbols, exports, entry point, call targets."""
        seeds: Dict[int, Tuple[int, str, str]] = {}

        for addr, name in self.image.symbols.items():
            if self.image.is_executable(addr):
                seeds[addr] = (addr, name, "func")
        for addr, name in self.image.exports.items():
            if self.image.is_executable(addr):
                seeds[addr] = (addr, name, "func")

        entry = self.image.entry
        if entry and self.image.is_executable(entry):
            name = self.image.symbols.get(entry) or self.image.exports.get(entry)
            if not name:
                name = "entry" if not self.image.is_dll else "DllMain"
            seeds.setdefault(entry, (entry, name, "func"))

        return sorted(seeds.values(), key=lambda t: t[0])

    def _descend(self, start: int, name: str, kind: str, guess: bool = False) -> Optional[Function]:
        """Walk from one seed, following calls and fall-through, recording one function."""
        if start in self.functions or not self.image.is_executable(start):
            return None

        fn = Function(start=start, name=c_ident(name or "", f"sub_{start:x}"),
                      display_name=self.image.display_name_at(start) or name or f"sub_{start:x}",
                      kind=kind, guess=guess)
        worklist: List[int] = [start]

        while worklist:
            addr = worklist.pop()
            while True:
                if addr != start and addr in self._symbol_starts:
                    break
                if addr in self.claimed:
                    break
                insn = self.dis.decode_one(addr)
                if insn is None:
                    break
                if insn.mnem == "int3" and self._padding_ahead(addr, 2):
                    break

                self.claimed.add(addr)
                fn.insns.append(insn)
                self._tick()

                m = insn.mnem
                if m == "call":
                    target = self.dis.branch_target(insn)
                    if target is not None:
                        fn.calls.append((insn.addr, target))
                        if self.image.is_executable(target) and target not in self.claimed:
                            self._call_targets.add(target)
                    addr = insn.end
                    if len(fn.insns) > MAX_INSNS:
                        fn.truncated = True
                        worklist.clear()
                        break
                    continue

                if m in JCC_MNEMS:
                    target = self.dis.branch_target(insn)
                    if target is not None and self.image.is_executable(target):
                        worklist.append(target)
                    addr = insn.end
                    if len(fn.insns) > MAX_INSNS:
                        fn.truncated = True
                        worklist.clear()
                        break
                    continue

                if m in ("jmp", "ljmp"):
                    target = self.dis.branch_target(insn)
                    if target is not None:
                        if abs(target - insn.addr) < 0x10000 \
                                and self.image.is_executable(target) \
                                and target not in self.claimed:
                            worklist.append(target)
                    else:
                        table = resolve(fn.insns, insn, self.image)
                        if table is not None:
                            for arm in table.targets:
                                if self.image.is_executable(arm) and arm not in self.claimed:
                                    worklist.append(arm)
                    break

                if m in ("ret", "retf", "iret", "iretq", "hlt", "ud2"):
                    break

                addr = insn.end
                if len(fn.insns) > MAX_INSNS:
                    fn.truncated = True
                    worklist.clear()
                    break

        if not fn.insns:
            return None

        fn.insns.sort(key=lambda i: i.addr)
        symbol_name = self.image.name_at(start) or ""
        if not fn.name:
            fn.name = c_ident(symbol_name, f"sub_{start:x}")
        if fn.insns and fn.insns[-1].mnem == "jmp" and all(
                i.mnem in ("endbr64", "nop") for i in fn.insns[:-1]):
            fn.kind = "thunk"
            last = fn.insns[-1]
            target = self.dis.branch_target(last)
            if target is None and last.ops and last.ops[0].kind == "mem":
                mem = last.ops[0].mem
                if getattr(mem, "rip_relative", False):
                    target = last.end + mem.disp
            if target is not None and target in self.image.imports and not symbol_name:
                fn.name = c_ident(self.image.imports[target].name, fn.name)
                self.image.symbols.setdefault(start, fn.name)
        self.functions[start] = fn
        return fn

    def _padding_ahead(self, addr: int, length: int = 8) -> bool:
        """True when the bytes at an address look like alignment padding."""
        buf = self.image.read(addr, length)
        if not buf:
            return True
        return all(b in PADDING for b in buf)

    def _prologue_scan(self) -> List[int]:
        """Scan for classic prologues: 55 48 89 E5 (push rbp; mov rbp,rsp) or 48 83 EC xx."""
        hits: List[int] = []
        for sec in self.image.sections:
            if not sec.executable:
                continue
            data = sec.data
            for i in range(len(data) - 4):
                if data[i] == 0x55 and data[i + 1:i + 3] == b"\x48\x89" and data[i + 3] == 0xE5:
                    hits.append(sec.va + i)
                elif data[i:i + 2] == b"\x48\x83" and data[i + 2] == 0xEC:
                    hits.append(sec.va + i)
                if len(hits) >= 3000:
                    return hits
        return hits

