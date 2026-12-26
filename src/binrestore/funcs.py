"""
binrestore.funcs
================
Function discovery.

Strategy, strongest evidence first:
  1. symbol / export tables      -> names and exact addresses
  2. entry point, .init_array    -> entry points no call reaches
  3. recursive descent over call targets -> recovers internal functions
  4. prologue heuristic scan     -> catches what the previous passes missed

Evidence is also what decides where a walk stops. A recursive descent that
keeps decoding whatever follows the last instruction will eventually decode
data as code, and once one instruction is misaligned every instruction after
it is too: 0x154ca in /bin/ls is the second byte of mov $0x20,%esi, and
the walk built 54 489 bytes of "function" out of the 653-byte one in front of
it. Three things stop that here -- a byte range already owned by another
function, a skipdata pseudo instruction, and a failure to decode -- and each
one is recorded instead of dropped, because a silent stop is how the bad
instruction reached the call graph in the first place.
"""

from __future__ import annotations

import bisect
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .disasm import JCC_MNEMS, Disassembler, Insn, PADDING
from .loader import Image
from .naming import c_ident
from .progress import heartbeat
from .switches import resolve

MAX_INSNS = 500000
DEADLINE_STRIDE = 64
PROLOGUE_WINDOW = 16
PROLOGUE_WALK = 64
PROLOGUE_HEAD = frozenset({"push", "endbr64", "endbr32", "sub", "mov", "lea", "nop"})
TERMINATORS = frozenset({"ret", "retf", "iret", "iretq", "hlt", "ud2", "jmp", "ljmp"})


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
    source: str = "ref"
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
        self.spans: Dict[int, int] = {}
        self._span_starts: List[int] = []
        self.overlaps: List[Tuple[int, int, int]] = []
        self.sharedtail: List[Tuple[int, int, int, int]] = []
        self.data_hits: List[Tuple[int, str]] = []
        self.refs: Set[int] = set()
        self.prologue_tried = 0
        self.prologue_rejected = 0
        self.anchors: List[int] = []
        self.anchor_stops = 0
        self._stage_name = "scan"
        self._sym_span_entries: List[Tuple[int, int, int]] = []
        self._sym_span_starts: List[int] = []
        self._eh_starts: Set[int] = set()

    def _prepare_symbol_spans(self) -> None:
        """Build authoritative symbol and unwind ranges for cross-function jumps."""
        entries: List[Tuple[int, int, int]] = []
        if self.image.fmt == "ELF":
            for addr, size in self.image.symbol_sizes.items():
                if size <= 0 or not self.image.is_executable(addr) \
                        or self.image.is_plt(addr):
                    continue
                entries.append((addr, addr + size, addr))
        for addr, size in getattr(self.image, "unwind_ranges", []):
            if size <= 0 or not self.image.is_executable(addr) \
                    or self.image.is_plt(addr):
                continue
            self._eh_starts.add(addr)
            entries.append((addr, addr + size, addr))
        entries.sort()
        self._sym_span_entries = entries
        self._sym_span_starts = [e[0] for e in entries]

    def _foreign_symbol_span(self, addr: int, start: int) -> Optional[int]:
        """Start of another symbol whose declared bytes contain addr."""
        entries = self._sym_span_entries
        if not entries:
            return None
        i = bisect.bisect_right(self._sym_span_starts, addr) - 1
        checked = 0
        while i >= 0 and checked < 16:
            saddr, end, owner = entries[i]
            if saddr <= addr < end:
                if owner != start:
                    return owner
                return None
            if end <= addr and checked > 0:
                break
            checked += 1
            i -= 1
        return None

    def _foreign_owner(self, addr: int, start: int) -> Optional[int]:
        """Owner of code at addr when it belongs to a different function."""
        owner = self._foreign_symbol_span(addr, start)
        if owner is not None:
            return owner
        claimed = self._span_covering(addr)
        if claimed is not None and claimed != start:
            return claimed
        return None

    def _span_covering(self, addr: int) -> Optional[int]:
        """Start of the function whose byte range contains addr, if any.

        One entry per function, not per instruction: a range check has to answer
        "does this address belong to code somebody already owns", and the answer
        does not change between two instructions of the same function.
        """
        i = bisect.bisect_right(self._span_starts, addr) - 1
        if i < 0:
            return None
        start = self._span_starts[i]
        return start if addr < self.spans.get(start, start) else None

    def _set_anchors(self, addrs) -> None:
        """Addresses a walk may not cross: the next known entry point.

        A walk that runs past the start of the next function is not describing
        one function, it is describing a decoding accident. sub_98f0 in
        /bin/ls claimed 54 489 bytes where the next entry point is 653 bytes
        away, and the 25 functions behind it were then rejected as overlapping
        something a misaligned walk had already taken.
        """
        self.anchors = sorted(set(a for a in addrs if a))

    def _next_anchor(self, addr: int) -> Optional[int]:
        """First anchor strictly after addr."""
        i = bisect.bisect_right(self.anchors, addr)
        return self.anchors[i] if i < len(self.anchors) else None

    def _own_span(self, start: int, end: int) -> None:
        """Record that start owns the bytes up to end."""
        if end <= start:
            return
        self.spans[start] = end
        bisect.insort(self._span_starts, start)

    @staticmethod
    def _dense_end(insns: List[Insn]) -> int:
        """End of the run of instructions that starts at the first address.

        A function's instructions are not always one contiguous run: a branch
        target far from the body adds an island, and taking the last island's
        end as the function's extent made a five-instruction function claim
        44 KB and reject everything behind it.
        """
        if not insns:
            return 0
        end = insns[0].end
        for insn in insns[1:]:
            if insn.addr != end:
                break
            end = insn.end
        return end

    def _terminator_before(self, addr: int) -> bool:
        """True when an instruction that never falls through ends exactly at addr."""
        for back in range(1, 9):
            prev = addr - back
            got = self.dis.decode_lite(prev)
            if got is None or got[2]:
                continue
            mnem, size, _is_data = got
            if prev + size == addr and mnem in TERMINATORS:
                return True
        return False

    @staticmethod
    def _inside_decoded(insns: List[Insn], target: int) -> bool:
        """True when target lands inside an instruction this walk already decoded.

        The walk decodes forward, so the only instructions that can contain a new
        target are the last few; scanning back from the end and stopping at the
        first one that ends before the target keeps this cheap. A hit means the
        branch and the fall-through disagree about where an instruction starts,
        and one of the two decodings is wrong.
        """
        for insn in reversed(insns[-64:]):
            if insn.addr < target < insn.end:
                return True
            if insn.end <= target:
                return False
        return False

    def _prologue_plausible(self, start: int) -> bool:
        """Does a guessed entry point decode as a function for its first few instructions?

        A byte-pattern hit is one guess among many: 55 48 89 e5 occurs inside
        immediates and jump tables. Accept it only when the first instruction
        looks like a prologue and the following ones decode without meeting a
        byte that is data, so a hit in the middle of data is rejected here
        rather than becoming a function. Reaching a terminator is proof of a
        body; a run that decodes cleanly all the way to the window is taken as
        one too, because a function longer than the window has no terminator to
        offer and rejecting it costs a real function per long body.
        """
        head = self.dis.decode_lite(start)
        if head is None or head[2] or head[0] not in PROLOGUE_HEAD:
            return False
        addr = start
        for _ in range(PROLOGUE_WALK):
            got = self.dis.decode_lite(addr)
            if got is None or got[2]:
                return False
            mnem, size, _is_data = got
            if mnem in TERMINATORS:
                return True
            addr += size
        return True

    def _tick(self) -> None:
        """Count one step, feed the progress watchdog, enforce the budget."""
        self._steps += 1
        if self._steps % DEADLINE_STRIDE:
            return
        heartbeat("discover", self._stage_name)
        if self.deadline is not None and time.time() > self.deadline:
            self._steps = 0
            raise DiscoveryTimeout("timeout exceeded during function discovery")

    def discover(self, max_funcs: int = 4000, heuristics: bool = True,
                 prologue: bool = True) -> List[Function]:
        """Run every discovery pass and return the functions in address order."""
        self._symbol_starts = {
            addr for addr in self.image.symbols
            if self.image.is_executable(addr)
        }
        self._symbol_starts.update(
            addr for addr in self.image.exports
            if self.image.is_executable(addr)
        )
        self._prepare_symbol_spans()
        self._prescan_calls()
        seeds = self._collect_seeds()
        self._set_anchors(self._known_entries())
        for addr, name, kind in seeds:
            self._tick()
            if len(self.functions) >= max_funcs:
                break
            self._descend(addr, name, kind, source="ref")

        if heuristics:
            self._set_anchors(self._known_entries())
            for target in sorted(self._call_targets):
                self._tick()
                if len(self.functions) >= max_funcs:
                    break
                if target in self.functions or not self.image.is_executable(target) \
                        or self.image.is_plt(target):
                    continue
                self._descend(target, "", "func", guess=True)

            if prologue:
                for start in self._prologue_candidates():
                    self._tick()
                    if len(self.functions) >= max_funcs:
                        break
                    if start in self.functions or start in self.claimed:
                        continue
                    self.prologue_tried += 1
                    self._descend(start, "", "func", guess=True, source="prologue")

        for fn in self.functions.values():
            if fn.size > 0 and not fn.truncated \
                    and fn.start not in self.image.symbol_sizes:
                self.image.symbol_sizes[fn.start] = fn.size
        self._resolve_thunk_targets()
        return sorted(self.functions.values(), key=lambda f: f.start)

    def _resolve_thunk_targets(self) -> None:
        """Map each tail-jump thunk to the final address its jump reaches."""
        thunks = {fn.start: fn for fn in self.functions.values()
                  if fn.kind == "thunk"}
        out: Dict[int, int] = {}
        for start, fn in thunks.items():
            cur = start
            seen: Set[int] = {start}
            while cur in thunks:
                last = thunks[cur].insns[-1] if thunks[cur].insns else None
                if last is None:
                    break
                target = self.dis.branch_target(last)
                if target is None and last.ops and last.ops[0].kind == "mem":
                    mem = last.ops[0].mem
                    if mem is not None and getattr(mem, "rip_relative", False):
                        target = last.end + mem.disp
                if target is None or target in seen:
                    break
                cur = target
                seen.add(cur)
            if cur != start:
                out[start] = cur
        self.image.thunk_targets = out

    def _prescan_calls(self) -> None:
        """Collect direct call targets before any walk starts.

        A walk needs the addresses it must not cross, and the only source of
        them that does not depend on the walk itself is a flat sweep. The sweep
        can be misaligned like any other, but a call target is a 32-bit
        displacement that has to land inside an executable section; the failures
        are rare enough to serve as hints, and every one of them is re-validated
        by the function that consumes it.
        """
        for sec in self.image.sections:
            if not sec.executable:
                continue
            for target in self.dis.scan_direct_calls(
                    sec.data, sec.va,
                    tick=self._tick if self.deadline is not None else None):
                if self.image.is_executable(target):
                    self._call_targets.add(target)

    def _known_entries(self) -> List[int]:
        """Entry points known without walking: seeds, discovered starts, call targets."""
        out = set(self._symbol_starts)
        out.update(self.image.init_array)
        if self.image.entry:
            out.add(self.image.entry)
        out.update(fn.start for fn in self.functions.values())
        out.update(self._call_targets)
        return sorted(a for a in out if self.image.is_executable(a))

    def _collect_seeds(self) -> List[Tuple[int, str, str]]:
        """Collect starting points: symbols, exports, entry point, call targets."""
        seeds: Dict[int, Tuple[int, str, str]] = {}
        symbol_names = set(self.image.symbols.values())

        for addr, name in self.image.symbols.items():
            if self.image.fmt == "ELF" and name:
                base = name.split(".cold", 1)[0]
                if base != name and base in symbol_names \
                        and self.image.is_executable(addr):
                    continue
            if self.image.is_executable(addr) and not self.image.is_plt(addr):
                seeds[addr] = (addr, name, "func")
        for addr, name in self.image.exports.items():
            if self.image.is_executable(addr) and not self.image.is_plt(addr):
                seeds[addr] = (addr, name, "func")

        for addr in sorted(self._eh_starts):
            if not self.image.is_executable(addr) or self.image.is_plt(addr):
                continue
            fname = self.image.name_at(addr) or ""
            if ".cold" in fname and fname.split(".cold", 1)[0] in symbol_names:
                continue
            seeds.setdefault(addr, (addr, fname, "func"))

        entry = self.image.entry
        if entry and self.image.is_executable(entry):
            name = self.image.symbols.get(entry) or self.image.exports.get(entry)
            if not name:
                name = "entry" if not self.image.is_dll else "DllMain"
            seeds.setdefault(entry, (entry, name, "func"))

        for addr in self.image.init_array:
            seeds.setdefault(addr, (addr, f"init_array_{addr:x}", "func"))

        return sorted(seeds.values(), key=lambda t: t[0])

    def _descend(self, start: int, name: str, kind: str, guess: bool = False,
                 source: str = "ref") -> Optional[Function]:
        """Walk from one seed, following calls and fall-through, recording one function."""
        if start in self.functions or not self.image.is_executable(start) \
                or self.image.is_plt(start):
            return None
        owner = self._span_covering(start)
        if owner is not None:
            self.sharedtail.append((start, owner, start, self.spans.get(owner, start)))
            return None
        if source == "prologue":
            if not self._prologue_plausible(start):
                after = start not in self.refs and self._terminator_before(start)
                self.prologue_rejected += 1
                self.data_hits.append(
                    (start, "prologue-after-terminator" if after else "prologue-shape"))
                return None

        limit = self._next_anchor(start)
        fn = Function(start=start, name=c_ident(name or "", f"sub_{start:x}"),
                      display_name=self.image.display_name_at(start) or name or f"sub_{start:x}",
                      kind=kind, guess=guess, source=source)
        self._stage_name = fn.name
        worklist: List[int] = [start]

        while worklist:
            addr = worklist.pop()
            while True:
                if addr != start and (addr in self._symbol_starts
                                      or addr in self._eh_starts):
                    break
                if addr in self.claimed:
                    break
                if addr != start:
                    owner = self._span_covering(addr)
                    if owner is not None:
                        self.overlaps.append((addr, owner, start))
                        break
                    if limit is not None and addr >= limit and addr not in self.refs:
                        self.anchor_stops += 1
                        self.data_hits.append((limit, "anchor-boundary"))
                        break
                    if self._foreign_owner(addr, start) is not None:
                        break
                insn = self.dis.decode_one(addr)
                if insn is None:
                    self.data_hits.append((addr, "decode-failed"))
                    break
                if insn.is_data:
                    self.data_hits.append((addr, "skipdata"))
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
                        self.refs.add(target)
                        if self.image.is_executable(target) and target not in self.claimed \
                                and not self.image.is_plt(target):
                            self._call_targets.add(target)
                    addr = insn.end
                    if len(fn.insns) > MAX_INSNS:
                        fn.truncated = True
                        worklist.clear()
                        break
                    continue

                if m in JCC_MNEMS:
                    target = self.dis.branch_target(insn)
                    if target is not None:
                        foreign = self._foreign_owner(target, start)
                        if foreign is None:
                            self.refs.add(target)
                        if self._inside_decoded(fn.insns, target):
                            self.overlaps.append((target, start, start))
                        elif foreign is None and self.image.is_executable(target):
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
                        foreign = self._foreign_owner(target, start)
                        if foreign is None:
                            self.refs.add(target)
                        if self._inside_decoded(fn.insns, target):
                            self.overlaps.append((target, start, start))
                        elif foreign is None and (target < start or (
                                limit is not None and target >= limit)):
                            # A direct jump before the function entry or past
                            # the next known entry is a tail call to another
                            # helper, not an intra-function edge.  Seed the
                            # helper so stripped binaries do not leave a
                            # dangling sub_<addr> reference or cut the block
                            # short at the anchor boundary.
                            if self.image.is_executable(target) \
                                    and not self.image.is_plt(target) \
                                    and target not in self.claimed:
                                self._call_targets.add(target)
                        elif foreign is None \
                                and abs(target - insn.addr) < 0x10000 \
                                and self.image.is_executable(target) \
                                and not self.image.is_plt(target) \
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
        self._own_span(start, self._dense_end(fn.insns))
        symbol_name = self.image.name_at(start) or ""
        if not fn.name:
            fn.name = c_ident(symbol_name, f"sub_{start:x}")
        if fn.insns and fn.insns[-1].mnem == "jmp" \
                and all(i.mnem in ("endbr64", "nop") for i in fn.insns[:-1]):
            last = fn.insns[-1]
            tail_op = last.ops[0] if last.ops else None
            indirect_tail = tail_op is not None and (
                tail_op.kind == "reg"
                or (tail_op.kind == "mem" and tail_op.mem is not None
                    and not getattr(tail_op.mem, "rip_relative", False)))
            if not indirect_tail and start not in self.image.exports:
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

    def _prologue_candidates(self) -> List[int]:
        """Prologue hits, deduplicated inside a window and filtered by ownership.

        Two hits 16 bytes apart describe one candidate, not two: the pattern is
        four bytes long and the bytes in front of a real prologue are data as
        often as they are code. Take the first of each window and let
        _prologue_plausible decide the rest.
        """
        out: List[int] = []
        last = None
        for addr in sorted(self._prologue_scan()):
            if last is not None and addr - last < PROLOGUE_WINDOW:
                continue
            if self._span_covering(addr) is not None:
                continue
            out.append(addr)
            last = addr
        return out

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

