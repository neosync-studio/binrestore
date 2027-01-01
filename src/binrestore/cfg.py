"""
binrestore.cfg
==============
Split a linear instruction stream into basic blocks and build the control
flow graph.

Everything downstream depends on this:
    * predecessors / successors -> can this be an if / while?
    * dominators                -> natural loops (back edge = head dominates tail)
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .disasm import JCC_MNEMS, Disassembler, Insn
from .funcs import Function
from .loader import Image
from .switches import JumpTable, resolve


@dataclass
class Block:
    id: int
    start: int
    insns: List[Insn] = field(default_factory=list)
    succ: List[int] = field(default_factory=list)
    pred: List[int] = field(default_factory=list)
    term: str = "fall"
    target: Optional[int] = None
    fall_va: Optional[int] = None
    jump_table: Optional[JumpTable] = None

    @property
    def end(self) -> int:
        """End address: one past the last byte the block covers."""
        return self.insns[-1].end if self.insns else self.start

    def __repr__(self):
        """Debug form: block id, address range, terminator and successors."""
        return f"<B{self.id} 0x{self.start:x}-0x{self.end:x} {self.term} succ={self.succ}>"


class CFG:
    def __init__(self, image: Image, dis: Disassembler):
        """Return an empty graph bound to one image."""
        self.image = image
        self.dis = dis
        self.blocks: Dict[int, Block] = {}
        self.order: List[int] = []
        self.entry_block: Optional[int] = None
        self.id_map: Dict[int, Block] = {}
        self.overlapping: List[Tuple[int, int]] = []

    def _cold_fragment(self, fn: Function, target: int) -> List[Insn]:
        """Instructions of an ELF foo.cold fragment that belongs to fn.

        A single .cold symbol can hold several entry stubs, and callers may
        branch to any stub inside it, not only the symbol start.  Resolve the
        containing cold symbol by range and decode from the requested stub up
        to the end of that symbol so every later stub is discovered too.
        """
        if self.image.fmt != "ELF":
            return []
        parent = self.image.name_at(fn.start) or ""
        if not parent:
            return []
        cold_start, cold_end = self._containing_cold_symbol(parent, target)
        if cold_start is None:
            return []
        out: List[Insn] = []
        va = cold_start
        end = min(cold_end, cold_start + 65536)
        while va < end:
            ins = self.dis.decode_one(va)
            if ins is None or ins.is_data:
                break
            if ins.end > end:
                break
            out.append(ins)
            va = ins.end
        return out

    def _containing_cold_symbol(self, parent: str, target: int):
        """Return (start, end) of the parent's .cold symbol containing target.

        The index is built once per image and queried with a binary search so
        ordinary tail jumps in large binaries do not scan the whole symbol
        table on every function.
        """
        index = getattr(self.image, "_cold_symbol_index", None)
        if index is None:
            pairs = []
            for va, name in self.image.symbols.items():
                size = self.image.symbol_sizes.get(va, 0)
                if size > 0:
                    pairs.append((va, va + size, name))
            pairs.sort()
            index = (pairs, [p[0] for p in pairs])
            try:
                self.image._cold_symbol_index = index
            except Exception:
                pass
        pairs, starts = index
        if not starts:
            return None, 0
        pos = bisect_right(starts, target) - 1
        if pos < 0:
            return None, 0
        va = pairs[pos][0]
        while pos >= 0 and pairs[pos][0] == va:
            start, end, name = pairs[pos]
            if start <= target < end and name.startswith(parent + ".cold"):
                return start, end
            pos -= 1
        return None, 0

    def _build_region(self, region: List[Insn], leaders: Set[int],
                      by_addr: Dict[int, Insn], starts: Set[int]) -> None:
        """Append blocks for one contiguous or fragmented instruction region."""
        if not region:
            return
        region_addrs = {i.addr for i in region}
        region_leaders = sorted(a for a in leaders if a in region_addrs)
        end_limit = max(i.end for i in region)
        for pos, la in enumerate(region_leaders):
            nxt_leader = (region_leaders[pos + 1]
                          if pos + 1 < len(region_leaders) else end_limit)
            body: List[Insn] = []
            addr = la
            while addr < nxt_leader and addr in by_addr:
                ins = by_addr[addr]
                body.append(ins)
                addr = ins.end
                if self.dis.is_terminator(ins):
                    break
            if not body:
                continue
            blk = Block(id=len(self.order), start=la, insns=body)
            self.blocks[la] = blk
            self.order.append(la)

    def build(self, fn: Function) -> "CFG":
        """Split a function into basic blocks and collect the leaders."""
        main_insns = sorted(fn.insns, key=lambda i: i.addr)
        if not main_insns:
            return self
        starts_main = {i.addr for i in main_insns}
        extras: List[List[Insn]] = []
        seen_extra: Set[int] = set()
        work_regions: List[List[Insn]] = [main_insns]
        while work_regions:
            region = work_regions.pop()
            for insn in region:
                m = (insn.mnem or "").lower()
                if m not in JCC_MNEMS and m not in ("jmp", "ljmp"):
                    continue
                tgt = self.dis.branch_target(insn)
                if tgt is None or tgt in starts_main or tgt in seen_extra:
                    continue
                cold = self._cold_fragment(fn, tgt)
                if cold:
                    fresh = [i for i in cold if i.addr not in seen_extra]
                    if not fresh:
                        continue
                    seen_extra.update(i.addr for i in fresh)
                    extras.append(fresh)
                    work_regions.append(fresh)
        insns = sorted(main_insns + [i for r in extras for i in r],
                       key=lambda i: i.addr)
        starts = {i.addr for i in insns}

        leaders: Set[int] = {fn.start}

        self.tables: Dict[int, JumpTable] = {}
        for insn in insns:
            if (insn.mnem or "").lower() not in ("jmp", "ljmp"):
                continue
            if self.dis.branch_target(insn) is not None:
                continue
            table = resolve(insns, insn, self.image)
            if table is not None:
                self.tables[insn.addr] = table
                leaders.update(t for t in table.targets if t in starts)
                for arm in table.targets:
                    if arm not in starts and self._inside_instruction(arm, insns):
                        self._note_overlap(insn.addr, arm)

        for insn in insns:
            m = insn.mnem
            if m in JCC_MNEMS or m in ("jmp", "ljmp"):
                tgt = self.dis.branch_target(insn)
                if tgt is not None and tgt in starts:
                    leaders.add(tgt)
                elif tgt is not None and self._inside_instruction(tgt, insns):
                    self._note_overlap(insn.addr, tgt)
                if insn.end in starts:
                    leaders.add(insn.end)
            elif m in ("ret", "retf", "iret", "hlt", "ud2"):
                if insn.end in starts:
                    leaders.add(insn.end)

        by_addr = {i.addr: i for i in insns}
        self._build_region(main_insns, leaders, by_addr, starts)
        for extra in extras:
            self._build_region(extra, leaders, by_addr, starts)

        for new_id, va in enumerate(self.order):
            self.blocks[va].id = new_id
            self.id_map[new_id] = self.blocks[va]

        self.entry_block = self.blocks[fn.start].id
        self._link()
        return self

    def _note_overlap(self, site: int, target: int) -> None:
        """Record a branch into the middle of an instruction, once per pair.

        A target that is not a block start is either outside the function, in
        which case the branch is a tail call, or inside one, in which case two
        decodings of the same bytes disagree about where an instruction starts.
        The second is a decoding accident: it used to be dropped without a word.
        """
        pair = (site, target)
        if pair not in self.overlapping:
            self.overlapping.append(pair)

    @staticmethod
    def _inside_instruction(target: int, insns: List[Insn]) -> bool:
        """True when target falls strictly inside an instruction of this function."""
        lo, hi = 0, len(insns) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            insn = insns[mid]
            if target < insn.addr:
                hi = mid - 1
            elif target >= insn.end:
                lo = mid + 1
            else:
                return target != insn.addr
        return False

    def _link(self):
        """Resolve each block's terminator into successor block ids."""
        for va in self.order:
            blk = self.blocks[va]
            last = blk.insns[-1]
            m = last.mnem
            nxt_va = last.end
            nxt_blk = self.blocks.get(nxt_va)

            # A noreturn call can be followed by alignment padding inside the
            # same block when the next real instruction is a branch target.
            # The block still never falls through to that padding.
            if any((ins.mnem or "").lower() == "call"
                   and self._call_is_noreturn(ins) for ins in blk.insns):
                blk.term = "noreturn"
            elif m in JCC_MNEMS:
                blk.term = "jcc"
                tgt = self.dis.branch_target(last)
                if tgt is not None and tgt in self.blocks:
                    blk.target = tgt
                    blk.succ.append(self.blocks[tgt].id)
                if nxt_blk is not None:
                    blk.fall_va = nxt_va
                    blk.succ.append(nxt_blk.id)
            elif m in ("jmp", "ljmp"):
                blk.term = "jmp"
                tgt = self.dis.branch_target(last)
                if tgt is not None and tgt in self.blocks:
                    blk.target = tgt
                    blk.succ.append(self.blocks[tgt].id)
                elif tgt is not None and not self.image.is_executable(tgt):
                    blk.term = "noreturn"
                elif last.addr in self.tables:
                    table = self.tables[last.addr]
                    blk.term = "switch"
                    blk.jump_table = table
                    for arm in table.targets:
                        arm_blk = self.blocks.get(arm)
                        if arm_blk is not None and arm_blk.id not in blk.succ:
                            blk.succ.append(arm_blk.id)
            elif m in ("ret", "retf", "iret", "hlt", "ud2"):
                blk.term = "ret"
            elif m == "call" and self._call_is_noreturn(last):
                blk.term = "noreturn"
            else:
                blk.term = "fall"
                if nxt_blk is not None:
                    blk.fall_va = nxt_va
                    blk.succ.append(nxt_blk.id)

        for va in self.order:
            blk = self.blocks[va]
            for s in blk.succ:
                p = self.id_map[s]
                if blk.id not in p.pred:
                    p.pred.append(blk.id)

    def _call_is_noreturn(self, insn: Insn) -> bool:
        """True when the call target is an import that never returns."""
        tgt = self.dis.branch_target(insn)
        if tgt is None:
            return False
        name = (self.image.name_at(tgt) or "").lower()
        return name in ("exit", "abort", "_exit", "exit_group", "terminate",
                        "fastfail", "raise_exception", "pthread_exit",
                        "__stack_chk_fail", "__stack_chk_fail_local",
                        "__assert_fail", "__assert_perror_fail", "__chk_fail",
                        "__libc_fatal", "__fortify_fail", "_dl_fatal_printf",
                        "_dl_signal_error", "x_error",
                        "longjmp", "_longjmp", "siglongjmp", "__longjmp_chk",
                        "__cxa_throw", "__cxa_rethrow", "_unwind_resume")

    def dominators(self) -> Dict[int, Set[int]]:
        """Dominator sets in reverse postorder (Cooper's algorithm).

        The sets stay small in the order blocks are first visited -- a switch
        arm's dominators are the blocks on the dispatch path plus itself -- so
        a twenty-thousand-arm table no longer allocates one full-block set per
        arm, which used to exhaust memory before any loop was even looked for.
        """
        if self.entry_block is None:
            return {}
        rpo = self._reverse_postorder()
        reachable = set(rpo)
        dom: Dict[int, Set[int]] = {self.entry_block: {self.entry_block}}
        changed = True
        while changed:
            changed = False
            for b in rpo[1:]:
                preds = [p for p in self.id_map[b].pred if p in reachable]
                new: Optional[Set[int]] = None
                for p in preds:
                    known = dom.get(p)
                    if known is None:
                        continue
                    new = set(known) if new is None else (new & known)
                if new is None:
                    continue
                new.add(b)
                if dom.get(b) != new:
                    dom[b] = new
                    changed = True
        return dom

    def _reverse_postorder(self) -> List[int]:
        """Block ids reachable from the entry, in reverse postorder."""
        if self.entry_block is None:
            return []
        seen = {self.entry_block}
        post: List[int] = []
        stack: List[tuple] = [(self.entry_block, 0)]
        while stack:
            bid, i = stack[-1]
            succ = self.id_map[bid].succ
            if i < len(succ):
                stack[-1] = (bid, i + 1)
                nxt = succ[i]
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append((nxt, 0))
            else:
                post.append(bid)
                stack.pop()
        return list(reversed(post))

    def reachable(self) -> List[int]:
        """Block ids reachable from the entry point."""
        if self.entry_block is None:
            return []
        seen = {self.entry_block}
        stack = [self.entry_block]
        while stack:
            b = stack.pop()
            for s in self.id_map[b].succ:
                if s not in seen:
                    seen.add(s)
                    stack.append(s)
        return sorted(seen)

    def back_edges(self) -> List[tuple]:
        """All back edges (tail, head) where head dominates tail.

        A self edge (jcc back to its own block) is a one-block loop and counts.
        """
        dom = self.dominators()
        edges = []
        for b in self.reachable():
            for s in self.id_map[b].succ:
                if s in dom.get(b, set()):
                    edges.append((b, s))
        return edges

    def table(self) -> str:
        """Human-readable block table, handy when a function structures wrong."""
        lines = [f"{'blk':<5}{'start':>12}{'end':>12}  {'type':<10}-> successors"]
        for va in self.order:
            b = self.blocks[va]
            succ = ", ".join(f"B{s}" for s in b.succ) or "-"
            lines.append(f"B{b.id:<4}0x{b.start:>10x}0x{b.end:>10x}  {b.term:<10}{succ}")
        return "\n".join(lines)
