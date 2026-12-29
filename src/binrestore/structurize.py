"""
binrestore.structurize
======================
Rebuild high-level statement structure (if / if-else / while / do-while)
from the basic block graph.

Rather than implementing the full Cifuentes algorithm, this uses a set of
heuristics tuned for compiler output:
  1. a back edge (tail -> head where head dominates tail) marks a loop header
  2. loop header + conditional jump leaving the loop -> while loop
  3. conditional jump back to the header inside the body -> do-while loop
  4. conditional jump whose target is a join point -> if / if-else
  5. everything else degrades to label + goto, which keeps the C valid

Blocks are addressed by id everywhere (never by virtual address) so the two
numbering schemes cannot get mixed up.
"""

from __future__ import annotations

import time
from collections import deque

from typing import Dict, List, Optional, Set, Tuple

from .ir import (AsmHint, Binary, Break, Comment, Const, Continue, Expr, For, Goto, If,
                 Label, Return, Switch, Stmt, Unary, While)
from .lift import LiftedBlock, LiftedFunction
from .progress import heartbeat


def negate(e: Optional[Expr]) -> Expr:
    """Logical inverse of a condition, folded when it is a constant or a comparison."""
    if e is None:
        return Const(0)
    if isinstance(e, Const):
        return Const(0 if e.value else 1, e.width or 64)
    if isinstance(e, Unary) and e.op == "!":
        return e.arg
    if isinstance(e, Binary) and e.op in ("==", "!=", "<", ">", "<=", ">="):
        if getattr(e, "fp", False):
            return Unary("!", e, 64)
        inv = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}[e.op]
        return Binary(inv, e.left, e.right, e.width)
    return Unary("!", e, 64)


class _TrackedSet(set):
    """
    A set that records insertions into a shared journal, so that a speculative
    emission attempt can be undone by replaying the journal backwards. Copying
    whole sets per branch would make structuring quadratic; this is O(delta).
    """

    def __init__(self, journal: List[tuple]):
        """Track the sets that a rejected trial has to be able to undo."""
        super().__init__()
        self._journal = journal

    def add(self, value):
        """Insert a value, journaling it so the insertion can be rewound."""
        if value in self:
            return
        super().add(value)
        self._journal.append((self, value))


class Structurer:
    def __init__(self, lf: LiftedFunction, deadline: Optional[float] = None):
        """Track the sets that a rejected trial has to be able to undo."""
        self.lf = lf
        self.deadline = deadline
        self.truncated = False
        self.cfg = lf.cfg
        self.blocks = lf.blocks
        self._journal: List[tuple] = []
        self.visited = _TrackedSet(self._journal)
        self.emitted = _TrackedSet(self._journal)
        self.labeled = _TrackedSet(self._journal)
        self.expanded = _TrackedSet(self._journal)
        self.labels_used = _TrackedSet(self._journal)
        self._label_of = {
            bid: f"loc_{raw.start:x}" for bid, raw in self.cfg.id_map.items()
        }
        self._block_from_label = {
            label: self.cfg.id_map[bid] for bid, label in self._label_of.items()
        }
        self.dom = self.cfg.dominators()
        self.back_edges = self.cfg.back_edges()
        self.loop_headers = {h for (_t, h) in self.back_edges}
        self.loops: Dict[int, Set[int]] = {}
        for tail, head in self.back_edges:
            self.loops.setdefault(head, set()).update(self._natural_loop(tail, head))
        self._latch_cond: Optional[Expr] = None
        self.pre_labels: Set[int] = set()
        self.switch_targets: Set[int] = set()
        for blk in self.blocks.values():
            table = getattr(blk.block, "jump_table", None)
            for arm in (table.targets if table is not None else []):
                target = self.cfg.blocks.get(arm)
                if target is not None:
                    self.switch_targets.add(target.id)

    def _bid(self, va: Optional[int]) -> Optional[int]:
        """Block id for a VA, or None when the VA does not start a block."""
        if va is None:
            return None
        blk = self.cfg.blocks.get(va)
        return blk.id if blk else None

    def run(self) -> List[Stmt]:
        """Two passes: decide the labels any goto needs, then emit with them in place."""
        entry = self.cfg.entry_block
        heartbeat("structure", self.lf.fn.name)
        if entry is None:
            return []

        self._reset()
        probe, _ = self._chain(entry, set(), None, 0)
        self._append_leftovers(probe)
        if self.truncated:
            return self._truncated_body()
        self.pre_labels = set(self.labels_used) | set(self.switch_targets)

        self._reset()
        stmts, _ = self._chain(entry, set(), None, 0)
        self._append_leftovers(stmts)
        if self.truncated:
            return self._truncated_body()
        merged = self._merge_label_branches(stmts)
        dropped = self._drop_fallthrough_jumps(merged)
        return self._collect_gotos(self._inline_switch_cases(dropped))

    def _mark(self) -> Tuple[int, Optional[Expr]]:
        """Snapshot the journal length and the current latch condition."""
        return (len(self._journal), self._latch_cond)

    def _rollback(self, mark: Tuple[int, Optional[Expr]]) -> None:
        """Undo every journalled change back to a mark."""
        idx, latch = mark
        while len(self._journal) > idx:
            entry = self._journal.pop()
            if entry[0] == "latch":
                self._latch_cond = entry[1]
            else:
                set.discard(entry[0], entry[1])
        self._latch_cond = latch

    def _set_latch(self, cond: Expr) -> None:
        """Record the loop condition implied by a back edge."""
        self._journal.append(("latch", self._latch_cond))
        self._latch_cond = cond

    def _reset(self) -> None:
        """Clear the per-run caches, the journal and the search budget."""
        self.budget = 40 + 8 * len(self.cfg.blocks)
        self._reach_cache: Dict[int, Dict[int, int]] = {}
        self._join_cache: Dict[Tuple[Optional[int], Optional[int]], Optional[int]] = {}
        self._join_list_cache: Dict[Tuple[Optional[int], Optional[int]], List[int]] = {}
        self._journal.clear()
        self.visited.clear()
        self.emitted.clear()
        self.labeled.clear()
        self.expanded.clear()
        self.labels_used.clear()
        self._latch_cond = None
        self.last_stop: Optional[int] = None

    def _truncated_body(self) -> List[Stmt]:
        """Body for a function the deadline cut short.

        Half a body cannot be emitted safely: its gotos point at blocks that
        were never written, so the file would not compile. One comment plus a
        return keeps the output valid and states plainly what happened.
        """
        return [Comment(text="time budget exhausted, remainder omitted"), Return(None)]

    def _expired(self) -> bool:
        """Whether the structuring deadline has passed."""
        return self.deadline is not None and time.monotonic() > self.deadline

    def _append_leftovers(self, stmts: List[Stmt]) -> None:
        """Emit reachable blocks the main structure did not cover, so nothing is lost.

        Every edge is written out explicitly here: a block with no statements of
        its own still carries a label and its jump, because dropping it made a
        goto land on a label that was never defined.
        """
        leftovers = sorted(
            b for b in self.cfg.reachable()
            if b not in self.emitted and self.blocks.get(b) is not None
        )
        if not leftovers:
            return
        stmts.append(Comment(
            text=f"{len(leftovers)} remaining blocks reached only via cross jumps"
        ))
        for b in leftovers:
            if b in self.emitted:
                continue
            if self._expired():
                stmts.append(Comment(text="time budget exhausted, remainder omitted"))
                self.truncated = True
                return
            self.emitted.add(b)
            blk = self.blocks.get(b)
            raw = self.cfg.id_map.get(b)
            if blk is None or raw is None:
                continue
            stmts.append(Label(name=self._label(b)))
            stmts.extend(blk.stmts)
            if blk.stmts and isinstance(blk.stmts[-1], Return):
                continue
            if raw.term in ("ret", "noreturn"):
                continue
            fall = self._bid(raw.fall_va) if raw.fall_va is not None else None
            if raw.term == "jcc" and blk.cond is not None:
                t = self._bid(raw.target) if raw.target is not None else None
                if t is not None:
                    self.labels_used.add(t)
                    stmts.append(If(cond=blk.cond, then_body=[Goto(label=self._label(t))]))
                if fall is not None:
                    self.labels_used.add(fall)
                    stmts.append(Goto(label=self._label(fall)))
            elif raw.term == "jmp":
                t = self._bid(raw.target) if raw.target is not None else None
                if t is not None:
                    self.labels_used.add(t)
                    stmts.append(Goto(label=self._label(t)))
            elif raw.term == "switch":
                table = raw.jump_table
                outside = sorted({arm for arm in (table.targets if table is not None else [])
                                  if self.cfg.blocks.get(arm) is None})
                for arm in outside:
                    stmts.append(Label(name=f"loc_{arm:x}"))
                    stmts.append(AsmHint(text=f"switch target 0x{arm:x} is not in this function"))
                    stmts.append(Return(None))
                continue
            elif fall is not None:
                self.labels_used.add(fall)
                stmts.append(Goto(label=self._label(fall)))

    def _natural_loop(self, tail: int, head: int) -> Set[int]:
        """Blocks of the loop closed by the edge tail -> head.

        Two conditions, and both matter: a block belongs to the loop only if the
        header dominates it and it can still reach the latch. Dominance alone
        also catches the exit block, which turned every while into a shape the
        structurer could not express.
        """
        if tail == head:
            # A self-edge's natural loop is just the header.  Walking the
            # predecessors past the header would pull in an enclosing loop's
            # body whenever this header sits on an outer cycle.
            return {head}
        loop = {head}
        stack = [tail]
        while stack:
            b = stack.pop()
            if b == head or b in loop:
                continue
            if head not in self.dom.get(b, {head}):
                continue
            loop.add(b)
            for p in self.cfg.id_map[b].pred:
                if p == head or (p not in loop
                                 and head in self.dom.get(p, {head})):
                    stack.append(p)
        return loop

    def _chain(self, start: Optional[int], stops: Set[int],
               latch: Optional[int], depth: int) -> Tuple[List[Stmt], str]:
        """
        Emit a run of basic blocks in order.

        stops : stop when reaching one of these blocks (owned by an outer structure)
        latch : loop header id; a conditional jump back to it ends the chain
        Returns (statements, reason) where reason is stop / latch / ret / dead.
        """
        out: List[Stmt] = []
        cur = start
        guard = 0
        while cur is not None:
            self.last_stop = cur
            guard += 1
            self.budget -= 1
            if self.budget <= 0:
                if cur is not None:
                    self.labels_used.add(cur)
                    out.append(Goto(label=self._label(cur)))
                return out, "dead"
            if guard > 4000 or depth > 60:
                out.append(Comment(text="structure too deep, remainder omitted"))
                return out, "dead"
            if (guard & 0x7) == 0:
                heartbeat("structure", self.lf.fn.name)
                if self.deadline is not None \
                        and time.monotonic() > self.deadline:
                    out.append(Comment(text="time budget exhausted, remainder omitted"))
                    self.truncated = True
                    return out, "dead"

            if cur in stops:
                self.last_stop = cur
                return out, "stop"
            if cur in self.visited:
                self.labels_used.add(cur)
                out.append(Goto(label=self._label(cur)))
                return out, "goto"

            blk = self.blocks.get(cur)
            raw = self.cfg.id_map.get(cur)
            if blk is None or raw is None:
                return out, "dead"

            if cur in self.loop_headers and cur not in self.expanded:
                self.expanded.add(cur)
                loop = self._emit_loop(cur, depth)
                if loop is not None:
                    self._emit_label(out, cur)
                    self.emitted.add(cur)
                    loop_stmts, exit_block = loop
                    out.extend(loop_stmts)
                    cur = exit_block
                    continue

            self.visited.add(cur)
            self._emit_label(out, cur)
            out.extend(blk.stmts)
            self.emitted.add(cur)

            if blk.stmts and isinstance(blk.stmts[-1], Return):
                return out, "ret"

            if raw.term == "ret":
                return out, "ret"
            if raw.term == "noreturn":
                return out, "dead"
            if raw.term == "switch":
                return out, "dead"

            if raw.term == "jmp":
                nxt = self._bid(raw.target)
                if nxt is None:
                    return out, "dead"
                if nxt in stops:
                    self.last_stop = nxt
                    return out, "stop"
                if nxt == latch:
                    return out, "latch"
                if nxt in self.visited:
                    self.labels_used.add(nxt)
                    out.append(Goto(label=self._label(nxt)))
                    return out, "goto"
                cur = nxt
                continue

            if raw.term == "jcc":
                cond = blk.cond
                T = self._bid(raw.target)
                F = self._bid(raw.fall_va)
                if cond is None or T is None or F is None:
                    return out, "dead"

                if isinstance(cond, Const):
                    nxt = T if cond.value else F
                    if nxt in stops or nxt == latch:
                        return out, "stop"
                    if nxt in self.visited:
                        self.labels_used.add(nxt)
                        out.append(Goto(label=self._label(nxt)))
                        return out, "goto"
                    cur = nxt
                    continue

                if T in stops or F in stops or T == latch or F == latch:
                    handled = False
                    if T == latch:
                        out.append(If(cond=cond, then_body=[Continue()]))
                        handled = True
                    elif T in stops:
                        self.labels_used.add(T)
                        out.append(If(cond=cond, then_body=[Goto(label=self._label(T))]))
                        handled = True
                    if F in stops:
                        if not handled:
                            self.labels_used.add(T)
                            out.append(If(cond=cond, then_body=[Goto(label=self._label(T))]))
                        self.last_stop = F
                        return out, "stop"
                    if F == latch:
                        if T != latch:
                            out.append(If(cond=negate(cond), then_body=[Continue()]))
                        if handled:
                            return out, "latch"
                        cur = T
                        continue
                    cur = F
                    continue

                snap = self._mark()
                cands = self._join_candidates(F, T)
                done = False

                for cand in cands:
                    if cand not in (F, T):
                        continue
                    arm = F if cand == T else T
                    body, _ = self._chain(arm, stops | {cand}, latch, depth + 1)
                    if self.last_stop == cand:
                        cond_arm = negate(cond) if cand == T else cond
                        if body:
                            out.append(If(cond=cond_arm, then_body=body))
                        cur = cand
                        done = True
                        break
                    self._rollback(snap)
                if done:
                    continue

                for cand in cands:
                    if cand in (F, T):
                        continue
                    then_body, r1 = self._chain(F, stops | {cand, T}, latch, depth + 1)
                    stop1 = self.last_stop
                    else_body, r2 = self._chain(T, stops | {cand, F}, latch, depth + 1)
                    stop2 = self.last_stop
                    join = None
                    if stop1 is not None and stop1 == stop2:
                        join = stop1
                    elif r1 == "ret" and r2 == "ret":
                        if then_body and else_body:
                            out.append(If(cond=negate(cond), then_body=then_body,
                                          else_body=else_body))
                        elif then_body:
                            out.append(If(cond=negate(cond), then_body=then_body))
                        else:
                            out.append(If(cond=cond, then_body=else_body))
                        return out, "ret"
                    if join is not None:
                        if then_body and else_body:
                            out.append(If(cond=negate(cond), then_body=then_body,
                                          else_body=else_body))
                        elif then_body:
                            out.append(If(cond=negate(cond), then_body=then_body))
                        elif else_body:
                            out.append(If(cond=cond, then_body=else_body))
                        cur = join
                        done = True
                        break
                    self._rollback(snap)
                if done:
                    continue
                snap = self._mark()

                t_body, r_t = self._chain(T, stops | {F}, latch, depth + 1)
                if r_t == "ret" and t_body:
                    out.append(If(cond=cond, then_body=t_body))
                    cur = F
                    continue
                self._rollback(snap)
                snap = self._mark()

                f_body, r_f = self._chain(F, stops | {T}, latch, depth + 1)
                if r_f == "ret" and f_body:
                    out.append(If(cond=negate(cond), then_body=f_body))
                    cur = T
                    continue
                self._rollback(snap)

                if T == latch:
                    out.append(If(cond=cond, then_body=[Continue()]))
                else:
                    self.labels_used.add(T)
                    out.append(If(cond=cond, then_body=[Goto(label=self._label(T))]))
                if F == latch:
                    return out, "latch"
                cur = F
                continue

            nxt = self._bid(raw.fall_va)
            if nxt is None or nxt == latch:
                return out, "stop"
            if nxt in self.visited:
                self.labels_used.add(nxt)
                out.append(Goto(label=self._label(nxt)))
                return out, "goto"
            cur = nxt

        return out, "dead"

    def _emit_loop(self, head: int,
                   depth: int) -> Optional[Tuple[List[Stmt], Optional[int]]]:
        """Structure the loop starting at head, or None if it cannot be one.

        None means the back edge is not a conditional jump, i.e. the block only
        looks like a loop header because the CFG found a cycle. Emitting
        do { ... } while (1); there produces a loop with no exit: everything
        after the body becomes unreachable and the real exit (a jcc out of the
        loop) is lost. The caller then emits the header as a plain block and the
        back edge comes out as goto loc_xxx.
        """
        loop = self.loops.get(head, {head})
        blk = self.blocks[head]
        raw = self.cfg.id_map[head]

        T = self._bid(raw.target) if raw.target is not None else None

        F = self._bid(raw.fall_va) if raw.fall_va is not None else None
        if raw.term == "jcc" and T is not None and T != head and T in loop \
                and F is not None and F not in loop and blk.cond is not None:
            self.visited.add(head)
            body, reason = self._chain(T, {head, F}, head, depth + 1)
            if reason == "stop" and self.last_stop == F:
                body.append(Break())
            if blk.stmts:
                inner: List[Stmt] = list(blk.stmts)
                inner.append(If(cond=negate(blk.cond), then_body=[Break()]))
                inner.extend(body)
                return [While(cond=Const(1), body=inner, do_while=False)], F
            return [While(cond=blk.cond, body=body, do_while=False)], F

        if raw.term == "jcc" and T is not None and T not in loop and blk.cond is not None:
            self.visited.add(head)
            body, reason = self._chain(self._bid(raw.fall_va), {head, T}, head, depth + 1)
            if reason == "stop" and self.last_stop == T:
                body.append(Break())
            if blk.stmts:
                inner: List[Stmt] = list(blk.stmts)
                inner.append(If(cond=blk.cond, then_body=[Break()]))
                inner.extend(body)
                return [While(cond=Const(1), body=inner, do_while=False)], T
            return [While(cond=negate(blk.cond), body=body, do_while=False)], T

        if not self._has_latch_edge(head, loop):
            return None

        self.visited.add(head)
        mark = self._mark()
        body, reason = self._chain_from_latch(head, head, depth)
        if reason == "ret" and body and isinstance(body[-1], Return):
            return body, None
        if reason != "latch" or self._latch_cond is None:
            self._rollback(mark)
            return None
        latch_cond = self._latch_cond
        if isinstance(latch_cond, Const) and getattr(latch_cond, "value", None) == 1:
            self._rollback(mark)
            return None
        exit_id = None
        for cand in (raw.fall_va, raw.target):
            b = self._bid(cand) if cand is not None else None
            if b is not None and b not in loop:
                exit_id = b
                break
        return [While(cond=latch_cond, body=body, do_while=True)], exit_id

    def _has_latch_edge(self, head: int, loop: Set[int]) -> bool:
        """True when some block in the loop jumps back to head on a condition."""
        for b in loop:
            raw = self.cfg.id_map.get(b)
            if raw is None or raw.term != "jcc" or raw.target is None:
                continue
            if self._bid(raw.target) == head:
                return True
        return False

    def _chain_from_latch(self, start: int, head: int,
                          depth: int) -> Tuple[List[Stmt], str]:
        """Walk the loop body until a block conditionally jumps back to the header."""
        out: List[Stmt] = []
        cur = start
        guard = 0
        while cur is not None:
            guard += 1
            if guard > 2000:
                break
            blk = self.blocks.get(cur)
            raw = self.cfg.id_map.get(cur)
            if blk is None or raw is None:
                break
            if cur != start and cur in self.visited:
                break
            self.visited.add(cur)
            self._emit_label(out, cur)
            out.extend(blk.stmts)
            self.emitted.add(cur)

            if blk.stmts and isinstance(blk.stmts[-1], Return):
                return out, "ret"

            if raw.term == "jcc" and self._bid(raw.target) == head and blk.cond is not None:
                self._set_latch(blk.cond)
                return out, "latch"
            if raw.term == "ret":
                return out, "ret"
            if raw.term == "jmp":
                nxt = self._bid(raw.target)
                if nxt == head:
                    self._set_latch(Const(1))
                    return out, "latch"
                cur = nxt
                continue
            if raw.term == "jcc":
                break
            if raw.term == "fall":
                cur = self._bid(raw.fall_va)
                continue
            break
        self._set_latch(Const(1))
        return out, "dead"

    def _succs(self, raw) -> List[Optional[int]]:
        """Successor block ids of a raw block, in no particular order."""
        out: List[Optional[int]] = []
        if raw.term == "jcc":
            out.append(self._bid(raw.target) if raw.target is not None else None)
            out.append(self._bid(raw.fall_va) if raw.fall_va is not None else None)
        elif raw.term == "jmp":
            out.append(self._bid(raw.target) if raw.target is not None else None)
        elif raw.term == "switch":
            table = raw.jump_table
            for arm in (table.targets if table is not None else []):
                out.append(self._bid(arm))
            out.append(self._bid(raw.fall_va) if raw.fall_va is not None else None)
        elif raw.term in ("ret", "noreturn"):
            return []
        else:
            out.append(self._bid(raw.fall_va) if raw.fall_va is not None else None)
        return [s for s in out if s is not None]

    def _reach(self, start: Optional[int], limit: int = 300) -> Dict[int, int]:
        """Block ids reachable from start, with their distance.

        Cached: the graph never changes, and the join test runs at every
        conditional jump, so recomputing the walk made a 300-instruction
        function take minutes.
        """
        if start in self._reach_cache:
            return self._reach_cache[start]
        dist: Dict[int, int] = {}
        if start is None:
            return dist
        queue = deque([(start, 0)])
        while queue:
            cur, d = queue.popleft()
            if cur in dist or d > limit:
                continue
            dist[cur] = d
            raw = self.cfg.id_map.get(cur)
            if raw is None:
                continue
            for s in self._succs(raw):
                if s not in dist:
                    queue.append((s, d + 1))
        self._reach_cache[start] = dist
        return dist

    def _join_of(self, a: Optional[int], b: Optional[int]) -> Optional[int]:
        """First block both arms reach -- the point an if/else converges on."""
        key = (a, b)
        if key in self._join_cache:
            return self._join_cache[key]
        da = self._reach(a)
        db = self._reach(b)
        common = set(da) & set(db)
        join = None if not common else min(
            common, key=lambda x: (da[x] + db[x], da[x], x))
        self._join_cache[key] = join
        return join

    def _join_candidates(self, a: Optional[int], b: Optional[int],
                         limit: int = 2) -> List[int]:
        """Blocks both arms can reach, cheapest first.

        The first common block is only a guess at where the compiler merged
        the two arms: a shared tail can be entered from one arm only, and then
        the real join lies past the guess. Trying a few candidates in cost
        order is what recovers those functions from a chain of goto.
        """
        key = (a, b)
        if key in self._join_list_cache:
            return self._join_list_cache[key]
        da = self._reach(a)
        db = self._reach(b)
        common = list(set(da) & set(db))
        common.sort(key=lambda x: (da[x] + db[x], da[x], x))
        out = common[:limit]
        self._join_list_cache[key] = out
        return out

    def _is_join(self, a: Optional[int], b: Optional[int]) -> bool:
        """Is b the join point of the path starting at a?"""
        if a is None or b is None:
            return False
        if a == b:
            return True
        if self.cfg.id_map[b].start > self.cfg.id_map[a].start:
            return True
        cur = a
        seen: Set[int] = set()
        for _ in range(40):
            if cur is None or cur in seen:
                return False
            seen.add(cur)
            if cur == b:
                return True
            blk = self.cfg.id_map.get(cur)
            if blk is None or blk.term in ("ret", "noreturn"):
                return False
            if blk.term == "jmp":
                cur = self._bid(blk.target)
            else:
                cur = self._bid(blk.fall_va)
        return False

    def _label(self, block_id: int) -> str:
        """Label name for a block: loc_<address>."""
        return self._label_of[block_id]

    def _needs_label(self, bid: int) -> bool:
        """
        A block that more than one path can reach, or that some goto already
        names, must carry a label at the place where it is emitted. Otherwise a
        later goto loc_x would land on an empty label and the code of that
        block would be unreachable -- silently dropping a branch.
        """
        if bid in self.labeled:
            return False
        raw = self.cfg.id_map.get(bid)
        if raw is None:
            return False
        return bid in self.pre_labels or bid in self.labels_used

    def _emit_label(self, out: List[Stmt], bid: int) -> None:
        """Emit a label in front of a block that needs one."""
        if self._needs_label(bid):
            out.append(Label(name=self._label(bid)))
            self.labeled.add(bid)

    def _merge_label_branches(self, stmts: List[Stmt]) -> List[Stmt]:
        """Fold consecutive jumps to the same label into one condition.

        A compiler turns x == 1 || x == 2 || x == 3 into one compare and jump
        per value, all landing on the same block. Keeping them apart triples the
        statement count and reads nothing like source, so the runs are folded
        back into a single || chain. Only goto bodies are folded: any other
        statement kind would change how often the body runs.
        """
        out: List[Stmt] = []
        for st in stmts:
            if self._expired():
                self.truncated = True
                out.append(Comment(text="time budget exhausted, remainder omitted"))
                return out
            if isinstance(st, If):
                st.then_body = self._merge_label_branches(st.then_body)
                if st.else_body:
                    st.else_body = self._merge_label_branches(st.else_body)
            elif isinstance(st, While):
                st.body = self._merge_label_branches(st.body)
            out.append(st)

        def jump_label(st: Stmt):
            """Label a statement jumps to unconditionally, or None."""
            if isinstance(st, If) and not st.else_body and len(st.then_body) == 1:
                body = st.then_body[0]
                if isinstance(body, Goto):
                    return body.label
            return None

        merged: List[Stmt] = []
        i = 0
        while i < len(out):
            st = out[i]
            label = jump_label(st)
            if label is None:
                merged.append(st)
                i += 1
                continue
            cond = st.cond
            j = i + 1
            while j < len(out) and jump_label(out[j]) == label:
                cond = Binary(op="||", left=cond, right=out[j].cond)
                j += 1
            merged.append(If(cond=cond, then_body=[Goto(label=label)]))
            i = j
        return merged

    def _drop_fallthrough_jumps(self, stmts: List[Stmt]) -> List[Stmt]:
        """Remove goto L when the very next statement is L:.

        The fallback emitter has to write every edge explicitly, which leaves a
        jump in front of its own label. The C is correct either way, but a
        goto that the next line already performs is pure noise.
        """
        for st in stmts:
            if isinstance(st, If):
                st.then_body = self._drop_fallthrough_jumps(st.then_body)
                if st.else_body:
                    st.else_body = self._drop_fallthrough_jumps(st.else_body)
            elif isinstance(st, While):
                st.body = self._drop_fallthrough_jumps(st.body)

        def trailing_jump(st: Stmt):
            """Same, but also accepts an if whose body ends in a jump."""
            if isinstance(st, Goto):
                return st.label
            if isinstance(st, If) and not st.else_body and st.then_body:
                last = st.then_body[-1]
                if isinstance(last, Goto):
                    return last.label
            return None

        out: List[Stmt] = []
        for i, st in enumerate(stmts):
            if self._expired():
                self.truncated = True
                out.extend(stmts[i:])
                break
            nxt = stmts[i + 1] if i + 1 < len(stmts) else None
            if isinstance(nxt, Label) and trailing_jump(st) == nxt.name:
                if isinstance(st, Goto):
                    continue
                st.then_body.pop()
                if not st.then_body:
                    continue
            out.append(st)
        dedup: List[Stmt] = []
        for st in out:
            if (isinstance(st, Return) and st.value is None and dedup
                    and isinstance(dedup[-1], Return) and dedup[-1].value is None):
                continue
            dedup.append(st)
        return dedup

    def _inline_switch_cases(self, stmts: List[Stmt]) -> List[Stmt]:
        """Replace case-target gotos with single-block case bodies when safe.

        The switch node is built by the lifter, not by this module: its cases
        carry goto loc_<target> and the targets are emitted later as leftovers.
        This pass only rearranges that existing tree. A switch is left untouched
        unless every case target is a single basic block, all non-return cases
        converge on one join block, and no case falls through to another case.
        """
        out = list(stmts)
        replacements = 0
        for node in out:
            if not isinstance(node, Switch):
                continue
            if not self._inline_one_switch(node, out):
                continue
            replacements += 1
        if replacements and not any(isinstance(s, Label) for s in out):
            out = [s for s in out if not (
                isinstance(s, Comment)
                and s.text.endswith("remaining blocks reached only via cross jumps"))]
        return out

    def _inline_one_switch(self, node: Switch, stmts: List[Stmt]) -> bool:
        """Inline one Switch in place, returning whether anything changed."""
        targets: List[str] = []
        for _values, body in node.cases:
            if self._expired():
                self.truncated = True
                return False
            if len(body) != 1 or not isinstance(body[0], Goto):
                return False
            label = body[0].label
            if label not in targets:
                targets.append(label)
        if len(targets) < 2:
            return False

        index = next(i for i, stmt in enumerate(stmts) if stmt is node)
        label_pos: Dict[str, Tuple[int, int, List[Stmt]]] = {}
        for i, stmt in enumerate(stmts):
            if not isinstance(stmt, Label):
                continue
            j = i + 1
            while j < len(stmts) and not isinstance(stmts[j], Label):
                j += 1
            label_pos.setdefault(stmt.name, (i, j, list(stmts[i + 1:j])))
        slices: Dict[str, Tuple[int, int, List[Stmt]]] = {}
        join_label: Optional[str] = None
        for label in targets:
            found = label_pos.get(label)
            if found is None:
                return False
            start, end, body = found
            if start <= index:
                return False
            raw = self._block_for_label(label)
            if raw is None:
                return False
            if raw.term == "jmp":
                if raw.target is None:
                    return False
                next_label = self._label_for_va(raw.target)
                if next_label is None:
                    return False
                if join_label is None:
                    join_label = next_label
                elif join_label != next_label:
                    return False
            elif raw.term not in ("ret", "noreturn"):
                return False

            if any(isinstance(s, (If, While, Switch, For, Break, Continue))
                   for s in body):
                return False
            if any(isinstance(s, Label) for s in body):
                return False
            jumps = [s for s in body if isinstance(s, Goto)]
            if any(s.label != join_label for s in jumps):
                return False
            if raw.term == "jmp":
                if any(isinstance(s, Return) for s in body):
                    return False
                body = [s for s in body if not isinstance(s, Goto)]
            slices[label] = (start, end, body)

        if join_label is None:
            return False
        for label in targets:
            bid = self._block_for_label(label)
            if bid is None or bid.id in self.labels_used:
                return False
        join_bid = self._block_for_label(join_label)
        if join_bid is None or join_bid.id in {self._block_for_label(t).id for t in targets}:
            return False
        nxt = index + 1
        while nxt < len(stmts) and isinstance(stmts[nxt], Comment):
            nxt += 1
        after = stmts[nxt] if nxt < len(stmts) else None
        falls_into_join = (
            (isinstance(after, Label) and after.name == join_label)
            or (isinstance(after, Goto) and after.label == join_label)
            or (isinstance(after, Return)
                and not self._label_exists(stmts, join_label))
        )
        if not falls_into_join and not self._label_exists(stmts, join_label):
            return False

        for values, body in node.cases:
            label = body[0].label
            if label not in slices:
                return False
            body[:] = slices[label][2]

        ranges = sorted(((s[0], s[1]) for s in slices.values()), reverse=True)
        for start, end in ranges:
            del stmts[start:end]
        if not falls_into_join:
            stmts.insert(index + 1, Goto(label=join_label))
        for label in targets:
            bid = self._block_for_label(label)
            if bid is not None:
                self.labels_used.discard(bid.id)
        return True

    def _label_slice(self, stmts: List[Stmt],
                     label: str) -> Optional[Tuple[int, int, List[Stmt]]]:
        """Top-level label and the statements up to the next top-level label."""
        for i, stmt in enumerate(stmts):
            if isinstance(stmt, Label) and stmt.name == label:
                j = i + 1
                while j < len(stmts) and not isinstance(stmts[j], Label):
                    j += 1
                return i, j, list(stmts[i + 1:j])
        return None

    def _label_exists(self, stmts: List[Stmt], label: str) -> bool:
        """Whether a label is defined anywhere in the statement tree."""
        def has(target: List[Stmt]) -> bool:
            for stmt in target:
                if isinstance(stmt, Label) and stmt.name == label:
                    return True
                if isinstance(stmt, If):
                    if has(stmt.then_body) or has(stmt.else_body):
                        return True
                elif isinstance(stmt, While):
                    if has(stmt.body):
                        return True
                elif isinstance(stmt, Switch):
                    for _values, body in stmt.cases:
                        if has(body):
                            return True
                    if has(stmt.default):
                        return True
            return False

        return has(stmts)

    def _block_for_label(self, label: str):
        """Raw CFG block for a generated loc_ label."""
        return self._block_from_label.get(label)

    def _label_for_va(self, va: int) -> Optional[str]:
        """Generated label for a block start address."""
        raw = self.cfg.blocks.get(va)
        return self._label(raw.id) if raw is not None else None

    def _collect_gotos(self, stmts: List[Stmt]) -> List[Stmt]:
        """Make sure every goto target has a matching label."""
        defined: Set[str] = set()

        def collect_label(sts):
            """Collect every label defined anywhere in the tree."""
            for s in sts:
                if isinstance(s, Label):
                    defined.add(s.name)
                elif isinstance(s, If):
                    collect_label(s.then_body)
                    collect_label(s.else_body)
                elif isinstance(s, While):
                    collect_label(s.body)

        collect_label(stmts)
        missing = sorted(b for b in self.labels_used if self._label(b) not in defined)
        if not missing:
            return stmts
        out = list(stmts)
        for bid in missing:
            out.append(Label(name=self._label(bid)))
            out.append(Comment(text="block not expanded (lives in another branch)"))
        return out



