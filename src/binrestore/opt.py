"""
binrestore.opt
==============
Cleanup passes that run after structuring and before emission.

Two problems show up in every recovered function:

* a store whose value is never read again (`rcx = a1; rcx = 0;`), and
* casts wrapped around casts, because every 32-bit operation re-asserts its
  width.

Both are noise, not semantics. The dead store pass is a backward liveness walk
over the structured tree: a local is only kept when some later statement reads
it, a call consumes it, or its address escaped. Memory stores and anything
involving an escaped local are always kept, because pruning those can change
what the program observes.

The third pass is diagnostic rather than cosmetic: a loop whose condition reads
a variable with no assignment anywhere in the function reports that gap as a
comment, because the lifted value would otherwise default to zero and look like
a real bound.
"""

from __future__ import annotations

from dataclasses import fields, is_dataclass
from typing import List, Optional, Set

from .ir import (
    AddrOf, Assign, Binary, Call, CallStmt, Cast, Comment, Const, Expr, For, Global,
    Goto, If, Load, Reg, Return, Select, Stmt, Switch, Unary, Var, While,
    walk_expr,
)


def _reads(e: Optional[object]) -> Set[str]:
    """Variable keys read by an expression."""
    keys: Set[str] = set()
    for node in walk_expr(e):
        if isinstance(node, Var):
            keys.add(node.key)
    return keys


def _escaped_keys(stmts: List[Stmt]) -> Set[str]:
    """Locals whose address is taken anywhere in the function."""
    keys: Set[str] = set()

    def visit(e) -> None:
        """Collect AddrOf(Var) and any Var under an AddrOf node."""
        for node in walk_expr(e):
            if isinstance(node, AddrOf):
                for inner in walk_expr(node.target):
                    if isinstance(inner, Var):
                        keys.add(inner.key)

    def scan(body: List[Stmt]) -> None:
        """Walk statements for address-taking expressions."""
        for s in body:
            if isinstance(s, Assign):
                visit(s.dst)
                visit(s.src)
            elif isinstance(s, CallStmt):
                visit(s.call)
            elif isinstance(s, Return):
                visit(s.value)
            elif isinstance(s, If):
                visit(s.cond)
                scan(s.then_body)
                scan(s.else_body)
            elif isinstance(s, While):
                visit(s.cond)
                scan(s.body)
            elif isinstance(s, For):
                if s.init is not None:
                    scan([s.init])
                visit(s.cond)
                if s.step is not None:
                    scan([s.step])
                scan(s.body)
            elif isinstance(s, Switch):
                visit(s.value)
                for _, case in s.cases:
                    scan(case)
                scan(s.default)

    scan(stmts)
    return keys


def _all_reads(stmts: List[Stmt]) -> Set[str]:
    """Every variable read anywhere in a statement list."""
    keys: Set[str] = set()

    def scan(body: List[Stmt]) -> None:
        """Walk nested statements, unioning their reads."""
        for s in body:
            if isinstance(s, Assign):
                keys.update(_reads(s.dst))
                keys.update(_reads(s.src))
            elif isinstance(s, CallStmt):
                keys.update(_reads(s.call))
            elif isinstance(s, Return):
                keys.update(_reads(s.value))
            elif isinstance(s, If):
                keys.update(_reads(s.cond))
                scan(s.then_body)
                scan(s.else_body)
            elif isinstance(s, While):
                keys.update(_reads(s.cond))
                scan(s.body)
            elif isinstance(s, For):
                if s.init is not None:
                    scan([s.init])
                keys.update(_reads(s.cond))
                if s.step is not None:
                    scan([s.step])
                scan(s.body)
            elif isinstance(s, Switch):
                keys.update(_reads(s.value))
                for _, case in s.cases:
                    scan(case)
                scan(s.default)

    scan(stmts)
    return keys


def _has_call(e: Optional[object]) -> bool:
    """True when dropping the expression would drop a call."""
    return any(isinstance(node, Call) for node in walk_expr(e))


def _prune_list(body: List[Stmt], live: Set[str], escaped: Set[str]) -> List[Stmt]:
    """Backward walk over one statement list, dropping dead local stores."""
    out: List[Stmt] = []
    for s in reversed(body):
        if isinstance(s, Assign) and isinstance(s.dst, Var):
            key = s.dst.key
            if key in escaped:
                live.update(_reads(s.src))
                out.append(s)
                continue
            if key in live:
                live.discard(key)
                live.update(_reads(s.src))
                out.append(s)
                continue
            if _has_call(s.src):
                live.update(_reads(s.src))
                out.append(s)
            continue
        if isinstance(s, If):
            cond_reads = _reads(s.cond)
            then_live = set(live)
            s.then_body = _prune_list(s.then_body, then_live, escaped)
            else_live = set(live)
            s.else_body = _prune_list(s.else_body, else_live, escaped)
            live.update(cond_reads)
            live.update(then_live)
            live.update(else_live)
            out.append(s)
            continue
        if isinstance(s, While):
            loop_reads = _all_reads(s.body) | _reads(s.cond)
            s.body = _prune_list(s.body, live | loop_reads, escaped)
            live.update(loop_reads)
            out.append(s)
            continue
        if isinstance(s, For):
            loop_reads = _all_reads(s.body) | _reads(s.cond)
            if s.step is not None:
                loop_reads |= _all_reads([s.step])
            if s.init is not None:
                loop_reads |= _all_reads([s.init])
            s.body = _prune_list(s.body, live | loop_reads, escaped)
            live.update(loop_reads)
            out.append(s)
            continue
        if isinstance(s, Switch):
            merged: Set[str] = set()
            cases = []
            for values, case in s.cases:
                case_live = set(live)
                cases.append((values, _prune_list(case, case_live, escaped)))
                merged |= case_live
            default_live = set(live)
            s.default = _prune_list(s.default, default_live, escaped)
            s.cases = cases
            live.update(_reads(s.value))
            live.update(merged)
            live.update(default_live)
            out.append(s)
            continue
        if isinstance(s, CallStmt):
            live.update(_reads(s.call))
            out.append(s)
            continue
        if isinstance(s, Return):
            live.update(_reads(s.value))
            out.append(s)
            continue
        if isinstance(s, Assign):
            live.update(_reads(s.dst))
            live.update(_reads(s.src))
            out.append(s)
            continue
        out.append(s)
    out.reverse()
    return out


def _goto_labels(body: List[Stmt]) -> Set[str]:
    """Every label named by a goto anywhere in the tree."""
    labels: Set[str] = set()

    def scan(sts: List[Stmt]) -> None:
        for s in sts:
            if isinstance(s, Goto):
                labels.add(s.label)
            elif isinstance(s, If):
                scan(s.then_body)
                scan(s.else_body)
            elif isinstance(s, While):
                scan(s.body)
            elif isinstance(s, For):
                if s.init is not None:
                    scan([s.init])
                scan(s.body)
                if s.step is not None:
                    scan([s.step])
            elif isinstance(s, Switch):
                for _values, case in s.cases:
                    scan(case)
                scan(s.default)

    scan(body)
    return labels


def _prune_goto_list(body: List[Stmt], keep: Set[str], escaped: Set[str]) -> List[Stmt]:
    """Drop only stores whose destination is never read anywhere.

    A backward linear liveness walk is unsound once a label joins several
    predecessor blocks: the last store on one path kills the live set for the
    stores on every other path. Until the optimizer has a real CFG, functions
    that contain goto keep every store to a variable read anywhere in the
    function and discard only destinations that are never read at all.
    """
    out: List[Stmt] = []
    for s in body:
        if isinstance(s, Assign) and isinstance(s.dst, Var):
            key = s.dst.key
            if key not in keep and key not in escaped and not _has_call(s.src):
                continue
        elif isinstance(s, If):
            s.then_body = _prune_goto_list(s.then_body, keep, escaped)
            s.else_body = _prune_goto_list(s.else_body, keep, escaped)
        elif isinstance(s, While):
            s.body = _prune_goto_list(s.body, keep, escaped)
        elif isinstance(s, For):
            if s.init is not None:
                init = _prune_goto_list([s.init], keep, escaped)
                s.init = init[0] if init else None
            s.body = _prune_goto_list(s.body, keep, escaped)
            if s.step is not None:
                step = _prune_goto_list([s.step], keep, escaped)
                s.step = step[0] if step else None
        elif isinstance(s, Switch):
            s.cases = [(values, _prune_goto_list(case, keep, escaped))
                       for values, case in s.cases]
            s.default = _prune_goto_list(s.default, keep, escaped)
        out.append(s)
    return out


def fix_unsigned_guards(body: List[Stmt]) -> int:
    """Recover `x > k` from `t = x - k; if (t > 0)`.

    `sub` updates the destination before the following `ja` is rendered, so a
    guard that tests the borrow can survive as a comparison against the
    wrapped difference. The subtraction and the comparison are adjacent at
    -O0; rewriting the comparison to the pre-subtraction value is exact for
    unsigned ranges and avoids reporting a default arm for small inputs.
    """
    changed = 0

    def scan(sts: List[Stmt]) -> None:
        nonlocal changed
        for i, s in enumerate(sts):
            if isinstance(s, If):
                cond = s.cond
                if (isinstance(cond, Binary) and cond.op == ">"
                        and isinstance(cond.left, Var)
                        and isinstance(cond.right, Const)
                        and isinstance(cond.right.value, int)
                        and cond.right.value >= 0):
                    key = cond.left.key
                    for j in range(i - 1, max(i - 5, -1), -1):
                        prev = sts[j]
                        if not (isinstance(prev, Assign) and isinstance(prev.dst, Var)
                                and prev.dst.key == key
                                and isinstance(prev.src, Binary) and prev.src.op == "-"
                                and isinstance(prev.src.left, Var)
                                and prev.src.left.key == key
                                and isinstance(prev.src.right, Const)
                                and isinstance(prev.src.right.value, int)):
                            continue
                        for k in range(j - 1, max(j - 5, -1), -1):
                            earlier = sts[k]
                            if (isinstance(earlier, Assign) and isinstance(earlier.dst, Var)
                                    and earlier.dst.key == key):
                                s.cond = Binary(">", earlier.src, prev.src.right,
                                                cond.width)
                                changed += 1
                                break
                        break
                scan(s.then_body)
                scan(s.else_body)
            elif isinstance(s, While):
                scan(s.body)
            elif isinstance(s, For):
                if s.init is not None:
                    scan([s.init])
                scan(s.body)
                if s.step is not None:
                    scan([s.step])
            elif isinstance(s, Switch):
                for _values, case in s.cases:
                    scan(case)
                scan(s.default)

    scan(body)
    return changed


def prune_dead_stores(body: List[Stmt]) -> int:
    """Drop assignments no later statement can observe; return how many went."""
    before = _count(body)
    escaped = _escaped_keys(body)
    if _goto_labels(body):
        body[:] = _prune_goto_list(body, _all_reads(body), escaped)
        return before - _count(body)
    live: Set[str] = set()
    pruned = _prune_list(body, live, escaped)
    body[:] = pruned
    return before - _count(body)


def _count(body: List[Stmt]) -> int:
    """Number of statements in a nested body, used to report the delta."""
    total = 0
    for s in body:
        total += 1
        if isinstance(s, If):
            total += _count(s.then_body) + _count(s.else_body)
        elif isinstance(s, While):
            total += _count(s.body)
        elif isinstance(s, For):
            total += _count(s.body)
            if s.init is not None:
                total += 1
            if s.step is not None:
                total += 1
        elif isinstance(s, Switch):
            total += _count(s.default)
            total += sum(_count(case) for _, case in s.cases)
    return total


def _simplify(e):
    """Collapse a cast whose operand is the same cast, and recurse into children."""
    if e is None or not is_dataclass(e):
        return e
    if isinstance(e, Cast):
        arg = _simplify(e.arg)
        if isinstance(arg, Cast) and arg.width == e.width and arg.fp == e.fp:
            arg = arg.arg
        return Cast(arg=arg, width=e.width, signed=e.signed, fp=e.fp)
    for f in fields(e):
        value = getattr(e, f.name)
        if isinstance(value, list):
            for i, item in enumerate(value):
                if is_dataclass(item):
                    value[i] = _simplify(item)
        elif is_dataclass(value):
            setattr(e, f.name, _simplify(value))
    return e


def simplify_casts(body: List[Stmt]) -> None:
    """Remove casts nested inside casts of the same width, in place."""
    for s in body:
        if isinstance(s, Assign):
            s.dst = _simplify(s.dst)
            s.src = _simplify(s.src)
        elif isinstance(s, CallStmt):
            s.call = _simplify(s.call)
        elif isinstance(s, Return):
            s.value = _simplify(s.value)
        elif isinstance(s, If):
            s.cond = _simplify(s.cond)
            simplify_casts(s.then_body)
            simplify_casts(s.else_body)
        elif isinstance(s, While):
            s.cond = _simplify(s.cond)
            simplify_casts(s.body)
        elif isinstance(s, For):
            if s.init is not None:
                simplify_casts([s.init])
            s.cond = _simplify(s.cond)
            if s.step is not None:
                simplify_casts([s.step])
            simplify_casts(s.body)
        elif isinstance(s, Switch):
            s.value = _simplify(s.value)
            for _, case in s.cases:
                simplify_casts(case)
            simplify_casts(s.default)


def _walk_stmts(stmts: List[Stmt]):
    """Yield every statement, nested bodies included."""
    for s in stmts:
        yield s
        if isinstance(s, If):
            yield from _walk_stmts(s.then_body)
            yield from _walk_stmts(s.else_body)
        elif isinstance(s, While):
            yield from _walk_stmts(s.body)
        elif isinstance(s, For):
            if s.init is not None:
                yield from _walk_stmts([s.init])
            if s.step is not None:
                yield from _walk_stmts([s.step])
            yield from _walk_stmts(s.body)
        elif isinstance(s, Switch):
            for _, case in s.cases:
                yield from _walk_stmts(case)
            yield from _walk_stmts(s.default)


def _stmt_exprs(s: Stmt):
    """The expressions a statement owns, in no particular order."""
    if isinstance(s, Assign):
        return [s.dst, s.src]
    if isinstance(s, CallStmt):
        return [s.call]
    if isinstance(s, Return):
        return [s.value]
    if isinstance(s, If):
        return [s.cond]
    if isinstance(s, While):
        return [s.cond]
    if isinstance(s, For):
        return [s.cond]
    if isinstance(s, Switch):
        return [s.value]
    return []


def _cond_vars(cond) -> List[Var]:
    """Variables a condition reads, first mention only."""
    seen: Set[str] = set()
    out: List[Var] = []
    for node in walk_expr(cond):
        if isinstance(node, Var) and node.key not in seen:
            seen.add(node.key)
            out.append(node)
    return out


def annotate_undefined_reads(body: List[Stmt]) -> int:
    """Flag loop conditions that read a variable before any assignment reaches them.

    A register read before a write means the lift could not find a reaching
    definition: either the original code is undefined there, or the data flow
    broke. The scan keeps a set of variables assigned so far while walking the
    statement tree, so a loop that is tested before the only assignment is
    still reported; a whole-function pre-scan would hide exactly that case.
    Branch joins use the union of both exits, which is conservative: it may
    miss a path where one arm skipped the assignment, but it never invents a
    warning for a value that is defined on every path reaching the loop.
    """
    params: Set[str] = set()
    for s in _walk_stmts(body):
        for expr in _stmt_exprs(s):
            for node in walk_expr(expr):
                if isinstance(node, Var) and node.is_param:
                    params.add(node.key)

    warned: Set[str] = set()

    def warn_cond(cond: Optional[Expr], known: Set[str], out: List[Stmt]) -> None:
        """Append one warning per undefined variable in a loop condition."""
        for var in _cond_vars(cond):
            if var.key in known or var.key in params or var.key in warned:
                continue
            warned.add(var.key)
            out.append(Comment(
                f"[WARN] {var.name or var.key} is read by the loop condition "
                "but never assigned before the loop; the value is undefined"))

    def process(stmts: List[Stmt], assigned_in: Set[str]) -> tuple[List[Stmt], Set[str]]:
        """Walk one statement list in order, returning its output and assigned set."""
        out: List[Stmt] = []
        assigned = set(assigned_in)
        for s in stmts:
            if isinstance(s, While):
                if s.do_while:
                    s.body, body_out = process(s.body, set(assigned))
                    check_set = assigned | body_out
                    warn_cond(s.cond, check_set, out)
                    assigned |= body_out
                else:
                    warn_cond(s.cond, assigned, out)
                    s.body, body_out = process(s.body, set(assigned))
                    assigned |= body_out
            elif isinstance(s, For):
                if s.init is not None:
                    init, assigned = process([s.init], assigned)
                    s.init = init[0]
                warn_cond(s.cond, assigned, out)
                s.body, body_out = process(s.body, set(assigned))
                assigned |= body_out
                if s.step is not None:
                    step, step_out = process([s.step], set(assigned))
                    s.step = step[0]
                    assigned |= step_out
            elif isinstance(s, If):
                s.then_body, then_out = process(s.then_body, set(assigned))
                s.else_body, else_out = process(s.else_body, set(assigned))
                assigned |= then_out | else_out
            elif isinstance(s, Switch):
                cases = []
                merged: Set[str] = set()
                for vals, case in s.cases:
                    new_case, case_out = process(case, set(assigned))
                    cases.append((vals, new_case))
                    merged |= case_out
                s.cases = cases
                s.default, default_out = process(s.default, set(assigned))
                assigned |= merged | default_out
            elif isinstance(s, Assign) and isinstance(s.dst, Var):
                assigned.add(s.dst.key)
            out.append(s)
        return out, assigned

    body[:], _ = process(body, set())
    return len(warned)
