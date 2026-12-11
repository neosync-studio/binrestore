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
"""

from __future__ import annotations

from dataclasses import fields, is_dataclass
from typing import List, Optional, Set

from .ir import (
    AddrOf, Assign, Binary, Call, CallStmt, Cast, Const, For, Global, If,
    Load, Reg, Return, Select, Stmt, Switch, Unary, Var, While, walk_expr,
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
            branch_reads = _all_reads(s.then_body) | _all_reads(s.else_body)
            s.then_body = _prune_list(s.then_body, live | branch_reads, escaped)
            s.else_body = _prune_list(s.else_body, live | branch_reads, escaped)
            live.update(cond_reads)
            live.update(branch_reads)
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
            case_reads = _reads(s.value) | _all_reads(s.default)
            for _, case in s.cases:
                case_reads |= _all_reads(case)
            for idx, (values, case) in enumerate(s.cases):
                s.cases[idx] = (values, _prune_list(case, live | case_reads, escaped))
            s.default = _prune_list(s.default, live | case_reads, escaped)
            live.update(case_reads)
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


def prune_dead_stores(body: List[Stmt]) -> int:
    """Drop assignments no later statement can observe; return how many went."""
    before = _count(body)
    escaped = _escaped_keys(body)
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
