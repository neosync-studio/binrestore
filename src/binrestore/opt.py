"""
binrestore.opt
==============
Cleanup passes that run after structuring and before emission.

Two problems show up in every recovered function:

* a store whose value is never read again (rcx = a1; rcx = 0;), and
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

from dataclasses import dataclass, fields, is_dataclass
from typing import Dict, List, Optional, Set

from .ir import (
    AddrOf, Assign, Binary, Break, Call, CallStmt, Cast, Comment, Const,
    Continue, Expr, For, Global, Goto, If, Label, Load, Reg, Return, Select,
    Stmt, Switch, Unary, Var, While, walk_expr,
)


def _reads(e: Optional[object]) -> Set[str]:
    """Variable keys read by an expression."""
    keys: Set[str] = set()
    for node in walk_expr(e):
        if isinstance(node, Var):
            keys.add(node.key)
    return keys


def _escaped_keys(stmts: List[Stmt], frame_mode: bool = False) -> Set[str]:
    """Locals whose address is taken anywhere in the function."""
    keys: Set[str] = set()

    def visit(e) -> None:
        """Collect AddrOf(Var) and any Var under an AddrOf node."""
        for node in walk_expr(e):
            if isinstance(node, AddrOf):
                for inner in walk_expr(node.target):
                    if isinstance(inner, Var):
                        keys.add(inner.key)
            elif frame_mode and isinstance(node, Var) and node.key.startswith("stk:"):
                keys.add(node.key)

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


def _prune_list(body: List[Stmt], live: Set[str], escaped: Set[str],
                loop_live: Optional[Set[str]] = None,
                break_live: Optional[Set[str]] = None) -> List[Stmt]:
    """Backward walk over one statement list, dropping dead local stores.

    loop_live / break_live carry the variables live at a loop continue target
    and after a loop break.  Without them, a store before a continue can be
    killed by a later return arm and pruned even though the next iteration
    reads it.
    """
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
            s.then_body = _prune_list(s.then_body, then_live, escaped,
                                      loop_live, break_live)
            else_live = set(live)
            s.else_body = _prune_list(s.else_body, else_live, escaped,
                                      loop_live, break_live)
            live.update(cond_reads)
            live.update(then_live)
            live.update(else_live)
            out.append(s)
            continue
        if isinstance(s, While):
            outer_live = set(live)
            loop_reads = _all_reads(s.body) | _reads(s.cond)
            loop_entry = outer_live | loop_reads
            s.body = _prune_list(s.body, set(loop_entry), escaped,
                                 loop_entry, outer_live)
            live.update(loop_reads)
            out.append(s)
            continue
        if isinstance(s, For):
            outer_live = set(live)
            loop_reads = _all_reads(s.body) | _reads(s.cond)
            if s.step is not None:
                loop_reads |= _all_reads([s.step])
            if s.init is not None:
                loop_reads |= _all_reads([s.init])
            loop_entry = outer_live | loop_reads
            s.body = _prune_list(s.body, set(loop_entry), escaped,
                                 loop_entry, outer_live)
            live.update(loop_reads)
            out.append(s)
            continue
        if isinstance(s, Switch):
            merged: Set[str] = set()
            cases = []
            for values, case in s.cases:
                case_live = set(live)
                cases.append((values, _prune_list(case, case_live, escaped,
                                                  loop_live, break_live)))
                merged |= case_live
            default_live = set(live)
            s.default = _prune_list(s.default, default_live, escaped,
                                    loop_live, break_live)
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
        if isinstance(s, Continue):
            if loop_live is not None:
                live.update(loop_live)
            out.append(s)
            continue
        if isinstance(s, Break):
            if break_live is not None:
                live.update(break_live)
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
    """Recover x > k from t = x - k; if (t > 0).

    sub updates the destination before the following ja is rendered, so a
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


def _var_uses(body: List[Stmt]) -> Dict[str, int]:
    """Count Var occurrences in every expression of the tree, writes included."""
    counts: Dict[str, int] = {}

    def add(e: Optional[object]) -> None:
        """Count Var nodes in one expression."""
        for node in walk_expr(e):
            if isinstance(node, Var):
                counts[node.key] = counts.get(node.key, 0) + 1

    def scan(stmts: List[Stmt]) -> None:
        """Walk nested statements, counting vars in all expressions."""
        for s in stmts:
            if isinstance(s, Assign):
                add(s.dst)
                add(s.src)
            elif isinstance(s, CallStmt):
                add(s.call)
            elif isinstance(s, Return):
                add(s.value)
            elif isinstance(s, If):
                add(s.cond)
                scan(s.then_body)
                scan(s.else_body)
            elif isinstance(s, While):
                add(s.cond)
                scan(s.body)
            elif isinstance(s, For):
                if s.init is not None:
                    scan([s.init])
                add(s.cond)
                if s.step is not None:
                    scan([s.step])
                scan(s.body)
            elif isinstance(s, Switch):
                add(s.value)
                for _values, case in s.cases:
                    scan(case)
                scan(s.default)

    scan(body)
    return counts


def inline_single_use_temps(body: List[Stmt]) -> int:
    """Fold a temporary into the next statement when it is used once.

    Frame lifting materialises stack reads into temporaries before a store;
    many of them are consumed by the immediately following assignment or
    return. Moving the RHS into that single use removes both the temporary
    and one statement without changing evaluation order: the source has no
    call and the destination statement has no call, so only plain reads and
    arithmetic are reordered. Shared, escaped or called temporaries stay put.
    """
    counts = _var_uses(body)
    changed = 0

    def rewrite(stmts: List[Stmt]) -> None:
        nonlocal changed
        for s in stmts:
            if isinstance(s, If):
                rewrite(s.then_body)
                rewrite(s.else_body)
            elif isinstance(s, While):
                rewrite(s.body)
            elif isinstance(s, For):
                if s.init is not None:
                    rewrite([s.init])
                rewrite(s.body)
                if s.step is not None:
                    rewrite([s.step])
            elif isinstance(s, Switch):
                for _values, case in s.cases:
                    rewrite(case)
                rewrite(s.default)
        i = 0
        while i + 1 < len(stmts):
            a = stmts[i]
            b = stmts[i + 1]
            key = ""
            if (isinstance(a, Assign) and isinstance(a.dst, Var)
                    and a.dst.key.startswith("t:") and a.src is not None
                    and not _has_call(a.src)):
                key = a.dst.key
            if not key or counts.get(key) != 2:
                i += 1
                continue
            if isinstance(b, Assign) and isinstance(b.dst, Var) \
                    and b.dst.key == key:
                i += 1
                continue
            if any(getattr(node, "fp", False) for node in walk_expr(a.src)) \
                    or getattr(a.dst, "width", 64) == 80:
                i += 1
                continue
            width = getattr(a.dst, "width", 0) or 64
            value = a.src
            if getattr(value, "width", 0) != width \
                    or (isinstance(value, Cast) and value.signed):
                value = Cast(arg=value, width=width, signed=False)
            if isinstance(b, Assign):
                if _has_call(b.dst) or _has_call(b.src) \
                        or key in _reads(b.dst):
                    i += 1
                    continue
                stats = CopyPropStats()
                new_src = _subst(b.src, {key: value}, stats)
                if stats.replaced != 1:
                    i += 1
                    continue
                b.src = new_src
            elif isinstance(b, Return) and b.value is not None:
                if _has_call(b.value):
                    i += 1
                    continue
                stats = CopyPropStats()
                new_val = _subst(b.value, {key: value}, stats)
                if stats.replaced != 1:
                    i += 1
                    continue
                b.value = new_val
            else:
                i += 1
                continue
            del stmts[i]
            changed += 1
        return

    rewrite(body)
    return changed


def prune_dead_stores(body: List[Stmt], frame_mode: bool = False) -> int:
    """Drop assignments no later statement can observe; return how many went."""
    before = _count(body)
    escaped = _escaped_keys(body, frame_mode=frame_mode)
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



@dataclass
class CopyPropStats:
    """What one constant/copy propagation run changed."""

    candidates: int = 0
    replaced: int = 0
    removed: int = 0
    skipped: str = ""


FLOAT_NAMESPACES = ("argf:", "vec:", "xmm")
REGISTER_PREFIXES = ("r:", "reg:", "vec:")
SAFE_CONST_MAX = 0x7FFFFFFF


def _is_floatish(key: str) -> bool:
    """True for keys whose payload is floating point or vector data."""
    return key.startswith(FLOAT_NAMESPACES)


def _is_register(key: str) -> bool:
    """True when the key names a physical register instead of a stack slot."""
    return key.startswith(REGISTER_PREFIXES)


def _write_counts(stmts: List[Stmt]) -> Dict[str, int]:
    """Assignments to each bare local, keyed by variable key."""
    counts: Dict[str, int] = {}
    for s in _walk_stmts(stmts):
        if isinstance(s, Assign) and isinstance(s.dst, Var):
            counts[s.dst.key] = counts.get(s.dst.key, 0) + 1
    return counts


def _read_keys(stmts: List[Stmt]) -> Set[str]:
    """Every local read in the tree; a bare assignment target is not a read."""
    keys: Set[str] = set()
    for s in _walk_stmts(stmts):
        if isinstance(s, Assign):
            if not isinstance(s.dst, Var):
                keys |= _reads(s.dst)
            keys |= _reads(s.src)
        elif isinstance(s, CallStmt):
            keys |= _reads(s.call)
        elif isinstance(s, Return):
            keys |= _reads(s.value)
        else:
            for expr in _stmt_exprs(s):
                keys |= _reads(expr)
    return keys


def _const_value_ok(value: int, width: int) -> bool:
    """True when the literal keeps the C type the variable had.

    The emitter prints values above 0x7fffffff as hex, which C types as
    unsigned int. Shifting or comparing such a literal does not follow a wider
    variable's promotion, so only small non-negative values are substituted.
    """
    if not isinstance(value, int) or isinstance(value, bool):
        return False
    if value < 0 or value > SAFE_CONST_MAX:
        return False
    return value < (1 << max(width, 1))


def _clone_atom(atom: Expr) -> Expr:
    """Copy an atomic replacement so no two use sites share one instance."""
    if isinstance(atom, Const):
        return Const(value=atom.value, width=atom.width)
    if isinstance(atom, Var):
        return Var(key=atom.key, name=atom.name, width=atom.width,
                   is_param=atom.is_param)
    return atom


def _subst(e: Optional[Expr], env: Dict[str, Expr],
           stats: CopyPropStats) -> Optional[Expr]:
    """Replace mapped locals in one expression, never under AddrOf."""
    if e is None:
        return None
    if isinstance(e, Var):
        atom = env.get(e.key)
        if atom is None:
            return e
        stats.replaced += 1
        return _clone_atom(atom)
    if isinstance(e, AddrOf):
        return e
    if isinstance(e, Unary):
        return Unary(op=e.op, arg=_subst(e.arg, env, stats), width=e.width)
    if isinstance(e, Cast):
        arg = _subst(e.arg, env, stats)
        if isinstance(arg, Const) and not e.fp and arg is not e.arg:
            if _const_value_ok(arg.value, e.width):
                return Const(value=arg.value, width=e.width)
        return Cast(arg=arg, width=e.width, signed=e.signed, fp=e.fp)
    if isinstance(e, Binary):
        return Binary(op=e.op, left=_subst(e.left, env, stats),
                      right=_subst(e.right, env, stats), width=e.width)
    if isinstance(e, Select):
        return Select(cond=_subst(e.cond, env, stats), a=_subst(e.a, env, stats),
                      b=_subst(e.b, env, stats), width=e.width)
    if isinstance(e, Load):
        return Load(addr=_subst(e.addr, env, stats), width=e.width, fp=e.fp)
    return e


def _usable_key(key: str, has_calls: bool) -> bool:
    """True when a value in this slot survives the calls the function makes."""
    if _is_floatish(key):
        return False
    return not (has_calls and _is_register(key))


def _mapping_value(expr: Optional[Expr], dst_width: int,
                   has_calls: bool) -> Optional[Expr]:
    """The value to record for a slot, or None when the source is not atomic.

    A wider source is truncated through an unsigned cast, which is exactly what
    storing into the slot does; a narrower one is refused.
    """
    if isinstance(expr, Const):
        if not _const_value_ok(expr.value, dst_width):
            return None
        return Const(value=expr.value, width=dst_width)
    if isinstance(expr, Var):
        if not _usable_key(expr.key, has_calls):
            return None
        if expr.width == dst_width:
            return _clone_atom(expr)
        if expr.width > dst_width:
            return Cast(arg=_clone_atom(expr), width=dst_width, signed=False,
                        fp=False)
        return None
    if isinstance(expr, Cast) and not expr.fp and expr.width == dst_width:
        inner = expr.arg
        if isinstance(inner, Const):
            if not _const_value_ok(inner.value, dst_width):
                return None
            return Cast(arg=Const(value=inner.value, width=dst_width),
                        width=expr.width, signed=expr.signed, fp=False)
        if isinstance(inner, Var) and _usable_key(inner.key, has_calls):
            return Cast(arg=_clone_atom(inner), width=expr.width,
                        signed=expr.signed, fp=False)
    return None


def _collect_candidates(stmts: List[Stmt], writes: Dict[str, int],
                        escaped: Set[str], has_calls: bool) -> Dict[str, Expr]:
    """Atomic single-write locals that can be replaced at every use site."""
    out: Dict[str, Expr] = {}
    for s in _walk_stmts(stmts):
        if not (isinstance(s, Assign) and isinstance(s.dst, Var)):
            continue
        dst = s.dst
        key = dst.key
        if key in out or dst.is_param or not _usable_key(key, has_calls):
            continue
        if key in escaped or writes.get(key) != 1:
            continue
        value = _mapping_value(s.src, dst.width, has_calls)
        if value is not None:
            out[key] = value
    return out


def _atom_keys(atom: Optional[Expr]) -> Set[str]:
    """The locals a recorded replacement reads."""
    if isinstance(atom, Var):
        return {atom.key}
    if isinstance(atom, Cast) and isinstance(atom.arg, Var):
        return {atom.arg.key}
    return set()


def _drop_dependents(env: Dict[str, Expr], key: str) -> None:
    """Forget mappings that read key, and the mapping for key itself."""
    for name in [n for n, atom in env.items() if key in _atom_keys(atom)]:
        del env[name]
    env.pop(key, None)


def _process_list(stmts: List[Stmt], cands: Dict[str, Expr], has_calls: bool,
                  stats: CopyPropStats) -> List[Stmt]:
    """Propagate inside one straight-line list, recursing with fresh state."""
    env: Dict[str, Expr] = {}
    out: List[Stmt] = []
    for s in stmts:
        if isinstance(s, Assign):
            if isinstance(s.dst, Var):
                _drop_dependents(env, s.dst.key)
                s.src = _subst(s.src, env, stats)
                value = None
                if s.dst.key in cands:
                    value = _mapping_value(s.src, s.dst.width, has_calls)
                if value is None:
                    env.pop(s.dst.key, None)
                else:
                    env[s.dst.key] = value
            else:
                env.clear()
            out.append(s)
            continue
        if isinstance(s, CallStmt):
            out.append(s)
            continue
        if isinstance(s, Return):
            s.value = _subst(s.value, env, stats)
            env.clear()
            out.append(s)
            continue
        if isinstance(s, If):
            env.clear()
            s.then_body = _process_list(s.then_body, cands, has_calls, stats)
            s.else_body = _process_list(s.else_body, cands, has_calls, stats)
            out.append(s)
            continue
        if isinstance(s, While):
            env.clear()
            s.body = _process_list(s.body, cands, has_calls, stats)
            out.append(s)
            continue
        if isinstance(s, For):
            env.clear()
            if s.init is not None:
                s.init = _process_list([s.init], cands, has_calls, stats)[0]
            s.body = _process_list(s.body, cands, has_calls, stats)
            if s.step is not None:
                s.step = _process_list([s.step], cands, has_calls, stats)[0]
            out.append(s)
            continue
        if isinstance(s, Switch):
            env.clear()
            s.cases = [(values, _process_list(case, cands, has_calls, stats))
                       for values, case in s.cases]
            s.default = _process_list(s.default, cands, has_calls, stats)
            out.append(s)
            continue
        out.append(s)
    return out


def _drop_dead_assignments(stmts: List[Stmt], dead: Set[str],
                           stats: CopyPropStats) -> List[Stmt]:
    """Remove the candidate stores whose target is no longer read anywhere."""
    out: List[Stmt] = []
    for s in stmts:
        if isinstance(s, Assign) and isinstance(s.dst, Var) and s.dst.key in dead:
            stats.removed += 1
            continue
        if isinstance(s, If):
            s.then_body = _drop_dead_assignments(s.then_body, dead, stats)
            s.else_body = _drop_dead_assignments(s.else_body, dead, stats)
        elif isinstance(s, While):
            s.body = _drop_dead_assignments(s.body, dead, stats)
        elif isinstance(s, For):
            if s.init is not None:
                init = _drop_dead_assignments([s.init], dead, stats)
                s.init = init[0] if init else None
            s.body = _drop_dead_assignments(s.body, dead, stats)
            if s.step is not None:
                step = _drop_dead_assignments([s.step], dead, stats)
                s.step = step[0] if step else None
        elif isinstance(s, Switch):
            s.cases = [(values, _drop_dead_assignments(case, dead, stats))
                       for values, case in s.cases]
            s.default = _drop_dead_assignments(s.default, dead, stats)
        out.append(s)
    return out


def const_copy_prop(body: List[Stmt]) -> CopyPropStats:
    """Replace single-write atomic locals inside straight-line statement lists.

    The pass runs after guard recovery and before cast folding. A call does not
    stop it: the candidates are stack slots whose address never escapes, so a
    callee cannot observe or change them, while register-backed slots are
    rejected as soon as the function calls anything. Propagation stays inside
    one statement list, and a store is removed only once its target is read
    nowhere in the function.
    """
    stats = CopyPropStats()
    has_calls = False
    for s in _walk_stmts(body):
        if isinstance(s, (Goto, Label)):
            stats.skipped = "goto"
            return stats
        if isinstance(s, CallStmt) or any(_has_call(expr) for expr in _stmt_exprs(s)):
            has_calls = True
    escaped = _escaped_keys(body)
    cands = _collect_candidates(body, _write_counts(body), escaped, has_calls)
    stats.candidates = len(cands)
    if not cands:
        return stats
    body[:] = _process_list(body, cands, has_calls, stats)
    remaining = _read_keys(body)
    dead = {key for key in cands if key not in remaining}
    if dead:
        body[:] = _drop_dead_assignments(body, dead, stats)
    return stats
