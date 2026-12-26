"""
binrestore.ir
=============
Intermediate representation used by the decompiler.

Two layers:
    Expr -- something that can be evaluated (constant, register, stack slot,
            arithmetic, memory read, call)
    Stmt -- something with side effects (assign, call, return, if, while, goto)

Design notes:
    * Bit widths are preserved everywhere so the emitted C gets correct types.
    * Every stack slot keeps a stable key, so the naming pass can rename
      variables without touching the structure.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


class Expr:
    """Base class for all expressions. width is the result width in bits."""

    width: int = 64

    def __repr__(self) -> str:
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"<{type(self).__name__} w{self.width}>"


@dataclass(eq=True)
class Const(Expr):
    value: int
    width: int = 64

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        if -9 <= self.value <= 255:
            return hex(self.value) if self.value < 0 else str(self.value)
        return hex(self.value)


@dataclass(eq=True)
class Reg(Expr):
    """Physical register. name is the canonical 64-bit form, e.g. RAX."""

    name: str
    width: int = 64

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return self.name.lower()


@dataclass(eq=True)
class Var(Expr):
    """Local variable or parameter. key is stable, name is for display."""

    key: str
    name: str = ""
    width: int = 64
    is_param: bool = False
    struct_kind: str = ""

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return self.name or self.key


@dataclass(eq=True)
class Global(Expr):
    """Reference to global data at a fixed address.

    is_code marks an address inside an executable section: x86 keeps a code
    address in the same 64-bit register as a data address, but the C value is
    (uint64_t)(uintptr_t)&function, not the contents of a global.
    """

    addr: int
    width: int = 64
    name: str = ""
    is_string: bool = False
    is_code: bool = False

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return self.name or f"g_{self.addr:x}"


@dataclass(eq=True)
class Unary(Expr):
    op: str = "-"
    arg: Optional[Expr] = None
    width: int = 64

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"{self.op}{self.arg!r}"


@dataclass(eq=True)
class Binary(Expr):
    op: str = "+"
    left: Optional[Expr] = None
    right: Optional[Expr] = None
    width: int = 64
    fp: bool = False

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"({self.left!r} {self.op} {self.right!r})"


@dataclass(eq=True)
class Load(Expr):
    """Read from memory: *addr."""

    addr: Optional[Expr] = None
    width: int = 64
    fp: bool = False

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"*({self.addr!r})"


@dataclass(eq=True)
class AddrOf(Expr):
    """Address of an object: &var."""

    target: Optional[Expr] = None
    width: int = 64

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"&({self.target!r})"


@dataclass(eq=True)
class Cast(Expr):
    """Width conversion (truncation or sign/zero extension)."""

    arg: Optional[Expr] = None
    width: int = 64
    signed: bool = False
    fp: bool = False

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"((w{self.width}){self.arg!r})"


@dataclass(eq=True)
class Call(Expr):
    """Function call. The return value lands in RAX.

    target is text, because an indirect call is described rather than named.
    indirect says how to read it: "value" for (*rax) (the register holds the
    callee address), "slot" for (*(rcx + 0x18)) (the slot holds it). refs
    keeps the expressions the text mentions so the emitter declares them.
    """

    target: str = ""
    args: List[Expr] = field(default_factory=list)
    width: int = 64
    addr: int = 0
    site: int = 0
    indirect: str = ""
    refs: List[Expr] = field(default_factory=list)
    target_expr: Optional[Expr] = None
    fp_width: int = 0
    abi_struct: str = ""
    ldc: bool = False

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"{self.target}(...)"


@dataclass(eq=True)
class StructField(Expr):
    """One field of a small returned struct held in a local or call value."""

    base: Optional[Expr] = None
    field_name: str = "x"
    width: int = 64
    fp: bool = False

    def __repr__(self):
        return f"{self.base}.{self.field_name}"


@dataclass(eq=True)
class StructMake(Expr):
    """Construct a small SysV-returned struct from its field values."""

    kind: str = "sse2"
    fields: List[Expr] = field(default_factory=list)
    width: int = 128

    def __repr__(self):
        return f"<{self.kind} struct>"


@dataclass(eq=True)
class Select(Expr):
    """Ternary operator: cond ? a : b (produced by cmov instructions)."""

    cond: Optional[Expr] = None
    a: Optional[Expr] = None
    b: Optional[Expr] = None
    width: int = 64

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"({self.cond!r} ? {self.a!r} : {self.b!r})"


class Stmt:
    pass


@dataclass
class Assign(Stmt):
    dst: Optional[Expr] = None
    src: Optional[Expr] = None

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"{self.dst!r} = {self.src!r}"


@dataclass
class CallStmt(Stmt):
    call: Optional[Call] = None
    result: Optional[Expr] = None

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"{self.call!r}"


@dataclass
class Return(Stmt):
    value: Optional[Expr] = None

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"return {self.value!r}"


@dataclass
class If(Stmt):
    cond: Optional[Expr] = None
    then_body: List[Stmt] = field(default_factory=list)
    else_body: List[Stmt] = field(default_factory=list)

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"if ({self.cond!r})"


@dataclass
class While(Stmt):
    cond: Optional[Expr] = None
    body: List[Stmt] = field(default_factory=list)
    do_while: bool = False

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"{'do' if self.do_while else 'while'} ({self.cond!r})"


@dataclass
class For(Stmt):
    """Kept for future use: nicer output for counting loops."""

    init: Optional[Stmt] = None
    cond: Optional[Expr] = None
    step: Optional[Stmt] = None
    body: List[Stmt] = field(default_factory=list)


@dataclass
class Switch(Stmt):
    value: Optional[Expr] = None
    cases: List[Tuple[List[int], List[Stmt]]] = field(default_factory=list)
    default: List[Stmt] = field(default_factory=list)


@dataclass
class Break(Stmt):
    """Leave the innermost loop; used when a loop header has real statements."""

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return "break"


@dataclass
class Continue(Stmt):
    """Jump back to the loop header; the body re-tests at the bottom."""

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return "continue"


@dataclass
class Goto(Stmt):
    label: str = ""

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"goto {self.label}"


@dataclass
class Label(Stmt):
    name: str = ""

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"{self.name}:"


@dataclass
class Comment(Stmt):
    text: str = ""

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"// {self.text}"


@dataclass
class AsmHint(Stmt):
    """A raw instruction we could not lift, kept as a comment for reference."""

    text: str = ""

    def __repr__(self):
        """Debug form, used by the tests and by traces, never by the emitter."""
        return f"/* [WARN] Unmodeled instruction: {self.text} */"


def walk_expr(e: Optional[Expr]):
    """Depth-first traversal over every node of an expression tree."""
    if e is None:
        return
    yield e
    if isinstance(e, (Unary, Cast)):
        yield from walk_expr(e.arg)
    elif isinstance(e, AddrOf):
        yield from walk_expr(e.target)
    elif isinstance(e, Select):
        yield from walk_expr(e.cond)
        yield from walk_expr(e.a)
        yield from walk_expr(e.b)
    elif isinstance(e, Binary):
        yield from walk_expr(e.left)
        yield from walk_expr(e.right)
    elif isinstance(e, Load):
        yield from walk_expr(e.addr)
    elif isinstance(e, Call):
        for a in e.args:
            yield from walk_expr(a)
        for r in e.refs:
            yield from walk_expr(r)
        yield from walk_expr(e.target_expr)
    elif isinstance(e, StructField):
        yield from walk_expr(e.base)
    elif isinstance(e, StructMake):
        for f in e.fields:
            yield from walk_expr(f)


def count_calls(stmts: List[Stmt]) -> List[Call]:
    """Collect all calls inside a statement tree."""
    out: List[Call] = []

    def visit_expr(e):
        """Collect the calls of one expression into the result list."""
        for node in walk_expr(e):
            if isinstance(node, Call):
                out.append(node)

    def visit(sts: List[Stmt]):
        """Walk statements, feeding every expression to visit_expr()."""
        for s in sts:
            if isinstance(s, Assign):
                visit_expr(s.src)
                visit_expr(s.dst)
            elif isinstance(s, CallStmt):
                visit_expr(s.call)
            elif isinstance(s, Return):
                visit_expr(s.value)
            elif isinstance(s, If):
                visit_expr(s.cond)
                visit(s.then_body)
                visit(s.else_body)
            elif isinstance(s, (While, For)):
                visit_expr(getattr(s, "cond", None))
                visit(s.body)
            elif isinstance(s, Switch):
                visit_expr(s.value)
                for _, body in s.cases:
                    visit(body)
                visit(s.default)

    visit(stmts)
    return out
