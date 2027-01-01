"""
Language-aware renderers.

The analysis pipeline is deliberately language-neutral: CFG, lifting,
structuring, optimisation and naming all produce the same IR. This module
turns that IR into source text and keeps the syntax differences in small
subclasses:

    BaseEmitter    traversal, precedence, declarations and function assembly
    CEmitter       frozen C renderer (the v0.3.6 output is the compatibility bar)
    RustEmitter    Rust keywords, type names and function syntax
    PythonEmitter  Python keywords, indentation and function syntax

The Rust and Python emitters are readable pseudo-code, not a promise that the
result compiles. Memory accesses, pointer arithmetic and casts keep their
original C-shaped expressions, as required by the rendering contract.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from .demangle import demangle
from .emit import (
    PREC, SELECT_PREC, UNARY_PREC, c_name, is_library, render as _render_c,
    type_of,
)
from .ir import (
    AddrOf, Assign, AsmHint, Binary, Break, Call, CallStmt, Cast, Comment, Const,
    Continue, Expr, For, Global, Goto, If, Label, Load, Reg, Return, Select,
    Stmt, Switch, Unary, Var, While, walk_expr,
)
from .lift import LiftedFunction


def _sanitize_identifier(name: str, fallback: str = "fn") -> str:
    """Make a symbol safe for a target-language identifier without analysis."""
    text = name or fallback
    text = text.replace("::", "__")
    text = text.replace("~", "drop_")
    text = text.replace("operator=", "operator_assign")
    text = re.sub(r"[^A-Za-z0-9_]", "_", text)
    if not text or text[0].isdigit():
        text = f"{fallback}_{text}"
    return text


class BaseEmitter:
    """Shared IR traversal and expression rendering for source emitters."""

    lang = "base"

    def __init__(self, lf: LiftedFunction, annotate_asm: bool = False,
                 display_globals: Optional[Dict[str, str]] = None,
                 global_aliases: Optional[Dict[int, tuple]] = None):
        """Start an emitter for one lifted function."""
        self.lf = lf
        self.annotate_asm = annotate_asm
        self.display_globals = display_globals or {}
        self.global_aliases = global_aliases or {}
        self.used_vars: Dict[str, Var] = {}
        self.var_width: Dict[str, int] = {}
        self.used_funcs: set = set()
        self.used_globals: set = set()
        self.ret_void = False
        self.ret_type = "uint64_t"
        self.params_count = 0

    def type_name(self, width: int, signed: bool = False, fp: bool = False) -> str:
        """Target type for a storage width."""
        return type_of(width, signed, fp)

    def function_name(self, name: str) -> str:
        """Identifier used when a symbol appears in an expression."""
        return c_name(name)

    def display_name(self) -> str:
        """The unmangled name used for presentation only."""
        raw = getattr(self.lf.fn, "display_name", "") or demangle(self.lf.fn.name)
        return raw or self.lf.fn.name

    def safe_name(self) -> str:
        """Function name safe for the target language."""
        return _sanitize_identifier(self.display_name())

    def var_name(self, v: Var) -> str:
        """Identifier for a Var, registering it so it gets declared."""
        self.used_vars.setdefault(v.key, v)
        return v.name or v.key.replace(":", "_")

    def global_name(self, name: str) -> str:
        """Display name for a global; raw keys remain unchanged."""
        return self.display_globals.get(name, name)

    def _static_width(self, e: Expr) -> int:
        """Width the C type system gives an expression, when knowable."""
        if isinstance(e, Cast):
            return e.width
        if isinstance(e, Var):
            if e.key in self.var_width:
                return self.var_width[e.key]
            return (self.used_vars.get(e.key) or e).width
        if isinstance(e, Load):
            return e.width
        if isinstance(e, Unary):
            if e.op == "!":
                return 32
            if e.op in ("-", "+", "~"):
                return self._static_width(e.arg)
            return 64
        if isinstance(e, Binary):
            if e.op in ("<<", ">>"):
                return self._static_width(e.left)
            if e.op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||"):
                return 32
            return max(self._static_width(e.left), self._static_width(e.right))
        if isinstance(e, Select):
            return max(self._static_width(e.a), self._static_width(e.b))
        if isinstance(e, Const):
            v = abs(e.value)
            if v < 1 << 8:
                return 8
            if v < 1 << 16:
                return 16
            if v < 1 << 32:
                return 32
            return 64
        return 64

    def _ptr_operand(self, e: Expr) -> str:
        """An address expression ready to be dereferenced."""
        text = self.expr(e, 1)
        return f"(uintptr_t)({text})" if self._static_width(e) < 64 else text

    @staticmethod
    def _indirect_inner(name: str) -> str:
        """The expression inside the lifter's (*x) / (*(x)) notation."""
        inner = name[name.index("(*") + 2:]
        if inner.endswith(")"):
            inner = inner[:-1]
        if inner.startswith("(") and inner.endswith(")"):
            inner = inner[1:-1]
        return inner if inner.strip() not in ("", "?") else "0"

    def _call_target(self, e: Call) -> str:
        """Turn the lifter's indirect-callee notation into a callable expression."""
        kind = getattr(e, "indirect", "")
        if not kind:
            return e.target
        if kind == "global":
            return f"(*(br_fn*)&{self.function_name(e.target)})"
        te = getattr(e, "target_expr", None)
        inner = self.expr(te, 1) if te is not None else self._indirect_inner(e.target)
        if kind == "slot":
            return f"(*(br_fn*)(uintptr_t)({inner}))"
        return f"((br_fn)(uintptr_t)({inner}))"

    def expr(self, e: Optional[Expr], parent_prec: int = 0) -> str:
        """Render an expression, parenthesising by its parent's precedence."""
        if e is None:
            return "0"

        if isinstance(e, Const):
            v = e.value
            if 0 <= v <= 9:
                return str(v)
            if -(1 << 63) <= v < 0:
                return str(v)
            if v < 0:
                bits = min(max(e.width or 64, 1), 128)
                v &= (1 << bits) - 1
            if v < 1 << 64:
                return hex(v) + ("ull" if v > 0x7fffffffffffffff else "")
            hi, lo = v >> 64, v & ((1 << 64) - 1)
            return f"((unsigned __int128)0x{hi:x}ull << 64 | 0x{lo:x}ull)"

        if isinstance(e, Reg):
            return e.name.lower()

        if isinstance(e, Var):
            return self.var_name(e)

        if isinstance(e, Global):
            name = e.name or f"g_{e.addr:x}"
            if e.is_code:
                return f"(uint64_t)(uintptr_t)&{self.function_name(name)}"
            self.used_globals.add(name)
            return self.global_name(name)

        if isinstance(e, Load):
            inner = e.addr
            t = self.type_name(e.width, fp=e.fp)
            if isinstance(inner, Global):
                return self.expr(inner)
            if isinstance(inner, AddrOf) and isinstance(inner.target, Var):
                return f"*({t}*)&{self.var_name(inner.target)}"
            return f"*({t}*)({self._ptr_operand(inner)})"

        if isinstance(e, AddrOf):
            t = e.target
            if isinstance(t, Var):
                return f"(uint64_t)(uintptr_t)&{self.var_name(t)}"
            return f"(uint64_t)(uintptr_t)({self.expr(t, 1)})"

        if isinstance(e, Unary):
            inner = self.expr(e.arg, UNARY_PREC)
            if e.op == "-" and inner.startswith("-"):
                inner = f"({inner})"
            text = f"{e.op}{inner}"
            return f"({text})" if parent_prec > UNARY_PREC else text

        if isinstance(e, Cast):
            inner = self.expr(e.arg, UNARY_PREC)
            if e.width >= 64 or e.fp:
                return f"({self.type_name(e.width, e.signed, e.fp)}){inner}"
            return (f"({self.type_name(64, e.signed)})"
                    f"({self.type_name(e.width, e.signed)}){inner}")

        if isinstance(e, Binary):
            prec = PREC.get(e.op, 0)
            if e.op in ("<<", ">>"):
                left_prec = right_prec = UNARY_PREC
            elif e.op in ("==", "!=", "<", ">", "<=", ">="):
                left_prec = prec + 1
                right_prec = prec + 1
            else:
                left_prec = prec
                right_prec = prec + 1
            left = self.expr(e.left, left_prec)
            right = self.expr(e.right, right_prec)
            if e.op in ("<", ">", "<=", ">=", "==", "!="):
                lc = e.left if isinstance(e.left, Cast) else None
                rc = e.right if isinstance(e.right, Cast) else None
                if lc is not None and rc is None and not isinstance(e.right, Const):
                    right = f"({self.type_name(lc.width, lc.signed)})({right})"
                elif rc is not None and lc is None and not isinstance(e.left, Const):
                    left = f"({self.type_name(rc.width, rc.signed)})({left})"
            if e.op in ("<<", ">>"):
                count = e.right.value if isinstance(e.right, Const) else None
                if count is not None and self._static_width(e.left) <= count < 64:
                    left = f"(uint64_t){left}"
            elif e.op in ("&", "|", "^"):
                for child, side in ((e.left, "left"), (e.right, "right")):
                    if not isinstance(child, Binary):
                        continue
                    if ((child.op in ("&", "|", "^") and child.op != e.op)
                            or child.op in ("==", "!=", "<", ">", "<=", ">=",
                                            "&&", "||")):
                        if side == "left":
                            left = f"({left})"
                        else:
                            right = f"({right})"
            text = f"{left} {e.op} {right}"
            return f"({text})" if parent_prec > prec else text

        if isinstance(e, Select):
            cond = self.expr(e.cond, 0)
            if isinstance(e.cond, (Binary, Select)):
                cond = f"({cond})"
            text = "{c} ? {a} : {b}".format(
                c=cond,
                a=self.expr(e.a, SELECT_PREC),
                b=self.expr(e.b, SELECT_PREC + 1),
            )
            return f"({text})" if parent_prec > SELECT_PREC else text

        if isinstance(e, Call):
            if not getattr(e, "indirect", ""):
                if not is_library(e.target):
                    self.used_funcs.add(e.target)
                target = self.function_name(e.target)
            else:
                target = self._call_target(e)
            args = [self.expr(a, 1) for a in e.args]
            if not getattr(e, "indirect", "") and target == self.function_name(self.lf.fn.name):
                while len(args) < self.params_count:
                    args.append("0")
                del args[self.params_count:]
            return f"{target}({', '.join(args)})"

        return f"/* unsupported expr: {type(e).__name__} */"

    def stmts(self, items: List[Stmt], indent: int = 1,
              out: Optional[List[str]] = None) -> List[str]:
        """Render a statement list at one indent level."""
        out = [] if out is None else out
        pad = "    " * indent
        for s in items:
            out.extend(self.stmt(s, pad, indent))
        return out

    def stmt(self, s: Stmt, pad: str, indent: int) -> List[str]:
        """Render one statement; subclasses replace the syntax."""
        raise NotImplementedError

    @staticmethod
    def _iter_exprs(sts: List[Stmt]):
        """Yield every expression a statement tree mentions, once."""
        for s in sts:
            if isinstance(s, Assign):
                yield s.dst
                yield s.src
            elif isinstance(s, CallStmt):
                yield s.call
            elif isinstance(s, Return):
                yield s.value
            elif isinstance(s, If):
                yield s.cond
                yield from BaseEmitter._iter_exprs(s.then_body)
                yield from BaseEmitter._iter_exprs(s.else_body)
            elif isinstance(s, While):
                yield s.cond
                yield from BaseEmitter._iter_exprs(s.body)
            elif isinstance(s, For):
                yield s.cond
                if isinstance(s.init, Assign):
                    yield s.init.dst
                    yield s.init.src
                if isinstance(s.step, Assign):
                    yield s.step.dst
                    yield s.step.src
                yield from BaseEmitter._iter_exprs(s.body)
            elif isinstance(s, Switch):
                yield s.value
                for _, body in s.cases:
                    yield from BaseEmitter._iter_exprs(body)
                yield from BaseEmitter._iter_exprs(s.default)

    def note_refs(self, stmts: List[Stmt]) -> None:
        """Record every symbol the body mentions, so it can be declared."""
        for e in self._iter_exprs(stmts):
            for node in walk_expr(e):
                if isinstance(node, Global):
                    name = node.name or f"g_{node.addr:x}"
                    if node.is_code:
                        self.used_funcs.add(name)
                    else:
                        self.used_globals.add(name)
                elif isinstance(node, Var):
                    if not node.is_param:
                        self.used_vars.setdefault(node.key, node)
                        prev = self.var_width.get(node.key, 0)
                        if node.width > prev:
                            self.var_width[node.key] = node.width
                elif isinstance(node, Call):
                    if not getattr(node, "indirect", "") and not is_library(node.target):
                        self.used_funcs.add(node.target)

    def _local_sort_key(self, v: Var):
        """Stable declaration order: stack slots, registers, then the rest."""
        parts = v.key.split(":")
        if parts[0] == "stk":
            name = v.name or ""
            tail = name[3:] if name.startswith("ptr") else name[1:] if name.startswith("v") else ""
            if tail.isdigit():
                return (0, int(tail), name, v.key)
            try:
                return (0, int(parts[1]), v.name, v.key)
            except (IndexError, ValueError):
                return (0, 0, v.name, v.key)
        if parts[0] == "r":
            return (1, 0, parts[1] if len(parts) > 1 else v.key)
        return (2, 0, v.key)

    def _locals(self) -> List[Var]:
        """Locals in deterministic declaration order, parameters excluded."""
        params = {f"a{i}" for i in range(1, self.params_count + 1)}
        return [v for _, v in sorted(self.used_vars.items(),
                                     key=lambda kv: self._local_sort_key(kv[1]))
                if self.var_name(v) not in params]

    def declare_locals(self, stmts: List[Stmt]) -> List[str]:
        """Declare the locals the body uses, using the target's style."""
        self.note_refs(stmts)
        return [f"    {self.type_name(self.var_width.get(v.key, v.width))} "
                f"{self.var_name(v)} = 0;" for v in self._locals()]

    def extern_decls(self) -> List[str]:
        """Declare symbols used but not defined here; subclasses may omit."""
        return []

    def _arg_type(self, index: int, float_params: Dict[int, int],
                  param_widths: Dict[int, int], param_fp: Dict[int, int],
                  vector_params: Optional[Dict[int, int]] = None) -> str:
        """Type of one argument, reusing the stack-parameter width decisions."""
        if vector_params and index in vector_params:
            return self.type_name(128)
        if index in param_fp:
            return self.type_name(param_fp[index], fp=True)
        if index in float_params:
            return self.type_name(float_params[index], fp=True)
        return self.type_name(param_widths.get(index, 64))

    def signature(self, params: int, ret_width: int = 64, has_ret: bool = True,
                  ret_fp: bool = False, float_params: Optional[Dict[int, int]] = None,
                  param_widths: Optional[Dict[int, int]] = None,
                  param_fp: Optional[Dict[int, int]] = None,
                  vector_params: Optional[Dict[int, int]] = None) -> str:
        """Function declaration line; subclasses replace the syntax."""
        return f"{self.safe_name()}()"

    def function_text(self, body: List[Stmt], params: int,
                      ret_width: int = 64, has_ret: bool = True,
                      ret_fp: bool = False,
                      float_params: Optional[Dict[int, int]] = None,
                      param_widths: Optional[Dict[int, int]] = None,
                      param_fp: Optional[Dict[int, int]] = None,
                      vector_params: Optional[Dict[int, int]] = None) -> str:
        """Assemble signature, declarations, body and the closing token."""
        self.ret_void = not has_ret
        self.params_count = max(params, 0)
        self.note_refs(body)
        if has_ret:
            wide = max((self._static_width(s.value) for s in _flat(body)
                        if isinstance(s, Return) and s.value is not None), default=0)
            if not ret_fp:
                ret_width = max(ret_width, wide)
        ret_fp_scalar = ret_fp and ret_width != 128
        if not has_ret:
            self.ret_type = "void"
        elif ret_fp_scalar:
            self.ret_type = "float" if ret_width == 32 else "double"
        else:
            self.ret_type = self.type_name(ret_width)
        self._ret_width = ret_width
        self._has_ret = has_ret
        self._ret_fp = ret_fp
        lines = []
        externs = self.extern_decls()
        if externs:
            lines.extend(externs)
            lines.append("")
        lines.append(self.signature(params, ret_width, has_ret, ret_fp,
                                    float_params, param_widths, param_fp,
                                    vector_params) + self.open_suffix())
        decls = self.declare_locals(body)
        if decls:
            lines.extend(decls)
            lines.append("")
        lines.extend(self.stmts(body, 1))
        lines.extend(self.epilogue(body))
        return "\n".join(lines)

    def open_suffix(self) -> str:
        """Text after the signature line."""
        return " {"

    def epilogue(self, body: List[Stmt]) -> List[str]:
        """Closing lines, including a fallback return when needed."""
        tail = "    return;" if self.ret_void else "    return 0;"
        ends_in_return = bool(body) and isinstance(body[-1], Return)
        if ends_in_return:
            return ["}"]
        return [tail, "}"]


class CEmitter(BaseEmitter):
    """C emitter; the v0.3.6 renderer is kept byte-for-byte frozen."""

    lang = "c"

    def render(self, body: List[Stmt], params: int = 0,
               annotate_asm: bool = False) -> str:
        """Render through the legacy C path, which is the compatibility baseline."""
        return _render_c(self.lf, body, params=params, annotate_asm=annotate_asm,
                         display_globals=self.display_globals,
                         global_aliases=self.global_aliases)


class RustEmitter(BaseEmitter):
    """Rust-shaped pseudo-code; analysis results are unchanged."""

    lang = "rust"

    def function_name(self, name: str) -> str:
        """Rust identifier for a call target, demangled for display."""
        return _sanitize_identifier(demangle(name))

    def type_name(self, width: int, signed: bool = False, fp: bool = False) -> str:
        """Map widths to Rust scalar names, keeping 128-bit values explicit."""
        if fp:
            return "f32" if width <= 32 else "f64"
        if width > 64:
            return "i128" if signed else "u128"
        bits = 8 if width <= 8 else 16 if width <= 16 else 32 if width <= 32 else 64
        return f"{'i' if signed else 'u'}{bits}"

    def _rust_type(self, width: int, signed: bool = False, fp: bool = False) -> str:
        """Rust type for a C return type or width."""
        if fp:
            return "f32" if width <= 32 else "f64"
        return self.type_name(width, signed)

    def signature(self, params: int, ret_width: int = 64, has_ret: bool = True,
                  ret_fp: bool = False, float_params: Optional[Dict[int, int]] = None,
                  param_widths: Optional[Dict[int, int]] = None,
                  param_fp: Optional[Dict[int, int]] = None,
                  vector_params: Optional[Dict[int, int]] = None) -> str:
        """Rust fn declaration with typed arguments and return type."""
        names = ["a1", "a2", "a3", "a4", "a5", "a6"]
        floats = float_params or {}
        widths = param_widths or {}
        stack_fp = param_fp or {}
        vectors = vector_params or {}
        args = []
        for i in range(max(params, 0)):
            name = names[i] if i < len(names) else f"a{i + 1}"
            args.append(f"{name}: {self._arg_type(i, floats, widths, stack_fp, vectors)}")
        if not has_ret:
            ret = "()"
        else:
            ret = self._rust_type(ret_width, fp=(ret_fp and ret_width != 128))
        return f"fn {self.safe_name()}({', '.join(args)}) -> {ret}"

    def declare_locals(self, stmts: List[Stmt]) -> List[str]:
        """Rust let mut declarations; every recovered local starts at zero."""
        self.note_refs(stmts)
        out = []
        for v in self._locals():
            width = self.var_width.get(v.key, v.width)
            zero = "0.0" if getattr(v, "fp", False) else "0"
            out.append(f"    let mut {self.var_name(v)}: "
                       f"{self.type_name(width)} = {zero};")
        return out

    def stmt(self, s: Stmt, pad: str, indent: int) -> List[str]:
        """Render one statement with Rust keywords and braces."""
        lines: List[str] = []
        if isinstance(s, Assign):
            lines.append(f"{pad}{self.expr(s.dst)} = {self.expr(s.src)};")
        elif isinstance(s, CallStmt):
            lines.append(f"{pad}{self.expr(s.call)};")
        elif isinstance(s, Return):
            if self.ret_void:
                if s.value is not None and isinstance(s.value, Call):
                    lines.append(f"{pad}{self.expr(s.value)};")
                lines.append(f"{pad}return;")
            else:
                lines.append(f"{pad}return {'0' if s.value is None else self.expr(s.value)};")
        elif isinstance(s, If):
            lines.append(f"{pad}if {self.expr(s.cond)} {{")
            lines.extend(self.stmts(s.then_body, indent + 1))
            lines.append(f"{pad}}}")
            if s.else_body:
                lines[-1] = f"{pad}}} else {{"
                lines.extend(self.stmts(s.else_body, indent + 1))
                lines.append(f"{pad}}}")
        elif isinstance(s, While):
            cond = "true" if isinstance(s.cond, Const) and s.cond.value != 0 else self.expr(s.cond)
            if s.do_while:
                lines.append(f"{pad}loop {{")
                lines.extend(self.stmts(s.body, indent + 1))
                lines.append(f"{pad}    if !({cond}) {{ break; }}")
                lines.append(f"{pad}}}")
            else:
                lines.append(f"{pad}while {cond} {{")
                lines.extend(self.stmts(s.body, indent + 1))
                lines.append(f"{pad}}}")
        elif isinstance(s, For):
            init = ""
            if isinstance(s.init, Assign):
                init = f"{self.expr(s.init.dst)} = {self.expr(s.init.src)}"
            step = ""
            if isinstance(s.step, Assign):
                step = f"{self.expr(s.step.dst)} = {self.expr(s.step.src)}"
            lines.append(f"{pad}// for ({init}; {self.expr(s.cond)}; {step})")
            lines.append(f"{pad}loop {{")
            lines.append(f"{pad}    if !({self.expr(s.cond)}) {{ break; }}")
            lines.extend(self.stmts(s.body, indent + 1))
            if step:
                lines.append(f"{pad}    {step};")
            lines.append(f"{pad}}}")
        elif isinstance(s, Switch):
            lines.append(f"{pad}match {self.expr(s.value)} {{")
            for values, body in s.cases:
                if not values:
                    continue
                pattern = " | ".join(hex(v) for v in values)
                lines.append(f"{pad}    {pattern} => {{")
                lines.extend(self.stmts(body, indent + 2))
                lines.append(f"{pad}    }}")
            if s.default:
                lines.append(f"{pad}    _ => {{")
                lines.extend(self.stmts(s.default, indent + 2))
                lines.append(f"{pad}    }}")
            lines.append(f"{pad}}}")
        elif isinstance(s, Label):
            lines.append(f"{pad}// {s.name}:")
        elif isinstance(s, Goto):
            lines.append(f"{pad}// goto {s.label};")
        elif isinstance(s, Break):
            lines.append(f"{pad}break;")
        elif isinstance(s, Continue):
            lines.append(f"{pad}continue;")
        elif isinstance(s, Comment):
            lines.append(f"{pad}// {s.text}")
        elif isinstance(s, AsmHint):
            lines.append(f"{pad}// [WARN] Unmodeled instruction: {s.text}")
        else:
            lines.append(f"{pad}// unsupported stmt: {type(s).__name__}")
        return lines

    def epilogue(self, body: List[Stmt]) -> List[str]:
        """Close the Rust function; add the fallback return when needed."""
        ends_in_return = bool(body) and isinstance(body[-1], Return)
        if ends_in_return:
            return ["}"]
        tail = "    return;" if self.ret_void else "    return 0;"
        return [tail, "}"]


class PythonEmitter(BaseEmitter):
    """Python-shaped pseudo-code; indentation replaces braces."""

    lang = "py"

    def function_name(self, name: str) -> str:
        """Python identifier for a call target, demangled for display."""
        return _sanitize_identifier(demangle(name))

    def type_name(self, width: int, signed: bool = False, fp: bool = False) -> str:
        """Only int/float survive in the annotation layer."""
        if fp:
            return "float"
        return "int"

    def safe_name(self) -> str:
        """Python function name; demangled separators become underscores."""
        return _sanitize_identifier(self.display_name())

    def signature(self, params: int, ret_width: int = 64, has_ret: bool = True,
                  ret_fp: bool = False, float_params: Optional[Dict[int, int]] = None,
                  param_widths: Optional[Dict[int, int]] = None,
                  param_fp: Optional[Dict[int, int]] = None,
                  vector_params: Optional[Dict[int, int]] = None) -> str:
        """Python def line with type annotations."""
        names = ["a1", "a2", "a3", "a4", "a5", "a6"]
        floats = float_params or {}
        widths = param_widths or {}
        stack_fp = param_fp or {}
        vectors = vector_params or {}
        args = []
        for i in range(max(params, 0)):
            name = names[i] if i < len(names) else f"a{i + 1}"
            args.append(f"{name}: {self._arg_type(i, floats, widths, stack_fp, vectors)}")
        ret = "None" if not has_ret else ("float" if ret_fp and ret_width != 128 else "int")
        return f"def {self.safe_name()}({', '.join(args)}) -> {ret}"

    def open_suffix(self) -> str:
        """Python uses a colon instead of a brace."""
        return ":"

    def declare_locals(self, stmts: List[Stmt]) -> List[str]:
        """Python has declarations only by assignment; initialise at zero."""
        self.note_refs(stmts)
        out = []
        for v in self._locals():
            zero = "0.0" if getattr(v, "fp", False) else "0"
            out.append(f"    {self.var_name(v)} = {zero}")
        return out

    def stmt(self, s: Stmt, pad: str, indent: int) -> List[str]:
        """Render one statement with Python keywords and indentation."""
        lines: List[str] = []
        if isinstance(s, Assign):
            lines.append(f"{pad}{self.expr(s.dst)} = {self.expr(s.src)}")
        elif isinstance(s, CallStmt):
            lines.append(f"{pad}{self.expr(s.call)}")
        elif isinstance(s, Return):
            if self.ret_void:
                if s.value is not None and isinstance(s.value, Call):
                    lines.append(f"{pad}{self.expr(s.value)}")
                lines.append(f"{pad}return")
            else:
                lines.append(f"{pad}return {'0' if s.value is None else self.expr(s.value)}")
        elif isinstance(s, If):
            lines.append(f"{pad}if {self.expr(s.cond)}:")
            lines.extend(self.stmts(s.then_body, indent + 1))
            if s.else_body:
                lines.append(f"{pad}else:")
                lines.extend(self.stmts(s.else_body, indent + 1))
        elif isinstance(s, While):
            if s.do_while:
                lines.append(f"{pad}while True:")
                lines.extend(self.stmts(s.body, indent + 1))
                lines.append(f"{pad}    if not ({self.expr(s.cond)}):")
                lines.append(f"{pad}        break")
            else:
                lines.append(f"{pad}while {self.expr(s.cond)}:")
                lines.extend(self.stmts(s.body, indent + 1))
        elif isinstance(s, For):
            init = ""
            if isinstance(s.init, Assign):
                init = f"{self.expr(s.init.dst)} = {self.expr(s.init.src)}"
            step = ""
            if isinstance(s.step, Assign):
                step = f"{self.expr(s.step.dst)} = {self.expr(s.step.src)}"
            lines.append(f"{pad}# for ({init}; {self.expr(s.cond)}; {step})")
            lines.append(f"{pad}while {self.expr(s.cond)}:")
            lines.extend(self.stmts(s.body, indent + 1))
            if step:
                lines.append(f"{pad}    {step}")
        elif isinstance(s, Switch):
            lines.append(f"{pad}# switch {self.expr(s.value)}")
            for values, body in s.cases:
                if not values:
                    continue
                pattern = ", ".join(hex(v) for v in values)
                if len(values) == 1:
                    pattern += ","
                lines.append(f"{pad}if {self.expr(s.value)} in ({pattern}):")
                lines.extend(self.stmts(body, indent + 1))
            if s.default:
                lines.append(f"{pad}else:")
                lines.extend(self.stmts(s.default, indent + 1))
        elif isinstance(s, Label):
            lines.append(f"{pad}# {s.name}:")
        elif isinstance(s, Goto):
            lines.append(f"{pad}# goto {s.label};")
        elif isinstance(s, Break):
            lines.append(f"{pad}break")
        elif isinstance(s, Continue):
            lines.append(f"{pad}continue")
        elif isinstance(s, Comment):
            lines.append(f"{pad}# {s.text}")
        elif isinstance(s, AsmHint):
            lines.append(f"{pad}# [WARN] Unmodeled instruction: {s.text}")
        else:
            lines.append(f"{pad}# unsupported stmt: {type(s).__name__}")
        return lines

    def epilogue(self, body: List[Stmt]) -> List[str]:
        """Python has no closing brace; add a fallback return if needed."""
        ends_in_return = bool(body) and isinstance(body[-1], Return)
        if ends_in_return:
            return []
        return ["    return" if self.ret_void else "    return 0"]


EMITTERS = {
    "c": CEmitter,
    "rust": RustEmitter,
    "py": PythonEmitter,
}


def _flat(sts: List[Stmt]):
    """Yield the statements of a body, nested bodies included."""
    for s in sts:
        yield s
        if isinstance(s, If):
            yield from _flat(s.then_body)
            yield from _flat(s.else_body)
        elif isinstance(s, While):
            yield from _flat(s.body)
        elif isinstance(s, For):
            yield from _flat(s.body)
        elif isinstance(s, Switch):
            for _, b in s.cases:
                yield from _flat(b)
            yield from _flat(s.default)


def render(lf: LiftedFunction, body: List[Stmt], params: int = 0,
           annotate_asm: bool = False, lang: str = "c",
           display_globals: Optional[Dict[str, str]] = None,
           global_aliases: Optional[Dict[int, tuple]] = None) -> str:
    """Render a lifted function in the requested display language."""
    key = (lang or "c").lower()
    if key == "c":
        return CEmitter(lf, annotate_asm=annotate_asm,
                        display_globals=display_globals,
                        global_aliases=global_aliases).render(
                            body, params=params, annotate_asm=annotate_asm)
    emitter_cls = EMITTERS.get(key)
    if emitter_cls is None:
        raise ValueError(f"unsupported language: {lang}")
    em = emitter_cls(lf, annotate_asm=annotate_asm,
                     display_globals=display_globals,
                     global_aliases=global_aliases)
    has_ret = (any(isinstance(s, Return) and s.value is not None for s in _flat(body))
               or lf.ret_expr is not None)
    for e in BaseEmitter._iter_exprs(body):
        for node in walk_expr(e):
            if isinstance(node, Call) and node.target == lf.fn.name:
                has_ret = True
    ret_width = lf.ret_expr.width if lf.ret_expr is not None else 32
    ret_fp = bool(lf.ret_fp)
    if lf.ret_fp:
        ret_width = lf.ret_fp
    if lf.ret_expr is not None and isinstance(lf.ret_expr, Load) and lf.ret_expr.fp:
        ret_fp = True
        ret_width = lf.ret_expr.width
    return em.function_text(body, params, ret_width, has_ret,
                            ret_fp=ret_fp, float_params=lf.float_params,
                            param_widths=lf.stack_param_widths,
                            param_fp=lf.stack_param_fp,
                            vector_params=getattr(lf, "vector_params", None))
