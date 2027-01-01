"""
binrestore.emit
===============
IR -> C source.

The goal is not compilable code but readable pseudo C:
    * uint8/16/32/64_t express the real access width
    * expressions are parenthesised by precedence so there is no ambiguity
    * instructions we could not lift survive as // [WARN] Unmodeled instruction: ...
"""

from __future__ import annotations

import re
from typing import Dict, List, Mapping, Optional, Sequence

from .ir import (
    AddrOf, Assign, AsmHint, Binary, Break, Call, CallStmt, Cast, Comment, Const,
    Continue,
    Expr, For, Global, Goto, If, Label, Load, Reg, Return, Select, Stmt,
    StructField, StructMake, Switch, Unary, Var, While, walk_expr,
)
from .prelude import HELPER_NAMES
from .lift import HELPER_RET128, LiftedFunction


PREC = {
    "||": 1, "&&": 2,
    "|": 3, "^": 4, "&": 5,
    "==": 6, "!=": 6,
    "<": 7, ">": 7, "<=": 7, ">=": 7,
    "<<": 8, ">>": 8,
    "+": 9, "-": 9,
    "*": 10, "/": 10, "%": 10,
}
UNARY_PREC = 11
SELECT_PREC = 0

LIBRARY_NAMES = frozenset({
    "br_cpuid", "br_xgetbv", "br_fastfail",
})

FP_MINMAX_WIDTH = {
    "__v_minsd": 64, "__v_maxsd": 64,
    "__v_minss": 32, "__v_maxss": 32,
}


LIB_COLLISIONS = frozenset({
    "isalnum", "isalpha", "isblank", "iscntrl", "isdigit", "isgraph", "islower",
    "isprint", "ispunct", "isspace", "isupper", "isxdigit", "tolower", "toupper",
    "memchr", "memcmp", "memcpy", "memmove", "memset", "strcat", "strchr",
    "strcmp", "strcoll", "strcpy", "strcspn", "strerror", "strlen", "strncat",
    "strncmp", "strncpy", "strpbrk", "strrchr", "strspn", "strstr", "strtok",
    "strxfrm",
    "abort", "abs", "atexit", "atof", "atoi", "atol", "atoll", "bsearch",
    "calloc", "div", "exit", "fclose", "fflush", "fgetc", "fgets", "fopen",
    "fprintf", "fputc", "fputs", "fread", "free", "fscanf", "fseek", "ftell",
    "fwrite", "getc", "getchar", "getenv", "labs", "ldiv", "llabs", "lldiv",
    "malloc", "perror", "printf", "putc", "putchar", "puts", "qsort", "rand",
    "realloc", "scanf", "snprintf", "sprintf", "srand", "sscanf", "strtod",
    "strtol", "strtoul", "system", "ungetc", "va_end", "va_start", "vfprintf",
    "vprintf", "vsnprintf", "rewind", "feof", "ferror", "clearerr",
    "setvbuf", "tmpfile", "tmpnam", "clock", "difftime", "gmtime", "localtime",
    "mktime", "strftime", "time", "setlocale", "localeconv", "raise", "signal",
    "acos", "asin", "atan", "atan2", "cabs", "ceil", "copysign", "cos", "cosh",
    "exp", "fabs", "floor", "fmax", "fmin", "fmod", "frexp", "hypot", "ldexp",
    "llround", "log", "log10", "log2", "logb", "lround", "modf", "nextafter",
    "pow", "remainder", "rint", "round", "sin", "sinh", "sqrt", "tan", "tanh",
    "trunc", "strtof", "strtold", "strtoll", "strtoull",
    "btowc", "wcscat", "wcschr", "wcscmp", "wcscpy", "wcscspn", "wcslen",
    "wcsncat", "wcsncmp", "wcsncpy", "wcspbrk", "wcsrchr", "wcsspn", "wcsstr",
    "wcstod", "wcstok", "wcstol", "wcstoul", "wmemchr", "wmemcmp", "wmemcpy",
    "wmemmove", "wmemset", "wprintf", "swprintf", "wscanf", "wcstombs",
    "mbstowcs", "mbrtowc", "wctomb", "wctob",
    "finite", "finitef", "index", "rindex", "strdup", "strcasecmp", "memccpy",
    "vsprintf", "vswprintf", "vwprintf", "vfscanf", "vscanf", "vsscanf",
    "fscanf", "fwscanf", "swscanf", "vfwscanf", "vwscanf", "vswscanf",
    "fwprintf", "fputws", "fgetws", "wcsftime", "wcsrtombs", "mbsrtowcs",
    "mbrlen", "wcrtomb", "mbsinit", "wcscoll", "wcsxfrm",
    "dcgettext", "dgettext", "gettext", "ngettext", "dngettext",
    "putchar_unlocked", "putc_unlocked", "getc_unlocked", "getchar_unlocked",
    "fputc_unlocked", "fputs_unlocked", "fgetc_unlocked", "fgets_unlocked",
    "fread_unlocked", "fwrite_unlocked", "fflush_unlocked",
    "flockfile", "funlockfile", "ftrylockfile",
    "getline", "getdelim", "asprintf", "vasprintf", "strtok_r", "strerror_r",
    "bcopy",
    "bzero",
    "execl",
    "execle",
    "execlp",
    "execv",
    "execve",
    "execvp",
    "ffs",
    "ffsl",
    "isinf",
    "isinff",
    "isinfl",
    "isnan",
    "isnanf",
    "isnanl",
    "iswalnum",
    "iswalpha",
    "iswblank",
    "iswcntrl",
    "iswdigit",
    "iswgraph",
    "iswlower",
    "iswprint",
    "iswpunct",
    "iswspace",
    "iswupper",
    "iswxdigit",
    "posix_memalign",
    "signbit",
    "signbitf",
    "signbitl",
    "strfmon",
    "strndup",
    "toascii",
    "towlower",
    "towupper",
})


def c_name(name: str) -> str:
    """The identifier emitted for a symbol, with the imp_ prefix when reserved."""
    if name in LIB_COLLISIONS:
        return f"imp_{name}"
    if len(name) > 2 and name[-1] in "fl" and name[:-1] in LIB_COLLISIONS:
        return f"imp_{name}"
    return name


SETJMP_CALL = re.compile(r"[A-Za-z0-9_]*setjmp\s*\(")


def _calls_setjmp(lines: Sequence[str]) -> bool:
    """True when the rendered body calls a returns_twice function.

    The name is not always plain setjmp: the PE side routes the call through
    the prelude (intrinsic_setjmp), and x_-prefixed symbols appear once the
    name is reserved. Anything whose identifier ends in setjmp counts, which
    covers every one of those spellings.
    """
    return any(SETJMP_CALL.search(line) for line in lines)


def is_library(name: str) -> bool:
    """True for names the prelude defines or the compiler provides."""
    return (name in LIBRARY_NAMES or name.startswith("__builtin_")
            or name in HELPER_NAMES)


def type_of(width: int, signed: bool = False, fp: bool = False) -> str:
    """C type for a storage width, signed or floating point."""
    if width == 80:
        return "long double"
    if fp:
        if width == 128:
            return "br_v16"
        return "float" if width <= 32 else "double"
    if width > 64:
        return "__int128" if signed else "unsigned __int128"
    w = 8 if width <= 8 else 16 if width <= 16 else 32 if width <= 32 else 64
    return f"{'int' if signed else 'uint'}{w}_t"


def fold_constants(e: Binary) -> Optional[Const]:
    """Fold a binary operation whose operands are both constants.

    The lifter keeps the operands apart (0x7fffffffffffffff + 1), which is
    correct arithmetic but an overflow diagnostic in C and, for a compiler,
    not necessarily the bits the machine produced. Folding in the target
    width gives the value the instruction actually computed.
    """
    if not (isinstance(e.left, Const) and isinstance(e.right, Const)):
        return None
    a, b = e.left.value, e.right.value
    width = max(e.left.width or 64, e.right.width or 64, e.width or 64)
    op = e.op
    if op == "+":
        value = a + b
    elif op == "-":
        value = a - b
    elif op == "*":
        value = a * b
    elif op == "&":
        value = a & b
    elif op == "|":
        value = a | b
    elif op == "^":
        value = a ^ b
    elif op == "<<" and 0 <= b < 128:
        value = a << b
    elif op == ">>" and a >= 0 and 0 <= b < 128:
        value = a >> b
    else:
        return None
    if value < 0 or value <= (1 << 63) - 1:
        return None
    width = width if 1 <= width <= 64 else 64
    return Const(value=value & ((1 << width) - 1), width=width)


class Emitter:
    def __init__(self, lf: LiftedFunction, annotate_asm: bool = False,
                 display_globals: Optional[Dict[str, str]] = None,
                 global_aliases: Optional[Dict[int, tuple]] = None):
        """Start an emitter for one lifted function."""
        self.lf = lf
        self.frame_mode = bool(getattr(lf, "frame_size", 0))
        self.frame_origin = getattr(lf, "frame_origin", 0)
        self.frame_name = "br_frame"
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
        self.float_param_names: Dict[str, int] = {}
        self.vector_param_names: set = set()
        self.var_fp: Dict[str, int] = {}
        self.fp_funcs: Dict[str, int] = {}
        self.ret128_funcs: set = set()
        self.struct_funcs: Dict[str, str] = {}
        self.ldc_funcs: set = set()
        self.struct_ret = getattr(lf, "struct_ret", "") or ""
        self.ret_ldc = bool(getattr(lf, "ret_ldc", False))
        self.is_variadic = bool(getattr(lf, "is_variadic", False))
        self.func_sigs: Dict[str, set] = {}
        self.flex_funcs: set = set()

    def var_name(self, v: Var) -> str:
        """Identifier for a Var, registering it so it gets declared."""
        self.used_vars.setdefault(v.key, v)
        return v.name or v.key.replace(":", "_")

    def _is_frame_base(self, e: Expr) -> bool:
        return self.frame_mode and isinstance(e, Var) and e.key == "frame:base"

    def _is_frame_var(self, e: Expr) -> bool:
        """True for a local slot in a function that needs an indexed frame."""
        if not self.frame_mode or not isinstance(e, Var) or e.is_param:
            return False
        return e.key.startswith("stk:")

    def _frame_index(self, e: Var) -> Optional[int]:
        if not self._is_frame_var(e):
            return None
        try:
            off = int(e.key.split(":", 1)[1])
        except (IndexError, ValueError):
            return None
        return off - self.frame_origin

    def _frame_ref(self, idx: int, t: str) -> str:
        if idx:
            return f"*({t}*){self._frame_ptr(idx)}"
        return f"*({t}*)((uint8_t*){self.frame_name})"

    def _frame_ptr(self, idx: int) -> str:
        if idx > 0:
            return f"((uint8_t*){self.frame_name} + 0x{idx:x})"
        if idx < 0:
            return f"((uint8_t*){self.frame_name} - 0x{-idx:x})"
        return f"((uint8_t*){self.frame_name})"

    def _expr_uses_frame(self, e: Optional[Expr]) -> bool:
        if not self.frame_mode or e is None:
            return False
        for node in walk_expr(e):
            if isinstance(node, Var):
                if node.key == "frame:base" or self._frame_index(node) is not None:
                    return True
        return False

    def _frame_load(self, ptr: str, width: int, fp: bool = False) -> str:
        nbytes = 10 if width == 80 else max(1, min(16, width // 8))
        raw = f"br_frame_load((const void*)(uintptr_t)({ptr}), {nbytes})"
        if fp:
            if width <= 32:
                return f"br_f32_bits((uint32_t){raw})"
            if width <= 64:
                return f"br_f64_bits((uint64_t){raw})"
            if width == 80:
                return (f"br_f80_bits((uint64_t)({raw}), "
                        f"(uint16_t)(({raw}) >> 64))")
            return f"({type_of(width, fp=True)}){raw}"
        return f"({type_of(width)})({raw})"

    def _frame_store(self, ptr: str, src: str, width: int, fp: bool = False) -> str:
        nbytes = 10 if width == 80 else max(1, min(16, width // 8))
        if fp and width <= 32:
            value = f"(br_u128)br_f32_to_bits({src})"
        elif fp and width <= 64:
            value = f"(br_u128)br_f64_to_bits({src})"
        elif fp and width == 80:
            value = f"br_f80_to_bits({src})"
        else:
            value = f"(br_u128)({src})"
        return (f"br_frame_store((void*)(uintptr_t)({ptr}), "
                f"(br_u128)({value}), {nbytes});")

    def global_name(self, name: str) -> str:
        """Display name for a global; the raw name remains the internal key."""
        return self.display_globals.get(name, name)

    def _global_object(self, e: Global) -> str:
        """C object identifier for a data global, registering its declaration.

        Globals are emitted as byte arrays in binrestore_globals.c, so every
        access goes through the object address and a width-specific pointer
        view. Using the bare identifier as an integer would read its first
        eight bytes instead of producing the address for lea/pointer
        arithmetic.
        """
        name = e.name or f"g_{e.addr:x}"
        self.used_globals.add(name)
        return c_name(self.global_name(name))

    def _global_parts(self, e: Global) -> tuple:
        """C object name and byte offset, following interior alias redirection."""
        alias = self.global_aliases.get(e.addr)
        if alias is not None:
            base, offset = alias
            self.used_globals.add(base)
            return c_name(self.global_name(base)), offset
        return self._global_object(e), 0

    def _is_fp(self, e: Expr) -> bool:
        """True when the expression is a floating-point value, not its bits."""
        if isinstance(e, Load):
            return e.fp
        if isinstance(e, Cast):
            return bool(e.fp)
        if isinstance(e, Var):
            if self._is_frame_var(e):
                return e.width == 80
            if self._is_frame_base(e):
                return False
            return (self.var_name(e) in self.float_param_names
                    or e.key in self.var_fp
                    or (self.var_width.get(e.key, e.width) == 80))
        if isinstance(e, Call):
            if getattr(e, "ldc", False):
                return False
            if getattr(e, "fp_width", 0) in (32, 64, 80, 128):
                return True
            return (e.target in ("br_f32_bits", "br_f64_bits", "br_f80_bits",
                                 "br_f80_set_lo_ptr", "br_f80_set_hi_ptr")
                    or (e.target in FP_MINMAX_WIDTH
                        and getattr(e, "width", None) in (32, 64)))
        if isinstance(e, StructField):
            return e.fp
        if isinstance(e, Binary):
            if e.op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||"):
                return False
            if e.fp:
                return True
            return self._is_fp(e.left) or self._is_fp(e.right)
        if isinstance(e, Select):
            return self._is_fp(e.a) or self._is_fp(e.b)
        if isinstance(e, Unary):
            return self._is_fp(e.arg)
        return False

    def _c_arg_type(self, e: Expr) -> str:
        """C parameter type for one call argument in an ABI cast."""
        if isinstance(e, Call) and e.target == "br_v16_from_bits":
            return "br_v16"
        if isinstance(e, Var) and self.var_name(e) in self.vector_param_names:
            return "br_v16"
        if self._is_fp(e):
            aw = self._fp_width(e)
            if aw == 32:
                return "float"
            if aw == 128:
                return "br_v16"
            if aw == 80:
                return "long double"
            return "double"
        return "uint64_t"

    def _fp_width(self, e: Expr) -> int:
        """Width in bits of a floating-point expression, when known."""
        if isinstance(e, Load):
            return e.width if e.fp else 0
        if isinstance(e, Cast):
            return e.width if e.fp else 0
        if isinstance(e, Var):
            if self._is_frame_var(e):
                return 80 if e.width == 80 else 0
            if self._is_frame_base(e):
                return 0
            name = self.var_name(e)
            if name in self.float_param_names:
                return self.float_param_names[name]
            if e.key in self.var_fp or self.var_width.get(e.key, e.width) == 80:
                return self.var_width.get(e.key, e.width)
            return 0
        if isinstance(e, Call):
            if getattr(e, "ldc", False):
                return 0
            if getattr(e, "fp_width", 0) in (32, 64, 80, 128):
                return e.fp_width
            if e.target in ("br_f80_bits", "br_f80_set_lo_ptr",
                            "br_f80_set_hi_ptr"):
                return 80
            if e.target == "br_f64_bits":
                return 64
            if e.target == "br_f32_bits":
                return 32
            if e.target in FP_MINMAX_WIDTH:
                return FP_MINMAX_WIDTH[e.target]
            return 0
        if isinstance(e, StructField):
            return e.width if e.fp else 0
        if isinstance(e, Binary):
            return max(self._fp_width(e.left), self._fp_width(e.right))
        if isinstance(e, Select):
            return max(self._fp_width(e.a), self._fp_width(e.b))
        if isinstance(e, Unary):
            return self._fp_width(e.arg)
        return 0

    def _bit_operand(self, e: Expr, text: str) -> str:
        """Reinterpret a float-typed value as its integer bit pattern.

        SSE bitwise instructions treat an XMM register as bits. When the same
        parameter is also read by scalar float instructions it is declared
        float, and float & integer is not valid C, so the operand is read
        back through a pointer view instead.
        """
        if isinstance(e, Var) and not self._is_frame_base(e):
            width = self.float_param_names.get(self.var_name(e))
            if width == 32:
                return f"br_f32_to_bits({text})"
            if width == 64:
                return f"br_f64_to_bits({text})"
        return text

    def _return_value(self, e: Expr) -> str:
        """Render a returned expression, routing a stack address through a call.

        A recovered function can legitimately return a pointer into its own
        frame (lea rax, [rsp+0x10]). Printing &v1 directly makes the file
        fail -Wreturn-stack-address, so the address goes through br_addr,
        which is the same value with no warning.
        """
        if self.ret_type in ("br_ldc", "long double _Complex"):
            return self.expr(e)
        if self.ret_type == "br_v16":
            if isinstance(e, Call) and (
                    e.target == "br_v16_from_bits"
                    or getattr(e, "fp_width", 0) == 128
                    or self.fp_funcs.get(e.target, 0) == 128):
                return self.expr(e)
            return f"br_v16_from_bits((br_u128)({self.expr(e)}))"
        inner = e
        while isinstance(inner, Cast):
            inner = inner.arg
        if isinstance(inner, AddrOf) and isinstance(inner.target, Var):
            fidx = self._frame_index(inner.target)
            if fidx is not None:
                return f"(uint64_t)br_addr{self._frame_ptr(fidx)}"
            return f"(uint64_t)br_addr(&{self.var_name(inner.target)})"
        return self.expr(e)

    def _static_width(self, e: Expr) -> int:
        """Width the C compiler will give this expression, when it is knowable.

        Only used to decide where a cast is needed (a 32-bit value cannot be
        dereferenced or shifted by 32 without one); an unknown expression is
        reported as 64 bit, which is what the register model assumes anyway.
        """
        if isinstance(e, Cast):
            return e.width
        if isinstance(e, Var):
            if e.key in self.var_width:
                return self.var_width[e.key]
            return (self.used_vars.get(e.key) or e).width
        if isinstance(e, Load):
            return e.width
        if isinstance(e, Call):
            return e.width or 64
        if isinstance(e, Global):
            return 64
        if isinstance(e, Unary):
            if e.op == "!":
                return 32
            if e.op in ("-", "+", "~"):
                return self._static_width(e.arg)
            return 64
        if isinstance(e, StructField):
            return e.width
        if isinstance(e, StructMake):
            return 128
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
        """An address held in an integer, ready to be dereferenced.

        A cast to a pointer from a narrower integer is a hard error in C99 and
        later, so the value is widened through uintptr_t when the expression's
        own type is 32 bit or less.
        """
        text = self.expr(e, 1)
        return f"(uintptr_t)({text})" if self._static_width(e) != 64 else text

    def _is_unsigned(self, e: Expr) -> bool:
        """True when C gives this expression an unsigned integer type."""
        if isinstance(e, Cast):
            return not e.signed and not e.fp
        if isinstance(e, Binary):
            if e.op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||"):
                return False
            if e.op in ("<<", ">>"):
                return self._is_unsigned(e.left)
            lu = self._is_unsigned(e.left)
            ru = self._is_unsigned(e.right)
            if lu == ru:
                return lu
            lw = self._static_width(e.left)
            rw = self._static_width(e.right)
            return lw >= rw if lu else rw >= lw
        if isinstance(e, (Var, Global, Call)):
            return True
        if isinstance(e, Load):
            return not e.fp
        if isinstance(e, Unary):
            return e.op == "~" or (e.op == "-" and self._is_unsigned(e.arg))
        if isinstance(e, Select):
            return self._is_unsigned(e.a) and self._is_unsigned(e.b)
        return False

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
        fpw = getattr(e, "fp_width", 0)
        abi_struct = getattr(e, "abi_struct", "")
        ret_u128 = (getattr(e, "width", 64) == 128 and fpw not in (80, 128)
                    and not abi_struct)
        if abi_struct:
            fn_t = "br_fn_sse2" if abi_struct == "sse2" else "br_fn_sse_int"
        elif getattr(e, "ldc", False):
            fn_t = "br_fn_ldc"
        elif ret_u128:
            fn_t = "br_fn_u128"
        else:
            fn_t = ("br_fn_ld" if fpw == 80 else "br_fn_f64" if fpw == 64
                    else "br_fn_f32" if fpw == 32
                    else "br_fn_v16" if fpw == 128 else "br_fn")
        if kind == "global":
            te = getattr(e, "target_expr", None)
            if isinstance(te, Global):
                obj, off = self._global_parts(te)
                if off:
                    return f"(*({fn_t}*)((uintptr_t)&{obj} + 0x{off:x}))"
                return f"(*({fn_t}*)&{obj})"
            return f"(*({fn_t}*)&{c_name(e.target)})"
        te = getattr(e, "target_expr", None)
        inner = self.expr(te, 1) if te is not None else self._indirect_inner(e.target)
        if kind == "slot":
            return f"(*({fn_t}*)(uintptr_t)({inner}))"
        return f"(({fn_t})(uintptr_t)({inner}))"

    def _arg_for_ptype(self, e: Expr, ptype: str) -> str:
        """Render a cast-call argument whose declared parameter type is known."""
        if isinstance(e, Var):
            name = self.var_name(e)
            if name in self.vector_param_names:
                if ptype == "br_v16":
                    return name
                bits = f"(uint64_t)br_v16_to_bits({name})"
                if ptype == "double":
                    return f"br_f64_bits({bits})"
                if ptype == "float":
                    return f"br_f32_bits((uint32_t){bits})"
                return bits
        if ptype != "br_v16" and isinstance(e, Call) \
                and e.target == "br_v16_from_bits":
            bits = f"(uint64_t)br_v16_to_bits({self.expr(e, 1)})"
            if ptype == "double":
                return f"br_f64_bits({bits})"
            if ptype == "float":
                return f"br_f32_bits((uint32_t){bits})"
            if ptype.startswith(("uint", "int")):
                return bits
        if ptype == "br_v16":
            if isinstance(e, Call) and e.target == "br_v16_from_bits":
                return self.expr(e, 1)
            return f"br_v16_from_bits((br_u128)({self.expr(e, 1)}))"
        return self.expr(e, 1)

    def expr(self, e: Optional[Expr], parent_prec: int = 0) -> str:
        """Render an expression, parenthesising by its parent's precedence."""
        if e is None:
            return "0"

        if isinstance(e, Const):
            v = e.value
            if 0 <= v <= 9:
                return str(v)
            if v == -(1 << 63):
                return "(-9223372036854775807ll - 1)"
            if -(1 << 63) < v < 0:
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
            if self._is_frame_base(e):
                return f"(uint64_t)(uintptr_t){self.frame_name}"
            fidx = self._frame_index(e)
            if fidx is not None:
                w = e.width or 64
                return self._frame_load(self._frame_ptr(fidx), w,
                                        fp=(w == 80))
            return self.var_name(e)

        if isinstance(e, Global):
            if e.is_code:
                name = e.name or f"g_{e.addr:x}"
                return f"(uint64_t)(uintptr_t)&{c_name(name)}"
            obj, off = self._global_parts(e)
            if off:
                return f"(uint64_t)((uintptr_t)&{obj} + 0x{off:x})"
            return f"(uint64_t)(uintptr_t)&{obj}"

        if isinstance(e, StructField):
            return f"{self.expr(e.base, 1)}.{e.field_name}"

        if isinstance(e, StructMake):
            t = "br_sse2" if e.kind == "sse2" else "br_sse_int"
            vals = [self.expr(f, 1) for f in e.fields]
            while len(vals) < 2:
                vals.append("0")
            return "(" + t + "){" + ", ".join(vals[:2]) + "}"

        if isinstance(e, Load):
            inner = e.addr
            t = type_of(e.width, fp=e.fp)
            if isinstance(inner, Global):
                if inner.is_code:
                    return self.expr(inner)
                obj, off = self._global_parts(inner)
                ptr = (f"(uintptr_t)&{obj} + 0x{off:x}" if off
                       else f"(uintptr_t)&{obj}")
                return self._frame_load(ptr, e.width, e.fp)
            if isinstance(inner, AddrOf) and isinstance(inner.target, Var):
                fidx = self._frame_index(inner.target)
                if fidx is not None:
                    return self._frame_load(self._frame_ptr(fidx), e.width, e.fp)
                return self._frame_load(
                    f"&{self.var_name(inner.target)}", e.width, e.fp)
            if self._is_frame_var(inner):
                fidx = self._frame_index(inner)
                return self._frame_load(self._frame_ptr(fidx), e.width, e.fp)
            return self._frame_load(self._ptr_operand(inner), e.width, e.fp)

        if isinstance(e, AddrOf):
            t = e.target
            if isinstance(t, Var):
                fidx = self._frame_index(t)
                if fidx is not None:
                    return f"(uint64_t)(uintptr_t){self._frame_ptr(fidx)}"
                return f"(uint64_t)(uintptr_t)&{self.var_name(t)}"
            return f"(uint64_t)(uintptr_t)({self.expr(t, 1)})"

        if isinstance(e, Unary):
            inner = self.expr(e.arg, UNARY_PREC)
            if e.op == "-" and inner.startswith("-"):
                inner = f"({inner})"
            text = f"{e.op}{inner}"
            return f"({text})" if parent_prec > UNARY_PREC else text

        if isinstance(e, Cast):
            return self._cast_text(e)

        if isinstance(e, Binary):
            folded = fold_constants(e)
            if folded is not None:
                return self.expr(folded, parent_prec)
            if (isinstance(e.left, Const) and isinstance(e.right, Const)
                    and e.op in ("<", ">", "<=", ">=", "==", "!=")):
                a, b = e.left.value, e.right.value
                if e.op == "<":
                    value = a < b
                elif e.op == ">":
                    value = a > b
                elif e.op == "<=":
                    value = a <= b
                elif e.op == ">=":
                    value = a >= b
                elif e.op == "==":
                    value = a == b
                else:
                    value = a != b
                return self.expr(Const(1 if value else 0, width=32), parent_prec)
            if (e.op in ("<", ">", "<=", ">=", "==", "!=")
                    and not e.fp
                    and not self._is_fp(e.left) and not self._is_fp(e.right)
                    and not isinstance(e.left, Const)
                    and not isinstance(e.right, Const)
                    and self._is_unsigned(e.left) != self._is_unsigned(e.right)):
                w = max(self._static_width(e.left), self._static_width(e.right))
                left = (e.left if isinstance(e.left, Cast) and e.left.signed
                        and e.left.width >= w else Cast(arg=e.left, width=w, signed=True))
                right = (e.right if isinstance(e.right, Cast) and e.right.signed
                         and e.right.width >= w else Cast(arg=e.right, width=w, signed=True))
                return self.expr(Binary(op=e.op, left=left, right=right,
                                        width=e.width), parent_prec)
            if (e.op in ("<", ">=") and isinstance(e.left, Cast) and e.left.signed
                    and e.left.width == 64 and isinstance(e.right, Const)
                    and e.right.value == 0):
                inner = self._static_width(e.left.arg)
                if inner and inner < 64:
                    return self.expr(Binary(op=e.op, left=Cast(arg=e.left.arg, width=inner,
                                                                signed=True),
                                            right=e.right, width=e.width), parent_prec)
            if (e.op in ("<", ">=") and self._is_unsigned(e.left)
                    and isinstance(e.right, Const) and e.right.value == 0):
                # An unsigned value is never below zero; rendering the old
                # signed cast tested the sign bit and inverted sub, cmp and
                # adc/sbb borrow predicates after an unsigned compare with 0.
                return self.expr(Const(0 if e.op == "<" else 1, 32), parent_prec)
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
            if e.op == "||":
                if isinstance(e.left, Binary) and e.left.op == "&&":
                    left = f"({left})"
                if isinstance(e.right, Binary) and e.right.op == "&&":
                    right = f"({right})"
            if e.op in ("<", ">", "<=", ">=", "==", "!="):
                lc = e.left if isinstance(e.left, Cast) else None
                rc = e.right if isinstance(e.right, Cast) else None
                if (lc is not None and rc is None
                        and not isinstance(e.right, Const)
                        and (e.width or lc.width) == lc.width):
                    right = f"({type_of(lc.width, lc.signed)})({right})"
                elif (rc is not None and lc is None
                        and not isinstance(e.left, Const)
                        and (e.width or rc.width) == rc.width):
                    left = f"({type_of(rc.width, rc.signed)})({left})"
            if e.op in ("<<", ">>"):
                lw = self._static_width(e.left)
                if ((e.width or 0) >= 64 and lw < 64
                        and not (isinstance(e.left, Cast) and e.left.width >= 64)):
                    left = f"(uint64_t){left}"
                else:
                    count = e.right.value if isinstance(e.right, Const) else None
                    if count is not None and lw <= count < 64:
                        left = f"(uint64_t){left}"
            elif e.op in ("&", "|", "^"):
                for child, side in ((e.left, "left"), (e.right, "right")):
                    if not isinstance(child, Binary):
                        continue
                    if ((child.op in ("&", "|", "^") and child.op != e.op)
                            or child.op in ("==", "!=", "<", ">", "<=", ">=",
                                            "&&", "||", "+", "-", "*", "/",
                                            "%", "<<", ">>")):
                        if side == "left":
                            left = f"({left})"
                        else:
                            right = f"({right})"
                left = self._bit_operand(e.left, left)
                right = self._bit_operand(e.right, right)
            if e.op in ("/", "%") and (e.width or 0) >= 128 \
                    and not self._is_fp(e.left) and not self._is_fp(e.right):
                signed = not self._is_unsigned(e.left)
                if e.op == "/":
                    fn = "br_sdiv128" if signed else "br_udiv128"
                else:
                    fn = "br_srem128" if signed else "br_urem128"
                return f"{fn}({left}, {right})"
            if (e.op in ("/", "%") and isinstance(e.right, Const)
                    and e.right.value == 0 and not self._is_fp(e.left)):
                right = "br_zero()"
            elif (e.op in ("/", "%") and isinstance(e.right, Const)
                    and isinstance(e.left, Cast) and e.left.signed
                    and e.left.width >= 64):
                w = e.right.width or 32
                if 1 <= w <= 64 and (1 << (w - 1)) <= e.right.value < (1 << w):
                    signed_value = e.right.value - (1 << w)
                    if signed_value == -(1 << (w - 1)):
                        low = -(1 << (w - 1)) + 1
                        value_text = f"({low} - 1)"
                    else:
                        value_text = str(signed_value)
                    right = f"({type_of(w, True)})({value_text})"
            text = f"{left} {e.op} {right}"
            return f"({text})" if parent_prec > prec else text

        if isinstance(e, Select):
            a, b = e.a, e.b
            if a is not None and b is not None and self._is_unsigned(a) != self._is_unsigned(b):
                w = max(self._static_width(a), self._static_width(b))
                a = (a if isinstance(a, Cast) and a.signed and a.width >= w
                     else Cast(arg=a, width=w, signed=True))
                b = (b if isinstance(b, Cast) and b.signed and b.width >= w
                     else Cast(arg=b, width=w, signed=True))
            cond = self.expr(e.cond, 0)
            if isinstance(e.cond, (Binary, Select)):
                cond = f"({cond})"
            text = "{c} ? {a} : {b}".format(
                c=cond,
                a=self.expr(a, SELECT_PREC),
                b=self.expr(b, SELECT_PREC + 1),
            )
            return f"({text})" if parent_prec > SELECT_PREC else text

        if isinstance(e, Call):
            if not getattr(e, "indirect", ""):
                if not is_library(e.target):
                    self.used_funcs.add(e.target)
                target = c_name(e.target)
            else:
                target = self._call_target(e)
            if not getattr(e, "indirect", "") and e.target in FP_MINMAX_WIDTH \
                    and getattr(e, "width", None) in (32, 64):
                w = FP_MINMAX_WIDTH[e.target]
                conv = "br_f32_to_bits" if w == 32 else "br_f64_to_bits"
                back = "br_f32_bits" if w == 32 else "br_f64_bits"
                ctype = "uint32_t" if w == 32 else "uint64_t"
                args = []
                for a in e.args:
                    text = self.expr(a, 1)
                    if self._is_fp(a):
                        text = f"{conv}({text})"
                    args.append(text)
                call = f"{target}({', '.join(args)})"
                return f"{back}(({ctype}){call})"
            if target in ("br_f80_set_hi_ptr", "br_f80_set_lo_ptr") \
                    and len(e.args) == 2 \
                    and isinstance(e.args[0], AddrOf) \
                    and isinstance(e.args[0].target, Var):
                return "%s(&%s, %s)" % (
                    target, self.expr(e.args[0].target, 1),
                    self.expr(e.args[1], 1))
            args = [self.expr(a, 1) for a in e.args]
            if not getattr(e, "indirect", "") and target == c_name(self.lf.fn.name):
                args = [self._arg_for_ptype(a, pt)
                        for a, pt in zip(e.args[:self.params_count],
                                         self.self_param_types)]
                for i in range(len(args), self.params_count):
                    args.append("br_v16_from_bits((br_u128)0)"
                                if self.self_param_types[i] == "br_v16"
                                else "0")
            # An empty parameter list in C promotes float arguments to double.
            # Give calls that pass a 32-bit float an explicit prototype cast so
            # the callee receives the value in the ABI slot it expects.
            fpw = getattr(e, "fp_width", 0)
            has_f32 = any(self._is_fp(a) and self._fp_width(a) == 32
                          for a in e.args)
            ret_u128 = (getattr(e, "indirect", "")
                        and getattr(e, "width", 64) == 128
                        and fpw not in (80, 128)
                        and not getattr(e, "abi_struct", ""))
            is_ldc = bool(getattr(e, "ldc", False))
            needs_cast = fpw in (32, 64, 80, 128) or has_f32 \
                or bool(getattr(e, "abi_struct", "")) or ret_u128 or is_ldc
            if getattr(e, "indirect", "") and needs_cast:
                cast_call = True
            elif (not getattr(e, "indirect", "")
                  and e.target in self.flex_funcs
                  and e.target != self.lf.fn.name):
                cast_call = True
            else:
                cast_call = False
            if cast_call:
                ptypes = [self._c_arg_type(a) for a in e.args]
                abi_struct = getattr(e, "abi_struct", "")
                if abi_struct:
                    rtype = "br_sse2" if abi_struct == "sse2" else "br_sse_int"
                elif is_ldc:
                    rtype = "br_ldc"
                elif ret_u128:
                    rtype = "unsigned __int128"
                elif fpw == 32:
                    rtype = "float"
                elif fpw == 64:
                    rtype = "double"
                elif fpw == 80:
                    rtype = "long double"
                elif fpw == 128:
                    rtype = "br_v16"
                elif not getattr(e, "indirect", ""):
                    rwidth = self.fp_funcs.get(e.target, 0)
                    if rwidth == 32:
                        rtype = "float"
                    elif rwidth == 64:
                        rtype = "double"
                    elif rwidth == 80:
                        rtype = "long double"
                    elif rwidth == 128:
                        rtype = "br_v16"
                    else:
                        rtype = "uint64_t"
                else:
                    rtype = "uint64_t"
                args = [self._arg_for_ptype(a, pt)
                        for a, pt in zip(e.args, ptypes)]
                if getattr(e, "indirect", ""):
                    call = f"(({rtype} (*)({', '.join(ptypes)})){target})({', '.join(args)})"
                else:
                    call = f"(({rtype} (*)({', '.join(ptypes)}))(uintptr_t){target})({', '.join(args)})"
                return call
            return f"{target}({', '.join(args)})"

        return f"/* unsupported expr: {type(e).__name__} */"

    def _cast_text(self, e: Cast) -> str:
        """A cast whose C type stays 64 bit wide.

        Every value in the register model is 64 bits, so a cast to 32 means
        "keep the low half, then zero- or sign-extend back". Printing
        (uint32_t)x would hand C a 32-bit operand: (uint32_t)a +
        (uint32_t)b wraps at 32 bits and drops the carry before it reaches the
        64-bit destination, which turned 1 + 0xffffffff into 0xffffffff.
        Wrapping the narrow cast in a widening one keeps the arithmetic in the
        width the lifter assumes.
        """
        inner = self.expr(e.arg, UNARY_PREC)
        if e.fp:
            arg = e.arg
            if isinstance(arg, Cast) and arg.signed and not arg.fp \
                    and arg.width <= 64:
                inner = self.expr(arg.arg, UNARY_PREC)
                inner = f"({type_of(arg.width, True)})({inner})"
            return f"({type_of(e.width, e.signed, e.fp)}){inner}"
        if e.width >= 64:
            return f"({type_of(e.width, e.signed, e.fp)}){inner}"
        return (f"({type_of(64, e.signed)})"
                f"({type_of(e.width, e.signed)}){inner}")

    def stmts(self, items: List[Stmt], indent: int = 1,
              out: Optional[List[str]] = None) -> List[str]:
        """Render a statement list at one indent level."""
        out = [] if out is None else out
        pad = "    " * indent
        for s in items:
            out.extend(self.stmt(s, pad, indent))
        return out

    def stmt(self, s: Stmt, pad: str, indent: int) -> List[str]:
        """Render one statement into as many lines as it needs."""
        lines: List[str] = []

        if isinstance(s, Assign):
            src = self.expr(s.src)
            if isinstance(s.dst, Var) and isinstance(s.src, Var):
                src = self._bit_operand(s.src, src)
            if isinstance(s.dst, Var) and not self._is_frame_var(s.dst) \
                    and not self._is_frame_base(s.dst) \
                    and self.var_width.get(s.dst.key, s.dst.width) == 80 \
                    and not (self._is_fp(s.src)
                             and self._fp_width(s.src) >= 80):
                sw = max(self._static_width(s.src) or 0,
                         getattr(s.src, "width", 0) or 0) or 64
                sw = 8 if sw <= 8 else 16 if sw <= 16 else 32 if sw <= 32 else 64
                fp = self._is_fp(s.src)
                name = self.var_name(s.dst)
                lines.append(f"{pad}{self._frame_store(
                    f'(uintptr_t)&{name}', src, sw, fp=fp)}")
                return lines
            if isinstance(s.dst, Var) and isinstance(s.src, Const):
                width = self._static_width(s.dst)
                value = s.src.value
                if width and width < 64 and (value >= 1 << width
                                             or value < -(1 << (width - 1))):
                    src = f"({type_of(width)})({src})"
            if isinstance(s.dst, Global):
                obj, off = self._global_parts(s.dst)
                ptr = (f"(uintptr_t)&{obj} + 0x{off:x}" if off
                       else f"(uintptr_t)&{obj}")
                lines.append(f"{pad}{self._frame_store(
                    ptr, src, 64, fp=self._is_fp(s.src))}")
                return lines
            if isinstance(s.dst, Var):
                fidx = self._frame_index(s.dst)
                if fidx is not None:
                    width = (getattr(s, "width", None)
                             or self.var_width.get(s.dst.key)
                             or s.dst.width or 64)
                    lines.append(f"{pad}{self._frame_store(self._frame_ptr(fidx), src, width, fp=self._is_fp(s.src))}")
                    return lines
                sw = getattr(s, "width", None)
                if sw and s.dst.key.startswith("stk:"):
                    declared = self.var_width.get(s.dst.key, s.dst.width or 64)
                    if sw < declared:
                        name = self.var_name(s.dst)
                        lines.append(f"{pad}{self._frame_store(
                            f'(uintptr_t)&{name}', src, sw,
                            fp=self._is_fp(s.src))}")
                        return lines
            if isinstance(s.dst, Load):
                addr = s.dst.addr
                if isinstance(addr, AddrOf) and isinstance(addr.target, Var) \
                        and self._frame_index(addr.target) is not None:
                    ptr = self._frame_ptr(self._frame_index(addr.target))
                elif isinstance(addr, Var) and self._frame_index(addr) is not None:
                    ptr = self._frame_ptr(self._frame_index(addr))
                elif isinstance(addr, Global):
                    obj, off = self._global_parts(addr)
                    ptr = (f"(uintptr_t)&{obj} + 0x{off:x}" if off
                           else f"(uintptr_t)&{obj}")
                elif isinstance(addr, AddrOf) and isinstance(addr.target, Var):
                    ptr = f"&{self.var_name(addr.target)}"
                else:
                    ptr = self._ptr_operand(addr)
                lines.append(f"{pad}{self._frame_store(ptr, src, s.dst.width, s.dst.fp)}")
                return lines
            if isinstance(s.dst, Load) and s.dst.width == 128 \
                    and not s.dst.fp:
                ptr = self._ptr_operand(s.dst.addr)
                lines.append(
                    f"{pad}br_frame_store((void*)(uintptr_t)({ptr}), "
                    f"(br_u128)({src}), 16);")
                return lines
            dst = self.expr(s.dst)
            lines.append(f"{pad}{dst} = {src};")

        elif isinstance(s, CallStmt):
            lines.append(f"{pad}{self.expr(s.call)};")

        elif isinstance(s, Return):
            if self.ret_void:
                if s.value is not None and isinstance(s.value, Call):
                    lines.append(f"{pad}{self.expr(s.value)};")
                lines.append(f"{pad}return;")
            else:
                if s.value is None and self.struct_ret:
                    zero = ("(br_sse2){0}" if self.struct_ret == "sse2"
                            else "(br_sse_int){0}")
                    lines.append(f"{pad}return {zero};")
                else:
                    lines.append(f"{pad}return "
                                 f"{'0' if s.value is None else self._return_value(s.value)};")

        elif isinstance(s, If):
            lines.append(f"{pad}if ({self.expr(s.cond)}) {{")
            if s.then_body:
                lines.extend(self.stmts(s.then_body, indent + 1))
            lines.append(f"{pad}}}")
            if s.else_body:
                lines[-1] = f"{pad}}} else {{"
                lines.extend(self.stmts(s.else_body, indent + 1))
                lines.append(f"{pad}}}")

        elif isinstance(s, While):
            if s.do_while:
                lines.append(f"{pad}do {{")
                lines.extend(self.stmts(s.body, indent + 1))
                lines.append(f"{pad}}} while ({self.expr(s.cond)});")
            else:
                lines.append(f"{pad}while ({self.expr(s.cond)}) {{")
                lines.extend(self.stmts(s.body, indent + 1))
                lines.append(f"{pad}}}")

        elif isinstance(s, For):
            init = ""
            if isinstance(s.init, Assign):
                init = f"{self.expr(s.init.dst)} = {self.expr(s.init.src)}"
            step = ""
            if isinstance(s.step, Assign):
                step = f"{self.expr(s.step.dst)} = {self.expr(s.step.src)}"
            lines.append(f"{pad}for ({init}; {self.expr(s.cond)}; {step}) {{")
            lines.extend(self.stmts(s.body, indent + 1))
            lines.append(f"{pad}}}")

        elif isinstance(s, Switch):
            lines.append(f"{pad}switch ({self.expr(s.value)}) {{")
            for values, body in s.cases:
                for v in values:
                    lines.append(f"{pad}case {hex(v)}:")
                lines.extend(self.stmts(body, indent + 1))
                lines.append(f"{pad}    break;")
            if s.default:
                lines.append(f"{pad}default:")
                lines.extend(self.stmts(s.default, indent + 1))
                lines.append(f"{pad}    break;")
            lines.append(f"{pad}}}")

        elif isinstance(s, Label):
            lines.append(f"{pad}{s.name}:;")

        elif isinstance(s, Goto):
            lines.append(f"{pad}goto {s.label};")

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

    def _stack128_slots(self, params: int,
                        float_params: Optional[Dict[int, int]],
                        param_widths: Optional[Dict[int, int]],
                        param_fp: Optional[Dict[int, int]],
                        vector_params: Optional[Dict[int, int]]) -> set:
        """Stack parameter slots wider than 64 bits that need align-8 passing.

        The SysV ABI aligns __int128 stack arguments to 16 bytes, which inserts
        padding before a later 16-byte argument.  Original memory-class structs
        only occupy 8-byte-aligned contiguous slots, so expose those parameters
        as an align-8 two-word struct and materialise the numeric value locally.
        """
        widths = param_widths or {}
        floats = float_params or {}
        stack_fp = param_fp or {}
        vectors = vector_params or {}
        spw = getattr(self.lf, "stack_param_widths", {}) or {}
        out = set()
        for i in range(max(params, 0)):
            w = spw.get(i) or widths.get(i) or 0
            if w != 128:
                continue
            if (vectors.get(i) == 128 or i in floats or i in stack_fp):
                continue
            out.add(i)
        return out

    def signature(self, params: int, ret_width: int = 64, has_ret: bool = True,
                  ret_fp: bool = False, float_params: Optional[Dict[int, int]] = None,
                  param_widths: Optional[Dict[int, int]] = None,
                  param_fp: Optional[Dict[int, int]] = None,
                  vector_params: Optional[Dict[int, int]] = None) -> str:
        """Prototype line: return type, name and the guessed argument list."""
        names = ["a1", "a2", "a3", "a4", "a5", "a6"]
        floats = float_params or {}
        widths = param_widths or {}
        stack_fp = param_fp or {}
        vectors = vector_params or {}
        stack128 = self._stack128_slots(params, float_params, param_widths,
                                        param_fp, vector_params)
        args = []
        for i in range(max(params, 0)):
            name = names[i] if i < len(names) else f"a{i + 1}"
            if vectors.get(i) == 128:
                args.append(f"br_v16 {name}")
                continue
            if i in stack128:
                args.append(f"br_stk128 p_{name}")
                continue
            fp_width = stack_fp.get(i)
            if fp_width:
                kind = type_of(fp_width, fp=True)
            else:
                width = floats.get(i)
                kind = type_of(width, fp=True) if width else type_of(widths.get(i, 64))
            args.append(f"{kind} {name}")
        if not has_ret:
            ret = "void"
        elif self.ret_ldc:
            ret = "br_ldc"
        elif self.struct_ret:
            ret = ("br_sse2" if self.struct_ret == "sse2"
                   else "br_sse_int")
        elif ret_fp:
            ret = type_of(ret_width, fp=True)
        else:
            ret = type_of(ret_width)
        if self.is_variadic:
            if args:
                args.append("...")
            else:
                args = ["..."]
        return f"{ret} {c_name(self.lf.fn.name)}({', '.join(args)})"

    def _named_stack_bytes(self, params: int,
                           float_params: Dict[int, int],
                           param_widths: Dict[int, int],
                           param_fp: Dict[int, int],
                           vector_params: Dict[int, int]) -> int:
        """Bytes the generated named parameters occupy on the SysV stack."""
        gp = 0
        sse = 0
        off = 0
        for i in range(max(params, 0)):
            if vector_params.get(i) == 128:
                if sse < 8:
                    sse += 1
                else:
                    off = (off + 15) & ~15
                    off += 16
                continue
            fpw = param_fp.get(i) or float_params.get(i)
            if fpw:
                if fpw in (32, 64):
                    if sse < 8:
                        sse += 1
                    else:
                        off += 8
                else:
                    off = (off + 15) & ~15
                    off += 16
                continue
            if gp < 6:
                gp += 1
            else:
                off += 16 if (param_widths.get(i) or 0) == 128 else 8
        return off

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
                yield from Emitter._iter_exprs(s.then_body)
                yield from Emitter._iter_exprs(s.else_body)
            elif isinstance(s, While):
                yield s.cond
                yield from Emitter._iter_exprs(s.body)
            elif isinstance(s, For):
                yield s.cond
                if isinstance(s.init, Assign):
                    yield s.init.dst
                    yield s.init.src
                if isinstance(s.step, Assign):
                    yield s.step.dst
                    yield s.step.src
                yield from Emitter._iter_exprs(s.body)
            elif isinstance(s, Switch):
                yield s.value
                for _, body in s.cases:
                    yield from Emitter._iter_exprs(body)
                yield from Emitter._iter_exprs(s.default)

    def note_refs(self, stmts: List[Stmt]) -> None:
        """Record every symbol the body mentions, so it can be declared."""
        for e in self._iter_exprs(stmts):
            for node in walk_expr(e):
                if isinstance(node, Global):
                    name = node.name or f"g_{node.addr:x}"
                    if node.is_code:
                        self.used_funcs.add(name)
                    else:
                        alias = self.global_aliases.get(node.addr)
                        self.used_globals.add(alias[0] if alias else name)
                elif isinstance(node, Var):
                    if self._is_frame_base(node):
                        continue
                    if self._is_frame_var(node):
                        prev = self.var_width.get(node.key, 0)
                        if node.width > prev:
                            self.var_width[node.key] = node.width
                        continue
                    if not node.is_param:
                        self.used_vars.setdefault(node.key, node)
                        prev = self.var_width.get(node.key, 0)
                        if node.width > prev:
                            self.var_width[node.key] = node.width
                        if getattr(node, "struct_kind", ""):
                            self.used_vars[node.key].struct_kind = node.struct_kind
                elif isinstance(node, Call):
                    abi_struct = getattr(node, "abi_struct", "")
                    fp_width = getattr(node, "fp_width", 0)
                    if not getattr(node, "indirect", "") and not is_library(node.target):
                        self.used_funcs.add(node.target)
                        if abi_struct:
                            self.struct_funcs[node.target] = abi_struct
                        if getattr(node, "ldc", False):
                            self.ldc_funcs.add(node.target)
                        elif fp_width in (32, 64, 80, 128):
                            self.fp_funcs[node.target] = fp_width
                        if getattr(node, "width", 64) == 128:
                            self.ret128_funcs.add(node.target)
                        types = tuple(self._c_arg_type(a) for a in node.args)
                        sigs = self.func_sigs.setdefault(node.target, set())
                        sigs.add(types)
                        if len(sigs) > 1:
                            self.flex_funcs.add(node.target)
                    else:
                        target_expr = getattr(node, "target_expr", None)
                        for sub in walk_expr(target_expr):
                            if not isinstance(sub, Global) or not sub.is_code:
                                continue
                            gname = sub.name or f"g_{sub.addr:x}"
                            self.used_funcs.add(gname)
                            if abi_struct:
                                self.struct_funcs.setdefault(gname, abi_struct)
                            if getattr(node, "ldc", False):
                                self.ldc_funcs.add(gname)
                            elif fp_width in (32, 64, 80, 128):
                                self.fp_funcs.setdefault(gname, fp_width)
                            if getattr(node, "width", 64) == 128:
                                self.ret128_funcs.add(gname)

    def _note_fp_vars(self, stmts: List[Stmt]) -> None:
        """Declare plain local temporaries that hold floating-point values.

        Register buckets are always integer storage accessed through pointer
        casts, but a pinned temporary assigned from a double/load can be used
        directly in a floating comparison later.  Declaring it uint64_t makes
        C convert the value numerically instead of preserving it as a float.
        """
        def assign_pairs(sts):
            for s in sts:
                if isinstance(s, Assign):
                    yield s
                elif isinstance(s, If):
                    yield from assign_pairs(s.then_body)
                    yield from assign_pairs(s.else_body)
                elif isinstance(s, While):
                    yield from assign_pairs(s.body)
                elif isinstance(s, For):
                    yield from assign_pairs(s.body)
                elif isinstance(s, Switch):
                    for _, body in s.cases:
                        yield from assign_pairs(body)
                    yield from assign_pairs(s.default)
        changed = True
        for _ in range(8):
            if not changed:
                break
            changed = False
            for s in assign_pairs(stmts):
                if not isinstance(s.dst, Var) or not s.dst.key.startswith("t:"):
                    continue
                if not self._is_fp(s.src):
                    continue
                w = self._static_width(s.src) or s.dst.width or 64
                if w not in (32, 64, 80):
                    w = 64
                if self.var_fp.get(s.dst.key) != w:
                    self.var_fp[s.dst.key] = w
                    changed = True

    def declare_locals(self, stmts: List[Stmt],
                       volatile: bool = False) -> List[str]:
        """Declare the locals the body uses.

        volatile is set when the body calls setjmp: a local that is written
        after the call and read after a longjmp back into it is exactly what
        -Wclobbered reports, and the storage class is the honest answer -- the
        value really can be reloaded from memory instead of a register. Without
        it sub_de60 from /bin/ls fails the -Werror gate on a warning about
        the shape of the original program, not about the lift.
        """
        self.note_refs(stmts)

        def sort_key(v: Var):
            """Stack slots in name order (v1, v2, ...), then registers, then the rest.

            Sorting slots by frame offset instead looked arbitrary once the names
            came from first use: the declarations read v21, v22, v19. The key has
            to stay total: two variables that compare equal would be ordered by
            insertion, which follows the traversal and made the same binary
            produce different declarations on different runs.
            """
            parts = v.key.split(":")
            if parts[0] == "stk":
                name = v.name or ""
                if name.startswith("ptr"):
                    tail = name[3:]
                elif name.startswith("v"):
                    tail = name[1:]
                else:
                    tail = ""
                if tail.isdigit():
                    return (0, int(tail), name, v.key)
                try:
                    return (0, int(parts[1]), v.name, v.key)
                except (IndexError, ValueError):
                    return (0, 0, v.name, v.key)
            if parts[0] == "r":
                return (1, 0, parts[1] if len(parts) > 1 else v.key)
            return (2, 0, v.key)

        params = {f"a{i}" for i in range(1, self.params_count + 1)}
        decls: List[str] = []
        for key, v in sorted(self.used_vars.items(), key=lambda kv: sort_key(kv[1])):
            if self._is_frame_var(v) or self._is_frame_base(v):
                continue
            name = self.var_name(v)
            if name in params:
                continue
            storage = "volatile " if volatile else ""
            sk = getattr(v, "struct_kind", "")
            if sk:
                st = ("br_ldc" if sk == "ldc" else
                      "br_sse2" if sk == "sse2" else "br_sse_int")
                init = "0" if sk == "ldc" else "{0}"
                decls.append(f"    {storage}{st} {name} = {init};")
                continue
            fpw = self.var_fp.get(key)
            w = fpw or self.var_width.get(key, v.width)
            decls.append(f"    {storage}{type_of(w, fp=bool(fpw))} "
                         f"{name} = 0;")
        return decls

    def extern_decls(self) -> List[str]:
        """Declare every symbol the body mentions but this file does not define.

        Without this block the C is not compilable: a call to an undeclared
        function has been an error since C99, and a global has no storage at all.
        Prototypes use () (unspecified arguments) because the exact parameter
        list of a callee in another file is not known here.
        """
        own = self.lf.fn.name
        names = sorted(n for n in self.used_funcs
                       if not is_library(n) and n != own)
        globs = sorted(g for g in self.used_globals
                       if g not in self.used_funcs)
        if not names and not globs:
            return []
        out = ["/* referenced but not defined in this file */"]
        aliases = getattr(self.lf, "import_aliases", {}) or {}
        imported_raw = getattr(self.lf, "imported_raw", set()) or set()
        weak_imports = getattr(self.lf, "weak_imports", set()) or set()
        for n in names:
            if n == own:
                ret = self.ret_type
            elif n in self.struct_funcs:
                ret = "br_sse2" if self.struct_funcs[n] == "sse2" else "br_sse_int"
            elif n in self.ldc_funcs:
                ret = "br_ldc"
            elif n in self.fp_funcs:
                ret = type_of(self.fp_funcs[n], fp=True)
            elif n in HELPER_RET128 or n in self.ret128_funcs:
                ret = "unsigned __int128"
            else:
                ret = "uint64_t"
            sigs = self.func_sigs.get(n, set())
            asm = ""
            alias = aliases.get(n)
            if alias is None and n in imported_raw and c_name(n) != n:
                alias = n
            if alias is not None:
                asm = ' __asm__("%s")' % alias.replace('"', '\\"')
            weak = " __attribute__((weak))" if n in weak_imports else ""
            if n in self.flex_funcs:
                out.append(f"extern char {c_name(n)}[];")
                continue
            if len(sigs) == 1:
                types = next(iter(sigs))
            else:
                types = ()
            if types and "float" in types:
                out.append(f"extern {ret} {c_name(n)}({', '.join(types)})"
                           f"{asm}{weak};")
            else:
                out.append(f"extern {ret} {c_name(n)}(){asm}{weak};")
        for g in globs:
            out.append(f"extern unsigned char {c_name(self.global_name(g))}[];")
        return out

    def function_text(self, body: List[Stmt], params: int,
                      ret_width: int = 64, has_ret: bool = True,
                      ret_fp: bool = False,
                      float_params: Optional[Dict[int, int]] = None,
                      param_widths: Optional[Dict[int, int]] = None,
                      param_fp: Optional[Dict[int, int]] = None,
                      vector_params: Optional[Dict[int, int]] = None) -> str:
        """Full function text: signature, declarations, body, epilogue."""
        self.ret_void = not has_ret
        self.params_count = max(params, 0)
        self.float_param_names = {f"a{i + 1}": w
                                  for i, w in (float_params or {}).items()}
        self.float_param_names.update({f"a{i + 1}": w
                                       for i, w in (param_fp or {}).items()})
        self.vector_param_names = {f"a{i + 1}"
                                   for i, w in (vector_params or {}).items()
                                   if w == 128}
        for name in self.vector_param_names:
            self.float_param_names.pop(name, None)
        self.self_param_types = []
        for i in range(params):
            if i in (vector_params or {}):
                self.self_param_types.append("br_v16")
            elif i in (param_fp or {}):
                self.self_param_types.append(
                    type_of(param_fp[i], fp=True))
            elif i in (float_params or {}):
                self.self_param_types.append(
                    type_of(float_params[i], fp=True))
            else:
                self.self_param_types.append(
                    type_of((param_widths or {}).get(i, 64)))
        self._note_fp_vars(body)
        self.note_refs(body)
        if has_ret:
            wide = max((self._static_width(s.value) for s in _flat(body)
                        if isinstance(s, Return) and s.value is not None), default=0)
            if not ret_fp:
                ret_width = max(ret_width, wide)
        if not has_ret:
            self.ret_type = "void"
        elif self.ret_ldc:
            self.ret_type = "br_ldc"
        elif self.struct_ret:
            self.ret_type = ("br_sse2" if self.struct_ret == "sse2"
                             else "br_sse_int")
        elif ret_fp:
            self.ret_type = type_of(ret_width, fp=True)
        else:
            self.ret_type = type_of(ret_width)
        stmt_lines = self.stmts(body, 1)
        externs = self.extern_decls()
        lines = []
        if externs:
            lines.extend(externs)
            lines.append("")
        lines.append(f"{self.signature(params, ret_width, has_ret, ret_fp, float_params, param_widths, param_fp, vector_params)} {{")
        decls = self.declare_locals(body, volatile=_calls_setjmp(stmt_lines))
        if self.frame_mode and any(
                re.search(r"\b" + re.escape(self.frame_name) + r"\b", line)
                for line in stmt_lines):
            words = max(1, (int(getattr(self.lf, "frame_size", 0)) + 7) // 8)
            decls.append(f"    uint64_t {self.frame_name}[{words}] = {{0}};")
        va_pre: List[str] = []
        if self.is_variadic and "va:overflow" in self.used_vars:
            va_pre.append("    __builtin_va_list br_ap;")
        stack128_decls: List[str] = []
        for i in sorted(self._stack128_slots(
                params, float_params, param_widths, param_fp, vector_params)):
            lname = f"a{i + 1}"
            stack128_decls.append(
                f"    unsigned __int128 {lname} = "
                f"br_frame_load((const void*)(uintptr_t)&p_{lname}, 16);")
            stack128_decls.append(f"    (void){lname};")
        if va_pre or decls or stack128_decls:
            lines.extend(va_pre)
            lines.extend(stack128_decls)
            lines.extend(decls)
            lines.append("")
        if self.is_variadic and "va:overflow" in self.used_vars:
            nbytes = self._named_stack_bytes(
                params, float_params or {}, param_widths or {},
                param_fp or {}, vector_params or {})
            lines.append(f"    __builtin_va_start(br_ap, a{max(params, 1)});")
            lines.append("    br_va_overflow = (uint64_t)(uintptr_t)"
                         "((uint8_t *)br_va_overflow_ptr(br_ap) - "
                         f"{nbytes});")
        lines.extend(stmt_lines)
        if self.ret_void:
            tail = "    return;"
        elif self.ret_ldc:
            tail = "    return br_ldc_make(0, 0);"
        elif self.struct_ret:
            tail = ("    return (br_sse2){0};" if self.struct_ret == "sse2"
                    else "    return (br_sse_int){0};")
        elif self.ret_type == "br_v16":
            tail = "    return br_v16_from_bits(0);"
        else:
            tail = "    return 0;"
        ends_in_return = bool(body) and isinstance(body[-1], Return)
        if ends_in_return or (stmt_lines and stmt_lines[-1].strip() == tail.strip()):
            lines.append("}")
            return "\n".join(lines)
        lines.append(tail)
        lines.append("}")
        return "\n".join(lines)



def render(lf: LiftedFunction, body: List[Stmt], params: int = 0,
           annotate_asm: bool = False,
           display_globals: Optional[Dict[str, str]] = None,
           global_aliases: Optional[Dict[int, tuple]] = None) -> str:
    """Render a lifted function to C source."""
    em = Emitter(lf, annotate_asm=annotate_asm,
                 display_globals=display_globals,
                 global_aliases=global_aliases)
    has_ret = (any(isinstance(s, Return) and s.value is not None for s in _flat(body))
               or lf.ret_expr is not None)
    for e in Emitter._iter_exprs(body):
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
            for _, body in s.cases:
                yield from _flat(body)
            yield from _flat(s.default)


COMMENT_STRING_LIMIT = 3
COMMENT_TEXT_LIMIT = 32


def _escape_comment(text: str) -> str:
    """Escape one string so it cannot break out of a single-line comment."""
    out: List[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def _string_lookup(display_globals: Optional[Mapping[str, str]],
                   display_strings: Optional[Mapping[int, str]]) -> Dict[str, str]:
    """Map each unambiguous shown string name to its decoded text."""
    shown_to_text: Dict[str, str] = {}
    dropped: set = set()
    for raw, shown in (display_globals or {}).items():
        if not raw.startswith("g_"):
            continue
        if not (shown.startswith("str_") or shown.startswith("wstr_")):
            continue
        if shown in shown_to_text or shown in dropped:
            shown_to_text.pop(shown, None)
            dropped.add(shown)
            continue
        try:
            addr = int(raw[2:], 16)
        except ValueError:
            continue
        text = (display_strings or {}).get(addr)
        if not text:
            continue
        shown_to_text[shown] = text
    return shown_to_text


def annotate_string_comments(code: str,
                             display_globals: Optional[Mapping[str, str]],
                             display_strings: Optional[Mapping[int, str]],
                             comment: str = "//") -> str:
    """Append decoded string contents to lines that reference a shown name."""
    try:
        shown_to_text = _string_lookup(display_globals, display_strings)
    except Exception:
        return code
    if not shown_to_text:
        return code
    names = sorted(shown_to_text, key=len, reverse=True)
    pattern = re.compile(
        r"(?<![A-Za-z0-9_])(?:"
        + "|".join(re.escape(name) for name in names)
        + r")(?![A-Za-z0-9_])")
    out: List[str] = []
    for line in code.split("\n"):
        stripped = line.strip()
        if (not stripped or stripped.startswith(("//", "#"))
                or stripped.startswith("extern ") or comment in stripped):
            out.append(line)
            continue
        found: List[str] = []
        for match in pattern.finditer(line):
            name = match.group(0)
            if name not in found:
                found.append(name)
        if not found:
            out.append(line)
            continue
        texts: List[str] = []
        for name in found[:COMMENT_STRING_LIMIT]:
            text = _escape_comment(shown_to_text[name])
            if len(text) > COMMENT_TEXT_LIMIT:
                text = text[:COMMENT_TEXT_LIMIT - 3] + "..."
            texts.append(f'"{text}"')
        if len(found) > COMMENT_STRING_LIMIT:
            texts.append("...")
        out.append(f"{line}  {comment} " + " | ".join(texts))
    return "\n".join(out)


