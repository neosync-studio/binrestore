"""
binrestore.lift
===============
Instruction -> IR lifting. This is the layer that decides how readable the
output pseudo-code is.

The model is an approximate SSA (not formally verified):
    1. keep a symbol table of "register -> expression currently held"
    2. only memory writes produce statements -- register shuffling is
       compiler noise and disappears into the folded expressions
    3. cmp/test results are stored as a pending condition and assembled into
       the if/while predicate when the following jcc is lifted
    4. stack slots and parameter registers are recognised here; naming is
       left to the naming pass

This is a "looks right" decompiler: it does not claim to be line-for-line
identical to the original source, but the control-flow skeleton and the
arithmetic should be functionally equivalent to the binary.
"""

from __future__ import annotations

import time
from bisect import bisect_left
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .abi import SYSV, WIN64, resolve, score
from .cfg import Block, CFG
from .disasm import (
    JCC_MNEMS, Disassembler, Insn, MemRef, Operand, canon_reg,
)
from .funcs import Function
from .ir import (
    AddrOf, Assign, AsmHint, Binary, Call, CallStmt, Cast, Comment, Const, Expr, Global,
    Goto, Load, Return, Select, Stmt, Switch, Unary, Var, walk_expr,
)
from .loader import Image
from .naming import c_ident
from .progress import heartbeat
from .switches import JumpTable, parent as switch_parent


JCC_COND = {
    "je": ("==", True), "jz": ("==", True),
    "jne": ("!=", True), "jnz": ("!=", True),
    "jg": (">", True), "jnle": (">", True),
    "jge": (">=", True), "jnl": (">=", True),
    "jl": ("<", True), "jnge": ("<", True),
    "jle": ("<=", True), "jng": ("<=", True),
    "ja": (">", False), "jnbe": (">", False),
    "jae": (">=", False), "jnb": (">=", False), "jnc": (">=", False),
    "jb": ("<", False), "jnae": ("<", False), "jc": ("<", False),
    "jbe": ("<=", False), "jna": ("<=", False),
    "js": ("<", True), "jns": (">=", True),
    "jo": (None, True), "jno": (None, True),
    "jp": (None, True), "jnp": (None, True),
}

CMP_MNEMS = {"cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd"}

NOT_WRITE_MNEMS = {"cmp", "test", "push", "pop", "jmp", "call", "nop", "ret"}

COMPARE_OPS = {"==", "!=", "<", ">", "<=", ">="}

MAX_STACK_PARAM_SLOTS = 32

HELPER_ARGC = {
    "__divti3": 4, "__udivti3": 4, "__modti3": 4, "__umodti3": 4,
    "__multi3": 4, "__ashlti3": 3, "__ashrti3": 3, "__lshrti3": 3,
    "__divdi3": 2, "__udivdi3": 2, "__moddi3": 2, "__umoddi3": 2,
}

HELPER_RET128 = frozenset({
    "__divti3", "__udivti3", "__modti3", "__umodti3", "__multi3",
    "__ashlti3", "__ashrti3", "__lshrti3",
})

PREFIX_MNEMS = {"lock", "bnd", "rep", "repe", "repne", "xacquire", "xrelease", "notrack"}

NORETURN_CALLS = {"br_fastfail", "ExitProcess", "TerminateProcess", "abort", "__stack_chk_fail"}

STRING_MNEMS = {
    "movsb": 8, "movsw": 16, "movsd": 32, "movsq": 64,
    "stosb": 8, "stosw": 16, "stosd": 32, "stosq": 64,
    "lodsb": 8, "lodsw": 16, "lodsd": 32, "lodsq": 64,
    "scasb": 8, "scasw": 16, "scasd": 32, "scasq": 64,
    "cmpsb": 8, "cmpsw": 16, "cmpsd": 32, "cmpsq": 64,
}

FLAG_WRITE_MNEMS = {
    "add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg",
    "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr",
    "imul", "mul", "div", "idiv", "bt", "bts", "btr", "btc",
}

ZF_MNEMS = {
    "add", "sub", "and", "or", "xor", "inc", "dec", "neg",
    "shl", "sal", "shr", "sar", "rol", "ror",
}

STACK_MNEMS = {"push", "pop", "leave", "enter", "endbr64", "endbr32", "nop", "cld", "std"}

FALLTHROUGH_TERMS = ("jcc", "fall")

IGNORE_MNEMS = {"int3", "pause", "lfence", "sfence", "mfence",
                "wait", "fwait",
                "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta",
                "prefetchw", "prefetchwt1", "vzeroupper", "vzeroall"}

X87_MNEMS = {
    "fld", "fild", "fst", "fstp", "fist", "fistp", "fxch",
    "fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp",
    "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp",
    "fcom", "fcomp", "fcomi", "fcomip", "fcompi", "fucom", "fucomp", "fucomi",
    "fucomip", "fucompi",
    "fabs", "fchs", "fsqrt", "fld1", "fldz", "fldpi",
    "fcmovb", "fcmove", "fcmovbe", "fcmovu",
    "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu",
}

X87_FCMOV_CC = {
    "fcmovb": "jb", "fcmove": "je", "fcmovbe": "jbe", "fcmovu": "jp",
    "fcmovnb": "jae", "fcmovne": "jne", "fcmovnbe": "ja", "fcmovnu": "jnp",
}

X87_ARITH = {
    "fadd": ("+", False, False), "faddp": ("+", False, True),
    "fsub": ("-", False, False), "fsubp": ("-", False, True),
    "fsubr": ("-", True, False), "fsubrp": ("-", True, True),
    "fmul": ("*", False, False), "fmulp": ("*", False, True),
    "fdiv": ("/", False, False), "fdivp": ("/", False, True),
    "fdivr": ("/", True, False), "fdivrp": ("/", True, True),
}

X87_CMP = {"fcomi", "fcomip", "fcompi", "fucomi", "fucomip", "fucompi"}
X87_CMP_POP = {"fcomip", "fcompi", "fucomip", "fucompi"}
X87_CMP_SW = {"fcom", "fcomp", "fucom", "fucomp"}
X87_CMP_SW_POP = {"fcomp", "fucomp"}

X87_MEM_READ = set(X87_ARITH) | X87_CMP | X87_CMP_SW | {
    "fld", "fild", "fldcw", "ficom", "ficomp", "fbld",
}
X87_MEM_WRITE = {
    "fst", "fstp", "fist", "fistp", "fisttp", "fbstp",
    "fnstcw", "fstcw", "fnstsw", "fstsw",
}

X87_WIDTH = 80

X87_PUSH_MNEMS = {"fld", "fild", "fld1", "fldz", "fldpi"}

X87_POP_MNEMS = {
    "fstp", "fistp", "faddp", "fsubp", "fsubrp", "fmulp", "fdivp", "fdivrp",
    "fcomp", "fucomp", "fcomip", "fcompi", "fucomip", "fucompi",
}


class UnmodeledInstruction(Exception):
    """Raised in strict mode on the first instruction the lifter cannot model."""

    def __init__(self, mnem: str, addr: int):
        self.mnem = mnem
        self.addr = addr
        super().__init__(f"Unmodeled instruction '{mnem}' encountered at 0x{addr:x}")


@dataclass
class LiftedBlock:
    block: Block
    stmts: List[Stmt] = field(default_factory=list)
    cond: Optional[Expr] = None
    cond_inverted: bool = False
    writes: Set[str] = field(default_factory=set)
    reads: Set[str] = field(default_factory=set)


@dataclass
class LiftedFunction:
    fn: Function
    cfg: CFG
    blocks: Dict[int, LiftedBlock]
    stackvars: Dict[str, Var]
    globals: Dict[int, Global]
    ret_expr: Optional[Expr] = None
    params_used: List[int] = field(default_factory=list)
    float_params: Dict[int, int] = field(default_factory=dict)
    ret_fp: Optional[int] = None
    unmodeled: List[Tuple[int, str, str]] = field(default_factory=list)
    abi_name: str = ""
    abi_debug: str = ""
    stack_param_widths: Dict[int, int] = field(default_factory=dict)
    stack_param_fp: Dict[int, int] = field(default_factory=dict)
    stack_note: str = ""
    frame_origin: int = 0
    frame_size: int = 0


def sar_mask(width: int) -> int:
    """Bits the hardware masks a shift count with: 5, or 6 for 64-bit operands."""
    return 0x3F if width == 64 else 0x1F


class Lifter:
    def __init__(self, image: Image, dis: Disassembler, bits: int = 64,
                 strict: bool = False, abi: str = "auto",
                 deadline: Optional[float] = None, x87: bool = True):
        """Bind the image and remember which calling convention to assume."""
        self.image = image
        self.dis = dis
        self.bits = bits
        self.strict = strict
        self.abi_choice = abi
        self.deadline = deadline
        self.x87_enabled = x87
        self._reloc_keys: Optional[List[int]] = None
        self.unmodeled: List[Tuple[int, str, str]] = []
        self._pending: List[Stmt] = []
        self.abi = resolve(abi, image.fmt) or WIN64

    def lift_function(self, fn: Function, cfg: CFG) -> LiftedFunction:
        """Lift a whole function: find merge registers, then walk every block."""
        self.fn = fn
        heartbeat("lift", fn.name)
        fixed = resolve(self.abi_choice, self.image.fmt)
        self._abi_debug = ""
        if fixed is not None:
            self.abi = fixed
            if self.abi_choice in ("win64", "sysv"):
                self._abi_debug = f"forced {fixed.name} (--abi)"
            else:
                self._abi_debug = f"container {self.image.fmt} -> {fixed.name}"
        else:
            self.abi = self._detect_abi()
        self._cfg = cfg
        self._ordered_cache = None
        self._frame_array_origin = 0
        self._frame_array_size = 0
        self._frame_base_obj: Optional[Var] = None
        indexed, forigin, fsize = self._scan_frame_layout(cfg)
        if indexed:
            self._frame_array_origin = forigin
            self._frame_array_size = fsize
            self._frame_base_obj = Var(key="frame:base", name="br_frame", width=64)
        self._arg_regs = list(self.abi.int_args)
        self._arg_slot = self._assign_arg_slots()
        self._last_arith = None
        self.stackvars: Dict[str, Var] = {}
        self.globals: Dict[int, Global] = {}
        self.regvars: Dict[str, Var] = {}
        self.materialize: Set[str] = set()
        self._fp_known: Dict[str, int] = {}
        self._stack_access: Dict[int, bool] = {}
        self._stack_arg_offsets: Set[int] = set()
        self._stack_param_widths: Dict[int, int] = {}
        self._stack_param_fp: Dict[int, int] = {}
        self._stack_fp: Dict[int, int] = {}
        self._fp_slot_keys: set = set()
        self._stack_note = ""
        self._rsp_valid = True
        self._insn_pos = 0
        self._canary_addrs = set()
        for blk in cfg.blocks.values():
            insns = blk.insns
            for i, ins in enumerate(insns):
                if "fs:[0x28]" not in (ins.op_str or "").replace(" ", ""):
                    continue
                self._canary_addrs.add(ins.addr)
                if i > 0:
                    prev = insns[i - 1]
                    if (prev.ops and prev.ops[0].kind == "reg"
                            and canon_reg(prev.ops[0].reg) == "RAX"
                            and (prev.mnem or "").lower() not in ("cmp", "test")):
                        self._canary_addrs.add(prev.addr)

        lifted = self._lift_passes(cfg)
        carried = self._loop_carried(cfg, lifted) | self._merge_regs(cfg, lifted)
        if carried:
            self.materialize = carried
            self.regvars = {}
            lifted = self._lift_passes(cfg)

        self._fix_float_returns(lifted)
        self._prune_dead_temps(lifted)
        if self.fp_ret_width is None and self._x87_return:
            self.fp_ret_width = X87_WIDTH
        ret_expr = self._last_return(lifted)
        self._dedup_calls(lifted)
        self._promote_cross_block_calls(lifted)
        self._finalize_stack_args()
        return LiftedFunction(
            fn=fn, cfg=cfg, blocks=lifted, stackvars=self.stackvars,
            globals=self.globals, ret_expr=ret_expr,
            params_used=sorted(self.params_used),
            float_params=dict(self.float_params),
            ret_fp=self.fp_ret_width,
            unmodeled=list(self.unmodeled),
            abi_name=self.abi.name,
            abi_debug=self._abi_debug,
            stack_param_widths=dict(self._stack_param_widths),
            stack_param_fp=dict(self._stack_param_fp),
            stack_note=self._stack_note,
            frame_origin=self._frame_array_origin,
            frame_size=self._frame_array_size,
        )

    def _dedup_calls(self, lifted: Dict[int, LiftedBlock]) -> None:
        """
        Drop the standalone call statement when the same block also uses the
        result. The check is per block on purpose: a call whose result is
        returned by a different block (a loop body returning the last call)
        must stay where it is, otherwise the body loses the call entirely.
        """
        for lb in lifted.values():
            used: List[Call] = []

            def gather(e: Optional[Expr]):
                """Collect the calls of a block's condition and statements."""
                for node in walk_expr(e):
                    if isinstance(node, Call):
                        used.append(node)

            gather(lb.cond)
            for s in lb.stmts:
                if isinstance(s, Assign):
                    gather(s.src)
                elif isinstance(s, Return):
                    gather(s.value)

            lb.stmts = [
                s for s in lb.stmts
                if not (isinstance(s, CallStmt) and s.call in used)
            ]

    def _promote_cross_block_calls(self, lifted: Dict[int, LiftedBlock]) -> None:
        """
        call in one block, ret in another: keep the call where it happens
        and return its result through a register variable.
        """
        owners: Dict[int, int] = {}
        for lb in lifted.values():
            for s in lb.stmts:
                if isinstance(s, CallStmt):
                    owners[s.call.site] = lb.block.id

        for lb in lifted.values():
            for s in lb.stmts:
                if not isinstance(s, Return) or not isinstance(s.value, Call):
                    continue
                call = s.value
                owner = owners.get(call.site)
                if owner is None or owner == lb.block.id:
                    continue
                var = self._reg_var("RAX")
                s.value = var
                oblk = lifted[owner]
                for j, t in enumerate(oblk.stmts):
                    if isinstance(t, CallStmt) and t.call.site == call.site:
                        oblk.stmts[j] = Assign(dst=var, src=t.call)
                        break

    def _scan_frame_layout(self, cfg: CFG) -> Tuple[bool, int, int]:
        """Find indexed stack accesses and size a byte-accurate local frame."""
        rsp_rel: Optional[int] = 0
        fp_off = 0
        uses_fp = False
        indexed = False
        min_off = 0
        max_off = 0
        frame_alloc = 0
        fp_pos_alloc = 0
        stack_regs: set = set()
        stack_reg_offs: Dict[str, int] = {}
        stack_slots: set = set()
        direct_ranges: List[Tuple[int, int]] = []

        def direct_stack_off(mem) -> Optional[int]:
            """Frame-relative offset when mem addresses the local frame directly."""
            if mem.base in ("RSP", "ESP") and rsp_rel is not None:
                return rsp_rel + mem.disp
            if mem.base in ("RBP", "EBP") and uses_fp:
                return mem.disp + fp_off
            return None

        def reg_is_stack(name: Optional[str]) -> bool:
            """True when a register may hold the address of something on the stack."""
            if not name:
                return False
            r = canon_reg(name)
            if r in stack_regs:
                return True
            if uses_fp and r in ("RBP", "EBP"):
                return True
            return r in ("RSP", "ESP") and rsp_rel is not None

        for va in cfg.order:
            blk = cfg.blocks[va]
            for insn in blk.insns:
                m = (insn.mnem or "").lower()
                ops = insn.ops
                if m in ("push", "pop"):
                    op = ops[0] if ops else None
                    reg = (op.reg or "").upper() if op is not None and op.kind == "reg" else ""
                    if reg not in ("RBP", "EBP") and rsp_rel is not None:
                        if m == "push":
                            rsp_rel -= self.bits // 8
                        else:
                            rsp_rel += self.bits // 8
                    continue
                if m == "lea" and len(ops) >= 2 and ops[0].kind == "reg" \
                        and ops[0].reg in ("RBP", "EBP") and ops[1].kind == "mem" \
                        and ops[1].mem and ops[1].mem.base in ("RSP", "ESP") \
                        and not ops[1].mem.index:
                    fp_off = (rsp_rel or 0) + ops[1].mem.disp
                    uses_fp = True
                    stack_regs.discard(canon_reg(ops[0].reg))
                    continue
                if m == "mov" and len(ops) == 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "reg" and ops[0].reg == "RBP" \
                        and ops[1].reg == "RSP":
                    if rsp_rel is not None and rsp_rel < 0:
                        fp_pos_alloc = max(fp_pos_alloc, -rsp_rel)
                    rsp_rel = 0
                    frame_alloc = 0
                    fp_off = 0
                    uses_fp = True
                    continue
                if m == "leave":
                    rsp_rel = 0
                    continue
                if m in ("sub", "add") and len(ops) == 2 and ops[0].kind == "reg" \
                        and ops[0].reg == "RSP" and ops[1].kind == "imm" \
                        and rsp_rel is not None:
                    if m == "sub":
                        rsp_rel -= ops[1].imm
                        frame_alloc = max(frame_alloc, -rsp_rel)
                    else:
                        rsp_rel += ops[1].imm
                    continue

                # First inspect operands against the register state from before
                # this instruction writes its result.
                for op in ops:
                    if op.kind != "mem" or op.mem is None:
                        continue
                    mem = op.mem
                    off = direct_stack_off(mem)
                    if off is not None:
                        if mem.index:
                            indexed = True
                        width = (op.width or 64) // 8
                        if m != "lea":
                            direct_ranges.append((off, max(width, 1)))
                        min_off = min(min_off, off)
                        max_off = max(max_off, off + width)
                        continue
                    base_ptr = reg_is_stack(mem.base)
                    index_ptr = reg_is_stack(mem.index)
                    if base_ptr and not mem.index:
                        bcan = canon_reg(mem.base)
                        if bcan in stack_reg_offs:
                            aoff = stack_reg_offs[bcan] + mem.disp
                            awidth = max((op.width or 64) // 8, 1)
                            min_off = min(min_off, aoff)
                            max_off = max(max_off, aoff + awidth)
                    if base_ptr or index_ptr:
                        if mem.index or mem.disp != 0 or mem.scale != 1:
                            indexed = True
                        elif (ops and op is ops[0]
                              and m not in ("cmp", "test", "push", "call",
                                            "jmp", "lea")):
                            indexed = True
                if m not in ("mov", "lea", "cmov", "push", "pop", "cmp", "test",
                             "nop", "ret", "retf", "call", "jmp", "ljmp", "leave") \
                        and not m.startswith(("j", "set", "nop")):
                    for op in ops:
                        if op.kind == "reg" and canon_reg(op.reg) in stack_regs:
                            indexed = True
                            break
                        if op.kind == "mem" and op.mem is not None:
                            if direct_stack_off(op.mem) is not None:
                                continue
                            bases = (canon_reg(op.mem.base) if op.mem.base else "",
                                     canon_reg(op.mem.index) if op.mem.index else "")
                            if bases[0] in stack_regs or bases[1] in stack_regs:
                                if op.mem.index or op.mem.disp != 0 or op.mem.scale != 1:
                                    indexed = True
                                    break

                # Advance stack-pointer provenance for data movement.
                if m == "lea" and len(ops) >= 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "mem" and ops[1].mem is not None:
                    mem = ops[1].mem
                    dst_reg = canon_reg(ops[0].reg)
                    off = direct_stack_off(mem)
                    if off is not None and not mem.index:
                        stack_regs.add(dst_reg)
                        stack_reg_offs[dst_reg] = off
                        min_off = min(min_off, off)
                        max_off = max(max_off, off + 16)
                    elif off is not None or reg_is_stack(mem.base) or reg_is_stack(mem.index):
                        stack_regs.add(dst_reg)
                        aoff = off
                        if aoff is None and not mem.index and mem.base:
                            bcan = canon_reg(mem.base)
                            if bcan in stack_reg_offs:
                                aoff = stack_reg_offs[bcan] + mem.disp
                        if aoff is not None:
                            stack_reg_offs[dst_reg] = aoff
                            min_off = min(min_off, aoff)
                            max_off = max(max_off, aoff + 8)
                        else:
                            stack_reg_offs.pop(dst_reg, None)
                        if mem.index or mem.disp != 0:
                            indexed = True
                    else:
                        stack_regs.discard(dst_reg)
                        stack_reg_offs.pop(dst_reg, None)
                elif m == "mov" and len(ops) == 2:
                    dst, src = ops[0], ops[1]
                    if dst.kind == "reg":
                        dst_reg = canon_reg(dst.reg)
                        if src.kind == "reg" and reg_is_stack(src.reg):
                            stack_regs.add(dst_reg)
                            src_off = stack_reg_offs.get(canon_reg(src.reg))
                            if src_off is None and uses_fp \
                                    and canon_reg(src.reg) in ("RBP", "EBP"):
                                src_off = fp_off
                            if src_off is not None:
                                stack_reg_offs[dst_reg] = src_off
                                min_off = min(min_off, src_off)
                                max_off = max(max_off, src_off + 16)
                            else:
                                stack_reg_offs.pop(dst_reg, None)
                        elif src.kind == "mem" and src.mem is not None:
                            off = direct_stack_off(src.mem)
                            if off is not None and not src.mem.index and off in stack_slots:
                                stack_regs.add(dst_reg)
                                stack_reg_offs.pop(dst_reg, None)
                            else:
                                stack_regs.discard(dst_reg)
                                stack_reg_offs.pop(dst_reg, None)
                        else:
                            stack_regs.discard(dst_reg)
                            stack_reg_offs.pop(dst_reg, None)
                    elif dst.kind == "mem" and dst.mem is not None \
                            and src.kind == "reg" and reg_is_stack(src.reg):
                        off = direct_stack_off(dst.mem)
                        if off is not None and not dst.mem.index:
                            stack_slots.add(off)
                        else:
                            indexed = True
                elif m.startswith("cmov") and len(ops) == 2 and ops[0].kind == "reg":
                    dst_reg = canon_reg(ops[0].reg)
                    src_stack = False
                    if ops[1].kind == "reg":
                        src_stack = reg_is_stack(ops[1].reg)
                    elif ops[1].kind == "mem" and ops[1].mem is not None:
                        off = direct_stack_off(ops[1].mem)
                        src_stack = (off is not None and not ops[1].mem.index
                                     and off in stack_slots)
                    if src_stack or dst_reg in stack_regs:
                        stack_regs.add(dst_reg)
                        stack_reg_offs.pop(dst_reg, None)
                    else:
                        stack_reg_offs.pop(dst_reg, None)
        if not indexed:
            ranges = sorted(set(direct_ranges))
            for i, (a_off, a_w) in enumerate(ranges):
                for b_off, b_w in ranges[i + 1:]:
                    if b_off >= a_off + a_w:
                        break
                    if b_off != a_off:
                        indexed = True
                        break
                if indexed:
                    break
        if not indexed:
            return False, 0, 0
        origin = min(min_off, -max(frame_alloc, 0))
        if origin == 0:
            origin = -8
        size = max(-origin, max_off - origin, fp_pos_alloc - origin, 8)
        size = (size + 7) & ~7
        return True, origin, size

    def _is_frame_address(self, e: Optional[Expr]) -> bool:
        if e is None:
            return False
        for n in walk_expr(e):
            if isinstance(n, Var) and (n.key == "frame:base"
                                      or n.key.startswith("stk:")):
                return True
        return False

    def _frame_ptr_expr(self, off: int) -> Expr:
        idx = off - self._frame_array_origin
        base = self._frame_base_obj
        if idx == 0:
            return base
        if idx > 0:
            return self._simplify(Binary("+", base, Const(idx, 64), 64))
        return self._simplify(Binary("-", base, Const(-idx, 64), 64))

    def _frame_address_expr(self, mem: MemRef) -> Expr:
        """Address of an indexed stack access inside the synthetic frame array."""
        if mem.base in ("RBP", "EBP"):
            off_const = mem.disp + self.fp_off
        else:
            off_const = (self.rsp_rel or 0) + mem.disp
        idx = self._read_reg(mem.index, 64)
        if mem.scale != 1:
            idx = self._simplify(Binary("*", idx, Const(mem.scale, 64), 64))
        rel = off_const - self._frame_array_origin
        offset = idx
        if rel > 0:
            offset = self._simplify(Binary("+", offset, Const(rel, 64), 64))
        elif rel < 0:
            offset = self._simplify(Binary("-", offset, Const(-rel, 64), 64))
        return self._simplify(Binary("+", self._frame_base_obj, offset, 64))

    def _pass(self, cfg: CFG) -> Dict[int, LiftedBlock]:
        """One pass over the blocks in address order, carrying flags and registers."""
        self.regs = {}
        self.unmodeled = []
        self.cmp = None
        self.cmp_width = None
        self.carry = None
        self.overflow = None
        self.mul_flags = False
        self.nxt_cc = ""
        self.x87: List[Optional[Expr]] = []
        self.x87_ok = True
        self.cmp_fp = False
        self._x87_failed_pins: set = set()
        self._x87_plan(cfg)
        self.df = False
        self.uses_fp = False
        self._wb_seq = 0
        self._tmp_seq = 0
        self.cdq_form = None
        self.rsp_rel = 0
        self.frame_size = 0
        self.fp_off = 0
        self._rbp_mutated = False
        self.params_used = set()
        self.float_params: Dict[int, int] = {}
        self._stack_access = {}
        self._stack_arg_offsets = set()
        self._stack_param_widths = {}
        self._stack_param_fp = {}
        self._stack_fp = {}
        self._fp_slot_keys = set()
        self._stack_note = ""
        self._rsp_valid = True
        self._insn_pos = 0
        self._skip: Set[int] = set()
        self.x87_sw: Optional[Expr] = None
        self.stackvars = {}
        self.xmm_params: Dict[str, Var] = {}
        self._ret128_tmp: Optional[Var] = None
        self.fp_ret_width: Optional[int] = None
        self._x87_return = False
        self._x87_write_at = -1
        self._write_at: Dict[str, int] = {}
        self._xmm0_width = 128
        self._xmm_reg_widths: Dict[str, int] = {}
        self._cur_addr = 0
        self._arg_written = set()
        self._last_write: Dict[str, int] = self._scan_first_writes(cfg)
        self._seed_assigns: List[Stmt] = []
        for reg in self.abi.float_args:
            if reg in self._fp_known:
                continue
            if self._first_xmm_read_pos(reg) is None:
                continue
            w = self._xmm_scalar_width(reg)
            if w in (32, 64):
                self._fp_known[reg] = w
        for reg, w in self._fp_known.items():
            if reg.startswith("XMM"):
                self._xmm_reg_widths[canon_reg(reg)] = w
        arg_order = {r: i for i, r in enumerate(self._arg_regs)}
        fp_arg_regs = {r for r in self.abi.float_args if r in self._fp_known}
        for reg in sorted(self.materialize | fp_arg_regs,
                          key=lambda r: (arg_order.get(r, 99), r)):
            idx = self._xmm_arg_index(reg) if reg.startswith("XMM") else None
            if idx is not None and reg in self._fp_known:
                width = self._fp_known[reg]
                param = self._float_param(idx, width)
                self.xmm_params[reg] = param
                self.regs[reg] = param
                if reg in self.materialize:
                    bucket = self._xmm_var(reg)
                    self._seed_assigns.append(Assign(
                        dst=Load(addr=AddrOf(target=bucket), width=width, fp=True),
                        src=param))
                continue
            if reg not in self.materialize:
                continue
            var = self._reg_var(reg)
            self.regs[reg] = var
            if reg in self._arg_regs and reg != "RAX" and self._reads_before_write(reg):
                idx = self._arg_slot.get(reg)
                if idx is None or idx >= self.abi.capacity:
                    continue
                self.params_used.add(idx)
                self._seed_assigns.append(Assign(
                    dst=var, src=Var(key=f"arg:{idx}", name=f"a{idx + 1}",
                                     width=64, is_param=True)))

        lifted: Dict[int, LiftedBlock] = {}
        flags_out: Dict[int, Tuple] = {}
        out_state: Dict[int, Dict[str, Expr]] = {}
        x87_out: Dict[int, List[Optional[Expr]]] = {}
        rsp_out: Dict[int, Optional[int]] = {}
        self._block_by_id = cfg.id_map
        prev = None
        for va in cfg.order:
            blk = cfg.blocks[va]
            if prev is not None:
                single = (blk.pred == [prev.id])
                fallthrough = (prev.end == blk.start
                               and prev.term in FALLTHROUGH_TERMS)
                if not single or not fallthrough:
                    self._rsp_valid = False
                    self.x87_sw = None
                if not single:
                    keep = set(self._arg_regs) | set(self.materialize)
                    self.regs = {
                        r: v for r, v in self.regs.items()
                        if r in keep
                        and isinstance(v, (Const, Var, Global, Unary, Binary,
                                           Cast, Select, AddrOf))
                        and not isinstance(v, Call)
                    }
                    if not self._frame_array_size:
                        seen = {rsp_out[p] for p in blk.pred
                                if p in rsp_out and rsp_out[p] is not None}
                        if len(seen) == 1:
                            self.rsp_rel = next(iter(seen))
                    if not fallthrough:
                        agreed = self._flags_agreed(blk, flags_out)
                        self.cmp, self.carry, self.overflow, \
                            self.cmp_width, self.cmp_fp = agreed
                self._carry_state(blk, out_state, fallthrough)
                if single and blk.pred and blk.pred[0] in rsp_out:
                    self.rsp_rel = rsp_out[blk.pred[0]]
                self._x87_carry(blk, x87_out, single)
            if self.cmp is None and len(blk.pred) == 1:
                self._borrow_pred_flags(blk)
            lifted[blk.id] = self._lift_block(blk)
            self._x87_pin_exit(lifted[blk.id], blk)
            flags_out[blk.id] = (self.cmp, self.carry, self.overflow,
                                 self.cmp_width, self.cmp_fp)
            out_state[blk.id] = dict(self.regs)
            x87_out[blk.id] = list(self.x87)
            rsp_out[blk.id] = self.rsp_rel
            prev = blk
        if self._seed_assigns and lifted:
            first = lifted[cfg.blocks[cfg.order[0]].id]
            first.stmts[:0] = self._seed_assigns
        return lifted

    def _x87_carry(self, blk: Block, x87_out: Dict[int, List[Optional[Expr]]],
                   single: bool) -> None:
        """
        Carry the x87 register stack across a block boundary.

        The stack is part of the machine state, but unlike the integer registers
        it has no fixed names: a value pushed in one block is read by faddp in
        the next one. A single predecessor hands its stack over verbatim. With
        two or more predecessors the depth may differ per path, so the slots are
        kept but their values become unknown -- an instruction that reads one of
        them then prints as unmodeled instead of computing with a value from the
        wrong path.
        """
        if not self.x87_enabled:
            return
        preds = blk.pred
        depth = self._x87_pin_depth.get(blk.id)
        if depth is not None:
            self.x87 = [self._st_var(i) for i in range(depth)]
            return
        if len(preds) == 1:
            state = x87_out.get(preds[0])
            if state is not None:
                self.x87 = list(state)
                return
        self.x87 = [None] * len(self.x87)

    def _carry_state(self, blk: Block, out_state: Dict[int, Dict[str, Expr]],
                     fallthrough: bool) -> None:
        """
        Adopt the exit state of a unique predecessor.

        Address order is not control-flow order: a jcc target that sits after
        the fall-through block is lifted later, and by then the running register
        state belongs to the other path. Every value the branch computed was
        thrown away with it, so the target read a fresh uninitialised register --
        a * b + 100 came out as rax + 100.
        """
        if len(blk.pred) != 1:
            return
        state = out_state.get(blk.pred[0])
        if state is None:
            return
        keep = set(self._arg_regs) | set(self.materialize)
        base = {r: v for r, v in self.regs.items() if r in keep}
        base.update(state)
        self.regs = base

    WRITES_FIRST = frozenset({
        "mov", "movzx", "movzxw", "movsx", "movsxd", "movsbq", "movswq", "movslq",
        "movzbq", "movzwq", "movzbl", "movzwl", "lea", "add", "sub", "adc", "sbb",
        "and", "or", "xor", "imul", "mul", "shl", "shr", "sar", "sal", "rol",
        "ror", "rcl", "rcr", "inc", "dec", "neg", "not", "pop", "bswap", "xchg",
        "cmovae", "cmova", "cmovb", "cmovbe", "cmove", "cmovg", "cmovge",
        "cmovl", "cmovle", "cmovne", "cmovs", "cmovns", "sete", "setne",
        "div", "idiv", "cdq", "cqo", "cdqe", "cwde",
    })

    READ_MODIFY = frozenset({
        "add", "sub", "adc", "sbb", "and", "or", "xor", "shl", "shr", "sar",
        "sal", "rol", "ror", "rcl", "rcr", "inc", "dec", "neg", "not", "imul",
        "xchg", "xadd", "bts", "btr", "btc", "bswap",
    })

    @staticmethod
    def _reads_same_reg(ops, reg: str) -> bool:
        """True when a later operand aliases the first register.

        movsxd rsi, esi reads and writes RSI; treating the destination as
        write-only drops the incoming parameter and leaves rsi = 0. lea rdi,
        [rdi + rdi*2] reads RDI through its memory operand too.
        """
        first_hi8 = bool(ops and ops[0].kind == "reg" and ops[0].hi8)
        for j, other in enumerate(ops):
            if j and other.kind == "reg" and canon_reg(other.reg) == reg:
                if other.hi8 != first_hi8:
                    continue
                return True
            if j and other.kind == "mem" and other.mem is not None:
                for part in (other.mem.base, other.mem.index):
                    if part and canon_reg(part) == reg:
                        return True
        return False

    def _reads_first(self, blk: Block) -> Set[str]:
        """Registers the block reads before writing them."""
        out: Set[str] = set()
        written: Set[str] = set()
        for insn in blk.insns:
            m = (insn.mnem or "").lower()
            if m in ("ret", "retf", "iret", "iretq"):
                if "RAX" not in written:
                    out.add("RAX")
                continue
            single = (m in ("mul", "imul", "div", "idiv") and len(insn.ops) == 1)
            for op in insn.ops:
                if op.kind == "mem" and getattr(op, "mem", None) is not None:
                    mem = op.mem
                    for part in (mem.base, mem.index):
                        if not part:
                            continue
                        r = canon_reg(part)
                        if r in ("RIP", "EIP", "RSP", "ESP", "RBP", "EBP"):
                            continue
                        if r not in written:
                            out.add(r)
            for i, op in enumerate(insn.ops):
                if op.kind != "reg":
                    continue
                r = canon_reg(op.reg)
                if (i == 0 and not single
                        and (m in self.WRITES_FIRST or m.startswith("set"))):
                    same = self._reads_same_reg(insn.ops, r)
                    zeroing = m in ("xor", "sub") and same
                    rmw = (m in self.READ_MODIFY or same) and not zeroing
                    if rmw and r not in written:
                        out.add(r)
                    written.add(r)
                elif r not in written:
                    out.add(r)
            if single and m in ("mul", "imul"):
                if "RAX" not in written:
                    out.add("RAX")
                written.update(("RAX", "RDX"))
            elif single and m in ("div", "idiv"):
                for r in ("RAX", "RDX"):
                    if r not in written:
                        out.add(r)
                written.update(("RAX", "RDX"))
            elif m in ("cdq", "cqo"):
                if "RAX" not in written:
                    out.add("RAX")
                written.add("RDX")
            elif m in ("cdqe", "cwde"):
                if "RAX" not in written:
                    out.add("RAX")
                written.add("RAX")
        return out

    def _ordered_insns(self) -> List[Insn]:
        """Instructions in control-flow order from the entry block.

        Raw address order can place a cold conditional arm before the loop
        header it belongs to. A register read by the header then appears to
        be overwritten first by the cold arm (Win64 clang puts a path that
        writes cl before the entry target), hiding a live incoming argument.
        """
        cache = getattr(self, "_ordered_cache", None)
        if cache is not None:
            return cache
        cfg = getattr(self, "_cfg", None)
        if cfg is None or cfg.entry_block is None:
            return self.fn.insns
        out: List[Insn] = []
        seen: Set[int] = set()
        stack = [cfg.entry_block]
        while stack:
            bid = stack.pop()
            if bid in seen:
                continue
            seen.add(bid)
            blk = cfg.id_map.get(bid) if getattr(cfg, "id_map", None) else None
            if blk is None:
                continue
            out.extend(blk.insns)
            for succ in reversed(list(blk.succ)):
                if succ not in seen:
                    stack.append(succ)
        if not out:
            return self.fn.insns
        self._ordered_cache = out
        return out

    def _first_read_pos(self, reg: str, limit: Optional[int] = None) -> Optional[int]:
        """Index of the instruction that first reads reg before writing it.

        A mnemonic outside NON_WRITE_FIRST writes its first operand, which is
        why movq rsi, xmm0 must not count as a read of rsi even though
        movq is missing from WRITES_FIRST. limit truncates the scan to a
        prologue window, which is all the raw-ABI vote is allowed to see.
        """
        insns = self.fn.insns[:limit] if limit is not None else self._ordered_insns()
        for n, insn in enumerate(insns):
            m = (insn.mnem or "").lower()
            ops = insn.ops
            single_imul = m == "imul" and len(ops) == 1
            single_mul = m in ("mul", "imul") and len(ops) == 1
            if single_mul:
                if reg == "RAX":
                    return n
                if reg == "RDX":
                    return None
            elif m in ("div", "idiv") and len(ops) == 1:
                if reg in ("RAX", "RDX"):
                    return n
            elif m in ("cdq", "cqo"):
                if reg == "RAX":
                    return n
                if reg == "RDX":
                    return None
            elif m in ("cdqe", "cwde") and reg == "RAX":
                return n
            for op in ops:
                if op.kind == "mem" and op.mem is not None:
                    mem = op.mem
                    if ((mem.base and canon_reg(mem.base) == reg)
                            or (mem.index and canon_reg(mem.index) == reg)):
                        return n
            for i, op in enumerate(ops):
                if op.kind != "reg" or canon_reg(op.reg) != reg:
                    continue
                if i == 0 and not single_imul and m not in self.NON_WRITE_FIRST:
                    same = self._reads_same_reg(ops, reg)
                    cleared = (m in ("xor", "sub") and same)
                    if (m in self.READ_MODIFY or same) and not cleared:
                        return n
                    return None
                return n
        return None

    def _reads_before_write(self, reg: str) -> bool:
        """Does the function read reg before any instruction writes it?"""
        return self._first_read_pos(reg) is not None

    def _abi_evidence(self) -> Dict[str, int]:
        """Stack furniture that hints at a convention, beyond argument reads.

        Win64 stores incoming arguments to [rsp+8..0x20] (home space),
        reserves shadow space with one sub rsp, 0x20..0x80, and reads its
        first stack argument at [rbp+0x30]; SysV reads it at [rbp+0x10].
        Only the prologue is considered. rsp-relative offsets are compared
        against the entry stack pointer by subtracting the frame size seen so
        far, so a local frame no longer hides the stack arguments, while
        rbp-relative reads keep their fixed offsets and accept every
        argument slot above the return address, not just the first one.
        """
        ev = {"home": 0, "shadow": 0, "sysv_stack": 0, "win_stack": 0}
        win_args = {"RCX", "RDX", "R8", "R9"}
        rsp_delta = 0
        for insn in self.fn.insns[:16]:
            m = (insn.mnem or "").lower()
            ops = insn.ops
            if (m == "sub" and len(ops) == 2 and ops[0].kind == "reg"
                    and canon_reg(ops[0].reg) == "RSP" and ops[1].kind == "imm"):
                if 0x20 <= ops[1].imm <= 0x80:
                    ev["shadow"] += 1
                rsp_delta += ops[1].imm
            elif (m == "add" and len(ops) == 2 and ops[0].kind == "reg"
                    and canon_reg(ops[0].reg) == "RSP" and ops[1].kind == "imm"):
                rsp_delta -= ops[1].imm
            if m not in ("mov", "movaps", "movups", "movapd", "movupd") or len(ops) != 2:
                continue
            dst, src = ops
            if dst.kind == "mem" and src.kind == "reg" and canon_reg(src.reg) in win_args:
                mem = dst.mem
                disp = mem.disp if mem else 0
                if (mem and mem.base in ("RSP", "ESP") and not mem.index
                        and 8 <= disp < 0x28):
                    ev["home"] += 1
            if dst.kind == "reg" and src.kind == "mem":
                mem = src.mem
                disp = mem.disp if mem else 0
                if mem and not mem.index and mem.base in ("RBP", "EBP"):
                    if 0x10 <= disp < 0x30:
                        ev["sysv_stack"] += 1
                    elif disp >= 0x30:
                        ev["win_stack"] += 1
                elif mem and not mem.index and mem.base in ("RSP", "ESP"):
                    entry_disp = disp - rsp_delta
                    if entry_disp == 8 and rsp_delta:
                        ev["sysv_stack"] += 1
                    elif entry_disp >= 0x28:
                        ev["win_stack"] += 1
        return ev

    def _detect_abi(self):
        """Vote on the convention when the container does not carry one."""
        first = {r: self._first_read_pos(r, limit=16)
                 for r in set(WIN64.int_args) | set(SYSV.int_args)}
        ev = self._abi_evidence()
        sysv, win = score(first, ev)
        self._abi_debug = (
            f"sysv={sysv} win64={win} -> {'sysv' if sysv > win else 'win64'}; "
            f"rdi={first.get('RDI')} rsi={first.get('RSI')} "
            f"rcx={first.get('RCX')} r8={first.get('R8')} r9={first.get('R9')}; "
            f"home={ev['home']} shadow={ev['shadow']} "
            f"sysv_stack={ev['sysv_stack']} win_stack={ev['win_stack']}")
        return SYSV if sysv > win else WIN64

    @staticmethod
    def _is_xmm_self_move(insn: Insn) -> bool:
        """True for a compiler-inserted full-width XMM self move."""
        m = (insn.mnem or "").lower()
        ops = insn.ops
        if m not in ("movq", "movaps", "movups", "movapd", "movupd",
                     "movdqa", "movdqu"):
            return False
        return (len(ops) == 2 and ops[0].kind == "reg" and ops[1].kind == "reg"
                and ops[0].reg.startswith("XMM") and ops[1].reg.startswith("XMM")
                and canon_reg(ops[0].reg) == canon_reg(ops[1].reg))

    def _first_xmm_read_pos(self, reg: str) -> Optional[int]:
        """Index of the first instruction that reads reg instead of writing it."""
        rmw_prefixes = (
            "padd", "psub", "pmul", "pand", "por", "pxor", "pcmpeq",
            "pcmpgt", "psll", "psrl", "psra", "pavg", "pmin", "pmax",
            "unpck", "punpck", "blend", "pblend", "palign", "pack",
            "psign", "phadd", "phsub",
            "andn", "andp", "andps", "andpd", "orp", "orps", "orpd",
            "xorp", "xorps", "xorpd", "add", "sub", "mul", "min", "max",
        )
        zero_same = {
            "pxor", "xorps", "xorpd", "pand", "pandn", "por",
            "psubb", "psubw", "psubd", "psubq", "psubss", "psubsd",
            "psubps", "psubpd",
        }
        for n, insn in enumerate(self.fn.insns):
            if self._is_xmm_self_move(insn):
                continue
            m = (insn.mnem or "").lower()
            for i, op in enumerate(insn.ops):
                if op.kind != "reg" or canon_reg(op.reg) != reg:
                    continue
                if i == 0:
                    same = self._reads_same_reg(insn.ops, reg)
                    if same and m in zero_same:
                        return None
                    scalar_rmw = (m in self.FP_COMPARE or m in self.FP_ARITH
                                  or m in self.FP_MINMAX or m == "pinsrw")
                    simd_rmw = (m.startswith(rmw_prefixes)
                                or m in ("shufps", "shufpd"))
                    if not (same or scalar_rmw or simd_rmw):
                        return None
                return n
        return None

    def _xmm_scalar_width(self, reg: str) -> int:
        """Infer the scalar lane width (32/64) of an incoming XMM argument."""
        for insn in self.fn.insns:
            m = (insn.mnem or "").lower()
            ops = insn.ops
            if m in ("cvtsd2ss", "cvtss2sd"):
                if ops and ops[0].kind == "reg" and canon_reg(ops[0].reg) == reg:
                    return 32 if m == "cvtsd2ss" else 64
                if len(ops) > 1 and ops[1].kind == "reg" and canon_reg(ops[1].reg) == reg:
                    return 64 if m == "cvtsd2ss" else 32
                continue
            if m in ("cvtsd2si", "cvttsd2si", "cvtss2si", "cvttss2si"):
                for op in ops:
                    if op.kind == "reg" and canon_reg(op.reg) == reg:
                        return 64 if "sd" in m else 32
                continue
            if m in ("cvtsi2sd", "cvtsi2ss"):
                if ops and ops[0].kind == "reg" and canon_reg(ops[0].reg) == reg:
                    return 64 if m == "cvtsi2sd" else 32
                continue
            if m.endswith("sd") or m.endswith("ss"):
                w = 64 if m.endswith("sd") else 32
                for op in ops:
                    if op.kind == "reg" and canon_reg(op.reg) == reg:
                        return w
        return 0

    def _assign_arg_slots(self) -> Dict[str, int]:
        """Map argument registers to parameter slots.

        Win64 numbers both register files by position, so the register's index
        is the slot. SysV keeps two independent sequences, which means a
        signature like f(int a, double x) has to decide whether xmm0 is
        a1 or a2; the order in which the callee first reads the incoming
        registers is the only evidence a stripped function offers, and at -O0
        it follows source order. When only one register class is read, the
        register index is kept, since there is no interleaving to resolve.
        """
        ints = [(self._first_read_pos(r), r) for r in self.abi.int_args]
        floats = [(self._first_xmm_read_pos(r), r) for r in self.abi.float_args]
        ints = [(pos, reg) for pos, reg in ints if pos is not None]
        floats = [(pos, reg) for pos, reg in floats if pos is not None]
        slots: Dict[str, int] = {}
        if self.abi.name == "win64" or not ints or not floats:
            for _, reg in ints:
                slots[reg] = self.abi.int_args.index(reg)
            for _, reg in floats:
                slots[reg] = self.abi.float_args.index(reg)
            return slots
        for idx, (_, reg) in enumerate(sorted(ints + floats, key=lambda pr: (pr[0], pr[1]))):
            slots[reg] = idx
        int_order = [reg for _, reg in ints]
        float_order = [reg for _, reg in floats]
        for order in (int_order, float_order):
            occ = sorted(slots[r] for r in order)
            for reg, slot in zip(order, occ):
                slots[reg] = slot
        return slots

    def _merge_regs(self, cfg: CFG, lifted: Dict[int, LiftedBlock]) -> Set[str]:
        """Registers live into a merge point that may hold a computed value.

        Two paths that both compute a value have nowhere in common to keep it
        unless it lives in a variable; the alternative is that the merge reads an
        uninitialised local (abs() came out as return 0;). A live value can also
        be read further down a successor rather than in the merge block itself,
        so a plain read scan of the merge block misses preheader values that the
        body consumes (ELF GCC uses one for masked arguments).
        """
        blocks = list(cfg.blocks.values())
        use: Dict[int, Set[str]] = {}
        defs: Dict[int, Set[str]] = {}
        for blk in blocks:
            lb = lifted.get(blk.id)
            use[blk.id] = self._reads_first(blk)
            defs[blk.id] = {canon_reg(r) for r in lb.writes} if lb else set()
        live_in = {blk.id: set(use[blk.id]) for blk in blocks}
        changed = True
        while changed:
            changed = False
            for blk in reversed(blocks):
                out: Set[str] = set()
                for succ in blk.succ:
                    out |= live_in.get(succ, set())
                new = use[blk.id] | (out - defs[blk.id])
                if new != live_in[blk.id]:
                    live_in[blk.id] = new
                    changed = True
        def_in = {blk.id: set() for blk in blocks}
        def_out = {blk.id: set() for blk in blocks}
        changed = True
        while changed:
            changed = False
            for blk in blocks:
                incoming: Set[str] = set()
                for pred in blk.pred:
                    incoming |= def_out.get(pred, set())
                outgoing = incoming | defs[blk.id]
                if incoming != def_in[blk.id] or outgoing != def_out[blk.id]:
                    def_in[blk.id] = incoming
                    def_out[blk.id] = outgoing
                    changed = True
        need: Set[str] = set()
        for blk in blocks:
            if len(blk.pred) > 1:
                need |= live_in.get(blk.id, set()) & def_in.get(blk.id, set())
        return need

    def _borrow_pred_flags(self, blk: Block) -> None:
        """Reuse the flags of a single predecessor lifted later in address order.

        Compilers sink cold conditional arms to an address below the loop body,
        so a block can start with a second jcc that consumes the compare from
        its predecessor's taken branch. Address-order lifting has not visited
        that predecessor yet; rebuild its pending compare from the raw insns.
        """
        blocks = getattr(self, "_block_by_id", None)
        if not blocks or len(blk.pred) != 1:
            return
        pred = blocks.get(blk.pred[0])
        if pred is None or len(pred.insns) < 2:
            return
        if (pred.insns[-1].mnem or "").lower() not in JCC_MNEMS:
            return
        for insn in reversed(pred.insns[:-1]):
            m = (insn.mnem or "").lower()
            if m in ("nop", "endbr64", "endbr32"):
                continue
            if m in CMP_MNEMS:
                for op in insn.ops:
                    if op.kind == "mem":
                        return
                    if op.kind == "reg" and canon_reg(op.reg) not in self._arg_regs \
                            and canon_reg(op.reg) not in self.materialize:
                        return
                self._handle_cmp(insn)
            return

    @staticmethod
    def _flags_agreed(blk: Block, flags_out: Dict[int, Tuple]):
        """Adopt the incoming flags if every predecessor ends with the same ones.

        The width travels with the operands: a block entered through a 64-bit
        sub must not be read at the width of a 32-bit compare left over from
        the block that happened to be lifted before it.
        """
        vals = [flags_out.get(p) for p in blk.pred]
        vals = [v for v in vals if v is not None and v[0] is not None]
        if not vals or len(vals) != len(blk.pred):
            return (None, None, None, None, False)
        first = vals[0]
        if all(v == first for v in vals[1:]):
            return first
        return (None, None, None, None, False)

    def _loop_carried(self, cfg: CFG, lifted: Dict[int, LiftedBlock]) -> Set[str]:
        """Registers both written and read inside a loop -- i.e. loop variables."""
        out: Set[str] = set()
        for tail, head in cfg.back_edges():
            loop = {head, tail}
            stack = [tail]
            while stack:
                b = stack.pop()
                for p in cfg.id_map[b].pred:
                    if p not in loop:
                        loop.add(p)
                        stack.append(p)
            w: Set[str] = set()
            r: Set[str] = set()
            for b in loop:
                lb = lifted.get(b)
                if lb:
                    w |= lb.writes
                    r |= lb.reads
            out |= (w & r)
        return out

    def _xmm_var(self, reg: str) -> Var:
        """
        XMM registers are modelled as one 128-bit bucket each: scalar
        instructions read the low lane through a double/float view, packed
        instructions call a helper named after the instruction. Keeping a single
        storage object makes movaps/xorps/addsd agree about where the
        value lives.
        """
        key = f"vec:{reg}"
        var = self.regvars.get(key)
        if var is None:
            var = Var(key=key, name=reg.lower(), width=128)
            self.regvars[key] = var
        self.regs[reg] = var
        return var

    def _xmm_write(self, dst: Var, reg: str, value: Expr) -> List[Stmt]:
        """Overwrite an XMM bucket after freezing anyone still reading it."""
        pre = self._snapshot_dependents(dst, canon_reg(reg))
        return pre + [Assign(dst=dst, src=self._simplify(value))]

    def _sys_reg(self, key: str, name: str, width: int = 32) -> Var:
        """Control/status word the model must not invent a value for (mxcsr, x87 cw)."""
        var = self.regvars.get(key)
        if var is None:
            var = Var(key=key, name=name, width=width)
            self.regvars[key] = var
        return var

    def _reg_var(self, reg: str) -> Var:
        """Variable that stands for a register once it has to survive a merge point."""
        if reg.startswith("XMM"):
            return self._xmm_var(reg)
        key = f"r:{reg}"
        var = self.regvars.get(key)
        if var is None:
            var = Var(key=key, name=f"r_{reg.lower()}", width=64)
            self.regvars[key] = var
        return var

    @staticmethod
    def _ret_write_kind(insn: Insn):
        """Classify a write to RAX or scalar XMM0 for return-ABI inference."""
        ops = insn.ops
        if not ops or ops[0].kind != "reg":
            return None
        r = canon_reg(ops[0].reg)
        m = (insn.mnem or "").lower()
        if r == "XMM0":
            if m in ("ucomisd", "ucomiss", "comisd", "comiss"):
                return None
            if m.endswith("sd"):
                return ("F", 64)
            if m.endswith("ss"):
                return ("F", 32)
            return ("O", 0)
        if r == "RAX":
            if m in ("cmp", "test", "bt", "push", "jmp", "call"):
                return None
            if m.startswith("j"):
                return None
            if m in ("mul", "div", "idiv", "lods", "lodsb", "lodsw", "lodsq"):
                return ("I", 0)
            if len(ops) == 1 and m in ("imul",):
                return ("I", 0)
            return ("I", 0)
        return None

    def _fix_float_returns(self, lifted: Dict[int, LiftedBlock]) -> None:
        """
        Turn return <rax> into the xmm0 view when the function returns a float.

        The decision follows the last write to RAX or scalar XMM0 along the
        control-flow path reaching each ret block.  Looking only at the
        numerically largest instruction address is wrong: a cold side block
        can end after the ret address and still flow back through a merge block
        that writes RAX just before the ret.
        """
        local = {}
        for bid, lb in lifted.items():
            kind = None
            for insn in lb.block.insns:
                wk = self._ret_write_kind(insn)
                if wk is not None:
                    kind = wk
            local[bid] = kind

        def join(vals):
            vals = [v for v in vals if v is not None]
            if not vals:
                return None
            if all(v == vals[0] for v in vals):
                return vals[0]
            return ("U", 0)

        entry = {bid: None for bid in lifted}
        for _ in range(len(lifted) + 2):
            changed = False
            for bid, lb in lifted.items():
                preds = lb.block.pred
                if not preds:
                    st = None
                else:
                    st = join([local.get(p) if local.get(p) is not None
                               else entry.get(p) for p in preds])
                if entry[bid] != st:
                    entry[bid] = st
                    changed = True
            if not changed:
                break

        rewrote_width = None
        for lb in lifted.values():
            st = local.get(lb.block.id)
            if st is None:
                st = entry.get(lb.block.id)
            if not (isinstance(st, tuple) and st[0] == "F"):
                continue
            width = st[1]
            target = self._xmm_var("XMM0")
            for i, s in enumerate(lb.stmts):
                if isinstance(s, Return) and (s.value is None or self._is_rax_value(s.value)):
                    lb.stmts[i] = Return(Load(addr=AddrOf(target=target),
                                              width=width, fp=True))
                    rewrote_width = width
        if rewrote_width is not None:
            self.fp_ret_width = rewrote_width

    @staticmethod
    def _is_rax_value(e: Expr) -> bool:
        """True when e is the integer return register rather than a value."""
        if isinstance(e, Var):
            return e.key in ("r:RAX", "reg:RAX") or e.name in ("rax", "r_rax")
        if isinstance(e, Cast):
            return Lifter._is_rax_value(e.arg)
        return False

    def _last_return(self, lifted: Dict[int, LiftedBlock]) -> Optional[Expr]:
        """Value of the last return in the function, or None."""
        for bid in sorted(lifted, reverse=True):
            for s in reversed(lifted[bid].stmts):
                if isinstance(s, Return):
                    return s.value
        return None

    def _lift_block(self, blk: Block) -> LiftedBlock:
        """Turn one basic block into lifted statements plus its terminator."""
        lb = LiftedBlock(block=blk)
        last_idx = len(blk.insns) - 1
        table = blk.jump_table
        subject: Optional[Expr] = None
        dispatch: Set[int] = set()
        table_start = 0
        if table is not None:
            table_start = table.index_addr or table.load_addr
            dispatch = self._switch_dispatch_addrs(blk, table)
        self._x87_pin(lb)
        self._cur_block = blk
        self._cur_idx = -1
        for idx, insn in enumerate(blk.insns):
            self._cur_idx = idx
            if insn.addr in self._skip:
                continue
            if (idx & 0x3F) == 0:
                heartbeat("lift", "%s @ 0x%x" % (self.fn.name, insn.addr))
                if self.deadline is not None \
                        and time.monotonic() > self.deadline:
                    raise TimeoutError(
                        f"time budget exhausted while lifting {self.fn.name} "
                        f"at 0x{insn.addr:x}")
            self._cur_addr = insn.addr
            self._insn_pos += 1
            self._pending = []
            self._record_regs(insn, lb)
            m = self._mnem(insn)
            self._unsigned_cmp = None
            self._last_arith = None
            self.mul_flags = False
            if table is not None:
                if insn.addr == table_start:
                    subject = self.regs.get(table.index_reg)
                    side_effects = [
                        i for i in blk.insns
                        if table_start <= i.addr < table.jmp_addr
                        and i.addr not in dispatch
                    ]
                    if side_effects and subject is not None:
                        tmp = self._new_temp_var(32)
                        lb.stmts.append(Assign(
                            dst=tmp,
                            src=Cast(arg=self._simplify(subject),
                                     width=32, signed=False)))
                        subject = tmp
                if (table.jmp_addr != table_start
                        and insn.addr in dispatch
                        and insn.addr != table.jmp_addr):
                    continue
            nxt_is_jcc = (
                (idx < last_idx and self._mnem(blk.insns[idx + 1]) in JCC_MNEMS)
                or (idx == last_idx and blk.term == "jcc")
            )
            nxt_cc = ""
            if nxt_is_jcc:
                if idx < last_idx and self._mnem(blk.insns[idx + 1]) in JCC_MNEMS:
                    nxt_cc = self._mnem(blk.insns[idx + 1])
                elif blk.term == "jcc":
                    nxt_cc = self._mnem(insn)
            self.nxt_cc = self._forward_cc(blk, idx)

            if self._handle_frame(insn):
                continue

            if m == "std":
                self.df = True
                continue
            if m == "cld":
                self.df = False
                continue

            if m == "hlt":
                lb.stmts.append(CallStmt(call=Call(
                    target="br_fastfail", args=[Const(0x0d, 32)],
                    width=64, addr=0, site=insn.addr)))
                continue

            if m in X87_CMP_SW and self.x87_enabled and self._sahf_follows(blk, idx):
                got = self._x87_compare(insn, sw=True)
                if got is not None:
                    self._skip |= {blk.insns[idx + 1].addr, blk.insns[idx + 2].addr}
                    lb.stmts.extend(self._pending + got)
                    self._pending = []
                    continue

            if m in X87_MNEMS and self.x87_enabled:
                x87_stmts = self._handle_x87(insn)
                if x87_stmts is not None:
                    lb.stmts.extend(self._pending + x87_stmts)
                    self._pending = []
                    continue

            if m in JCC_MNEMS:
                lb.cond = self._build_condition(insn)
                if not lb.cond:
                    lb.stmts.append(AsmHint(text=self._note_unmodeled(insn)))
                continue

            if m in ("jmp", "ljmp"):
                if table is not None:
                    self._handle_switch(table, subject, lb.stmts)
                elif not self._handle_jmp(insn, lb.stmts):
                    lb.stmts.append(AsmHint(text=self._note_unmodeled(insn)))
                continue

            if m in ("ret", "retf", "iret", "iretq"):
                if insn.ops and insn.ops[0].kind == "imm":
                    lb.stmts.append(Return(Const(insn.ops[0].imm)))
                else:
                    expr = self._return_value()
                    if not self._ends_noreturn(lb.stmts):
                        lb.stmts.append(Return(self._simplify(expr) if expr else None))
                continue

            if m == "call":
                self._handle_call(insn, lb.stmts)
                continue

            if m in CMP_MNEMS:
                self._handle_cmp(insn)
                if self._pending:
                    lb.stmts.extend(self._pending)
                    self._pending = []
                continue

            if m in STACK_MNEMS or m in IGNORE_MNEMS:
                continue

            if m.startswith("j"):
                continue

            before = {r: id(v) for r, v in self.regs.items()}
            if (m == "sub" and len(insn.ops) >= 2
                    and (nxt_cc[1:] if nxt_cc.startswith("j") else nxt_cc)
                    in ("a", "ae", "b", "be")):
                self._unsigned_cmp = (
                    self._read_operand(insn.ops[0], insn),
                    self._read_operand(insn.ops[1], insn),
                )
            out = self._handle_compute(insn)
            if self._pending:
                out = self._pending + out
                self._pending = []
            changed = [r for r, v in self.regs.items() if before.get(r) != id(v)]
            out.extend(self._spill_registers(changed, []))

            if m in FLAG_WRITE_MNEMS:
                if m in ("imul", "mul") and self.mul_flags:
                    self.cmp = None
                elif m in ZF_MNEMS and insn.ops and insn.ops[0].kind == "reg":
                    dst = insn.ops[0]
                    if nxt_is_jcc:
                        self._writeback_flags_result(dst, out, nxt_cc)
                    elif m != "sub":
                        val = self.regs.get(dst.reg)
                        self.cmp_width = dst.width or 64
                        self.cmp = (val, Const(0, dst.width or 64)) if val is not None else None
                else:
                    self.cmp = None
                    self.overflow = None
                    if m in ZF_MNEMS and insn.ops:
                        dst_expr = self._read_operand(insn.ops[0], insn)
                        if isinstance(dst_expr, (Load, Var, Global)):
                            self.cmp = (dst_expr, Const(0, dst_expr.width or 64))

            if self._pending:
                out.extend(self._pending)
                self._pending = []
            lb.stmts.extend(out)

        lb.stmts = self._cleanup(lb.stmts)
        return lb

    def _writeback_flags_result(self, dst: Operand, out: List[Stmt], cc: str = "") -> None:
        """
        Materialise the result of an arithmetic instruction that is immediately
        consumed by a jcc, e.g. sub r10, 1; je. Without this the decrement
        only exists inside the folded predicate and the printed condition
        refers to a value that was never updated.

        Unsigned relational branches are the exception. sub eax, 5; ja tests
        the borrow as well as the zero flag, so rewriting it as
        (x - 5) > 0 is wrong for every x < 5; keep the original operands
        and render x > 5 instead.
        """
        width = dst.width or 64
        self.cmp_width = width
        new = self.regs.get(dst.reg)
        inner = new
        while isinstance(inner, Cast):
            inner = inner.arg
        cc = cc[1:] if cc.startswith("j") else cc
        if cc in ("a", "ae", "b", "be"):
            if self._last_arith is not None and self._last_arith[0] == "sub":
                self.cmp = (self._last_arith[1], self._last_arith[2])
                return
            original = inner if isinstance(inner, Binary) else None
            if original is None and isinstance(new, Var):
                for prior in reversed(out):
                    if (isinstance(prior, Assign) and prior.dst == new
                            and isinstance(prior.src, Binary) and prior.src.op == "-"):
                        original = prior.src
                        break
            if original is not None and original.op == "-":
                self.cmp = (original.left, original.right)
                return
        if isinstance(new, Binary) and new.op in ("+", "-") and isinstance(new.left, Var):
            var = new.left
            if var.is_param:
                self._wb_seq += 1
                var = Var(key=f"wb:{dst.reg}:{self._wb_seq}",
                          name=f"t{self._wb_seq}", width=width)
            out.append(Assign(dst=var, src=self._simplify(new)))
            self.regs[dst.reg] = var
            self.cmp = (var, Const(0, width))
            return
        self.cmp = (new, Const(0, width)) if new is not None else None

    NON_WRITE_FIRST = {"cmp", "test", "push", "jmp", "call", "bt", "ucomiss", "ucomisd",
                       "div", "idiv", "mul"}

    def _record_regs(self, insn: Insn, lb: LiftedBlock) -> None:
        """Record which registers a block writes and reads."""
        if not insn.ops:
            return
        for i, op in enumerate(insn.ops):
            if op.kind != "reg" or not op.reg:
                continue
            if i == 0 and insn.mnem not in self.NON_WRITE_FIRST \
                    and not (insn.mnem == "imul" and len(insn.ops) == 1):
                lb.writes.add(op.reg)
            lb.reads.add(op.reg)

    def _handle_frame(self, insn: Insn) -> bool:
        """Stack bookkeeping: push, pop, leave, sub rsp and frame pointer setup."""
        m = insn.mnem
        if m in ("push", "pop"):
            op = insn.ops[0] if insn.ops else None
            reg = (op.reg or "").upper() if op is not None and op.kind == "reg" else ""
            if reg not in ("RBP", "EBP") and self.rsp_rel is not None:
                if m == "push":
                    self.rsp_rel -= self.bits // 8
                else:
                    self.rsp_rel += self.bits // 8
            return True
        if m == "leave":
            self.rsp_rel = 0
            return True
        if m == "lea" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and a.reg in ("RBP", "EBP") and b.kind == "mem":
                mem = b.mem
                if mem and mem.base in ("RSP", "ESP") and not mem.index:
                    self.fp_off = (self.rsp_rel or 0) + mem.disp
                    self.uses_fp = True
                    return True
            return False
        if m == "mov" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and b.kind == "reg" and a.reg == "RBP" and b.reg == "RSP":
                self.rsp_rel = 0
                self.fp_off = 0
                self.uses_fp = True
                return True
            if a.kind == "reg" and b.kind == "mem":
                mem = b.mem
                if mem and (mem.base in ("ESP", "RSP")
                            or (mem.base in ("RBP", "EBP") and self.uses_fp)):
                    if mem.disp >= 2 * (self.bits // 8):
                        self._get_stack_var(mem, mem.width, is_read=True)
                return False
            if a.kind == "mem" and b.kind == "reg":
                return False
        if m == "sub" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and a.reg == "RSP" and b.kind == "imm":
                self.rsp_rel -= b.imm
                self.frame_size = max(self.frame_size, -self.rsp_rel)
                return True
        if m == "add" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and a.reg == "RSP" and b.kind == "imm":
                self.rsp_rel += b.imm
                return True
        if m == "sub" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and a.reg == "RSP" and b.kind == "reg":
                self.rsp_rel = None
                return True
        return False

    def _as_width(self, e: Expr, w: int, signed: bool) -> Expr:
        """
        View an expression through the operand width of the comparison. A 32-bit
        cmp ignores the upper half of the register, so a1 >= a2 on the
        64-bit parameters is wrong whenever the high bits differ.
        """
        if w >= 64 or w <= 0:
            if not signed:
                return e
            if isinstance(e, Const):
                v = e.value
                if v >= 1 << 63:
                    v -= 1 << 64
                return Const(v, 64)
            if isinstance(e, Cast) and e.width >= 64 and e.signed:
                return e
            return Cast(arg=e, width=64, signed=True)
        if isinstance(e, Const):
            mask = (1 << w) - 1
            v = e.value & mask
            if signed and v >> (w - 1):
                v -= 1 << w
            return Const(v, w)
        if isinstance(e, Cast) and e.width == w and bool(e.signed) == bool(signed):
            return e
        if not signed and getattr(e, "width", None) == w:
            return e
        return Cast(arg=e, width=w, signed=signed)

    @staticmethod
    def _widen(e: Expr, w: int, signed: bool) -> Expr:
        """Cast to a wider type, unless the expression is already that wide."""
        if (getattr(e, "width", None) or 0) == w:
            return e
        return Cast(arg=e, width=w, signed=signed)

    def _cc_condition(self, cc: str) -> Optional[Expr]:
        """Condition for setcc/cmov, given the condition-code suffix ("ne", "b")."""
        if cc in ("o", "no"):
            return self._overflow_condition("j" + cc)
        if cc in ("p", "np"):
            return self._parity_condition(cc)
        if self.cmp_fp and self.cmp is not None:
            a, b = self.cmp
            if a is not None and b is not None:
                a = self._simplify(a)
                b = self._simplify(b)
                w = self.cmp_width or 64
                if cc in ("a", "nbe"):
                    cond = Binary(">", a, b, w)
                    cond.fp = True
                    return self._simplify(cond)
                if cc in ("ae", "nb", "nc"):
                    cond = Binary(">=", a, b, w)
                    cond.fp = True
                    return self._simplify(cond)
                if cc in ("b", "c", "nae"):
                    cmp = Binary(">=", a, b, w)
                    cmp.fp = True
                    return self._simplify(Unary("!", cmp, 32))
                if cc in ("be", "na"):
                    cmp = Binary(">", a, b, w)
                    cmp.fp = True
                    return self._simplify(Unary("!", cmp, 32))
                if cc in ("e", "z"):
                    unordered = Call(target="br_x87_unordered", args=[a, b],
                                     width=32)
                    odd = Binary("!=", unordered, Const(0, 32), 32)
                    eqv = Binary("==", a, b, X87_WIDTH)
                    eqv.fp = True
                    return self._simplify(Binary("||", eqv, odd, 32))
                if cc in ("ne", "nz"):
                    unordered = Call(target="br_x87_unordered", args=[a, b],
                                     width=32)
                    odd = Binary("!=", unordered, Const(0, 32), 32)
                    nev = Binary("!=", a, b, X87_WIDTH)
                    nev.fp = True
                    return self._simplify(Binary("&&", nev,
                        Unary("!", odd, 32), 32))
        if cc in ("b", "c", "nae", "ae", "nb", "nc", "be", "na", "a", "nbe"):
            if self.carry is not None:
                carry = self._simplify(self.carry)
                if cc in ("b", "c", "nae"):
                    return carry
                if cc in ("ae", "nb", "nc"):
                    return self._simplify(Unary("!", carry, 64))
                zero: Optional[Expr] = None
                if self.cmp is not None:
                    a, b = self.cmp
                    width = self.cmp_width or 64
                    zero = self._simplify(Binary(
                        "==", self._as_width(self._simplify(a), width, False),
                        self._as_width(self._simplify(b), width, False), width))
                if zero is None:
                    zero = Const(0, 64)
                if cc in ("be", "na"):
                    return self._simplify(Binary("||", carry, zero, 64))
                return self._simplify(Binary(
                    "&&", Unary("!", carry, 64), Unary("!", zero, 64), 64))
        if self.cmp is not None:
            op, _signed = JCC_COND.get("j" + cc, ("!=", True))
            if op is None:
                return None
            a, b = self.cmp
            width = self.cmp_width or 64
            a = self._as_width(self._simplify(a), width, _signed)
            b = self._as_width(self._simplify(b), width, _signed)
            return self._simplify(Binary(op, a, b))
        cf = self._carry_condition("j" + cc)
        return cf

    def _overflow_condition(self, m: str) -> Optional[Expr]:
        """Predicate for overflow-only branches (jo/jno/...)."""
        if self.overflow is None:
            return None
        if m in ("jo", "jno"):
            ov = self._simplify(self.overflow)
            if not self._boolish(ov):
                ov = self._simplify(Binary("!=", ov, Const(0, 64), 64))
            return ov if m == "jo" else self._simplify(Unary("!", ov, 64))
        return None

    @staticmethod
    def _boolish(e: Optional[Expr]) -> bool:
        """
        True when an expression already is a 0/1 predicate, so that wrapping it
        in != 0 only adds noise. The multiply-overflow tests come back as a
        ?: over two comparisons and read better without the extra layer.
        """
        if isinstance(e, Select):
            return True
        if isinstance(e, Unary):
            return e.op == "!"
        if isinstance(e, Binary):
            return e.op in COMPARE_OPS
        return False

    def _parity_condition(self, m: str) -> Optional[Expr]:
        """
        PF is the parity of the low byte of the result, so jp/jnp are
        __builtin_parity((uint8_t)(a - b)) == 0 / != 0. This is what makes
        NaN checks (ucomisd; jp) readable instead of a comment.
        """
        if self.cmp is None:
            return None
        a, b = self.cmp
        if a is None or b is None:
            return None
        if self.cmp_fp:
            call = Call(target="br_x87_unordered", args=[self._simplify(a),
                                                         self._simplify(b)],
                        width=32)
            odd = Binary("!=", call, Const(0, 32), 32)
            return self._simplify(odd if m in ("jp", "p")
                                  else Unary("!", odd, 32))
        w = self.cmp_width or 64
        res = self._simplify(Binary("-", self._simplify(a), self._simplify(b), w))
        low = Cast(arg=res, width=8, signed=False)
        call = Call(target="__builtin_parity", args=[low], width=32)
        even = Binary("==", call, Const(0, 32), 32)
        return self._simplify(even if m in ("jp", "p") else Unary("!", even, 32))

    def _carry_condition(self, m: str) -> Optional[Expr]:
        """Predicate for carry-only branches (jae/jb and friends)."""
        if self.carry is None:
            return None
        if m in ("jae", "jnb", "jnc"):
            return self._simplify(Unary("!", self.carry, 64))
        if m in ("jb", "jnae", "jc"):
            return self._simplify(self.carry)
        return None

    def _handle_cmp(self, insn: Insn) -> None:
        """Turn a compare or test into the pending condition the next jcc consumes."""
        if len(insn.ops) < 2:
            return
        self.cmp_fp = False
        if insn.mnem in ("ucomiss", "ucomisd", "comiss", "comisd"):
            w = 32 if insn.mnem.endswith("ss") else 64
            a = self._fp_operand(insn.ops[0], insn, w)
            b = self._fp_operand(insn.ops[1], insn, w)
            self.cmp = (a, b)
            self.cmp_width = w
            self.cmp_fp = True
            self.carry = self._simplify(Binary("<", a, b, w))
            self.overflow = Const(0, 64)
            return
        raw_a = self._read_operand(insn.ops[0], insn)
        raw_b = self._read_operand(insn.ops[1], insn)
        w = insn.ops[0].width or 64
        self.cmp_width = w
        if insn.mnem == "test":
            a = self._as_width(self._simplify(raw_a), w, False)
            b = self._as_width(self._simplify(raw_b), w, False)
            mask = self._simplify(Binary("&", a, b, w))
            self.cmp = (mask, Const(0, w))
            self.carry = Const(0, w)
            self.overflow = Const(0, w)
            return
        self.cmp = (raw_a, raw_b)
        if raw_a is not None and raw_b is not None:
            ua = self._as_width(self._simplify(raw_a), w, False)
            ub = self._as_width(self._simplify(raw_b), w, False)
            self.carry = self._simplify(Binary("<", ua, ub, w))
            sa = self._as_width(self._simplify(raw_a), w, True)
            sb = self._as_width(self._simplify(raw_b), w, True)
            res = self._simplify(Binary("-", sa, sb, w))
            self.overflow = self._of_expr(sa, sb, res, w, "sub")
        else:
            self.carry = None
            self.overflow = None

    def _build_condition(self, insn: Insn) -> Optional[Expr]:
        """Condition expression for a jcc, from the pending flags."""
        m = self._mnem(insn)
        if m not in JCC_COND:
            return None
        return self._flag_condition(m)

    def _flag_condition(self, m: str) -> Optional[Expr]:
        """Condition on the pending flags, named by a jcc mnemonic or alias."""
        if m not in JCC_COND:
            return None
        if m in ("jo", "jno"):
            return self._overflow_condition(m)
        if m in ("jp", "jnp"):
            return self._parity_condition(m)
        op, signed = JCC_COND[m]
        if not signed and self.carry is not None:
            cc = m[1:] if m.startswith("j") else m
            c = self._cc_condition(cc)
            if c is not None:
                return self._simplify(c)
        if self.cmp is None:
            return self._carry_condition(m)
        a, b = self.cmp
        if a is None or b is None:
            return None
        if self.cmp_fp:
            a = self._simplify(a)
            b = self._simplify(b)
            if op in ("==", "!="):
                unordered = Call(target="br_x87_unordered", args=[a, b],
                                 width=32)
                odd = Binary("!=", unordered, Const(0, 32), 32)
                equal = Binary("==", a, b, X87_WIDTH)
                equal.fp = True
                either = Binary("||", equal, odd, 32)
                cond = either if op == "==" else Unary("!", either, 32)
                return self._simplify(cond)
            if op in ("<", "<="):
                cmp = Binary(">=" if op == "<" else ">", a, b, X87_WIDTH)
                cmp.fp = True
                return self._simplify(Unary("!", cmp, 32))
            cond = Binary(op, a, b, X87_WIDTH)
            cond.fp = True
            return self._simplify(cond)
        a = self._simplify(a)
        b = self._simplify(b)
        width = self.cmp_width or getattr(a, "width", 64) or 64
        a = self._as_width(a, width, signed)
        b = self._as_width(b, width, signed)
        if a is not None and a == b:
            truth = op in ("==", ">=", "<=")
            return Const(1 if truth else 0, width)
        if m in ("je", "jz") and isinstance(b, Const) and b.value == 0:
            cond = Binary("==", a, Const(0, width))
        elif m in ("jne", "jnz") and isinstance(b, Const) and b.value == 0:
            cond = Binary("!=", a, Const(0, width))
        else:
            cond = Binary(op, a, b)
        return self._simplify(cond)

    @staticmethod
    def _rax_reg(op) -> bool:
        """True when an operand register aliases the 64-bit RAX slot."""
        if op.kind == "reg" and op.reg:
            return canon_reg(op.reg) == "RAX"
        if op.kind == "mem" and op.mem is not None:
            for r in (op.mem.base, op.mem.index):
                if r and canon_reg(r) == "RAX":
                    return True
        return False

    def _call_result_reuses(self, insn: Insn) -> int:
        """Count later reads of RAX in this block before it is overwritten."""
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return 0
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return 0
        count = 0
        for nxt in blk.insns[pos:]:
            m = (nxt.mnem or "").lower()
            if m.startswith("j") or m in ("ret", "retf", "iret", "iretq"):
                if m.startswith("ret") and m in ("ret", "retf"):
                    count += 1
                break
            if m == "call":
                break
            ops = nxt.ops
            if not ops:
                continue
            reads = False
            writes = False
            first_writes = (ops[0].kind == "reg" and self._rax_reg(ops[0])
                            and m not in self.NON_WRITE_FIRST
                            and not (m == "imul" and len(ops) == 1))
            if ops[0].kind == "reg" and self._rax_reg(ops[0]):
                if m in self.READ_MODIFY or (
                        len(ops) > 1 and self._rax_reg(ops[1])
                        and m not in ("xor", "sub", "pxor")):
                    reads = True
                if first_writes:
                    writes = True
            for op in ops[1:] if ops[0].kind == "reg" else ops:
                if op.kind == "reg" and self._rax_reg(op):
                    reads = True
                elif op.kind == "mem" and self._rax_reg(op):
                    reads = True
            if reads:
                count += 1
            if writes:
                break
        return count

    def _next_insn_reads_rax(self, insn: Insn) -> bool:
        """True when the very next instruction consumes the RAX call result."""
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return False
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return False
        if pos >= len(blk.insns):
            return False
        nxt = blk.insns[pos]
        m = (nxt.mnem or "").lower()
        if m in ("ret", "retf", "iret", "iretq"):
            return True
        if m.startswith("j") or m == "call":
            return False
        ops = nxt.ops
        if not ops:
            return False
        if ops[0].kind == "reg" and self._rax_reg(ops[0]):
            if m in self.READ_MODIFY or (
                    len(ops) > 1 and self._rax_reg(ops[1])
                    and m not in ("xor", "sub", "pxor")):
                return True
            if m not in self.NON_WRITE_FIRST and not (m == "imul" and len(ops) == 1):
                return False
        return any(self._rax_reg(op) for op in ops)

    def _handle_call(self, insn: Insn, stmts: List[Stmt]) -> None:
        """Emit a call statement and clobber the state a call destroys."""
        if not insn.ops:
            return
        self.cmp = None
        self.carry = None
        self.overflow = None
        op = insn.ops[0]
        target_addr = None
        name = ""
        indirect = ""
        target_expr: Optional[Expr] = None

        if op.kind == "imm":
            target_addr = op.imm
            name = c_ident(self.image.name_at(target_addr) or "", f"sub_{target_addr:x}")
        elif op.kind == "mem":
            slot = self._mem_absolute(op.mem, insn)
            if slot is not None and slot in self.image.imports:
                name = c_ident(self.image.imports[slot].name, f"sub_{slot:x}")
                target_addr = slot
            elif slot is not None:
                g = self._global(slot)
                name = g.name or f"g_{slot:x}"
                indirect = "global"
                target_expr = g
                target_addr = slot
            else:
                target_expr = self._address_of(op.mem, insn)
                desc = self._describe(target_expr)
                if desc == "?":
                    name = "(*?)"
                    indirect = "slot"
                else:
                    name = f"(*({desc}))"
                    indirect = "slot"
                    stmts.append(Comment(text=f"indirect call through {desc}"))
        elif op.kind == "reg":
            src = self.regs.get(op.reg)
            if isinstance(src, Load) and src.addr is not None:
                target_expr = src.addr
                desc = self._describe(target_expr)
                name = f"(*({desc}))" if desc != "?" else "(*?)"
                indirect = "slot"
                if desc != "?":
                    stmts.append(Comment(text=f"indirect call through {desc}"))
            else:
                target_expr = src if src is not None else self._reg_var(op.reg)
                desc = self._describe(target_expr)
                name = f"(*{desc})" if desc != "?" else "(*?)"
                indirect = "value"

        args: List[Expr] = []
        helper_argc = HELPER_ARGC.get(name)
        if helper_argc is not None:
            for r in self._arg_regs[:helper_argc]:
                v = self.regs.get(r)
                if (v is None or (isinstance(v, Var) and v.key.startswith("reg:"))) \
                        and r not in self._arg_written and r in self.abi.int_args:
                    idx = self._arg_slot.get(r)
                    if idx is None or idx >= self.abi.capacity:
                        used = set(self._arg_slot.values()) | set(self.params_used)
                        idx = next((i for i in range(self.abi.capacity)
                                    if i not in used), self.abi.int_args.index(r))
                    self._arg_slot[r] = idx
                    v = self._param(idx)
                    self.regs[r] = v
                elif v is None:
                    v = self._read_reg(r, 64)
                args.append(self._simplify(v))
        else:
            for r in self._arg_regs:
                v = self.regs.get(r)
                if v is not None:
                    args.append(self._simplify(v))
            while args and isinstance(args[-1], Const) and args[-1].value == 0:
                args.pop()

        call_width = 128 if name in HELPER_RET128 else 64
        call = Call(target=name, args=args, width=call_width, addr=target_addr or 0,
                    site=insn.addr, indirect=indirect, target_expr=target_expr)
        if call_width == 128:
            tmp = self._new_temp_var(128)
            stmts.append(Assign(dst=tmp, src=call))
            self.regs["RAX"] = Cast(arg=tmp, width=64, signed=False)
            self.regs["RDX"] = Cast(
                arg=Binary(">>", tmp, Const(64, 128), 128),
                width=64, signed=False)
            self._ret128_tmp = tmp
        elif (self._call_result_reuses(insn) >= 2
              or (self._call_result_reuses(insn) >= 1
                  and not self._next_insn_reads_rax(insn))):
            tmp = self._new_temp_var(call_width)
            stmts.append(Assign(dst=tmp, src=call))
            self.regs["RAX"] = tmp
            self.regs.pop("RDX", None)
        else:
            stmts.append(CallStmt(call=call))
            self.regs["RAX"] = Call(target=name, args=list(args), width=call_width,
                                    addr=target_addr or 0, site=insn.addr,
                                    indirect=indirect, target_expr=target_expr)
            self.regs.pop("RDX", None)
        for r in self._arg_regs:
            if r not in ("RAX", "RDX"):
                self.regs.pop(r, None)

    @staticmethod
    def _operand_regs(op: Operand) -> Set[str]:
        """64-bit registers an operand reads, including memory base/index."""
        regs: Set[str] = set()
        if op.kind == "reg" and op.reg:
            regs.add(switch_parent(op.reg))
        elif op.kind == "mem" and op.mem is not None:
            if op.mem.base:
                regs.add(switch_parent(op.mem.base))
            if op.mem.index:
                regs.add(switch_parent(op.mem.index))
        return regs

    def _switch_dispatch_addrs(self, blk: Block, table: JumpTable) -> Set[int]:
        """Addresses in the dispatch window that only compute the jump target.

        GCC can reuse the table index register for a live value right after
        the table load (for example ``xor r9d, r9d`` to start a loop counter at
        zero). Skipping the whole window from the load to the indirect jump
        would drop that assignment, so slice backward from the jump target and
        leave every unrelated instruction to the normal lifter.
        """
        start = table.index_addr or table.load_addr
        end = table.jmp_addr
        window = [i for i in blk.insns if start <= i.addr <= end]
        jmp = next((i for i in window if i.addr == end), None)
        if jmp is None or not jmp.ops or jmp.ops[0].kind != "reg":
            return {i.addr for i in window}
        marked: Set[int] = {end}
        needed = {switch_parent(jmp.ops[0].reg)}
        pure_write = {"mov", "movabs", "lea", "movsxd", "movsx", "movzx"}
        for insn in sorted(window, key=lambda i: i.addr, reverse=True):
            if insn.addr >= end or not insn.ops:
                continue
            dst = insn.ops[0]
            if dst.kind != "reg" or not dst.reg:
                continue
            reg = switch_parent(dst.reg)
            if reg not in needed:
                continue
            mnem = (insn.mnem or "").lower()
            if mnem in NOT_WRITE_MNEMS:
                continue
            marked.add(insn.addr)
            if mnem in pure_write:
                needed.discard(reg)
            for op in insn.ops[1:]:
                needed |= self._operand_regs(op)
        return marked

    def _handle_switch(self, table: JumpTable, subject: Optional[Expr],
                       stmts: List[Stmt]) -> None:
        """
        Emit a recovered dispatch as a switch over the case index.

        The index is whatever the register held before the table load overwrote
        it -- in a switch (c - '0') dispatch that is the subtraction itself, so
        the case numbers are the offsets from the low case, not the characters.
        Arms that lead to the same block share one label.
        """
        value = subject if subject is not None else self._reg_var(table.index_reg)
        value = Cast(arg=self._simplify(value), width=32, signed=False)
        groups: Dict[int, List[int]] = {}
        order: List[int] = []
        for idx, target in enumerate(table.targets):
            if target not in groups:
                groups[target] = []
                order.append(target)
            groups[target].append(idx)
        cases = [(groups[t], [Goto(label=f"loc_{t:x}")]) for t in order]
        stmts.append(Switch(value=value, cases=cases, default=[]))

    def _handle_jmp(self, insn: Insn, stmts: List[Stmt]) -> bool:
        """
        A jump that leaves the function is a tail call, not a control-flow edge.
        Rendering it as return f(...) is what turns an import thunk
        (jmp qword ptr [rip + iat]) from an empty body into a forwarder.

        Returns False for a dispatch the caller could not recover, so the caller
        reports it as unmodeled. An index-scaled load out of image data is a
        jump table; image data is not reproduced in the emitted C -- every
        global is a zero placeholder -- so calling through that address would
        dereference zero at run time. Refusing keeps the failure visible
        instead of inventing a crash that looks like real code.
        """
        if not insn.ops:
            return True
        op = insn.ops[0]
        name: Optional[str] = None
        indirect = ""
        target_expr: Optional[Expr] = None

        if op.kind == "imm":
            if self.fn.start <= op.imm < self.fn.end:
                return True
            name = c_ident(self.image.name_at(op.imm) or "", f"sub_{op.imm:x}")
        elif op.kind == "mem":
            slot = self._mem_absolute(op.mem, insn)
            if slot is None:
                if op.mem is not None and op.mem.index:
                    return False
                target_expr = self._address_of(op.mem, insn)
                name = "(*?)"
                indirect = "slot"
            elif slot in self.image.imports:
                name = c_ident(self.image.imports[slot].name, f"sub_{slot:x}")
                if name == self.fn.name:
                    name = f"x_imp_{name}"
            else:
                g = self._global(slot)
                name = g.name or f"g_{slot:x}"
                indirect = "global"
                target_expr = g
        elif op.kind == "reg":
            val = self.regs.get(op.reg)
            if isinstance(val, Load) and val.addr is not None:
                target_expr = val.addr
                desc = self._describe(target_expr)
                name = f"(*({desc}))" if desc != "?" else "(*?)"
                indirect = "slot"
            elif val is not None and any(isinstance(n, Load)
                                         for n in walk_expr(val)):
                return False
            else:
                target_expr = val if val is not None else self._reg_var(op.reg)
                desc = self._describe(target_expr)
                name = f"(*{desc})" if desc != "?" else "(*?)"
                indirect = "value"
        if name is None:
            return True

        args: List[Expr] = []
        for r in self._arg_regs:
            v = self.regs.get(r)
            if v is not None:
                args.append(self._simplify(v))
        while args and isinstance(args[-1], Const) and args[-1].value == 0:
            args.pop()

        stmts.append(Return(Call(target=name, args=args, width=64, addr=0,
                                 site=insn.addr, indirect=indirect,
                                 target_expr=target_expr)))
        return True

    @staticmethod
    def _shift(m: str, dst: Expr, count: Expr, width: int) -> Expr:
        """
        Expression for one shift instruction.

        sar shifts the sign bit in, and every value here is typed uint64_t,
        so x >> n would shift zero in and lose the sign: signed division by a
        constant is a sar of the sign mask away from being right, which is how
        / 7 came out two low. The width-specific helper does the sign
        extension without giving the expression a signed C type.
        """
        if m == "sar":
            return Call(target=f"__sar{width}", args=[dst, count], width=width)
        if m in ("shr", "shl", "sal") and width:
            if not (isinstance(dst, Cast) and not dst.signed and dst.width == width):
                dst = Cast(arg=dst, width=width, signed=False)
        return Binary(Lifter.BIN_MAP[m], dst, count, width)

    BIN_MAP = {
        "add": "+", "sub": "-", "imul": "*", "mul": "*",
        "and": "&", "or": "|", "xor": "^",
        "shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>",
        "rol": "<<", "ror": ">>",
        "addss": "+", "addsd": "+", "addps": "+", "addpd": "+",
        "subss": "-", "subsd": "-", "subps": "-", "subpd": "-",
        "mulss": "*", "mulsd": "*", "mulps": "*", "mulpd": "*",
        "divss": "/", "divsd": "/", "divps": "/", "divpd": "/",
        "xorps": "^", "xorpd": "^", "pxor": "^",
        "andps": "&", "andpd": "&", "pand": "&",
        "orps": "|", "orpd": "|", "por": "|",
    }

    FP_ARITH = {
        "addsd": "+", "subsd": "-", "mulsd": "*", "divsd": "/",
        "addss": "+", "subss": "-", "mulss": "*", "divss": "/",
    }

    FP_MINMAX = {
        "minsd": "__v_minsd", "maxsd": "__v_maxsd",
        "minss": "__v_minss", "maxss": "__v_maxss",
    }

    FP_BITWISE = {
        "xorps", "xorpd", "pxor", "andps", "andpd", "pand",
        "orps", "orpd", "por",
    }

    FP_COMPARE = frozenset({
        "ucomiss", "ucomisd", "comiss", "comisd", "ptest",
    })

    PACKED_UNARY = {
        "cvtdq2pd", "cvtdq2ps", "cvtpd2dq", "cvttpd2dq", "cvttps2dq",
        "cvtpd2ps", "cvtps2pd", "cvtps2dq", "cvtqq2pd", "cvtqq2ps",
    }

    PACKED_SHIFT = {
        "psrlq", "psllq", "psrld", "pslld", "psrlw", "psllw",
        "psraw", "psrad", "psrldq", "pslldq",
    }

    PACKED_BIN = {
        "addps", "addpd", "subps", "subpd", "mulps", "mulpd", "divps", "divpd",
        "paddb", "paddw", "paddd", "paddq",
        "psubb", "psubw", "psubd", "psubq",
        "pmullw", "pmuludq", "pandn", "pavgb", "pavgw",
        "pcmpeqb", "pcmpeqd", "pcmpeqw", "pcmpgtb", "pcmpgtw", "pcmpgtd",
        "pminub", "pminsw", "psubusw", "packuswb", "packsswb", "andnps", "cmpunordss",
        "unpcklps", "unpckhps", "unpcklpd", "unpckhpd",
        "punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd",
        "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq",
        "movlhps", "movhlps", "haddps", "haddpd",
        "movlps", "movlpd", "movhps", "movhpd",
    }

    PACKED_IMM_BIN = {
        "shufps", "shufpd", "palignr", "pblendw",
    }

    PACKED_UNARY_IMM = {
        "pshufd", "pshuflw", "pshufhw",
    }

    PACKED_EXTRACT = {
        "pextrb", "pextrw", "pextrd", "pextrq",
    }

    PACKED_INSERT = {
        "pinsrw",
    }

    def _ends_noreturn(self, stmts: List[Stmt]) -> bool:
        """True when the last statement already left the function for good."""
        for s in reversed(stmts):
            if isinstance(s, CallStmt) and isinstance(s.call, Call):
                return s.call.target in NORETURN_CALLS
            if not isinstance(s, (Comment, AsmHint)):
                return False
        return False

    def _mnem(self, insn: Insn) -> str:
        """Mnemonic with any folded instruction prefix removed ("lock xadd" -> "xadd")."""
        m = insn.mnem
        prefix, _, inner = m.partition(" ")
        return inner if (inner and prefix in PREFIX_MNEMS) else m

    def _handle_compute(self, insn: Insn) -> List[Stmt]:
        """The arithmetic core: one branch per instruction family."""
        m = self._mnem(insn)
        out: List[Stmt] = []
        ops = insn.ops
        width = ops[0].width if ops else 64

        if m == "bswap" and len(ops) == 1:
            src = self._read_operand(ops[0], insn)
            w = ops[0].width or 32
            fn = "__builtin_bswap32" if w <= 32 else "__builtin_bswap64"
            return self._write_operand(ops[0], Call(target=fn, args=[src], width=w), insn)

        if m in ("bsr", "tzcnt") and len(ops) == 2:
            src = self._read_operand(ops[1], insn)
            w = ops[1].width or ops[0].width or 64
            fn = "__bsr%d" % w if m == "bsr" else "__ctz%d" % w
            flag_pre: List[Stmt] = []
            flag_src = src
            if ops[0].kind == "reg":
                flag_src = self._pin_if_mentions(
                    src, self._reg_var(canon_reg(ops[0].reg)).key, flag_pre)
            res = Call(target=fn, args=[src], width=64)
            out = flag_pre + self._write_operand(ops[0], res, insn)
            # bsr sets ZF when the source is zero; tzcnt sets ZF when the
            # result (ctz) is zero, which equals source != 0.
            if m == "bsr":
                self.cmp = (flag_src, Const(0, w))
                self.cmp_width = w
            else:
                self.cmp = (Call(target=fn, args=[flag_src], width=64), Const(0, 64))
                self.cmp_width = 64
            self.cmp_fp = False
            self.carry = Const(0, self.cmp_width)
            self.overflow = Const(0, self.cmp_width)
            return out

        if m == "bsf" and len(ops) == 2:
            src = self._read_operand(ops[1], insn)
            w = ops[1].width or ops[0].width or 64
            dst = self._read_operand(ops[0], insn)
            flag_pre: List[Stmt] = []
            flag_src = src
            if ops[0].kind == "reg":
                flag_src = self._pin_if_mentions(
                    src, self._reg_var(canon_reg(ops[0].reg)).key, flag_pre)
            nv = Select(cond=Binary("!=", src, Const(0, w), w),
                        a=Call(target="__ctz%d" % w, args=[src], width=64),
                        b=dst, width=w)
            out = flag_pre + self._write_operand(ops[0], self._simplify(nv), insn)
            self.cmp = (flag_src, Const(0, w))
            self.cmp_width = w
            self.cmp_fp = False
            self.carry = Const(0, w)
            self.overflow = Const(0, w)
            return out

        if m in ("inc", "dec", "neg", "not") and len(ops) == 1:
            dst = self._read_operand(ops[0], insn)
            if m == "inc":
                val = Binary("+", dst, Const(1, width), width)
            elif m == "dec":
                val = Binary("-", dst, Const(1, width), width)
            elif m == "neg":
                self.carry = self._simplify(Binary("!=", dst, Const(0, width), width))
                val = Unary("-", dst, width)
            else:
                val = Unary("~", dst, width)
            return self._write_operand(ops[0], self._simplify(val), insn)

        if m in ("bt", "bts", "btr", "btc") and len(ops) == 2:
            target: Optional[Expr] = None
            if ops[0].kind == "reg":
                dst = self._read_operand(ops[0], insn)
            elif ops[0].kind == "mem":
                target = self._address_of(ops[0].mem, insn)
                dst = self._read_operand(ops[0], insn)
            else:
                return self._asm(insn)
            if ops[1].kind == "imm":
                idx = Const(ops[1].imm, width)
                mask = Const(1 << (ops[1].imm & (width - 1)), width)
            else:
                idx = self._read_operand(ops[1], insn)
                mask = Binary("<<", Const(1, width),
                              Binary("&", idx, Const(width - 1, width), width), width)
            bit = Binary("&", Binary(">>", dst, idx, width), Const(1, width), width)
            self.carry = self._simplify(bit)
            self.cmp = None
            self.overflow = None
            if m == "bt":
                return out
            if m == "bts":
                new = Binary("|", dst, mask, width)
            elif m == "btr":
                new = Binary("&", dst, Unary("~", mask, width), width)
            else:
                new = Binary("^", dst, mask, width)
            if isinstance(target, (Global, Var)):
                return [Assign(dst=target, src=self._simplify(new))]
            return self._write_operand(ops[0], self._simplify(new), insn)

        if m in self.FP_ARITH and len(ops) == 2 and self._has_xmm(ops):
            w = 32 if m.endswith("ss") else 64
            dst = self._fp_operand(ops[0], insn, w)
            src = self._fp_operand(ops[1], insn, w)
            return self._write_fp(ops[0], Binary(self.FP_ARITH[m], dst, src, w), w, insn)

        if m in self.FP_MINMAX and len(ops) == 2 and self._has_xmm(ops):
            w = 32 if m.endswith("ss") else 64
            dst = self._fp_operand(ops[0], insn, w)
            src = self._fp_operand(ops[1], insn, w)
            call = Call(target=self.FP_MINMAX[m], args=[dst, src], width=w)
            return self._write_fp(ops[0], call, w, insn)

        if m in ("pmovmskb", "movmskps", "movmskpd") and len(ops) == 2:
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            return self._write_operand(
                ops[0], Call(target="__v_" + m, args=[src], width=32), insn)

        if (m in self.PACKED_UNARY or m in self.PACKED_SHIFT
                or m in self.PACKED_BIN or m in self.PACKED_IMM_BIN
                or m in self.PACKED_UNARY_IMM or m in self.PACKED_EXTRACT
                or m in self.PACKED_INSERT):
            return self._packed(insn, m, ops)

        if m in ("movntps", "movntpd", "movntdq", "movntq", "movnti") and len(ops) == 2:
            if ops[0].kind != "mem":
                return self._asm(insn)
            target = self._address_of(ops[0].mem, insn)
            if target is None:
                return self._asm(insn)
            if m in ("movntps", "movntpd", "movntdq"):
                w, val = 128, self._vec_operand(ops[1], insn)
            elif m == "movntq":
                w, val = 64, self._vec_operand(ops[1], insn)
            else:
                w, val = (ops[1].width or 64), self._read_operand(ops[1], insn)
            if val is None:
                return self._asm(insn)
            return [Assign(dst=Load(addr=target, width=w), src=self._simplify(val))]

        if m in ("stmxcsr", "ldmxcsr", "fnstcw", "fldcw", "fnstsw", "fstsw") and len(ops) == 1:
            if m in ("fnstsw", "fstsw"):
                if self.x87_sw is None:
                    return self._asm(insn)
                if ops[0].kind == "reg":
                    return self._write_operand(ops[0], self.x87_sw, insn)
                target = self._address_of(ops[0].mem, insn) \
                    if ops[0].kind == "mem" else None
                if target is None:
                    return self._asm(insn)
                return [Assign(dst=Load(addr=self._fp_addr(target), width=16),
                               src=Cast(arg=self.x87_sw, width=16))]
            reg = self._sys_reg("sys:mxcsr", "mxcsr") if m.endswith("mxcsr") \
                else self._sys_reg("sys:fcw", "fpucw")
            if m in ("ldmxcsr", "fldcw"):
                return [Assign(dst=reg, src=self._simplify(self._read_operand(ops[0], insn)))]
            if ops[0].kind == "mem":
                target = self._address_of(ops[0].mem, insn)
                if target is not None:
                    w = 32 if m.endswith("mxcsr") else (ops[0].width or 16)
                    return [Assign(dst=Load(addr=self._fp_addr(target), width=w),
                                   src=reg)]
            if m == "fnstsw" and ops[0].kind == "reg":
                return self._write_operand(ops[0], reg, insn)
            return self._asm(insn)

        if m in ("rol", "ror") and len(ops) == 2:
            w = ops[0].width or width
            dst = self._read_operand(ops[0], insn)
            if w and w < 64:
                dst = Cast(arg=dst, width=w, signed=False)
            amount = self._read_operand(ops[1], insn)
            n = amount.value if isinstance(amount, Const) else None
            if n is not None and w:
                k = n % w
                if k == 0:
                    nv: Expr = dst
                else:
                    left, right = ("<<", ">>") if m == "rol" else (">>", "<<")
                    nv = Binary("|", Binary(left, dst, Const(k, 64), w),
                        Binary(right, dst, Const(w - k, 64), w), w)
                return self._write_operand(ops[0], self._simplify(nv), insn)
            if w:
                mask = Const(w - 1, 64)
                k = Binary("&", amount, mask, w)
                inv = Binary("&", Binary("-", Const(w, 64), k, w), mask, w)
                left, right = ("<<", ">>") if m == "rol" else (">>", "<<")
                nv = Binary("|", Binary(left, dst, k, w), Binary(right, dst, inv, w), w)
                return self._write_operand(ops[0], self._simplify(nv), insn)
            return self._asm(insn)

        if m in ("shld", "shrd") and len(ops) == 3:
            w = ops[0].width or width
            n = ops[2].imm if ops[2].kind == "imm" else None
            if not w:
                return self._asm(insn)
            if n is None and ops[2].kind == "reg":
                dst = self._read_operand(ops[0], insn)
                src = self._read_operand(ops[1], insn)
                cnt = Binary("&", self._read_operand(ops[2], insn),
                             Const(w - 1, 64), 64)
                rest = Binary("-", Const(w, 64), cnt, 64)
                if m == "shld":
                    nv = Binary("|", Binary("<<", dst, cnt, w),
                                Binary(">>", src, rest, w), w)
                else:
                    nv = Binary("|", Binary(">>", dst, cnt, w),
                                Binary("<<", src, rest, w), w)
                nv = Select(cond=Binary("!=", cnt, Const(0, 64), 64), a=nv,
                            b=dst, width=w)
                return self._write_operand(ops[0], self._simplify(nv), insn)
            if n is None or not (0 < n < w):
                return self._asm(insn)
            dst = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            if m == "shld":
                nv = Binary("|", Binary("<<", dst, Const(n, 64), w),
                            Binary(">>", src, Const(w - n, 64), w), w)
            else:
                nv = Binary("|", Binary(">>", dst, Const(n, 64), w),
                            Binary("<<", src, Const(w - n, 64), w), w)
            return self._write_operand(ops[0], self._simplify(nv), insn)

        if m in ("rcl", "rcr") and len(ops) == 2:
            if self.carry is None:
                return self._asm(insn)
            w = ops[0].width or width
            dst = self._read_operand(ops[0], insn)
            amount = self._read_operand(ops[1], insn)
            n = amount.value if isinstance(amount, Const) else None
            if not w or n is None or n % (w + 1) != 1:
                return self._asm(insn)
            bit = Const(1 << (w - 1), w)
            if m == "rcl":
                nv = Binary("|", Binary("<<", dst, Const(1, 64), w),
                              Binary("&", self.carry, Const(1, 64), w), w)
            else:
                nv = Binary("|", Binary(">>", dst, Const(1, 64), w),
                              Binary("&", self.carry, bit, w), w)
            return self._write_operand(ops[0], self._simplify(nv), insn)

        if m in ("shl", "sal", "shr", "sar") and len(ops) == 2 and ops[1].kind == "reg":
            w = ops[0].width or width or 64
            dst = self._read_operand(ops[0], insn)
            count = self._read_operand(ops[1], insn)
            masked = self._simplify(Binary("&", count, Const(sar_mask(w), 64), 64))
            nv = self._simplify(self._shift(m, dst, masked, w))
            self._track_carry(m, dst, masked, nv, w)
            return self._write_operand(ops[0], nv, insn)

        if m in self.BIN_MAP and len(ops) == 2:
            if self._has_xmm(ops) and m not in self.FP_BITWISE:
                return self._asm(insn)
            if (m in ("xor", "sub") and ops[0].kind == "reg"
                    and ops[1].kind == "reg"
                    and canon_reg(ops[0].reg) == canon_reg(ops[1].reg)
                    and ops[0].hi8 == ops[1].hi8
                    and (ops[0].width or width) == (ops[1].width or width)):
                w = ops[0].width or width or 64
                zero = Const(0, w)
                self.carry = zero
                self.overflow = zero
                self.mul_flags = False
                return self._write_operand(ops[0], zero, insn)
            dst = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            pre: List[Stmt] = []
            if self._pin_before_inplace(insn, ops[0], dst, width):
                pin = Var(key=f"pre:{insn.addr}", name=f"pre_{insn.addr:x}",
                          width=width)
                pre.append(Assign(dst=pin, src=self._simplify(dst)))
                dst = pin
            if pre and isinstance(dst, Var) and dst.key.startswith("pre:"):
                if src == dst:
                    src = dst
                elif isinstance(src, Var) and src.key == self._reg_var(canon_reg(ops[0].reg)).key:
                    src = dst
            val = self._shift(m, dst, src, width)
            nv = self._simplify(val)
            self._track_carry(m, dst, src, nv, width)
            if m in ("add", "sub"):
                self._last_arith = (m, dst, src, nv)
            pre.extend(self._write_operand(ops[0], nv, insn))
            return pre

        if m in ("sbb", "adc") and len(ops) == 2:
            dst = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            if self.carry is None:
                return self._asm(insn)
            sign = "-" if m == "sbb" else "+"
            nv = self._simplify(Unary("-", self.carry, width)) if (m == "sbb" and dst == src) \
                else self._simplify(Binary(sign, Binary(sign, dst, src, width), self.carry, width))
            return self._write_operand(ops[0], nv, insn)

        if m == "xadd" and len(ops) == 2:
            old = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            res: List[Stmt] = []
            if ops[0].kind == "mem":
                snap = self._opaque(insn, "old", width)
                res.append(Assign(dst=snap, src=old))
                old = snap
            res.extend(self._write_operand(ops[0], self._simplify(Binary("+", old, src, width)),
                                           insn))
            if ops[1].kind == "reg":
                self.regs[ops[1].reg] = old
            return res

        if m in ("mul", "imul") and len(ops) == 1:
            w = ops[0].width or width
            src = self._read_operand(ops[0], insn)
            rax = self.regs.get("RAX") or self._read_reg("RAX", w)
            keys = {self._reg_var(r).key for r in ("RAX", "RDX") if r in self.materialize}
            if self._mentions(rax, keys):
                pinned_a = Var(key=f"tmp:mul_a:{insn.addr}",
                               name=f"mul_a_{insn.addr:x}", width=w)
                out.append(Assign(dst=pinned_a, src=self._simplify(rax)))
                rax = pinned_a
            if self._mentions(src, keys):
                pinned_b = Var(key=f"tmp:mul_b:{insn.addr}",
                               name=f"mul_b_{insn.addr:x}", width=w)
                out.append(Assign(dst=pinned_b, src=self._simplify(src)))
                src = pinned_b
            out.extend(self._store_reg_value(
                "RAX", self._simplify(Binary("*", rax, src, w))))
            hi = Call(target=f"__mulhi_{'s' if m == 'imul' else 'u'}{w}",
                      args=[self._simplify(rax), self._simplify(src)], width=w)
            out.extend(self._store_reg_value("RDX", hi))
            ovf = self._mul_overflow(rax, src,
                                     self._simplify(Binary("*", rax, src, w)), w,
                                     m == "imul")
            self.cmp = None
            self.overflow = ovf
            self.carry = ovf
            self.mul_flags = ovf is not None
            return out

        if m == "int" and ops and ops[0].kind == "imm":
            if ops[0].imm == 0x29:
                out.append(CallStmt(call=Call(target="br_fastfail", args=[Const(0x29, 32)],
                                              width=64, addr=0, site=insn.addr)))
                return out
            out.extend(self._asm(insn))
            return out

        if m == "cpuid":
            call = Call(target="br_cpuid", args=self._probe_args(("RAX", "RCX")),
                        width=32, addr=0, site=insn.addr)
            out.append(CallStmt(call=call))
            for reg in ("RAX", "RBX", "RCX", "RDX"):
                self.regs[reg] = self._opaque(insn, "cpuid_" + reg.lower(), 32)
            self.cmp = None
            self.carry = None
            return out

        if m in ("rdtsc", "rdtscp"):
            self.regs["RAX"] = self._opaque(insn, "tsc", 64)
            self.regs["RDX"] = Const(0, 64)
            self.cmp = None
            return out

        if m == "xgetbv":
            call = Call(target="br_xgetbv", args=self._probe_args(("RCX",)), width=64,
                        addr=0, site=insn.addr)
            out.append(CallStmt(call=call))
            self.regs["RAX"] = self._opaque(insn, "xcr", 64)
            self.regs["RDX"] = Const(0, 64)
            self.cmp = None
            return out

        if m == "imul" and len(ops) == 3:
            a = self._read_operand(ops[1], insn)
            b = self._read_operand(ops[2], insn)
            w = ops[0].width or width
            pre: List[Stmt] = []
            if self._pin_before_inplace(insn, ops[0], a, w):
                pin = Var(key=f"pre:{insn.addr}", name=f"pre_{insn.addr:x}", width=w)
                pre.append(Assign(dst=pin, src=self._simplify(a)))
                a = pin
            res = self._simplify(Binary("*", a, b, w))
            ovf = self._mul_overflow(a, b, res, w, True)
            self.cmp = None
            self.overflow = ovf
            self.carry = ovf
            self.mul_flags = ovf is not None
            pre.extend(self._write_operand(ops[0], res, insn))
            return pre

        if m == "cmpxchg" and len(ops) == 2:
            old = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            rax = self.regs.get("RAX") or self._read_reg("RAX", width)
            eq = self._simplify(Binary("==", rax, old, width))
            tmp = Var("cas:" + hex(insn.addr), "old_" + hex(insn.addr)[2:], width)
            self.regs["RAX"] = tmp
            self.cmp = (tmp, rax)
            self.carry = Const(0, width)
            res = [Assign(dst=tmp, src=old)]
            res.extend(self._write_operand(
                ops[0], Select(cond=eq, a=src, b=tmp, width=width), insn))
            return res

        if m in ("movsd", "movss") and len(ops) == 2 and self._has_xmm(ops):
            w = 32 if m == "movss" else 64
            return self._write_fp(ops[0], self._fp_operand(ops[1], insn, w), w, insn)

        if m == "movd" and len(ops) == 2:
            is_xmm = (ops[0].kind == "reg" and ops[0].reg.startswith("XMM")) or \
                     (ops[1].kind == "reg" and ops[1].reg.startswith("XMM"))
            if not is_xmm:
                return out
            v = self._read_operand(ops[1], insn)
            if v is None:
                return out
            if ops[0].kind == "reg" and ops[0].reg.startswith("XMM"):
                var = self._xmm_var(ops[0].reg)
                self._note_write(ops[0].reg, 128)
                return self._xmm_write(var, ops[0].reg, v)
            if ops[1].kind == "reg" and ops[1].reg.startswith("XMM"):
                src = self._xmm_var(ops[1].reg)
                value = Call(target="__v_pextrd", args=[src, Const(0, 8)],
                             width=32)
                return self._write_operand(ops[0], value, insn)
            return self._write_operand(ops[0], self._simplify(v), insn)

        if m in ("mov", "movabs", "movups", "movaps", "movapd", "movupd",
                 "movdqu", "movdqa", "movq", "movss", "movsd"):
            if len(ops) != 2:
                return out
            if self._is_xmm_self_move(insn):
                return out
            if ops[0].kind == "reg" and ops[0].reg.startswith("XMM"):
                var = self._xmm_var(ops[0].reg)
                if m == "movss":
                    xw = 32
                elif m in ("movq", "movsd"):
                    xw = 64
                else:
                    xw = 128
                    if ops[1].kind == "reg" and ops[1].reg.startswith("XMM"):
                        sw = self._xmm_reg_widths.get(canon_reg(ops[1].reg))
                        if sw in (32, 64):
                            xw = sw
                self._note_write(ops[0].reg, xw)
                return self._xmm_write(var, ops[0].reg,
                                       self._read_operand(ops[1], insn))
            if ops[1].kind == "reg" and ops[1].reg.startswith("XMM"):
                src = self._xmm_var(ops[1].reg)
                if m == "movq":
                    value = Call(target="__v_pextrq", args=[src, Const(0, 8)],
                                 width=64)
                    return self._write_operand(ops[0], value, insn)
                return self._write_operand(ops[0], src, insn)
            return self._write_operand(ops[0], self._read_operand(ops[1], insn), insn)

        if m in ("movzx", "movzbl", "movzwl", "movzbq", "movzwq"):
            src = self._read_operand(ops[1], insn)
            src_w = ops[1].width or width
            if src_w < width:
                src = Cast(arg=src, width=src_w, signed=False)
            return self._write_operand(ops[0], Cast(arg=src, width=width, signed=False), insn)

        if m in ("movsx", "movsxd", "movsbq", "movswq", "movslq"):
            src = self._read_operand(ops[1], insn)
            src_w = ops[1].width or width
            if src_w < width:
                src = Cast(arg=src, width=src_w, signed=True)
            return self._write_operand(ops[0], Cast(arg=src, width=width, signed=True), insn)

        if m == "lea" and len(ops) == 2 and ops[1].kind == "mem":
            addr_expr = self._address_of(ops[1].mem, insn)
            if isinstance(addr_expr, Var):
                addr_expr = AddrOf(target=addr_expr)
            if addr_expr is not None:
                return self._write_operand(ops[0], addr_expr, insn)
            return out

        if m == "xchg" and len(ops) == 2:
            a = self._read_operand(ops[0], insn)
            b = self._read_operand(ops[1], insn)
            swap: List[Stmt] = []
            if ops[0].kind == "mem" and ops[1].kind == "reg":
                snap = self._opaque(insn, "old", width)
                swap.append(Assign(dst=snap, src=a))
                a = snap
            swap.extend(self._write_operand(ops[0], b, insn))
            swap.extend(self._write_operand(ops[1], a, insn))
            return swap

        if m.startswith("set") and len(ops) == 1:
            cond = self._cc_condition(m[3:])
            if cond is None:
                return out
            return self._write_operand(ops[0], cond, insn)

        if m.startswith("cmov") and len(ops) == 2:
            cond = self._cc_condition(m[4:])
            if cond is None:
                return out
            cur = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            return self._write_operand(
                ops[0], Select(cond=cond, a=src, b=cur, width=width), insn
            )

        if m in ("div", "idiv") and len(ops) == 1:
            w = ops[0].width or width
            signed = (m == "idiv")
            divisor = Cast(arg=self._read_operand(ops[0], insn), width=w, signed=signed)
            rax = self.regs.get("RAX") or self._read_reg("RAX", w)
            hi = self._simplify(self.regs.get("RDX"))
            form = self.cdq_form
            dividend: Expr
            if w == 8:
                # div/idiv r/m8 divides AX by the byte operand; the upper
                # half of the dividend is AH inside RAX, not RDX.
                dividend = Cast(arg=rax, width=16, signed=bool(signed))
                dw = 16
            elif form is not None and rax == form[0] and self.regs.get("RDX") == form[1]:
                if w == 64 and signed:
                    # cqo only sign-extends rax into rdx: the dividend is a
                    # plain signed 64-bit value, not a real 128-bit operand.
                    dividend = Cast(arg=rax, width=64, signed=True)
                    dw = 64
                else:
                    dividend, dw = form[2], w * 2 if w < 64 else 128
            elif hi is None or (isinstance(hi, Const) and hi.value == 0):
                dividend, dw = rax, w
            else:
                dw = w * 2
                dividend = Binary(
                    "|",
                    Binary("<<", self._widen(hi, dw, signed), Const(w, 64), dw),
                    self._widen(rax, dw, signed),
                    dw,
                )
            keys = {self._reg_var(r).key for r in ("RAX", "RDX") if r in self.materialize}
            if self._mentions(dividend, keys):
                pinned = Var(key=f"tmp:dividend:{insn.addr}",
                             name=f"dividend_{insn.addr:x}", width=dw)
                out.append(Assign(dst=pinned, src=self._simplify(dividend)))
                dividend = pinned
            if self._mentions(divisor, keys):
                pinned_d = Var(key=f"tmp:divisor:{insn.addr}",
                               name=f"divisor_{insn.addr:x}", width=dw)
                out.append(Assign(dst=pinned_d, src=self._simplify(divisor)))
                divisor = pinned_d
            if signed:
                dividend = Cast(arg=dividend, width=dw, signed=True)
                divisor = Cast(arg=divisor, width=dw, signed=True)
            quot = self._simplify(Binary("/", dividend, divisor, dw))
            rem = self._simplify(Binary("%", dividend, divisor, dw))
            if dw > w:
                # 32-bit div/idiv writes EAX/EDX, which zero-extend the upper
                # halves of RAX/RDX.  Keep the bit pattern 32-bit for signed
                # divisions too; otherwise a negative remainder sign-extends
                # and its OR with a shifted quotient clears the quotient bits.
                zext = (w == 32)
                quot = Cast(arg=quot, width=w, signed=(False if zext else signed))
                rem = Cast(arg=rem, width=w, signed=(False if zext else signed))
            if w == 8:
                # div/idiv r/m8 leaves AL=quotient, AH=remainder in AX and
                # does not write RDX.
                q16 = Cast(arg=quot, width=16, signed=False)
                r16 = Cast(arg=rem, width=16, signed=False)
                packed = Binary("|", q16,
                                Binary("<<", r16, Const(8, 16), 16), 16)
                out.extend(self._store_reg_value("RAX", self._simplify(packed)))
                return out
            out.extend(self._store_reg_value("RAX", quot))
            out.extend(self._store_reg_value("RDX", rem))
            return out

        if m in ("cdq", "cqo", "cdqe", "cwde") and not ops:
            rax = self.regs.get("RAX") or self._read_reg("RAX", 64)
            if m == "cwde":
                self.regs["RAX"] = Cast(arg=Cast(arg=rax, width=16, signed=True),
                                        width=32, signed=True)
            elif m == "cdqe":
                self.regs["RAX"] = Cast(arg=Cast(arg=rax, width=32, signed=True),
                                        width=64, signed=True)
            elif m == "cdq":
                wide = Cast(arg=Cast(arg=rax, width=32, signed=True), width=64, signed=True)
                hi = Binary(">>", wide, Const(32, 64), 64)
                self.regs["RAX"] = wide
                self.regs["RDX"] = hi
                self.cdq_form = (wide, hi, wide)
            else:
                hi = Binary(">>", Cast(arg=rax, width=64, signed=True), Const(63, 64), 64)
                self.regs["RDX"] = hi
                dividend = Binary("|", Binary("<<", Cast(arg=hi, width=128, signed=True),
                                              Const(64, 128), 128),
                                  Cast(arg=rax, width=128, signed=True), 128)
                self.cdq_form = (rax, hi, dividend)
            return out

        if m in ("cvtsi2sd", "cvtsi2ss") and len(ops) == 2:
            w = 32 if m.endswith("ss") else 64
            src = self._read_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            sw = ops[1].width or 32
            if sw not in (8, 16, 32, 64):
                sw = 32
            src = Cast(arg=src, width=sw, signed=True)
            return self._write_fp(ops[0], Cast(arg=self._simplify(src), width=w, fp=True),
                                  w, insn)

        if m in ("cvttsd2si", "cvttss2si") and len(ops) == 2:
            sw = 64 if m == "cvttsd2si" else 32
            src = self._fp_operand(ops[1], insn, sw)
            dw = ops[0].width or 32
            return self._write_operand(ops[0], Cast(arg=src, width=dw, signed=True), insn)

        if m in ("cvtsd2ss", "cvtss2sd") and len(ops) == 2:
            sw = 64 if m == "cvtsd2ss" else 32
            dw = 32 if m == "cvtsd2ss" else 64
            src = self._fp_operand(ops[1], insn, sw)
            return self._write_fp(ops[0], Cast(arg=src, width=dw, fp=True), dw, insn)

        if m in ("sqrtsd", "sqrtss") and len(ops) == 2:
            w = 32 if m == "sqrtss" else 64
            src = self._fp_operand(ops[1], insn, w)
            return self._write_fp(ops[0], Call(target="sqrt", args=[src], width=w), w, insn)

        if m in STRING_MNEMS and not (ops and ops[0].kind == "reg"
                                      and ops[0].reg.startswith("XMM")):
            return self._string_op(insn, m)

        if m in ("rep", "movs", "stos", "lods", "cmps", "scas", "syscall", "cpuid", "rdtsc"):
            out.extend(self._asm(insn))
            return out

        out.extend(self._asm(insn))
        return out

    def _string_op(self, insn: Insn, m: str) -> List[Stmt]:
        """
        Lift movs/stos/lods, honouring the direction flag.

        rep forms become library calls (memcpy / memset); the single form
        becomes one load or store plus the pointer step. scas/cmps are
        compare loops whose flags feed the following jcc, so they stay as
        comments instead of being guessed.
        """
        bits = STRING_MNEMS[m]
        size = bits // 8
        rep = insn.mnem.startswith(("rep", "repe", "repne"))
        w = 64
        rdi = self.regs.get("RDI") or self._read_reg("RDI", w)
        rsi = self.regs.get("RSI") or self._read_reg("RSI", w)
        rcx = self.regs.get("RCX") or self._read_reg("RCX", w)
        cnt = Binary("*", rcx, Const(size, w), w) if size > 1 else rcx
        step = Const(-size, w) if self.df else Const(size, w)
        out: List[Stmt] = []

        if m.startswith(("scas", "cmps")):
            return self._asm(insn)

        if m.startswith("lods"):
            val = Cast(arg=Load(addr=rsi, width=bits), width=bits, signed=False)
            out.append(Assign(dst=self._reg_var("RAX"), src=val))
            self.regs["RAX"] = val
            self.regs["RSI"] = self._simplify(Binary("+", rsi, step, w))
            return out

        if m.startswith("stos"):
            rax = self.regs.get("RAX") or self._reg_var("RAX")
            val = Cast(arg=rax, width=bits, signed=False) if bits < 64 else rax
            if not rep:
                out.append(Assign(dst=Load(addr=rdi, width=bits), src=val))
                self.regs["RDI"] = self._simplify(Binary("+", rdi, step, w))
                return out
            dst = self._descend(rdi, rcx, size, w) if self.df else rdi
            if self.df:
                out.append(Comment(text="std: fill runs downward"))
            out.append(CallStmt(call=Call(target="memset", args=[dst, val, cnt],
                                          width=w, addr=0, site=insn.addr)))
            self._finish_string(rdi, rsi, cnt, w)
            return out

        if not rep:
            out.append(Assign(dst=Load(addr=rdi, width=bits), src=Load(addr=rsi, width=bits)))
            self.regs["RDI"] = self._simplify(Binary("+", rdi, step, w))
            self.regs["RSI"] = self._simplify(Binary("+", rsi, step, w))
            return out
        dst = self._descend(rdi, rcx, size, w) if self.df else rdi
        src = self._descend(rsi, rcx, size, w) if self.df else rsi
        if self.df:
            out.append(Comment(text="std: copy runs downward"))
        out.append(CallStmt(call=Call(target="memcpy", args=[dst, src, cnt],
                                      width=w, addr=0, site=insn.addr)))
        self._finish_string(rdi, rsi, cnt, w)
        return out

    def _descend(self, ptr: Expr, count: Expr, size: int, w: int) -> Expr:
        """Start pointer of a descending rep block: ptr - (count - 1) * size."""
        last = Binary("-", count, Const(1, w), w)
        off = Binary("*", last, Const(size, w), w) if size > 1 else last
        return self._simplify(Binary("-", ptr, off, w))

    def _finish_string(self, rdi: Expr, rsi: Expr, cnt: Expr, w: int) -> None:
        """Apply the pointer and counter updates a string instruction performs."""
        sign = "-" if self.df else "+"
        self.regs["RDI"] = self._simplify(Binary(sign, rdi, cnt, w))
        self.regs["RSI"] = self._simplify(Binary(sign, rsi, cnt, w))
        self.regs["RCX"] = Const(0, w)

    @staticmethod
    def _has_xmm(ops) -> bool:
        """True when any operand is an XMM register."""
        return any(op.kind == "reg" and op.reg.startswith("XMM") for op in ops)

    def _vec_operand(self, op: Operand, insn: Insn) -> Optional[Expr]:
        """Operand as a whole vector: the register bucket, or a wide memory read."""
        if op.kind == "reg" and op.reg.startswith("XMM"):
            return self._read_reg(op.reg, 128)
        if op.kind == "mem":
            target = self._address_of(op.mem, insn)
            if target is None:
                return None
            width = op.width or 128
            if isinstance(target, Global) and width == 128:
                raw = self._read_only_bytes(target.addr, 16)
                if raw is not None:
                    return Const(int.from_bytes(raw, "little"), 128)
            return Load(addr=self._fp_addr(target), width=width)
        return None

    def _packed(self, insn: Insn, m: str, ops) -> List[Stmt]:
        """
        Lane-wise SSE lifts to dst = __v_<insn>(dst[, src][, imm]).

        The helper keeps the instruction's own operand order and exact lane
        semantics (see the README table), which is the only honest way to expose
        a 128-bit lane operation through a model that has no lane types.
        """
        dst_reg = ops[0]
        if m in ("pextrb", "pextrw", "pextrd", "pextrq") and len(ops) == 3:
            if ops[1].kind != "reg" or not ops[1].reg.startswith("XMM") \
                    or ops[2].kind != "imm":
                return self._asm(insn)
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            lane = {"pextrb": 8, "pextrw": 16, "pextrd": 32, "pextrq": 64}[m]
            value = Call(target="__v_" + m, args=[src, Const(ops[2].imm, 8)],
                         width=lane)
            return self._write_operand(ops[0], value, insn)
        if dst_reg.kind != "reg" or not dst_reg.reg.startswith("XMM"):
            if m in ("movlps", "movlpd") and dst_reg.kind == "mem" and len(ops) == 2:
                target = self._address_of(dst_reg.mem, insn)
                src = self._vec_operand(ops[1], insn)
                if target is not None and src is not None:
                    return [Assign(dst=Load(addr=target, width=64), src=src)]
            return self._asm(insn)

        dst = self._xmm_var(dst_reg.reg)
        self._note_write(dst_reg.reg, 128)
        if m in self.PACKED_INSERT:
            if len(ops) != 3 or ops[2].kind != "imm":
                return self._asm(insn)
            src = self._read_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            value = Call(target="__v_" + m,
                         args=[dst, Cast(arg=src, width=16, signed=False),
                               Const(ops[2].imm, 8)], width=128)
            return self._xmm_write(dst, dst_reg.reg, value)
        if m in self.PACKED_SHIFT:
            if len(ops) != 2:
                return self._asm(insn)
            if ops[1].kind == "imm":
                count: Expr = Const(ops[1].imm, 8)
            elif m in ("psrldq", "pslldq"):
                return self._asm(insn)
            else:
                raw = self._vec_operand(ops[1], insn)
                if raw is None:
                    return self._asm(insn)
                count = Cast(arg=raw, width=64, signed=False)
            return self._xmm_write(dst, dst_reg.reg,
                                   Call(target="__v_" + m,
                                        args=[dst, count], width=128))
        if m in self.PACKED_UNARY_IMM:
            if len(ops) != 3 or ops[2].kind != "imm":
                return self._asm(insn)
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            return self._xmm_write(dst, dst_reg.reg,
                                   Call(target="__v_" + m,
                                        args=[src, Const(ops[2].imm, 8)],
                                        width=128))
        if m in self.PACKED_UNARY:
            if len(ops) != 2:
                return self._asm(insn)
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            return self._xmm_write(dst, dst_reg.reg,
                                   Call(target="__v_" + m, args=[src], width=128))
        if m in self.PACKED_IMM_BIN:
            if len(ops) != 3 or ops[2].kind != "imm":
                return self._asm(insn)
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            return self._xmm_write(dst, dst_reg.reg,
                                   Call(target="__v_" + m,
                                        args=[dst, src, Const(ops[2].imm, 8)],
                                        width=128))
        if len(ops) != 2:
            return self._asm(insn)
        if m in ("movhps", "movhpd") and ops[1].kind == "mem":
            scalar = self._read_operand(ops[1], insn)
            if scalar is None:
                return self._asm(insn)
            high = Binary("<<", Cast(arg=scalar, width=128, signed=False),
                          Const(64, 128), 128)
            return self._xmm_write(
                dst, dst_reg.reg,
                Call(target="__v_" + m, args=[dst, self._simplify(high)],
                     width=128))
        src = self._vec_operand(ops[1], insn)
        if src is None:
            return self._asm(insn)
        return self._xmm_write(dst, dst_reg.reg,
                               Call(target="__v_" + m, args=[dst, src], width=128))

    def _lift_passes(self, cfg: CFG) -> Dict[int, LiftedBlock]:
        """
        Lift the blocks, repeating the walk while a merge reads a stale slot.

        A merge can only be trusted with named slots when every predecessor
        actually wrote them. That is not known before the walk reaches the
        predecessor, and a predecessor may itself be a merge whose entry was
        unknown, so the walk runs again with the offending merges demoted to
        "unknown stack". Three rounds is enough for the shapes real code has.
        """
        lifted: Dict[int, LiftedBlock] = {}
        self._x87_bad = set()
        for _ in range(3):
            lifted = self._pass(cfg)
            if not self.x87_enabled:
                break
            failed = self._x87_failed_pins
            by_id = {blk.id: blk for blk in cfg.blocks.values()}
            bad = {bid for bid in self._x87_pin_depth
                   if any(p in failed for p in by_id[bid].pred)}
            if not bad - self._x87_bad:
                break
            self._x87_bad |= bad
        return lifted

    def _x87_delta(self, blk: Block) -> int:
        """Net change in x87 stack depth caused by one block."""
        delta = 0
        for insn in blk.insns:
            m = self._mnem(insn)
            if m in X87_PUSH_MNEMS:
                delta += 1
            elif m in X87_POP_MNEMS:
                delta -= 1
        return delta

    def _x87_plan(self, cfg: CFG) -> None:
        """
        Depth of the x87 stack at every block entry, and which merges get slots.

        The depth is a forward data flow with a conflict rule: two paths that
        arrive with different depths make the entry unknown, and unknown spreads
        to everything it feeds, so a block is only ever trusted when every path
        to it agrees.
        """
        self._x87_pin_depth: Dict[int, int] = {}
        self._x87_entry_depth: Dict[int, int] = {}
        if not self.x87_enabled:
            return
        by_id = {blk.id: blk for blk in cfg.blocks.values()}
        delta = {bid: self._x87_delta(blk) for bid, blk in by_id.items()}
        depth: Dict[int, int] = {by_id[cfg.blocks[cfg.order[0]].id].id: 0}
        bad: set = set()
        for _ in range(8):
            changed = False
            for va in cfg.order:
                bid = cfg.blocks[va].id
                if bid in bad or bid not in depth:
                    continue
                out = depth[bid] + delta[bid]
                if out < 0 or out > 8:
                    depth.pop(bid, None)
                    bad.add(bid)
                    changed = True
                    continue
                for succ in by_id[bid].succ:
                    if succ in bad or succ not in by_id:
                        continue
                    if succ not in depth:
                        depth[succ] = out
                        changed = True
                    elif depth[succ] != out:
                        depth.pop(succ, None)
                        bad.add(succ)
                        changed = True
            if not changed:
                break
        self._x87_entry_depth = dict(depth)
        pos = {cfg.blocks[va].id: i for i, va in enumerate(cfg.order)}
        for bid, d in depth.items():
            if not (0 < d <= 8) or bid in self._x87_bad:
                continue
            preds = by_id[bid].pred
            if len(preds) > 1:
                self._x87_pin_depth[bid] = d
            elif len(preds) == 1 and pos.get(preds[0], -1) > pos[bid]:
                self._x87_pin_depth[bid] = d

    def _x87_pin_exit(self, lb: LiftedBlock, blk: Block) -> None:
        """Write the named slots a merge reads, just before the jump to it."""
        if not self.x87_enabled or not self._x87_pin_depth:
            return
        need = 0
        for succ in blk.succ:
            depth = self._x87_pin_depth.get(succ)
            if depth is not None and depth > need:
                need = depth
        if not need:
            return
        for i in range(need):
            var = self._st_var(i)
            value = self.x87[i] if i < len(self.x87) else None
            if value is None:
                self._x87_failed_pins.add(blk.id)
                return
            if isinstance(value, Var) and value.key == var.key:
                continue
            lb.stmts.append(Assign(dst=var, src=self._simplify(value)))

    def _x87_pin(self, lb: LiftedBlock) -> None:
        """
        Give every live x87 slot a name at the start of a block.

        A value pushed in one block is read by faddp in the next, so the stack
        has to survive a block boundary. Naming the slots at the entry makes
        that explicit in the output, and stops an expression from pointing at a
        stack variable that a later block overwrites.
        """
        if not self.x87_enabled or not self.x87:
            return
        pinned: List[Optional[Expr]] = []
        for i, e in enumerate(self.x87):
            if e is None or (isinstance(e, Var) and e.key.startswith("x87:")):
                pinned.append(e)
                continue
            var = self._st_var(i)
            lb.stmts.append(Assign(dst=var, src=self._simplify(e)))
            pinned.append(var)
        self.x87 = pinned

    @staticmethod
    def _st_var(i: int) -> Var:
        """The named slot that holds ST(i) across a block boundary."""
        return Var(key=f"x87:{i}", name=f"st{i}", width=X87_WIDTH)

    @staticmethod
    def _st_index(op: Operand) -> Optional[int]:
        """Register number of an st(i) operand, or None for anything else."""
        if op.kind != "reg" or not op.reg:
            return None
        name = op.reg.strip().upper()
        if not (name.startswith("ST(") and name.endswith(")")):
            return None
        try:
            return int(name[3:-1])
        except ValueError:
            return None

    def _x87_top(self, i: int = 0) -> Optional[Expr]:
        """Value of ST(i), or None when it is not known to be live."""
        if i < 0 or i >= len(self.x87):
            return None
        return self.x87[i]

    def _x87_push(self, value: Optional[Expr]) -> None:
        """Push a value, giving up on the whole function when the stack overflows."""
        if value is None:
            self.x87_ok = False
            return
        if len(self.x87) >= 8:
            self.x87_ok = False
            self.x87 = [None] * 8
            return
        self.x87.insert(0, value)
        self._x87_write_at = self._cur_addr

    def _x87_pop(self) -> Optional[Expr]:
        """Pop the top of the stack, giving up when it is empty."""
        if not self.x87:
            self.x87_ok = False
            return None
        self._x87_write_at = self._cur_addr
        return self.x87.pop(0)

    def _x87_mem(self, op: Operand, insn: Insn, fp: bool) -> Optional[Expr]:
        """Memory operand of an x87 instruction, as a load of the right width."""
        if op.kind != "mem" or op.mem is None:
            return None
        width = op.width or 0
        if fp:
            if width not in (32, 64, X87_WIDTH):
                return None
            target = self._address_of(op.mem, insn, fp_width=width)
        else:
            if width not in (16, 32, 64):
                return None
            target = self._address_of(op.mem, insn)
        if target is None:
            return None
        if isinstance(target, Global):
            if fp:
                call = self._fp_const_call(target.addr, width)
                if call is not None:
                    return call
            else:
                value = self._read_only_scalar(target.addr, width)
                if value is not None:
                    return value
        return Load(addr=self._fp_addr(target), width=width, fp=fp)

    def _handle_x87(self, insn: Insn) -> Optional[List[Stmt]]:
        """Lift one x87 instruction, or return None so it prints as unmodeled."""
        m = insn.mnem
        if not self.x87_ok:
            return None
        if m not in X87_CMP and m not in X87_CMP_SW:
            self.x87_sw = None
        if m in ("fld", "fild"):
            return self._x87_load(insn)
        if m in ("fst", "fstp", "fist", "fistp"):
            return self._x87_store(insn)
        if m == "fxch":
            return self._x87_fxch(insn)
        if m in X87_ARITH:
            return self._x87_arith(insn)
        if m in X87_CMP or m in X87_CMP_SW:
            return self._x87_compare(insn)
        if m in X87_FCMOV_CC:
            return self._x87_fcmov(insn)
        return self._x87_simple(insn)

    def _sahf_follows(self, blk: Block, idx: int) -> bool:
        """
        Is this fcom/fcomp immediately read back by fnstsw %ax; sahf?

        The status word is the only way to see an x87 comparison that did not
        use fcomi, and sahf is what moves C0/C2/C3 into CF/PF/ZF. The two
        instructions have to be the next two in the block: anything between
        them would mean the status word is being consumed some other way, and
        the flags this lifter would set no longer describe what the code tests.
        """
        if idx + 2 >= len(blk.insns):
            return False
        store, load = blk.insns[idx + 1], blk.insns[idx + 2]
        if self._mnem(store) not in ("fnstsw", "fstsw"):
            return False
        if not store.ops or store.ops[0].kind != "reg":
            return False
        if canon_reg(store.ops[0].reg) != "RAX":
            return False
        return self._mnem(load) == "sahf"

    def _x87_load(self, insn: Insn) -> Optional[List[Stmt]]:
        """fld and fild: push a value, widening it to 80-bit on the way."""
        m = insn.mnem
        if not insn.ops:
            return None
        op = insn.ops[0]
        idx = self._st_index(op)
        if idx is not None:
            value = self._x87_top(idx)
            if value is None:
                return None
            self._x87_push(value)
            return []
        value = self._x87_mem(op, insn, fp=(m == "fld"))
        if value is None:
            return None
        if m == "fild":
            signed = Cast(arg=value, width=value.width, signed=True)
            value = Cast(arg=signed, width=X87_WIDTH, fp=True)
        elif value.width != X87_WIDTH:
            value = Cast(arg=value, width=X87_WIDTH, fp=True)
        self._x87_push(self._simplify(value))
        return []

    def _x87_store(self, insn: Insn) -> Optional[List[Stmt]]:
        """fst/fstp/fist/fistp: write the top of the stack somewhere."""
        m = insn.mnem
        if not insn.ops:
            return None
        op = insn.ops[0]
        value = self._x87_top(0)
        if value is None:
            return None
        pop = m.endswith("p")
        idx = self._st_index(op)
        if idx is not None:
            if idx >= len(self.x87):
                return None
            self.x87[idx] = value
            if pop:
                self._x87_pop()
            return []
        out: List[Stmt]
        if m in ("fist", "fistp"):
            target = self._x87_mem(op, insn, fp=False)
            if target is None:
                return None
            call = Call(target=f"br_x87_fistp_{target.width}", args=[value],
                        width=target.width)
            out = [Assign(dst=target, src=call)]
        else:
            target = self._x87_mem(op, insn, fp=True)
            if target is None:
                return None
            src = value if target.width == X87_WIDTH else Cast(
                arg=value, width=target.width, fp=True)
            out = [Assign(dst=target, src=self._simplify(src))]
        if pop:
            self._x87_pop()
        pre: List[Stmt] = self._snapshot_indirect_store(target, value)
        slot = self._stack_var_of_load(target)
        if slot is not None:
            pre = pre + self._snapshot_stack_slot(slot)
        if self._frame_array_size:
            pre = pre + self._snapshot_frame_reads()
        else:
            pre = pre + self._snapshot_memory_reads()
        return pre + out

    def _x87_fxch(self, insn: Insn) -> Optional[List[Stmt]]:
        """fxch: swap the top with ST(i). The stack is symbolic, so nothing prints."""
        if not insn.ops:
            return None
        idx = self._st_index(insn.ops[-1])
        if idx is None:
            return None
        if idx == 0:
            return []
        if idx >= len(self.x87):
            return None
        top, other = self.x87[0], self.x87[idx]
        if top is None or other is None:
            return None
        self.x87[0], self.x87[idx] = other, top
        self._x87_write_at = self._cur_addr
        return []

    def _x87_arith(self, insn: Insn) -> Optional[List[Stmt]]:
        """Add, subtract, multiply and divide, including the reversed and popping forms."""
        op, reverse, pop = X87_ARITH[insn.mnem]
        mem = [o for o in insn.ops if o.kind == "mem"]
        if mem:
            rhs = self._x87_mem(mem[0], insn, fp=True)
            top = self._x87_top(0)
            if rhs is None or top is None:
                return None
            if rhs.width != X87_WIDTH:
                rhs = Cast(arg=rhs, width=X87_WIDTH, fp=True)
            left, right = (rhs, top) if reverse else (top, rhs)
            self.x87[0] = self._simplify(Binary(op, left, right, X87_WIDTH))
            self._x87_write_at = self._cur_addr
            return []
        regs = [i for i in (self._st_index(o) for o in insn.ops) if i is not None]
        if not regs:
            if not pop:
                return None
            dst_i, src_i = 1, 0
        elif len(regs) == 1:
            dst_i, src_i = (regs[0], 0) if pop else (0, regs[0])
        else:
            dst_i, src_i = regs[0], regs[1]
        if pop and dst_i == 0:
            return None
        dst = self._x87_top(dst_i)
        src = self._x87_top(src_i)
        if dst is None or src is None:
            return None
        left, right = (src, dst) if reverse else (dst, src)
        self.x87[dst_i] = self._simplify(Binary(op, left, right, X87_WIDTH))
        self._x87_write_at = self._cur_addr
        if pop:
            self._x87_pop()
        return []

    def _x87_fcmov(self, insn: Insn) -> Optional[List[Stmt]]:
        """fcmovcc st(0), st(i): conditionally copy ST(i) over ST(0).

        The condition reads the integer flags left by a previous fcomi/
        fucomi (or an integer compare, which is already in the same state).
        If no flag-setting instruction is pending the destination would be
        guessed, so the instruction stays unmodeled instead.
        """
        if len(insn.ops) < 2:
            return None
        dst_i = self._st_index(insn.ops[0])
        src_i = self._st_index(insn.ops[1])
        if dst_i != 0 or src_i is None:
            return None
        if src_i == 0:
            return []
        top = self._x87_top(0)
        src = self._x87_top(src_i)
        if top is None or src is None:
            return None
        cond = self._flag_condition(X87_FCMOV_CC[insn.mnem])
        if cond is None:
            return None
        self.x87[0] = self._simplify(Select(cond=cond, a=src, b=top,
                                            width=X87_WIDTH))
        self._x87_write_at = self._cur_addr
        return []

    def _x87_compare(self, insn: Insn, sw: bool = False) -> Optional[List[Stmt]]:
        """
        fcomi/fucomi set the integer flags; fcom/fcomp only set C0/C2/C3
        in the x87 status word.

        Both write the status word, so self.x87_sw is recorded either way and
        a later fnstsw can hand out the real bits -- test $0x400, %ax is how
        compilers ask "is this unordered?" without going through sahf. The
        integer flags are only touched when the caller has checked that
        fnstsw %ax; sahf follows (sw=True), because otherwise a jcc in
        between would be tested against a comparison that never reached the
        flags it reads.
        """
        m = insn.mnem
        idx = 0
        if insn.ops:
            got = self._st_index(insn.ops[0])
            if got is None:
                return None
            idx = got
        a = self._x87_top(0)
        b = self._x87_top(idx)
        if a is None or b is None:
            return None
        self.x87_sw = self._x87_status_word(a, b)
        popping = (m in X87_CMP_SW_POP) if m in X87_CMP_SW else (m in X87_CMP_POP)
        if m in X87_CMP_SW and not sw:
            if popping:
                self._x87_pop()
            return []
        self.cmp = (self._simplify(a), self._simplify(b))
        self.cmp_width = X87_WIDTH
        self.cmp_fp = True
        carry = Binary("<", a, b, X87_WIDTH)
        carry.fp = True
        self.carry = self._simplify(carry)
        self.overflow = Const(0, 64)
        self.mul_flags = False
        if popping:
            self._x87_pop()
        return []

    def _x87_status_word(self, a: Expr, b: Expr) -> Expr:
        """
        The bits an x87 compare leaves in the status word, as an expression.

        C0 (bit 8) is "below or unordered", C2 (bit 10) is "unordered" and
        C3 (bit 14) is "equal or unordered"; those three are exactly what
        sahf copies out, and exactly what a test/and sequence reads.
        C1 and the low byte stay zero, which is what the hardware leaves after
        a compare.
        """
        unord = Binary("!=", Call(target="br_x87_unordered", args=[a, b], width=32),
                       Const(0, 32), 32)
        below_or = Binary("||", Binary("<", a, b, X87_WIDTH), unord, 32)
        equal_or = Binary("||", Binary("==", a, b, X87_WIDTH), unord, 32)

        def bit(cond: Expr, shift: int) -> Expr:
            """One condition code, placed at its status-word position."""
            return Binary("<<", Cast(arg=cond, width=64, signed=False),
                          Const(shift, 64), 64)

        return self._simplify(Binary(
            "|", Binary("|", bit(below_or, 8), bit(unord, 10), 64),
            bit(equal_or, 14), 64))

    def _x87_simple(self, insn: Insn) -> Optional[List[Stmt]]:
        """The unary and constant-push forms that need no other operand."""
        m = insn.mnem
        if m in ("fld1", "fldz"):
            self._x87_push(Cast(arg=Const(1 if m == "fld1" else 0, 32),
                                width=X87_WIDTH, fp=True))
            return []
        if m == "fldpi":
            self._x87_push(Call(target="br_x87_pi", args=[], width=X87_WIDTH))
            return []
        top = self._x87_top(0)
        if top is None:
            return None
        if m == "fchs":
            self.x87[0] = self._simplify(Unary("-", top, X87_WIDTH))
            self._x87_write_at = self._cur_addr
            return []
        if m == "fabs":
            self.x87[0] = Call(target="__builtin_fabsl", args=[top], width=X87_WIDTH)
            self._x87_write_at = self._cur_addr
            return []
        if m == "fsqrt":
            self.x87[0] = Call(target="__builtin_sqrtl", args=[top], width=X87_WIDTH)
            self._x87_write_at = self._cur_addr
            return []
        return None

    def _note_unmodeled(self, insn: Insn) -> str:
        """Record an instruction the model cannot express, and return its text."""
        text = f"{insn.mnem} {insn.op_str}".strip()
        self.unmodeled.append((insn.addr, text, insn.mnem))
        if self.strict:
            raise UnmodeledInstruction(insn.mnem, insn.addr)
        return text

    def _asm(self, insn: Insn, dests=None) -> List[Stmt]:
        """
        Keep an instruction we cannot lift as a comment -- and mark what it wrote.

        Leaving the previous value in the register model makes every later read
        silently wrong: cvtdq2pd xmm0, xmm1; movq rax, xmm0 used to hand back
        the old xmm0 through rax with no hint that anything was missing.
        """
        if dests is None:
            dests = insn.ops[:1] if insn.ops else []
        for op in dests:
            if op.kind != "reg":
                continue
            w = 128 if op.reg.startswith("XMM") else (op.width or 64)
            self.regs[op.reg] = self._opaque(insn, "unk_" + op.reg.lower(), w)
        return [AsmHint(text=self._note_unmodeled(insn))]

    def _fp_view(self, e: Expr, width: int) -> Expr:
        """Project an XMM bit bucket onto a float/double view."""
        if isinstance(e, Load) and e.fp:
            return e
        if isinstance(e, Var):
            if e.is_param and e.width == width:
                return e
            return Load(addr=AddrOf(target=e), width=width, fp=True)
        return Cast(arg=e, width=width, fp=True)

    def _fp_operand(self, op: Operand, insn: Insn, width: int) -> Expr:
        """Operand as a float view: memory read, or the XMM bucket reinterpreted."""
        if op.kind == "mem":
            target = self._address_of(op.mem, insn, fp_width=width)
            if isinstance(target, Global):
                call = self._fp_const_call(target.addr, width)
                if call is not None:
                    return call
            if target is not None:
                return Load(addr=self._fp_addr(target), width=width, fp=True)
        if op.kind == "reg" and op.reg.startswith("XMM"):
            canon = canon_reg(op.reg)
            if self.regs.get(canon) is None:
                seeded = self.xmm_params.get(canon)
                if seeded is None:
                    idx = self._xmm_arg_index(canon)
                    if idx is not None and self._first_xmm_is_read(canon):
                        seeded = self._float_param(idx, width)
                        self.xmm_params[canon] = seeded
                        self._fp_known[canon] = width
                if seeded is not None:
                    if seeded.width == width:
                        return seeded
                    return Load(addr=AddrOf(target=seeded), width=width, fp=True)
        return self._fp_view(self._read_operand(op, insn), width)

    @staticmethod
    def _fp_addr(target: Expr) -> Expr:
        """
        A stack slot is an object with an address, not a pointer: the float view of
        v9 has to be *(double*)(&v9), otherwise the emitted C dereferences the
        slot's contents as a pointer.
        """
        if isinstance(target, Var) and target.key.startswith("stk:"):
            return AddrOf(target=target)
        return target

    def _write_fp(self, op: Operand, value: Expr, width: int, insn: Insn) -> List[Stmt]:
        """Store a float value back into a register slot or into memory."""
        if op.kind == "reg":
            var = self.regs.get(canon_reg(op.reg))
            if not isinstance(var, Var) or (var.is_param and var.key.startswith("argf:")):
                var = self._xmm_var(op.reg)
            self._note_write(op.reg, width)
            pre = self._snapshot_dependents(var, canon_reg(op.reg))
            return pre + [Assign(dst=Load(addr=AddrOf(target=var), width=width, fp=True),
                                 src=self._simplify(value))]
        if op.kind == "mem":
            target = self._address_of(op.mem, insn, fp_width=width)
            if target is None:
                return self._asm(insn)
            pre = self._snapshot_indirect_store(target, value)
            if self._is_stack_var(target):
                pre = pre + self._snapshot_stack_slot(target)
            if self._frame_array_size:
                pre = pre + self._snapshot_frame_reads()
            else:
                pre = pre + self._snapshot_memory_reads()
            return pre + [Assign(dst=Load(addr=self._fp_addr(target), width=width, fp=True),
                                 src=self._simplify(value))]
        return self._asm(insn)

    def _describe(self, e: Expr) -> str:
        """Short human-readable form of an address expression, for comments."""
        if isinstance(e, Var):
            return e.name or e.key.replace(":", "_")
        if isinstance(e, Global):
            return e.name or f"g_{e.addr:x}"
        if isinstance(e, Const):
            return hex(e.value)
        if isinstance(e, Binary) and e.right is not None:
            left = self._describe(e.left) if e.left is not None else "?"
            right = self._describe(e.right)
            if left == "?" or right == "?":
                return "?"
            if e.op == "+":
                return f"{left} + {right}"
            if e.op == "*":
                return f"{left} * {right}"
        return "?"
        if isinstance(e, Load) and e.addr is not None:
            return f"*({self._describe(e.addr)})"
        return "?"

    def _probe_args(self, regs: Tuple[str, ...]) -> List[Expr]:
        """Current values of the argument registers, used to build a call."""
        vals: List[Expr] = []
        for r in regs:
            v = self.regs.get(r)
            if v is not None:
                vals.append(self._simplify(v))
        return vals

    def _opaque(self, insn: Insn, tag: str, width: int) -> Expr:
        """A value the hardware produces but the model cannot know (cpuid, tsc)."""
        key = f"op:{insn.addr:x}:{tag}"
        return Var(key, f"{tag}_{insn.addr:x}", width)

    def _forward_cc(self, blk: Block, idx: int) -> str:
        """
        The condition code a later branch in this block will consume.

        Flags outlive instructions that do not write them, so a multiply can be
        followed by a mov and only then by jo. Anything that does write
        flags (or is a compare) shields the branch from this instruction, so
        the search stops there.
        """
        for j in range(idx + 1, len(blk.insns)):
            m = self._mnem(blk.insns[j])
            if m in JCC_MNEMS:
                return m
            if m in FLAG_WRITE_MNEMS or m in CMP_MNEMS:
                return ""
        return ""

    def _pin_before_inplace(self, insn: Insn, op: Operand, dst: Expr,
                            width: int) -> bool:
        """
        True when a flag expression would read a register after it is rewritten.

        imul rdx, rax puts the product in rdx, and the jo that follows tests
        CF/OF against that same register. Without copying rdx into a temporary
        first, the emitted predicate multiplies the product by rax again. Only
        a materialised destination needs the copy: symbolic values are already
        snapshots because writing the register rebinds the expression.
        """
        cc = self.nxt_cc[1:] if self.nxt_cc.startswith("j") else self.nxt_cc
        if cc not in ("o", "no", "a", "ae", "b", "be", "c", "nc",
                      "na", "nb", "nae", "nbe"):
            return False
        if op.kind != "reg" or not op.reg:
            return False
        canon = canon_reg(op.reg)
        if canon not in self.materialize:
            return False
        return isinstance(dst, Var) and dst.key == self._reg_var(canon).key

    def _track_carry(self, m: str, dst: Expr, src: Expr, res: Expr, width: int) -> None:
        """Keep expressions for CF and OF so that sbb / jo have something to test."""
        if width < 64:
            # Force C operands back to the instruction width before comparing:
            # uint32_t + uint64_t is promoted in C and loses the carry.
            dst_w: Expr = Cast(arg=dst, width=width, signed=False)
            src_w: Expr = Cast(arg=src, width=width, signed=False)
            res_w: Expr = Cast(arg=res, width=width, signed=False)
        else:
            dst_w, src_w, res_w = dst, src, res
        if m == "sub":
            self.cmp = (dst, src)
            self.cmp_width = width
            self.carry = self._simplify(Binary("<", dst_w, src_w, width))
            self.overflow = self._of_expr(dst, src, res, width, "sub")
        elif m == "add":
            self.carry = self._simplify(Binary("<", res_w, dst_w, width))
            self.overflow = self._of_expr(dst, src, res, width, "add")
        elif m == "imul":
            ovf = self._mul_overflow(dst, src, res, width, True)
            self.overflow = ovf
            self.carry = ovf
            self.mul_flags = ovf is not None
        elif m in ("and", "or", "xor"):
            self.carry = Const(0, width)
            self.overflow = Const(0, width)
        elif m in ("shl", "sal", "shr", "sar") and isinstance(src, Const) and 0 < src.value < width:
            if m in ("shr", "sar"):
                bit = src.value - 1
            else:
                bit = width - src.value
            self.carry = self._simplify(
                Binary("&", Binary(">>", dst, Const(bit, width), width),
                       Const(1, width), width))
            self.overflow = None
        else:
            self.carry = None
            self.overflow = None

    def _of_expr(self, a: Expr, b: Expr, res: Expr, width: int, op: str) -> Expr:
        """
        Signed overflow as a bit expression: the sign bit of (a ^ res) & (b ^ res)
        for addition, (a ^ b) & (a ^ res) for subtraction.
        """
        top = Const(width - 1, width)
        if op == "add":
            bits = Binary("&", Binary("^", a, res, width), Binary("^", b, res, width), width)
        else:
            bits = Binary("&", Binary("^", a, b, width), Binary("^", a, res, width), width)
        return self._simplify(Binary("&", Binary(">>", bits, top, width), Const(1, width), width))

    def _mul_overflow(self, a: Expr, b: Expr, res: Expr, width: int,
                      signed: bool) -> Optional[Expr]:
        """
        CF/OF of a multiply, as a bit predicate: the product does not fit the
        destination, i.e. the high half of the 2*width product is not just the
        sign (or zero, unsigned) extension of the truncated result. imul sets
        both CF and OF to this value, which is what a trailing jo tests.
        """
        if width not in (8, 16, 32, 64):
            return None
        a = self._as_width(a, width, signed)
        b = self._as_width(b, width, signed)
        res = self._as_width(res, width, signed)
        if a is None or b is None or res is None:
            return None
        hi = Call(target=f"__mulhi_{'s' if signed else 'u'}{width}",
                  args=[a, b], width=width)
        if not signed:
            return self._simplify(Binary("!=", hi, Const(0, width), width))
        hi_u = Cast(arg=hi, width=width, signed=False)
        sign = Binary("&", res, Const(1 << (width - 1), width), width)
        negative = Binary("!=", sign, Const(0, width), width)
        return self._simplify(Unary("!", Select(
            cond=negative,
            a=Binary("==", hi_u, Const((1 << width) - 1, width), width),
            b=Binary("==", hi_u, Const(0, width), width),
            width=width), width))

    def _read_operand(self, op: Operand, insn: Insn) -> Expr:
        """Read any operand kind into an expression."""
        if op.kind == "reg":
            if op.hi8:
                inner = self._read_reg(op.reg, 64)
                return Binary("&", Binary(">>", inner, Const(8, 64), 64),
                              Const(0xFF, 64), 64)
            return self._read_reg(op.reg, op.width)
        if op.kind == "imm":
            width = op.width or 64
            return Const(op.imm & ((1 << min(width, 64)) - 1), width)
        if op.kind == "mem":
            addr = self._address_of(op.mem, insn)
            w = op.width or 64
            if isinstance(addr, Global):
                value = self._read_only_scalar(addr.addr, w)
                if value is not None:
                    return value
                if w == 128:
                    raw = self._read_only_bytes(addr.addr, 16)
                    if raw is not None:
                        return Const(int.from_bytes(raw, "little"), 128)
                return Load(addr=addr, width=w)
            if self._frame_array_size:
                if isinstance(addr, Var) and addr.key.startswith("stk:") \
                        and not addr.is_param:
                    tmp = self._new_temp_var(w)
                    self._pending.append(Assign(
                        dst=tmp, src=Load(addr=AddrOf(target=addr), width=w)))
                    return tmp
                if self._is_frame_address(addr):
                    tmp = self._new_temp_var(w)
                    self._pending.append(Assign(
                        dst=tmp, src=Load(addr=addr, width=w)))
                    return tmp
            if self._is_stack_var(addr):
                if addr.key in self._fp_slot_keys:
                    return Load(addr=AddrOf(target=addr), width=w)
                return addr
            if self._frame_array_size:
                tmp = self._new_temp_var(w)
                self._pending.append(Assign(
                    dst=tmp, src=Load(addr=addr, width=w)))
                return tmp
            return Load(addr=addr, width=w)
        return Const(0)

    def _read_only_scalar(self, addr: int, width: int) -> Optional[Const]:
        """Constant a fixed read-only data load carries, or None.

        .rdata / .rodata never changes at run time, so a scalar load whose
        address is fixed is the bytes the image holds. Without this a byte
        load such as movsx eax, byte ptr [rip+x] collapsed into the global
        symbol and the emitted C read the placeholder's low byte rather than
        the string's first character. Relocation targets, import slots and
        writable or executable sections stay globals: their contents are not
        a compile-time constant.
        """
        if width not in (8, 16, 32, 64):
            return None
        raw = self._read_only_bytes(addr, width // 8)
        if raw is None:
            return None
        return Const(int.from_bytes(raw, "little"), width)

    def _fp_const_call(self, addr: int, width: int) -> Optional[Expr]:
        """Read-only floating constant as a bit-exact prelude helper call."""
        if width in (32, 64):
            raw = self._read_only_bytes(addr, width // 8)
            if raw is None:
                return None
            fn = "br_f32_bits" if width == 32 else "br_f64_bits"
            return Call(target=fn,
                        args=[Const(int.from_bytes(raw, "little"), width)],
                        width=width)
        if width == X87_WIDTH:
            raw = self._read_only_bytes(addr, 10)
            if raw is None:
                return None
            lo = int.from_bytes(raw[:8], "little")
            hi = int.from_bytes(raw[8:10], "little")
            return Call(target="br_f80_bits",
                        args=[Const(lo, 64), Const(hi, 16)], width=width)
        return None

    def _read_only_bytes(self, addr: int, nbytes: int) -> Optional[bytes]:
        """Raw bytes of a fixed read-only data address, or None.

        Relocation targets, import slots and writable or executable sections
        are rejected: their contents are not a compile-time constant.
        """
        if addr in self.image.imports:
            return None
        sec = self.image.section_of(addr)
        if sec is None or sec.executable or sec.writable:
            return None
        name = sec.name.lower()
        if not (name.startswith(".rdata") or name.startswith(".rodata")):
            return None
        if self._reloc_keys is None:
            self._reloc_keys = sorted(self.image.relocs)
        i = bisect_left(self._reloc_keys, addr)
        if i < len(self._reloc_keys) and self._reloc_keys[i] < addr + nbytes:
            return None
        raw = self.image.read(addr, nbytes)
        if raw is None or len(raw) != nbytes:
            return None
        return raw

    @staticmethod
    def _is_stack_var(e: Optional[Expr]) -> bool:
        """True when the expression is a stack slot variable."""
        return isinstance(e, Var) and e.key.startswith("stk:")

    @classmethod
    def _stack_var_of_load(cls, e: Optional[Expr]) -> Optional[Var]:
        """Stack slot addressed by a Load(AddrOf(slot)) expression, if any."""
        if (isinstance(e, Load) and isinstance(e.addr, AddrOf)
                and cls._is_stack_var(e.addr.target)):
            return e.addr.target
        return None

    def _write_operand(self, op: Operand, value: Expr, insn: Insn) -> List[Stmt]:
        """Store a value into an operand, spilling first when needed."""
        if value is None:
            return []
        pre: List[Stmt] = []
        value = self._spill(value, pre, op.width or 64)
        return pre + self._store_operand(op, value, insn)

    def _store_operand(self, op: Operand, value: Expr, insn: Insn) -> List[Stmt]:
        """The store itself, without the spill preamble."""
        if value is None:
            return []
        if op.kind == "reg":
            if op.reg.startswith("XMM"):
                var = self._xmm_var(op.reg)
                self._note_write(op.reg, 128)
                return self._xmm_write(var, op.reg, value)
            if op.reg in self._arg_regs:
                self._arg_written.add(op.reg)
            if op.reg in ("RBP", "EBP") and self._frame_array_size:
                self._rbp_mutated = True
            w = op.width or 64
            self._note_write(op.reg, w)
            if op.hi8:
                return self._store_partial(op.reg, value, 8, shift=8)
            if w < 32:
                return self._store_partial(op.reg, value, w)
            if w == 32:
                value = Cast(arg=value, width=32, signed=False)
            if op.reg in self.materialize:
                var = self._reg_var(op.reg)
                var.width = max(var.width, w)
                pre = self._snapshot_dependents(var, op.reg)
                self.regs[op.reg] = var
                return pre + [Assign(dst=var, src=self._simplify(value))]
            mat = {self._reg_var(r).key for r in self.materialize}
            if mat and self._mentions(value, mat) and not (
                    isinstance(value, Var) and value.key == self._reg_var(op.reg).key):
                var = self._reg_var(op.reg)
                pre = self._snapshot_dependents(var, op.reg)
                self.regs[op.reg] = var
                if op.reg == "RAX":
                    self.regs["EAX"] = var
                return pre + [Assign(dst=var, src=self._simplify(value))]
            pre = []
            rv = self.regvars.get(f"r:{op.reg}")
            if rv is not None:
                pre = self._snapshot_pending_regvar(rv)
            self.regs[op.reg] = value
            if op.reg == "RAX":
                self.regs["EAX"] = value
            return pre
        if op.kind == "mem":
            target = self._address_of(op.mem, insn)
            if target is None:
                return []
            mem_pre = (self._snapshot_frame_reads()
                       if self._frame_array_size
                       else self._snapshot_memory_reads())
            if isinstance(target, Global):
                width = op.width or 64
                pre = mem_pre + self._snapshot_global(target.addr)
                return pre + [Assign(dst=Load(addr=target, width=width),
                                     src=self._simplify(value))]
            if self._is_stack_var(target):
                pre = mem_pre + self._snapshot_stack_slot(target)
                width = op.width or 64
                if target.key in self._fp_slot_keys:
                    return pre + [Assign(dst=Load(addr=AddrOf(target=target),
                                                 width=width),
                                        src=self._simplify(value))]
                if width in (8, 16, 32) and target.width > width:
                    tw = target.width
                    mask = (1 << width) - 1
                    low = Cast(arg=self._simplify(value), width=width, signed=False)
                    low = Cast(arg=low, width=tw, signed=False)
                    kept = Binary("&", target,
                                  Const(((1 << tw) - 1) & ~mask, tw), tw)
                    merged = Binary("|", kept, low, tw)
                    return pre + [Assign(dst=target, src=self._simplify(merged))]
                return pre + [Assign(dst=target, src=self._simplify(value))]
            pre = mem_pre + self._snapshot_indirect_store(target, value)
            return pre + [Assign(dst=Load(addr=target, width=op.width), src=self._simplify(value))]
        return []

    def _store_partial(self, reg: str, value: Expr, w: int,
                       shift: int = 0) -> List[Stmt]:
        """Write a byte/word lane and keep the rest of the register.

        shift is 8 for the legacy high-byte registers (ah, bh, ch,
        dh): they address the second byte of the same register al names the
        first byte of, and were modelled as if they were that first byte.
        """
        canon = canon_reg(reg)
        if canon == "RBP" and self._frame_array_size:
            self._rbp_mutated = True
        var = self._reg_var(canon)
        var.width = 64
        stmts: List[Stmt] = self._snapshot_dependents(var, canon)
        old = self.regs.get(canon)
        base: Expr = var
        if old is not None and old is not var:
            if self._mentions(old, {var.key}):
                base = self._simplify(old)
            else:
                stmts.append(Assign(dst=var, src=self._simplify(old)))
        mask = (1 << w) - 1
        lane = mask << shift
        low = Binary("&", Cast(arg=value, width=w, signed=False), Const(mask, 64), 64)
        if shift:
            low = Binary("<<", low, Const(shift, 64), 64)
        merged = Binary(
            "|",
            Binary("&", base, Const((1 << 64) - 1 - lane, 64), 64),
            low,
            64,
        )
        stmts.append(Assign(dst=var, src=self._simplify(merged)))
        self.regs[canon] = var
        self.regs[reg] = var
        if canon == "RAX":
            self.regs["EAX"] = var
        return stmts

    def _mentions(self, e: Optional[Expr], keys: Set[str]) -> bool:
        """True when the expression references any of these variable keys."""
        if e is None:
            return False
        for node in walk_expr(e):
            if isinstance(node, Var) and node.key in keys:
                return True
        return False

    def _new_temp_var(self, width: int) -> Var:
        """Fresh local temporary for a value that must be pinned across a store."""
        self._tmp_seq += 1
        return Var(key=f"t:{self._tmp_seq}", name=f"t{self._tmp_seq}",
                   width=width or 64)

    def _pin_if_mentions(self, expr: Optional[Expr], key: str,
                         out: List[Stmt]) -> Optional[Expr]:
        """Materialize expr into a temporary when it reads the given slot."""
        if expr is None or not self._mentions(expr, {key}):
            return expr
        tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
        out.append(Assign(dst=tmp, src=self._simplify(expr)))
        return tmp

    def _snapshot_stack_slot(self, var: Var) -> List[Stmt]:
        """Pin deferred reads of a stack slot before overwriting it.

        A stack slot is mutable storage, but register values, pending flags and
        x87 stack entries hold expressions rather than copied values. If a stale
        expression mentions the slot (for example fild [rsp-0x10]) and a later
        store reuses the same address, evaluating the expression after the store
        reads the new contents. Snapshot the affected expressions first.
        """
        out: List[Stmt] = []
        key = var.key
        done: Set[str] = set()
        for reg, expr in list(self.regs.items()):
            if expr is None or reg in self.materialize or canon_reg(reg) != reg:
                continue
            if not self._mentions(expr, {key}):
                continue
            self._freeze_reg_value(reg, expr, out, done)
        for i, expr in enumerate(self.x87):
            self.x87[i] = self._pin_if_mentions(expr, key, out)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions(a, key, out),
                        self._pin_if_mentions(b, key, out))
        self.carry = self._pin_if_mentions(self.carry, key, out)
        self.overflow = self._pin_if_mentions(self.overflow, key, out)
        self.x87_sw = self._pin_if_mentions(self.x87_sw, key, out)
        return out

    @staticmethod
    def _mentions_global(e: Optional[Expr], addr: int) -> bool:
        """True when an expression reads or names a global at this address."""
        if e is None:
            return False
        return any(isinstance(node, Global) and node.addr == addr
                   for node in walk_expr(e))

    def _snapshot_global(self, addr: int) -> List[Stmt]:
        """Pin deferred reads of a global before overwriting its storage.

        Registers hold expressions, not values. When add [g], a leaves the
        sum in a register, a following store to [g] must first copy that sum
        to a temporary; otherwise a later return re-reads the updated global
        and adds the operand twice.
        """
        out: List[Stmt] = []
        done: Set[str] = set()
        for reg, expr in list(self.regs.items()):
            if expr is None or reg in self.materialize or canon_reg(reg) != reg:
                continue
            if not self._mentions_global(expr, addr):
                continue
            self._freeze_reg_value(reg, expr, out, done)
        for i, expr in enumerate(self.x87):
            if self._mentions_global(expr, addr):
                tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
                out.append(Assign(dst=tmp, src=self._simplify(expr)))
                self.x87[i] = tmp
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions_global(a, addr, out),
                        self._pin_if_mentions_global(b, addr, out))
        self.carry = self._pin_if_mentions_global(self.carry, addr, out)
        self.overflow = self._pin_if_mentions_global(self.overflow, addr, out)
        self.x87_sw = self._pin_if_mentions_global(self.x87_sw, addr, out)
        return out

    def _pin_if_mentions_global(self, expr: Optional[Expr], addr: int,
                                out: List[Stmt]) -> Optional[Expr]:
        """Materialize an expression into a temporary before a global write."""
        if not self._mentions_global(expr, addr):
            return expr
        tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
        out.append(Assign(dst=tmp, src=self._simplify(expr)))
        return tmp

    def _is_frame_value_expr(self, e: Optional[Expr]) -> bool:
        """True when an expression reads a value that lives in the local frame."""
        if e is None:
            return False
        if isinstance(e, AddrOf):
            return False
        if isinstance(e, Var):
            return e.key.startswith("stk:")
        if isinstance(e, Load):
            if isinstance(e.addr, Global):
                return False
            return True
        for child in self._children(e):
            if self._is_frame_value_expr(child):
                return True
        return False

    def _is_indirect_value_expr(self, e: Optional[Expr]) -> bool:
        """True when an expression holds a load through an unknown address."""
        if e is None:
            return False
        if isinstance(e, AddrOf):
            return False
        if isinstance(e, Load):
            return not isinstance(e.addr, Global)
        for child in self._children(e):
            if self._is_indirect_value_expr(child):
                return True
        return False

    def _snapshot_value_reads(self, include_stack: bool) -> List[Stmt]:
        """Pin deferred loads before a store that may alias them."""
        wanted = (self._is_frame_value_expr if include_stack
                  else self._is_indirect_value_expr)
        out: List[Stmt] = []

        def pin(expr: Optional[Expr]) -> Optional[Expr]:
            if expr is None or not wanted(expr):
                return expr
            tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
            out.append(Assign(dst=tmp, src=self._simplify(expr)))
            return tmp

        for reg, expr in list(self.regs.items()):
            if expr is None or reg in self.materialize or canon_reg(reg) != reg:
                continue
            new = pin(expr)
            if new is not expr:
                self.regs[reg] = new
        for i, expr in enumerate(self.x87):
            self.x87[i] = pin(expr)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (pin(a), pin(b))
        self.carry = pin(self.carry)
        self.overflow = pin(self.overflow)
        self.x87_sw = pin(self.x87_sw)
        return out

    def _snapshot_frame_reads(self) -> List[Stmt]:
        """Pin deferred frame reads before an aliasing pointer store.

        In frame mode a computed pointer can reach any slot of br_frame, so a
        store through that pointer may overwrite a value another register or
        the x87 stack still refers to as a deferred Load. Materialise those
        reads first; otherwise the later use re-reads the slot after the write.
        """
        return self._snapshot_value_reads(True)

    def _snapshot_memory_reads(self) -> List[Stmt]:
        """Pin deferred unknown-address loads before any store may alias them."""
        return self._snapshot_value_reads(False)

    def _snapshot_indirect_store(self, target: Expr, value: Expr) -> List[Stmt]:
        """Pin deferred reads before a store through a computed address.

        A PIC load-modify-store reaches the target through a GOT slot, so the
        store destination is a pointer expression rather than a Global node.
        Both the address expression and the value may hold deferred reads of
        that slot or of the pointee; snapshot every global they mention so a
        later return re-reads the saved value, not the updated storage.
        """
        addrs: Set[int] = set()
        for expr in (target, value):
            for node in walk_expr(expr):
                if isinstance(node, Global):
                    addrs.add(node.addr)
        if not addrs:
            pending: List[Optional[Expr]] = list(self.regs.values())
            pending.extend(self.x87)
            if self.cmp is not None:
                pending.extend(self.cmp)
            pending.extend((self.carry, self.overflow, self.x87_sw))
            for expr in pending:
                for node in walk_expr(expr):
                    if isinstance(node, Global):
                        addrs.add(node.addr)
        out: List[Stmt] = []
        for addr in sorted(addrs):
            out.extend(self._snapshot_global(addr))
        return out

    def _freeze_reg_value(self, reg: str, expr: Expr, out: List[Stmt],
                          done: Set[str], skip: str = "") -> Expr:
        """Freeze one register expression before any variable it names changes."""
        if reg in done:
            val = self.regs.get(reg)
            return val if isinstance(val, Var) else self._reg_var(reg)
        done.add(reg)
        tgt = self._reg_var(reg)
        if self._mentions(expr, {tgt.key}):
            tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
            out.append(Assign(dst=tmp, src=self._simplify(expr)))
            self.regs[reg] = tmp
            return tmp
        for other, oexpr in list(self.regs.items()):
            if other in (reg, skip) or other in self.materialize or other in done:
                continue
            if canon_reg(other) != other or oexpr is None:
                continue
            if isinstance(oexpr, Var) and oexpr.key == tgt.key:
                continue
            if self._mentions(oexpr, {tgt.key}):
                self._freeze_reg_value(other, oexpr, out, done, skip)
        for i, e in enumerate(self.x87):
            self.x87[i] = self._pin_if_mentions(e, tgt.key, out)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions(a, tgt.key, out),
                        self._pin_if_mentions(b, tgt.key, out))
        self.carry = self._pin_if_mentions(self.carry, tgt.key, out)
        self.overflow = self._pin_if_mentions(self.overflow, tgt.key, out)
        self.x87_sw = self._pin_if_mentions(self.x87_sw, tgt.key, out)
        out.append(Assign(dst=tgt, src=self._simplify(expr)))
        self.regs[reg] = tgt
        return tgt

    def _snapshot_pending_regvar(self, var: Var) -> List[Stmt]:
        """Pin deferred non-register state before a named register is reused.

        x87 stack entries and pending flags may still mention an earlier
        materialised register variable. Overwriting it without pinning those
        expressions leaves them reading the new value.
        """
        out: List[Stmt] = []
        key = var.key
        for i, expr in enumerate(self.x87):
            self.x87[i] = self._pin_if_mentions(expr, key, out)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions(a, key, out),
                        self._pin_if_mentions(b, key, out))
        self.carry = self._pin_if_mentions(self.carry, key, out)
        self.overflow = self._pin_if_mentions(self.overflow, key, out)
        self.x87_sw = self._pin_if_mentions(self.x87_sw, key, out)
        return out

    def _snapshot_dependents(self, var: Var, skip: str) -> List[Stmt]:
        """Copy values that alias var before it is overwritten.

        A register holding an expression that mentions a materialised variable
        does not hold a value, it holds a promise: mov r8, rdx followed by
        xor edx, edx made the divisor zero. The fix is the same one a compiler
        does -- spilling the aliased value before the store. A spill into a
        named register can in turn invalidate another expression that already
        reads that named register, so dependents are frozen recursively.
        """
        out: List[Stmt] = []
        keys = {var.key}
        done: Set[str] = set()
        for reg, expr in list(self.regs.items()):
            if reg == skip or reg in self.materialize or canon_reg(reg) != reg:
                continue
            if expr is None or not self._mentions(expr, keys):
                continue
            self._freeze_reg_value(reg, expr, out, done, skip)
        for i, expr in enumerate(self.x87):
            self.x87[i] = self._pin_if_mentions(expr, var.key, out)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions(a, var.key, out),
                        self._pin_if_mentions(b, var.key, out))
        self.carry = self._pin_if_mentions(self.carry, var.key, out)
        self.overflow = self._pin_if_mentions(self.overflow, var.key, out)
        self.x87_sw = self._pin_if_mentions(self.x87_sw, var.key, out)
        return out

    def _store_reg_value(self, reg: str, value: Expr) -> List[Stmt]:
        """Set a register the instruction writes implicitly (div, mul, cdq).

        A materialised register is a variable, so the result has to become an
        assignment: writing it into self.regs alone was lost at the next read.
        """
        value = self._simplify(value)
        if reg in self.materialize:
            var = self._reg_var(reg)
            pre = self._snapshot_dependents(var, reg)
            self.regs[reg] = var
            return pre + [Assign(dst=var, src=value)]
        self.regs[reg] = value
        return []

    def _read_reg(self, name: str, width: int) -> Expr:
        """Current value of a register, as an expression of the right width."""
        name = canon_reg(name)
        if name.startswith("XMM"):
            known = self.regs.get(name)
            return known if known is not None else self._xmm_var(name)
        if self._frame_array_size and name in ("RBP", "EBP") and self.uses_fp \
                and not self._rbp_mutated:
            return self._frame_ptr_expr(self.fp_off)
        if self._frame_array_size and name in ("RSP", "ESP") \
                and self.rsp_rel is not None:
            return self._frame_ptr_expr(self.rsp_rel)
        if name in self.regs:
            return self.regs[name]
        if name in self.materialize:
            var = self._reg_var(name)
            self.regs[name] = var
            return var
        if name in self._arg_regs and name != "RAX":
            idx = self._arg_slot.get(name)
            if idx is not None and idx < self.abi.capacity and name not in self._arg_written:
                var = self._param(idx)
                self.regs[name] = var
                return var
            if (idx is not None and idx < self.abi.capacity and width < 64
                    and self._last_write.get(name, -1) > self._cur_addr):
                return Cast(arg=self._param(idx), width=width, signed=False)
        var = Var(key=f"reg:{name}", name=name.lower(), width=width)
        self.regs[name] = var
        return var

    def _scan_first_writes(self, cfg) -> Dict[str, int]:
        """Lowest address that writes each register, ignoring reads and branches."""
        no_write = CMP_MNEMS | JCC_MNEMS | {"test", "jmp", "call", "push", "pop", "nop",
                                            "ret", "leave", "endbr64", "endbr32", "cld",
                                            "std", "ud2", "int3", "hlt"}
        out: Dict[str, int] = {}
        for va in cfg.order:
            for insn in cfg.blocks[va].insns:
                if not insn.ops or insn.ops[0].kind != "reg":
                    continue
                if self._mnem(insn) in no_write:
                    continue
                reg = canon_reg(insn.ops[0].reg)
                if len(insn.ops) == 2 and insn.ops[1].kind == "reg" \
                        and self._mnem(insn) in ("mov", "movabs") \
                        and canon_reg(insn.ops[1].reg) == reg:
                    continue
                if reg not in out or insn.addr < out[reg]:
                    out[reg] = insn.addr
        return out

    def _param(self, idx: int) -> Var:
        """The argument variable for slot idx, created once.

        Callers take idx from _assign_arg_slots and check it against
        Abi.capacity first, so a register outside the convention's table can
        never be printed as a parameter that does not exist.
        """
        self.params_used.add(idx)
        var = self.regvars.get(f"arg:{idx}")
        if var is None:
            var = Var(key=f"arg:{idx}", name=f"a{idx + 1}", width=64, is_param=True)
            self.regvars[f"arg:{idx}"] = var
        return var

    def _first_xmm_is_read(self, reg: str) -> bool:
        """Does the earliest instruction touching reg read it rather than write it?"""
        return self._first_xmm_read_pos(reg) is not None

    def _xmm_arg_index(self, name: str) -> Optional[int]:
        """Parameter slot an SSE register stands for, or None when unknown.

        Both conventions are resolved in _assign_arg_slots; this is only the
        bounds-checked lookup, so a slot beyond the register capacity never
        becomes a7/a15.
        """
        idx = self._arg_slot.get(name)
        if idx is None or idx >= self.abi.capacity:
            return None
        return idx

    def _float_param(self, idx: int, width: int) -> Var:
        """Seed a float/double argument that arrives in xmm<idx>."""
        self.params_used.add(idx)
        if width not in (32, 64):
            width = 32
        var = Var(key=f"argf:{idx}", name=f"a{idx + 1}", width=width, is_param=True)
        self.float_params[idx] = width
        return var

    def _note_write(self, reg: str, width: int) -> None:
        """Remember where the return registers were last written, and how wide."""
        canon = canon_reg(reg)
        if canon == "RAX" and self._cur_addr in self._canary_addrs:
            return
        self._write_at[canon] = self._cur_addr
        if canon.startswith("XMM"):
            self._xmm_reg_widths[canon] = width
        if canon == "XMM0":
            self._xmm0_width = width

    def _return_value(self) -> Optional[Expr]:
        """Expression the current ret really hands back."""
        if self.x87_enabled:
            top = self._x87_top(0)
            if top is not None and self._x87_write_at > self._write_at.get("RAX", -1):
                self._x87_return = True
                return top
        width = self._fp_return_width()
        if width:
            var = self.regs.get("XMM0")
            if not isinstance(var, Var) or var.is_param or var.key.startswith("reg:"):
                var = self._xmm_var("XMM0")
            return Load(addr=AddrOf(target=var), width=width, fp=True)
        tmp128 = getattr(self, "_ret128_tmp", None)
        if tmp128 is not None:
            lo = self.regs.get("RAX")
            hi = self.regs.get("RDX")
            if (isinstance(lo, Cast) and lo.arg is tmp128
                    and isinstance(hi, Cast) and hi.width == 64
                    and isinstance(hi.arg, Binary) and hi.arg.op == ">>"
                    and hi.arg.left is tmp128):
                return tmp128
        if getattr(self.fn, "name", "") in HELPER_RET128:
            lo = self.regs.get("RAX")
            hi = self.regs.get("RDX")
            if lo is None:
                lo = self._read_reg("RAX", 64)
            if hi is None:
                hi = self._read_reg("RDX", 64)
            wide = Binary("|", Binary("<<", Cast(arg=hi, width=128, signed=False),
                                      Const(64, 128), 128),
                          Cast(arg=lo, width=128, signed=False), 128)
            return self._simplify(wide)
        return self.regs.get("RAX")

    def _fp_return_width(self) -> Optional[int]:
        """32/64 when the last scalar xmm0 write came after the last write to rax."""
        if self._xmm0_width not in (32, 64):
            return None
        if self._write_at.get("XMM0", -1) <= self._write_at.get("RAX", -1):
            return None
        return self._xmm0_width

    def _address_of(self, mem: Optional[MemRef], insn: Insn,
                    fp_width: Optional[int] = None) -> Optional[Expr]:
        """Address expression for a memory operand: stack slot, global or computed."""
        if mem is None:
            return None
        base = mem.base
        if base in ("RBP", "EBP") and not self.uses_fp and mem.disp > 0 \
                and not self._frame_array_size:
            self.uses_fp = True

        if base in ("RSP", "ESP") or (base in ("RBP", "EBP") and self.uses_fp
                                      and not self._rbp_mutated):
            if mem.index and self._frame_array_size:
                return self._frame_address_expr(mem)
            m = (insn.mnem or "").lower()
            is_read: Optional[bool] = None
            for i, op in enumerate(insn.ops):
                if op.kind == "mem" and op.mem is mem:
                    if m == "lea":
                        is_read = None
                    elif m in X87_MEM_WRITE:
                        is_read = False
                    elif m in X87_MEM_READ:
                        is_read = True
                    elif i == 0 and m not in CMP_MNEMS and m not in ("test", "push"):
                        is_read = False
                    else:
                        is_read = True
                    break
            return self._get_stack_var(mem, mem.width, is_read=is_read,
                                       fp_width=fp_width)

        if base == "RIP":
            return self._global(insn.end + mem.disp)

        if not base and not mem.index:
            return self._global(mem.disp & 0xFFFFFFFF if self.bits == 32 else mem.disp)

        parts: List[Expr] = []
        if base:
            parts.append(self._read_reg(base, 64))
        if mem.index:
            idx = self._read_reg(mem.index, 64)
            if mem.scale != 1:
                idx = Binary("*", idx, Const(mem.scale), 64)
            parts.append(idx)
        addr: Expr = parts[0] if parts else Const(0)
        for p in parts[1:]:
            addr = Binary("+", addr, p, 64)
        if mem.disp:
            if mem.disp < 0:
                addr = Binary("-", addr, Const(-mem.disp, 64), 64)
            else:
                addr = Binary("+", addr, Const(mem.disp), 64)
        if self._is_stack_var(addr):
            addr = Cast(arg=addr, width=64, signed=False)
        return addr

    def _get_stack_var(self, mem: MemRef, width_bits: int,
                       is_read: Optional[bool] = None,
                       fp_width: Optional[int] = None) -> Var:
        """Variable for a stack slot, promoted to an argument on first read.

        An rbp frame has fixed positive offsets above the saved frame pointer
        and return address. A leaf function without rbp instead uses the
        entry-relative rsp_rel to recover the same slots, but only while the
        instruction stream is linear and still inside the argument window. In
        both cases a slot is promoted when the first access is a read, matching
        the register rule; a slot written first is a local or a parameter spill
        and stays a local. fp_width marks a scalar floating-point access so
        the promoted parameter can be typed as float or double.

        Promotion stops after MAX_STACK_PARAM_SLOTS slots. A read far above
        the incoming window is a local inside a very large frame, not argument
        number 32765: without the cap one 357-instruction function in
        big_o0.dll recovered 32,797 parameters and the emitted file could not
        be compiled at all.
        """
        disp = mem.disp
        if mem.base in ("RBP", "EBP"):
            off = disp + self.fp_off
        else:
            off = (self.rsp_rel or 0) + disp
        key = f"stk:{off}"
        var = self.stackvars.get(key)
        if var is None:
            var = Var(key=key, name=f"v_{abs(off):x}", width=width_bits or 64)
            self.stackvars[key] = var
        if (fp_width is not None and fp_width > 64) or (width_bits or 0) > 64:
            var.width = max(var.width, 80)
            self._fp_slot_keys.add(key)
        elif width_bits in (8, 16, 32, 64):
            var.width = max(var.width, width_bits)
        first_access = off not in self._stack_access
        if is_read is not None:
            self._stack_access.setdefault(off, is_read)
            if first_access and fp_width in (32, 64):
                self._stack_fp[off] = fp_width
        start = self._stack_arg_start(mem)
        if (self._stack_access.get(off) is True and start is not None
                and off >= start
                and (off - start) % self.abi.stack_slot_size == 0):
            fp = self._stack_fp.get(off)
            slot = (off - start) // self.abi.stack_slot_size
            if slot >= MAX_STACK_PARAM_SLOTS:
                return var
            if self.abi.name == "win64":
                self._mark_stack_param(var, 4 + slot, width_bits, fp)
            else:
                self._stack_arg_offsets.add(off)
                var.is_param = True
        return var

    def _stack_arg_start(self, mem: MemRef) -> Optional[int]:
        """Offset of the first incoming stack slot for this memory base.

        An rbp frame uses the fixed after-frame offset. An rsp-only leaf uses
        the entry-relative rsp_rel and is accepted only in the first 16
        instructions, where incoming arguments are actually read; a block
        reached across a control-flow edge has no trustworthy rsp delta and is
        rejected rather than guessed.
        """
        if mem.base in ("RBP", "EBP"):
            if not self.uses_fp:
                return None
            return self.abi.stack_arg_start_rbp
        if mem.base in ("RSP", "ESP"):
            if self.uses_fp or not self._rsp_valid or self._insn_pos > 16:
                return None
            return self.abi.stack_arg_start_rsp
        return None

    def _mark_stack_param(self, var: Var, slot: int, width_bits: int,
                          fp_width: Optional[int] = None) -> None:
        """Name and register one incoming stack argument slot."""
        var.is_param = True
        var.name = f"a{slot + 1}"
        var.key = f"stk:{slot}"
        self.params_used.add(slot)
        if width_bits:
            self._stack_param_widths[slot] = width_bits
        if fp_width in (32, 64):
            self._stack_param_fp[slot] = fp_width
            var.width = fp_width

    def _finalize_stack_args(self) -> None:
        """Assign SysV stack slots after all register arguments are known.

        Win64 stack arguments start at the fifth slot regardless of how many
        registers the function actually reads, so they are numbered during the
        lift. SysV has no shadow space and its stack arguments continue after
        the registers actually used, which can only be counted at the end.
        """
        if not self._stack_arg_offsets:
            return
        base = max(self.params_used) + 1 if self.params_used else 0
        for k, off in enumerate(sorted(self._stack_arg_offsets)):
            var = self.stackvars.get(f"stk:{off}")
            if var is None:
                continue
            self._mark_stack_param(var, base + k, var.width,
                                   self._stack_fp.get(off))
        self._stack_note = ("note: stack argument numbering is heuristic; "
                            "some register args may be unused")

    def _global(self, addr: int) -> Global:
        """Global expression for an address, created on first use."""
        g = self.globals.get(addr)
        if g is not None:
            return g
        imp = self.image.imports.get(addr)
        if imp is not None:
            name = "x_imp_" + c_ident(imp.name, "", "g_")
        else:
            name = c_ident(self.image.name_at(addr) or "", "", "g_")
        g = Global(addr=addr, name=name, is_string=self._looks_like_string(addr),
                   is_code=bool(self.image.is_executable(addr)))
        self.globals[addr] = g
        return g

    def _mem_absolute(self, mem: Optional[MemRef], insn: Insn) -> Optional[int]:
        """Absolute address of a memory operand, when it has one."""
        if mem is None:
            return None
        if mem.base == "RIP":
            return insn.end + mem.disp
        if not mem.base and not mem.index:
            return mem.disp
        return None

    def _looks_like_string(self, addr: int) -> bool:
        """Heuristic: do the bytes at this address read as ASCII text?"""
        raw = self.image.read(addr, 8)
        if not raw:
            return False
        return sum(1 for b in raw if 0x20 <= b < 0x7F) >= 6

    @staticmethod
    def _expr_is_fp(e: Optional[Expr]) -> bool:
        """True for a comparison/expression over floating-point values."""
        if e is None:
            return False
        if getattr(e, "fp", False):
            return True
        if isinstance(e, Load):
            return bool(e.fp)
        if isinstance(e, Call):
            return e.target in ("br_f32_bits", "br_f64_bits", "br_f80_bits")
        if isinstance(e, Binary):
            return Lifter._expr_is_fp(e.left) or Lifter._expr_is_fp(e.right)
        if isinstance(e, Unary):
            return Lifter._expr_is_fp(e.arg)
        if isinstance(e, Cast):
            return bool(e.fp) or Lifter._expr_is_fp(e.arg)
        if isinstance(e, Select):
            return (getattr(e, "fp", False) or Lifter._expr_is_fp(e.a)
                    or Lifter._expr_is_fp(e.b))
        return False

    def _simplify(self, e: Optional[Expr]) -> Optional[Expr]:
        """Fold constants and drop identities such as x + 0."""
        if e is None:
            return None
        if isinstance(e, Binary):
            e.left = self._simplify(e.left)
            e.right = self._simplify(e.right)
            if isinstance(e.left, Const) and isinstance(e.right, Const):
                return self._fold(e)
            r = e.right
            if e.op in ("+", "-") and isinstance(r, Const) and r.value == 0:
                return e.left
            if e.op == "+" and isinstance(r, Const) and r.value < 0:
                e.op = "-"
                e.right = Const(-r.value, r.width)
            if e.op == "*" and isinstance(r, Const) and r.value == 1:
                return e.left
            if e.op in ("<<", ">>") and isinstance(r, Const) and r.value == 0:
                return e.left
            if e.op == "^" and e.left == e.right:
                return Const(0, e.width)
            if e.op == "&" and isinstance(r, Const) and r.value == 0:
                return Const(0, e.width)
            if e.op in ("&", "|") and e.left == e.right:
                return e.left
            if e.op == "-" and e.left == e.right:
                return Const(0, e.width)
            if e.op in ("==", "!=", "<", ">", "<=", ">=") and e.left == e.right \
                    and not self._expr_is_fp(e):
                return Const(1 if e.op in ("==", "<=", ">=") else 0, e.width)
            if e.op in ("==", "!=") and isinstance(e.right, Const) and e.right.value == 0 \
                    and isinstance(e.left, Binary) and e.left.op in COMPARE_OPS \
                    and not self._expr_is_fp(e.left):
                inv = {">": "<=", ">=": "<", "<": ">=", "<=": ">",
                       "==": "!=", "!=": "=="}[e.left.op]
                if e.op == "==":
                    return Binary(inv, e.left.left, e.left.right, e.left.width)
                return e.left
        elif isinstance(e, Cast):
            e.arg = self._simplify(e.arg)
            if isinstance(e.arg, Const) and not e.fp:
                src_w = e.arg.width or e.width or 64
                v = e.arg.value & ((1 << max(src_w, 1)) - 1)
                if (e.signed and not e.fp and src_w < e.width
                        and (v & (1 << (src_w - 1)))):
                    v -= 1 << src_w
                return Const(v & ((1 << e.width) - 1), e.width)
        elif isinstance(e, Unary):
            e.arg = self._simplify(e.arg)
            if isinstance(e.arg, Const):
                return Const(-e.arg.value, e.width) if e.op == "-" \
                    else Const(~e.arg.value, e.width)
        elif isinstance(e, Load):
            e.addr = self._simplify(e.addr)
        return e

    def _fold(self, e: Binary) -> Expr:
        """Evaluate a binary operation whose operands are both constants."""
        a, b = e.left.value, e.right.value
        try:
            ops = {
                "+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
                "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
                "<<": lambda: a << b, ">>": lambda: a >> b,
                "/": lambda: a // b if b else 0, "%": lambda: a % b if b else 0,
            }
            if e.op in ops:
                val = ops[e.op]()
                return Const(val & ((1 << min(e.width, 64)) - 1), e.width)
        except Exception:
            pass
        return e

    def _prune_dead_temps(self, lifted: Dict[int, LiftedBlock]) -> None:
        """Drop temporary assignments whose value no branch or return reads.

        Snapshotting pending flags and register aliases before a materialised
        store may pin a condition that the following branch never uses, for
        example the carry and overflow forms of a cmp consumed by jne.
        Unused temporaries both bloat the output and fail -Wunused-but-set-
        variable under the compile gate, so remove assignments to temps that no
        remaining expression reads. Expressions containing a call are kept
        because dropping them could drop the call.
        """
        changed = True
        while changed:
            changed = False
            used: Set[str] = set()

            def note(e: Optional[Expr]) -> None:
                for node in walk_expr(e):
                    if isinstance(node, Var):
                        used.add(node.key)

            for lb in lifted.values():
                note(lb.cond)
                for s in lb.stmts:
                    if isinstance(s, Assign):
                        if not isinstance(s.dst, Var):
                            note(s.dst)
                        note(s.src)
                    elif isinstance(s, Return):
                        note(s.value)
                    elif isinstance(s, CallStmt):
                        note(s.call)
                    elif isinstance(s, Switch):
                        note(s.value)
                        for _vals, body in s.cases or []:
                            for inner in body:
                                if isinstance(inner, Assign):
                                    note(inner.src)
                                elif isinstance(inner, CallStmt):
                                    note(inner.call)
            for lb in lifted.values():
                kept: List[Stmt] = []
                for s in lb.stmts:
                    if (isinstance(s, Assign) and isinstance(s.dst, Var)
                            and s.dst.key.startswith("t:")
                            and s.dst.key not in used
                            and not any(isinstance(n, Call)
                                        for n in walk_expr(s.src))):
                        changed = True
                        continue
                    kept.append(s)
                lb.stmts = kept

    def _cleanup(self, stmts: List[Stmt]) -> List[Stmt]:
        """Drop self-assignments, repeated writes and unreachable second returns."""
        out: List[Stmt] = []
        for s in stmts:
            if isinstance(s, Return) and out and isinstance(out[-1], Return):
                continue
            if isinstance(s, Assign):
                if s.dst == s.src:
                    continue
                if out and isinstance(out[-1], Assign) and out[-1].dst == s.dst:
                    if not self._reads(out[-1].src, s.dst) and not self._reads(s.src, s.dst):
                        out[-1] = s
                        continue
            out.append(s)
        return out

    def _reads(self, e: Optional[Expr], target: Expr) -> bool:
        """True when the expression contains this exact sub-expression."""
        return any(node == target for node in walk_expr(e))

    MAX_EXPR_NODES = 96

    @staticmethod
    def _children(e: Expr) -> List[Optional[Expr]]:
        """Direct sub-expressions of a node."""
        if isinstance(e, (Unary, Cast)):
            return [e.arg]
        if isinstance(e, Binary):
            return [e.left, e.right]
        if isinstance(e, AddrOf):
            return [e.target]
        if isinstance(e, Load):
            return [e.addr]
        if isinstance(e, Select):
            return [e.cond, e.a, e.b]
        if isinstance(e, Call):
            return list(e.args)
        return []

    def _node_size(self, e: Optional[Expr], memo: Optional[Dict[int, int]] = None,
                   cap: int = 0) -> int:
        """
        Printed size of an expression: shared subterms count once per use, so
        x * k + (x >> 2) costs more than x even though both point at the same
        object. Iterative on purpose -- these trees get deep. With cap set the
        walk stops as soon as the value is already too big, which is the only
        thing the caller wants to know.
        """
        memo = {} if memo is None else memo
        limit = cap or 0
        stack: List[Tuple[Expr, bool]] = [(e, False)] if e is not None else []
        while stack:
            node, expanded = stack.pop()
            if node is None or id(node) in memo:
                continue
            if expanded:
                total = 1
                for c in self._children(node):
                    if c is not None:
                        total += memo.get(id(c), 1)
                memo[id(node)] = total
                if limit and total > limit:
                    return total
            else:
                stack.append((node, True))
                for c in self._children(node):
                    if c is not None and id(c) not in memo:
                        stack.append((c, False))
        return memo.get(id(e), 0) if e is not None else 0

    def _spill(self, value: Optional[Expr], out: List[Stmt], width: int) -> Optional[Expr]:
        """Park an oversized value in a temporary and hand back the temporary."""
        if value is None or isinstance(value, (Const, Var, Global)):
            return value
        if self._node_size(value, cap=self.MAX_EXPR_NODES) <= self.MAX_EXPR_NODES:
            return value
        self._tmp_seq += 1
        var = Var(key=f"t:{self._tmp_seq}", name=f"t{self._tmp_seq}", width=width or 64)
        out.append(Assign(dst=var, src=value))
        return var

    def _spill_registers(self, regs: List[str], out: List[Stmt]) -> List[Stmt]:
        """Same budget for the values that only live in the register model."""
        for reg in regs:
            val = self.regs.get(reg)
            if not isinstance(val, (Binary, Cast, Call, Select, Unary, Load)):
                continue
            if self._node_size(val, cap=self.MAX_EXPR_NODES) <= self.MAX_EXPR_NODES:
                continue
            self._tmp_seq += 1
            var = Var(key=f"t:{self._tmp_seq}", name=f"t{self._tmp_seq}",
                      width=(128 if reg.startswith("XMM") else (val.width or 64)))
            out.append(Assign(dst=var, src=val))
            self.regs[reg] = var
        return out




