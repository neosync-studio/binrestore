"""
binrestore.pipeline
===================
Orchestration: loader -> funcs -> cfg -> lift -> structurize -> naming -> emit.
The public surface is simply "give me a function, return pseudo C".
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .cfg import CFG
from .disasm import Disassembler
from .lang import render
from .funcs import Function, FunctionFinder
from .ir import Assign, Call, CallStmt, Comment, If, Return, Stmt, While, walk_expr
from .lift import Lifter, LiftedFunction, UnmodeledInstruction
from .loader import Image, load
from .naming import rename_locals
from .opt import annotate_undefined_reads, prune_dead_stores, simplify_casts
from .structurize import Structurer


@dataclass
class DecompiledFunction:
    fn: Function
    cfg: CFG
    lifted: LiftedFunction
    body: List[Stmt]
    code: str
    params: int = 0
    elapsed: float = 0.0
    abi: str = ""
    abi_debug: str = ""
    calls: List[str] = field(default_factory=list)
    unmodeled: List[Tuple[int, str, str]] = field(default_factory=list)


class Decompiler:
    def __init__(self, path: str, mode: str = "auto", base: int = 0x1000,
                 bits: int = 64, arch: str = "x64", max_funcs: int = 4000,
                 abi: str = "auto", lang: str = "c"):
        """Load the image and build the disassembler and function finder."""
        self.image: Image = load(path, mode=mode, base=base, bits=bits, arch=arch)
        self.image.display_globals = self._build_display_globals()
        self.dis = Disassembler(self.image)
        self.finder = FunctionFinder(self.image, self.dis)
        self.functions: List[Function] = []
        self.max_funcs = max_funcs
        self.abi = abi
        self.lang = lang
        self.analyze_time = 0.0

    def _build_display_globals(self) -> Dict[str, str]:
        """Map raw global names to read-only string labels for rendering."""
        out: Dict[str, str] = {}
        used: set = set()
        for sec in self.image.sections:
            if sec.executable or sec.writable or not sec.data:
                continue
            name = sec.name.lower()
            if name not in (".rdata", ".rodata") and not name.startswith(
                    (".rdata$", ".rodata$")):
                continue
            for addr, _text, wide in self._string_runs(sec.va, sec.data):
                prefix = "wstr_" if wide else "str_"
                label = f"{prefix}{addr & 0xffff:04x}"
                if label in used:
                    label = f"{prefix}{addr:x}"
                used.add(label)
                out[f"g_{addr:x}"] = label
        return out

    @staticmethod
    def _string_runs(va: int, data: bytes,
                     min_len: int = 4) -> List[Tuple[int, str, bool]]:
        """Zero-terminated printable ASCII and UTF-16LE runs in read-only data."""
        out: List[Tuple[int, str, bool]] = []
        cur = bytearray()
        start = 0
        for i, byte in enumerate(data):
            if 0x20 <= byte < 0x7F:
                if not cur:
                    start = i
                cur.append(byte)
            else:
                if byte == 0 and len(cur) >= min_len:
                    out.append((va + start, cur.decode("ascii", "replace"), False))
                cur = bytearray()

        chars: List[str] = []
        start = 0
        i = 0
        n = len(data)
        while i + 1 < n:
            lo, hi = data[i], data[i + 1]
            if 0x20 <= lo < 0x7F and hi == 0:
                if not chars:
                    start = i
                chars.append(chr(lo))
                i += 2
                continue
            if (len(chars) >= min_len and lo == 0 and hi == 0):
                out.append((va + start, "".join(chars), True))
            chars = []
            i += 1
        return out

    def analyze(self) -> List[Function]:
        """Run function discovery and remember how long it took."""
        t0 = time.time()
        self.functions = self.finder.discover(max_funcs=self.max_funcs)
        self.analyze_time = time.time() - t0
        return self.functions

    def find(self, query: str) -> List[Function]:
        """Look a function up by name or address."""
        q = query.strip().lower()
        if q.startswith("0x"):
            try:
                addr = int(q, 16)
            except ValueError:
                return []
            return [f for f in self.functions
                    if f.start <= addr < max(f.end, f.start + 1)]

        exact = [f for f in self.functions if f.name.lower() == q]
        if exact:
            return exact
        return [f for f in self.functions if q in f.name.lower()]

    def decompile(self, fn: Function, annotate_asm: bool = False,
                  timeout: float | None = None,
                  strict: bool = False) -> DecompiledFunction:
        """Decompile one function: CFG, lift, structure, rename, emit."""
        t0 = time.time()
        cfg = CFG(self.image, self.dis)
        cfg.build(fn)
        lifted = Lifter(self.image, self.dis, self.image.bits,
                        strict=strict, abi=self.abi).lift_function(fn, cfg)
        deadline = (time.monotonic() + timeout) if timeout else None
        body = Structurer(lifted, deadline=deadline).run()
        if lifted.stack_note:
            body.insert(0, Comment(lifted.stack_note))
        rename_locals(lifted, body)
        prune_dead_stores(body)
        simplify_casts(body)
        annotate_undefined_reads(body)

        params = max(lifted.params_used) + 1 if lifted.params_used else 0
        code = render(lifted, body, params=params, annotate_asm=annotate_asm,
                      lang=self.lang, display_globals=self.image.display_globals)
        calls = sorted({c.target for c in self._calls(body) if c.target})
        return DecompiledFunction(
            fn=fn, cfg=cfg, lifted=lifted, body=body, code=code,
            params=params, elapsed=time.time() - t0, abi=lifted.abi_name,
            abi_debug=lifted.abi_debug,
            calls=calls, unmodeled=list(lifted.unmodeled),
        )

    def decompile_all(self, limit: int = 20, min_size: int = 16,
                      annotate_asm: bool = False,
                      timeout: float | None = None,
                      strict: bool = False) -> List[DecompiledFunction]:
        """Decompile every function above the size floor, recording per-function errors."""
        out: List[DecompiledFunction] = []
        for fn in self.functions:
            if fn.kind == "thunk" or fn.size < min_size:
                continue
            try:
                out.append(self.decompile(fn, annotate_asm=annotate_asm,
                                          timeout=timeout, strict=strict))
            except UnmodeledInstruction:
                raise
            except Exception as exc:
                out.append(DecompiledFunction(
                    fn=fn, cfg=CFG(self.image, self.dis), lifted=None,
                    body=[], code=f"/* decompilation failed: {exc} */",
                ))
            if len(out) >= limit:
                break
        return out

    def _calls(self, body: List[Stmt]) -> List[Call]:
        """Every call expression in the body, nested bodies included."""
        out: List[Call] = []

        def visit(e):
            """Collect the calls of a single expression."""
            for n in walk_expr(e):
                if isinstance(n, Call):
                    out.append(n)

        def scan(sts):
            """Walk statements and feed their expressions to visit()."""
            for s in sts:
                if isinstance(s, Assign):
                    visit(s.src)
                    visit(s.dst)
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

        scan(body)
        return out

    def strings(self, min_len: int = 4) -> List[Tuple[int, str]]:
        """Printable strings found in the data sections."""
        out: List[Tuple[int, str]] = []
        for sec in self.image.sections:
            if sec.executable:
                continue
            data = sec.data
            if not data:
                continue
            out.extend(self._ascii_runs(sec.va, data, min_len))
            out.extend(self._wide_runs(sec.va, data, min_len))
        out.sort(key=lambda t: t[0])
        return out

    @staticmethod
    def _ascii_runs(va: int, data: bytes, min_len: int) -> List[Tuple[int, str]]:
        """Printable ASCII runs in one section, with their addresses."""
        out: List[Tuple[int, str]] = []
        cur = bytearray()
        start = 0
        for i, b in enumerate(data):
            if 0x20 <= b < 0x7F:
                if not cur:
                    start = i
                cur.append(b)
            else:
                if len(cur) >= min_len:
                    out.append((va + start, cur.decode("ascii", "replace")))
                cur = bytearray()
        if len(cur) >= min_len:
            out.append((va + start, cur.decode("ascii", "replace")))
        return out

    @staticmethod
    def _wide_runs(va: int, data: bytes, min_len: int) -> List[Tuple[int, str]]:
        """UTF-16LE runs: printable ASCII in the low byte, NUL in the high byte."""
        out: List[Tuple[int, str]] = []
        cur: List[str] = []
        start = 0
        i = 0
        n = len(data)
        while i + 1 < n:
            lo, hi = data[i], data[i + 1]
            if 0x20 <= lo < 0x7F and hi == 0:
                if not cur:
                    start = i
                cur.append(chr(lo))
                i += 2
                continue
            if len(cur) >= min_len:
                out.append((va + start, "".join(cur)))
            cur = []
            i += 1
        if len(cur) >= min_len:
            out.append((va + start, "".join(cur)))
        return out

    def xrefs(self, target: int) -> List[Tuple[int, str]]:
        """Scan executable code for branches, calls or addresses pointing at target."""
        hits: List[Tuple[int, str]] = []
        for fn in self.functions:
            for insn in fn.insns:
                for op in insn.ops:
                    if op.kind == "imm" and op.imm == target:
                        hits.append((insn.addr, f"{insn.mnem} {insn.op_str}"))
                    elif op.kind == "mem" and op.mem:
                        if op.mem.base == "RIP":
                            addr = insn.end + op.mem.disp
                        elif not op.mem.base and not op.mem.index:
                            addr = op.mem.disp
                        else:
                            addr = None
                        if addr == target:
                            hits.append((insn.addr, f"{insn.mnem} {insn.op_str}"))
        return hits
