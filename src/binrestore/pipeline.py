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
from .emit import annotate_string_comments
from .lang import render
from .funcs import DiscoveryTimeout, Function, FunctionFinder
from .ir import (
    AddrOf, Assign, Binary, Call, CallStmt, Cast, Comment, For, Global, If,
    Load, Return, Select, Stmt, Switch, Unary, While, walk_expr,
)
from .lift import Lifter, LiftedFunction, UnmodeledInstruction
from .loader import Image, load
from .naming import c_ident, rename_locals
from .opt import (
    annotate_undefined_reads, const_copy_prop, fix_unsigned_guards,
    prune_dead_stores, simplify_casts,
)
from .structurize import Structurer
from .storage import materialized_bytes


@dataclass
class DataRef:
    addr: int
    name: str
    access: str
    text: str = ""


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
    data_refs: List[DataRef] = field(default_factory=list)
    timed_out: bool = False
    error: str = ""


class Decompiler:
    def __init__(self, path: str, mode: str = "auto", base: int = 0x1000,
                 bits: int = 64, arch: str = "x64", max_funcs: int = 4000,
                 abi: str = "auto", lang: str = "c", strict_pe: bool = False):
        """Load the image and build the disassembler and function finder."""
        self.image: Image = load(path, mode=mode, base=base, bits=bits, arch=arch,
                                 strict_pe=strict_pe)
        self.image.display_globals = self._build_display_globals()
        self._data_anchors = self._build_data_anchors()
        self.dis = Disassembler(self.image)
        self.finder = FunctionFinder(self.image, self.dis)
        self.functions: List[Function] = []
        self.max_funcs = max_funcs
        self.abi = abi
        self.lang = lang
        self.analyze_time = 0.0
        self._data_xrefs: Optional[Dict[int, Dict[str, List[str]]]] = None
        self.code_map: Dict[str, List] = {"overlapping_code": [], "data": [],
                                          "sharedtail": [], "anchor": []}
        self.branch_overlaps: List[Tuple[int, int]] = []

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
                self.image.display_strings[addr] = _text
        return out

    def _build_data_anchors(self) -> List[Tuple[int, int, str]]:
        """Known data object ranges: data symbols and display strings."""
        anchors: Dict[int, Tuple[int, str]] = {}
        for addr, name in sorted(self.image.symbols.items()):
            sec = self.image.section_of(addr)
            if sec is None or sec.executable:
                continue
            blob, _ = materialized_bytes(self.image, addr, name)
            if blob:
                clean = c_ident(name, "", "g_") or f"g_{addr:x}"
                anchors[addr] = (addr + len(blob), clean)
        for addr in sorted(self.image.display_strings):
            if addr in anchors:
                continue
            blob, _ = materialized_bytes(self.image, addr, f"g_{addr:x}")
            if blob:
                anchors[addr] = (addr + len(blob), f"g_{addr:x}")
        return sorted((start, end, name)
                      for start, (end, name) in anchors.items())

    def global_alias_map(self, names: Dict[int, str]) -> Dict[int, Tuple[str, int]]:
        """Map interior data addresses to their containing object plus offset.

        Code sometimes references a field inside a global object directly by
        its own address while another function (or pointer table) references
        the whole object. Separate materializations would not alias, so the
        interior name is redirected to the containing object with byte offset.
        Candidate bases are known data symbols, display strings, and the lifted
        globals themselves.
        """
        candidates: List[Tuple[int, int, str]] = []
        for addr, raw in sorted(names.items()):
            blob, _ = materialized_bytes(self.image, addr, raw)
            if blob:
                candidates.append((addr, addr + len(blob), raw))
        kept: List[Tuple[int, int, str]] = []
        for base, end, raw in candidates:
            if any(old_base < base < old_end
                   for old_base, old_end, _ in kept):
                continue
            kept.append((base, end, raw))
        entries = list(self._data_anchors) + kept
        entries.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        out: Dict[int, Tuple[str, int]] = {}
        for addr in names:
            best = None
            for base, end, raw in reversed(entries):
                if base >= addr:
                    continue
                if addr - base > 4096:
                    break
                if addr < end:
                    best = (base, end, raw)
                    break
            if best is not None:
                out[addr] = (best[2], addr - best[0])
        return out

    def _global_aliases_for(self, lifted: LiftedFunction) -> Dict[int, Tuple[str, int]]:
        """Alias map restricted to globals referenced by one lifted function."""
        names = {addr: (g.name or f"g_{addr:x}")
                 for addr, g in lifted.globals.items()}
        return self.global_alias_map(names)

    def apply_global_aliases(self, results, annotate_asm: bool = False,
                             string_comments: bool = False) -> bool:
        """Re-render results with one alias map shared by the whole output set."""
        names: Dict[int, str] = {}
        for r in results:
            lifted = getattr(r, "lifted", None)
            if lifted is None:
                continue
            for addr, g in lifted.globals.items():
                names.setdefault(addr, g.name or f"g_{addr:x}")
        if not names:
            return False
        shared = self.global_alias_map(names)
        changed = False
        for r in results:
            lifted = getattr(r, "lifted", None)
            if lifted is None:
                continue
            local = {addr: shared[addr] for addr in lifted.globals
                     if addr in shared}
            if local == self._global_aliases_for(lifted):
                continue
            r.code = render(
                lifted, r.body, params=r.params, annotate_asm=annotate_asm,
                lang=self.lang, display_globals=self.image.display_globals,
                global_aliases=local)
            if string_comments:
                r.code = annotate_string_comments(
                    r.code, self.image.display_globals,
                    self.image.display_strings,
                    "#" if (self.lang or "c").lower() == "py" else "//")
            changed = True
        return changed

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

    def analyze(self, timeout: float | None = None,
                prologue: bool = True) -> List[Function]:
        """Run function discovery and remember how long it took.

        timeout is a wall-clock budget for discovery itself, which on a
        hundred-megabyte blob can cost more than every later stage together.
        Once it is spent the scan stops with DiscoveryTimeout instead of
        continuing quietly and only honouring the budget during lifting.

        A scan that gave up has already claimed addresses it never finished
        reading, so the finder is replaced before the exception leaves. Without
        that, a second analyze() on the same instance would walk a half-claimed
        image and report a fraction of the functions.
        """
        t0 = time.time()
        self.finder.deadline = (t0 + timeout) if timeout else None
        try:
            self.functions = self.finder.discover(max_funcs=self.max_funcs,
                                                  prologue=prologue)
        except DiscoveryTimeout:
            self.functions = []
            self.finder = FunctionFinder(self.image, self.dis)
            raise
        finally:
            self.finder.deadline = None
        self.analyze_time = time.time() - t0
        self._data_xrefs = None
        self.code_map = {
            "overlapping_code": [{"kind": "walk", "addr": addr, "owner": owner,
                                  "function": start}
                                 for addr, owner, start in self.finder.overlaps],
            "data": [{"addr": addr, "reason": reason}
                     for addr, reason in self.finder.data_hits
                     if reason != "anchor-boundary"],
            "anchor": [{"addr": addr, "reason": reason}
                       for addr, reason in self.finder.data_hits
                       if reason == "anchor-boundary"],
            "sharedtail": [{"addr": addr, "owner": owner, "lo": lo, "hi": hi}
                           for addr, owner, lo, hi in self.finder.sharedtail],
        }
        self.branch_overlaps = []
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
                  strict: bool = False,
                  string_comments: bool = False,
                  opt_copy_prop: bool = False) -> DecompiledFunction:
        """Decompile one function: CFG, lift, structure, rename, emit."""
        if getattr(fn, "truncated", False):
            raise RuntimeError(
                f"function scan truncated after {len(fn.insns)} instructions "
                "without a terminator; the function is larger than the "
                "discovery limit or the code does not end")
        t0 = time.time()
        deadline = (time.monotonic() + timeout) if timeout else None
        cfg = CFG(self.image, self.dis)
        cfg.build(fn)
        if cfg.overlapping:
            self.branch_overlaps.extend(cfg.overlapping)
        try:
            lifted = Lifter(self.image, self.dis, self.image.bits,
                            strict=strict, abi=self.abi,
                            deadline=deadline,
                            x87=(self.lang or "c").lower() == "c").lift_function(fn, cfg)
        except TimeoutError as exc:
            note = (f"/* {fn.name} @ 0x{fn.start:x}: {exc}; "
                    "body omitted to keep the output valid */")
            return DecompiledFunction(
                fn=fn, cfg=cfg, lifted=None, body=[Comment(text=str(exc))],
                code=note, elapsed=time.time() - t0, timed_out=True)
        structurer = Structurer(lifted, deadline=deadline)
        body = structurer.run()
        if lifted.stack_note:
            body.insert(0, Comment(lifted.stack_note))
        rename_locals(lifted, body)
        prune_dead_stores(body)
        fix_unsigned_guards(body)
        if opt_copy_prop:
            const_copy_prop(body)
        simplify_casts(body)
        annotate_undefined_reads(body)

        params = max(lifted.params_used) + 1 if lifted.params_used else 0
        code = render(lifted, body, params=params, annotate_asm=annotate_asm,
                      lang=self.lang, display_globals=self.image.display_globals,
                      global_aliases=self._global_aliases_for(lifted))
        if string_comments:
            code = annotate_string_comments(
                code, self.image.display_globals, self.image.display_strings,
                "#" if (self.lang or "c").lower() == "py" else "//")
        calls = sorted({c.target for c in self._calls(body) if c.target})
        return DecompiledFunction(
            fn=fn, cfg=cfg, lifted=lifted, body=body, code=code,
            params=params, elapsed=time.time() - t0, abi=lifted.abi_name,
            abi_debug=lifted.abi_debug,
            calls=calls, unmodeled=list(lifted.unmodeled),
            data_refs=self._function_data_refs(body),
            timed_out=structurer.truncated,
        )

    def decompile_all(self, limit: int = 20, min_size: int = 16,
                      annotate_asm: bool = False,
                      timeout: float | None = None,
                      strict: bool = False,
                      opt_copy_prop: bool = False) -> List[DecompiledFunction]:
        """Decompile every function above the size floor, recording per-function errors."""
        out: List[DecompiledFunction] = []
        for fn in self.functions:
            if fn.kind == "thunk" or fn.size < min_size:
                continue
            try:
                out.append(self.decompile(fn, annotate_asm=annotate_asm,
                                          timeout=timeout, strict=strict,
                                          opt_copy_prop=opt_copy_prop))
            except UnmodeledInstruction:
                raise
            except Exception as exc:
                out.append(DecompiledFunction(
                    fn=fn, cfg=CFG(self.image, self.dis), lifted=None,
                    body=[], code=f"/* decompilation failed: {exc} */",
                    error=str(exc) or exc.__class__.__name__,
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

    def _function_data_refs(self, body: List[Stmt]) -> List[DataRef]:
        """Direct globals touched by one function, in address order."""
        reads: set = set()
        writes: set = set()
        self._scan_stmts(body, reads, writes)
        out: List[DataRef] = []
        for addr in sorted(reads | writes):
            if not self._mapped_data(addr):
                continue
            raw = f"g_{addr:x}"
            access = "read/write" if (addr in reads and addr in writes) else (
                "write" if addr in writes else "read")
            out.append(DataRef(
                addr=addr,
                name=self.image.display_globals.get(raw, raw),
                access=access,
                text=self.image.display_strings.get(addr, ""),
            ))
        return out

    def data_xrefs(self) -> Dict[int, Dict[str, List[str]]]:
        """Direct global reads and writes, keyed by the data address.

        Only Global nodes produced by the lifter are considered. An indirect
        access through a computed pointer is therefore absent by construction;
        the index deliberately prefers a missing reference over a guessed one.
        """
        if self._data_xrefs is not None:
            return self._data_xrefs
        index: Dict[int, Dict[str, List[str]]] = {}
        for fn in self.functions:
            try:
                result = self.decompile(fn)
            except Exception:
                continue
            reads: set = set()
            writes: set = set()
            self._scan_stmts(result.body, reads, writes)
            label = fn.display_name or fn.name
            for addr in reads:
                if not self._mapped_data(addr):
                    continue
                entry = index.setdefault(addr, {"reads": [], "writes": []})
                if label not in entry["reads"]:
                    entry["reads"].append(label)
            for addr in writes:
                if not self._mapped_data(addr):
                    continue
                entry = index.setdefault(addr, {"reads": [], "writes": []})
                if label not in entry["writes"]:
                    entry["writes"].append(label)
        for entry in index.values():
            entry["reads"].sort()
            entry["writes"].sort()
        self._data_xrefs = index
        return index

    def _mapped_data(self, addr: int) -> bool:
        """True for a mapped data address; stack/TEB offsets are not globals."""
        section = self.image.section_of(addr)
        return bool(section and not section.executable) or addr in self.image.imports

    @classmethod
    def _scan_stmts(cls, stmts: List[Stmt], reads: set, writes: set) -> None:
        """Collect direct global addresses from one statement tree."""
        for stmt in stmts:
            if isinstance(stmt, Assign):
                dst = stmt.dst
                if isinstance(dst, Global):
                    cls._add_global(dst, writes)
                elif isinstance(dst, Load) and isinstance(dst.addr, Global):
                    cls._add_global(dst.addr, writes)
                else:
                    cls._scan_expr(dst, reads, writes)
                cls._scan_expr(stmt.src, reads, writes)
            elif isinstance(stmt, CallStmt):
                cls._scan_expr(stmt.call, reads, writes)
            elif isinstance(stmt, Return):
                cls._scan_expr(stmt.value, reads, writes)
            elif isinstance(stmt, If):
                cls._scan_expr(stmt.cond, reads, writes)
                cls._scan_stmts(stmt.then_body, reads, writes)
                cls._scan_stmts(stmt.else_body, reads, writes)
            elif isinstance(stmt, While):
                cls._scan_expr(stmt.cond, reads, writes)
                cls._scan_stmts(stmt.body, reads, writes)
            elif isinstance(stmt, For):
                if stmt.init is not None:
                    cls._scan_stmts([stmt.init], reads, writes)
                cls._scan_expr(stmt.cond, reads, writes)
                if stmt.step is not None:
                    cls._scan_stmts([stmt.step], reads, writes)
                cls._scan_stmts(stmt.body, reads, writes)
            elif isinstance(stmt, Switch):
                cls._scan_expr(stmt.value, reads, writes)
                for _values, body in stmt.cases:
                    cls._scan_stmts(body, reads, writes)
                cls._scan_stmts(stmt.default, reads, writes)

    @classmethod
    def _scan_expr(cls, expr, reads: set, writes: set) -> None:
        """Collect direct globals from one expression."""
        if expr is None:
            return
        if isinstance(expr, Global):
            cls._add_global(expr, reads)
            return
        if isinstance(expr, Load):
            if isinstance(expr.addr, Global):
                cls._add_global(expr.addr, reads)
            else:
                cls._scan_expr(expr.addr, reads, writes)
            return
        if isinstance(expr, AddrOf):
            cls._scan_expr(expr.target, reads, writes)
        elif isinstance(expr, Binary):
            cls._scan_expr(expr.left, reads, writes)
            cls._scan_expr(expr.right, reads, writes)
        elif isinstance(expr, Unary):
            cls._scan_expr(expr.arg, reads, writes)
        elif isinstance(expr, Cast):
            cls._scan_expr(expr.arg, reads, writes)
        elif isinstance(expr, Select):
            cls._scan_expr(expr.cond, reads, writes)
            cls._scan_expr(expr.a, reads, writes)
            cls._scan_expr(expr.b, reads, writes)
        elif isinstance(expr, Call):
            for arg in expr.args:
                cls._scan_expr(arg, reads, writes)
            cls._scan_expr(getattr(expr, "target_expr", None), reads, writes)

    @staticmethod
    def _add_global(node: Global, bucket: set) -> None:
        """Record a direct data address, never an executable one."""
        if not node.is_code:
            bucket.add(node.addr)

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
