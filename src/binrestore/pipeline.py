"""
binrestore.pipeline
===================
Orchestration: loader -> funcs -> cfg -> lift -> structurize -> naming -> emit.
The public surface is simply "give me a function, return pseudo C".
"""

from __future__ import annotations

import os
from array import array
from bisect import bisect_left
from collections.abc import Mapping
import re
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
from .lift import Lifter, LiftedFunction, UnmodeledInstruction, UnsupportedStack
from .loader import Image, load
from .naming import c_ident, rename_locals
from .opt import (
    annotate_undefined_reads, const_copy_prop, fix_unsigned_guards,
    inline_single_use_temps,
    prune_dead_stores, simplify_casts,
)
from .progress import heartbeat
from .structurize import Structurer
from .storage import materialized_bytes

_ASCII_RUN_RE = re.compile(rb"(?<![\x20-\x7e])[\x20-\x7e]{4,}\x00")
_WIDE_RUN_RE = re.compile(
    rb"(?<![\x20-\x7e]\x00)(?:[\x20-\x7e]\x00){4,}\x00\x00")
_WIDE32_RUN_RE = re.compile(
    rb"(?<![\x20-\x7e]\x00\x00\x00)"
    rb"(?:[\x20-\x7e]\x00\x00\x00){4,}\x00\x00\x00\x00")


class _DisplayGlobals(Mapping):
    """Lazy map from g_<hex> names to readable string labels.

    Storing hundreds of thousands of key and label strings eagerly cost tens
    of megabytes on symbol-heavy binaries. The label only depends on the
    address and on which address first claimed its low 16 bits for that
    prefix, so it is computed on lookup instead.
    """

    def __init__(self, image, first_low: Dict[int, int]):
        self._image = image
        self._strings = image.display_strings
        self._first_low = first_low

    def _label(self, addr: int) -> str:
        sec = self._image.section_of(addr)
        wide = False
        if sec is not None:
            off = addr - sec.va
            wide = off + 1 < len(sec.data) and sec.data[off + 1] == 0
        prefix = "wstr_" if wide else "str_"
        low = addr & 0xffff
        key = low | (0x10000 if wide else 0)
        if self._first_low.get(key) == addr:
            return f"{prefix}{low:04x}"
        return f"{prefix}{addr:x}"

    def __getitem__(self, key: str) -> str:
        if not isinstance(key, str) or not key.startswith("g_"):
            raise KeyError(key)
        try:
            addr = int(key[2:], 16)
        except ValueError:
            raise KeyError(key) from None
        if addr not in self._strings:
            raise KeyError(key)
        return self._label(addr)

    def __iter__(self):
        for addr in self._strings:
            yield f"g_{addr:x}"

    def __len__(self) -> int:
        return len(self._strings)


class _DataAnchors:
    """Compact range index: sorted starts, matching ends and object names."""

    __slots__ = ("starts", "ends", "names")

    def __init__(self):
        self.starts = array("Q")
        self.ends = array("Q")
        self.names: List[str] = []

    def append(self, start: int, end: int, name: str) -> None:
        self.starts.append(start)
        self.ends.append(end)
        self.names.append(name)

    def __len__(self) -> int:
        return len(self.starts)

    def __bool__(self) -> bool:
        return bool(self.starts)

    def _raw(self, pos: int) -> str:
        return self.names[pos] or f"g_{self.starts[pos]:x}"

    def __iter__(self):
        for pos in range(len(self.starts)):
            yield self.starts[pos], self.ends[pos], self._raw(pos)

    def __getitem__(self, pos):
        if isinstance(pos, slice):
            return [self[i] for i in range(*pos.indices(len(self)))]
        return self.starts[pos], self.ends[pos], self._raw(pos)

    def find_containing(self, addr: int):
        """Closest object starting below addr that contains it, if any."""
        pos = bisect_left(self.starts, addr) - 1
        while pos >= 0:
            base = self.starts[pos]
            if addr - base > 4096:
                break
            if base < addr < self.ends[pos]:
                return base, self.ends[pos], self._raw(pos)
            pos -= 1
        return None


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
        self._probe_cache: dict = {}
        heartbeat("loaded", os.path.basename(path))

    def _build_display_globals(self) -> Dict[str, str]:
        """Map raw global names to read-only string labels for rendering."""
        first_low: Dict[int, int] = {}
        for sec in self.image.sections:
            if sec.executable or sec.writable or not sec.data:
                continue
            name = sec.name.lower()
            if name not in (".rdata", ".rodata") and not name.startswith(
                    (".rdata$", ".rodata$")):
                continue
            for addr, _text, wide in self._iter_string_runs(sec.va, sec.data):
                low = addr & 0xffff
                key = low | (0x10000 if wide else 0)
                first_low.setdefault(key, addr)
                self.image.display_strings[addr] = _text
        return _DisplayGlobals(self.image, first_low)

    def _build_data_anchors(self) -> _DataAnchors:
        """Known data object ranges: data symbols and display strings."""
        sym_starts = array("Q")
        sym_ends = array("Q")
        sym_names: List[str] = []
        for addr, name in sorted(self.image.symbols.items()):
            sec = self.image.section_of(addr)
            if sec is None or sec.executable:
                continue
            blob, _ = materialized_bytes(self.image, addr, name)
            if blob:
                clean = c_ident(name, "", "g_") or f"g_{addr:x}"
                sym_starts.append(addr)
                sym_ends.append(addr + len(blob))
                sym_names.append(clean)
        entries = _DataAnchors()
        pos = 0
        total = len(sym_starts)
        for addr in sorted(self.image.display_strings):
            while pos < total and sym_starts[pos] < addr:
                entries.append(sym_starts[pos], sym_ends[pos], sym_names[pos])
                pos += 1
            if pos < total and sym_starts[pos] == addr:
                continue
            blob, _ = materialized_bytes(self.image, addr, f"g_{addr:x}")
            if blob:
                entries.append(addr, addr + len(blob), "")
        while pos < total:
            entries.append(sym_starts[pos], sym_ends[pos], sym_names[pos])
            pos += 1
        return entries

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
            if kept and base < kept[-1][1]:
                continue
            kept.append((base, end, raw))
        kept_bases = [item[0] for item in kept]

        def find_kept(addr: int):
            pos = bisect_left(kept_bases, addr) - 1
            while pos >= 0:
                base, end, raw = kept[pos]
                if addr - base > 4096:
                    break
                if base < addr < end:
                    return base, end, raw
                pos -= 1
            return None

        out: Dict[int, Tuple[str, int]] = {}
        for addr in names:
            anchor = self._data_anchors.find_containing(addr)
            lifted = find_kept(addr)
            best = None
            if anchor is not None and lifted is not None:
                if (lifted[0], -(lifted[1] - lifted[0])) > (
                        anchor[0], -(anchor[1] - anchor[0])):
                    best = lifted
                else:
                    best = anchor
            elif anchor is not None:
                best = anchor
            elif lifted is not None:
                best = lifted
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
    def _iter_string_runs(va: int, data: bytes, min_len: int = 4):
        """Yield zero-terminated ASCII/UTF-16LE/UTF-32LE strings in order."""
        if min_len < 1:
            min_len = 1
        ascii_re = _ASCII_RUN_RE
        if min_len != 4:
            ascii_re = re.compile(
                rb"(?<![\x20-\x7e])[\x20-\x7e]{%d,}\x00" % min_len)
        for m in ascii_re.finditer(data):
            yield va + m.start(), m.group()[:-1].decode("ascii"), False
        wide_re = _WIDE_RUN_RE
        if min_len != 4:
            wide_re = re.compile(
                rb"(?<![\x20-\x7e]\x00)(?:[\x20-\x7e]\x00)"
                rb"{%d,}\x00\x00" % min_len)
        for m in wide_re.finditer(data):
            yield va + m.start(), m.group()[:-2].decode("utf-16-le"), True
        wide32_re = _WIDE32_RUN_RE
        if min_len != 4:
            wide32_re = re.compile(
                rb"(?<![\x20-\x7e]\x00\x00\x00)"
                rb"(?:[\x20-\x7e]\x00\x00\x00){%d,}\x00\x00\x00\x00"
                % min_len)
        for m in wide32_re.finditer(data):
            yield va + m.start(), m.group()[:-4].decode("utf-32-le"), True

    @staticmethod
    def _string_runs(va: int, data: bytes,
                     min_len: int = 4) -> List[Tuple[int, str, bool]]:
        """List form of _iter_string_runs for callers and tests."""
        return list(Decompiler._iter_string_runs(va, data, min_len))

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
        heartbeat("discover", "starting")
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
        heartbeat("discover", "%d function(s)" % len(self.functions))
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
        heartbeat("cfg", fn.name)
        deadline = (time.monotonic() + timeout) if timeout else None
        cfg = CFG(self.image, self.dis)
        cfg.build(fn)
        if cfg.overlapping:
            self.branch_overlaps.extend(cfg.overlapping)
        heartbeat("lift", fn.name)
        try:
            lifted = Lifter(self.image, self.dis, self.image.bits,
                            strict=strict, abi=self.abi,
                            deadline=deadline,
                            x87=(self.lang or "c").lower() == "c",
                            probe_cache=self._probe_cache).lift_function(fn, cfg)
        except TimeoutError as exc:
            note = (f"/* {fn.name} @ 0x{fn.start:x}: {exc}; "
                    "body omitted to keep the output valid */")
            return DecompiledFunction(
                fn=fn, cfg=cfg, lifted=None, body=[Comment(text=str(exc))],
                code=note, elapsed=time.time() - t0, timed_out=True)
        except UnsupportedStack as exc:
            note = (f"/* {fn.name} @ 0x{fn.start:x}: {exc}; "
                    "body omitted rather than emitting wrong code */")
            return DecompiledFunction(
                fn=fn, cfg=cfg, lifted=None, body=[Comment(text=str(exc))],
                code=note, elapsed=time.time() - t0, error=str(exc))
        heartbeat("structure", fn.name)
        structurer = Structurer(lifted, deadline=deadline)
        body = structurer.run()
        heartbeat("structure", fn.name)
        if lifted.stack_note:
            body.insert(0, Comment(lifted.stack_note))
        heartbeat("rename", fn.name)
        rename_locals(lifted, body)
        prune_dead_stores(body, frame_mode=bool(lifted.frame_size))
        inline_single_use_temps(body)
        fix_unsigned_guards(body)
        if opt_copy_prop:
            const_copy_prop(body)
        simplify_casts(body)
        annotate_undefined_reads(body)

        heartbeat("emit", fn.name)
        params = max(lifted.params_used) + 1 if lifted.params_used else 0
        code = render(lifted, body, params=params, annotate_asm=annotate_asm,
                      lang=self.lang, display_globals=self.image.display_globals,
                      global_aliases=self._global_aliases_for(lifted))
        if string_comments:
            code = annotate_string_comments(
                code, self.image.display_globals, self.image.display_strings,
                "#" if (self.lang or "c").lower() == "py" else "//")
        calls = sorted({c.target for c in self._calls(body) if c.target})
        heartbeat("decompiled", fn.name)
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
            heartbeat("decompile", fn.name)
            try:
                out.append(self.decompile(fn, annotate_asm=annotate_asm,
                                          timeout=timeout, strict=strict,
                                          opt_copy_prop=opt_copy_prop))
            except UnmodeledInstruction:
                raise
            except MemoryError:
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
                elif isinstance(s, For):
                    visit(s.cond)
                    if s.init is not None:
                        scan([s.init])
                    if s.step is not None:
                        scan([s.step])
                    scan(s.body)
                elif isinstance(s, Switch):
                    visit(s.value)
                    for _, case_body in s.cases:
                        scan(case_body)
                    scan(s.default)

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
            except MemoryError:
                raise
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

    def _got_load_target(self, expr) -> Optional[int]:
        """Data address behind an ELF GOT pointer load, or None."""
        adds = self.image.reloc_addends
        if not adds or not isinstance(expr, Load):
            return None
        cell = expr.addr
        if isinstance(cell, AddrOf) and isinstance(cell.target, Global):
            cell = cell.target
        if not isinstance(cell, Global) or cell.is_code:
            return None
        target = adds.get(cell.addr)
        if target is None or not self._mapped_data(target):
            return None
        return target

    def _scan_stmts(self, stmts: List[Stmt], reads: set, writes: set) -> None:
        """Collect direct global addresses from one statement tree."""
        for stmt in stmts:
            if isinstance(stmt, Assign):
                dst = stmt.dst
                if isinstance(dst, Global):
                    self._add_global(dst, writes)
                elif isinstance(dst, Load) and isinstance(dst.addr, Global):
                    self._add_global(dst.addr, writes)
                elif isinstance(dst, Load):
                    target = self._got_load_target(dst.addr)
                    if target is not None:
                        writes.add(target)
                        self._scan_expr(dst.addr, reads, writes)
                    else:
                        self._scan_expr(dst, reads, writes)
                else:
                    self._scan_expr(dst, reads, writes)
                self._scan_expr(stmt.src, reads, writes)
            elif isinstance(stmt, CallStmt):
                self._scan_expr(stmt.call, reads, writes)
            elif isinstance(stmt, Return):
                self._scan_expr(stmt.value, reads, writes)
            elif isinstance(stmt, If):
                self._scan_expr(stmt.cond, reads, writes)
                self._scan_stmts(stmt.then_body, reads, writes)
                self._scan_stmts(stmt.else_body, reads, writes)
            elif isinstance(stmt, While):
                self._scan_expr(stmt.cond, reads, writes)
                self._scan_stmts(stmt.body, reads, writes)
            elif isinstance(stmt, For):
                if stmt.init is not None:
                    self._scan_stmts([stmt.init], reads, writes)
                self._scan_expr(stmt.cond, reads, writes)
                if stmt.step is not None:
                    self._scan_stmts([stmt.step], reads, writes)
                self._scan_stmts(stmt.body, reads, writes)
            elif isinstance(stmt, Switch):
                self._scan_expr(stmt.value, reads, writes)
                for _values, body in stmt.cases:
                    self._scan_stmts(body, reads, writes)
                self._scan_stmts(stmt.default, reads, writes)

    def _scan_expr(self, expr, reads: set, writes: set) -> None:
        """Collect direct globals from one expression."""
        if expr is None:
            return
        if isinstance(expr, Global):
            self._add_global(expr, reads)
            return
        if isinstance(expr, Load):
            if isinstance(expr.addr, Global):
                self._add_global(expr.addr, reads)
            else:
                target = self._got_load_target(expr.addr)
                if target is not None:
                    reads.add(target)
                self._scan_expr(expr.addr, reads, writes)
            return
        if isinstance(expr, AddrOf):
            self._scan_expr(expr.target, reads, writes)
        elif isinstance(expr, Binary):
            self._scan_expr(expr.left, reads, writes)
            self._scan_expr(expr.right, reads, writes)
        elif isinstance(expr, Unary):
            self._scan_expr(expr.arg, reads, writes)
        elif isinstance(expr, Cast):
            self._scan_expr(expr.arg, reads, writes)
        elif isinstance(expr, Select):
            self._scan_expr(expr.cond, reads, writes)
            self._scan_expr(expr.a, reads, writes)
            self._scan_expr(expr.b, reads, writes)
        elif isinstance(expr, Call):
            for arg in expr.args:
                self._scan_expr(arg, reads, writes)
            self._scan_expr(getattr(expr, "target_expr", None), reads, writes)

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
