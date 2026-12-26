"""
binrestore.cli
==============
Command line entry point. Every subcommand exists to answer one question
quickly:

    info      what is inside this file (sections, entry, imports, exports)
    funcs     which functions were found
    dis       disassemble a range
    dec       recover pseudo C for a function (the main feature)
    strings   extract printable strings
    xref      who references this address
    graph     export the control flow graph as Graphviz dot
    differ    run recovered functions against the original exports
    selftest  run the built-in regression samples
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import sys
from typing import List

from . import __version__
from .emit import c_name
from .lift import UnmodeledInstruction
from .loader import BadImage, StrictRejection, UnsupportedFormat
from .naming import c_ident
from .pipeline import Decompiler, DiscoveryTimeout
from .prelude import PRELUDE, PRELUDE_NAME, write_into as write_prelude
from .progress import ProgressWatchdog
from .storage import materialized_bytes


BANNER = f"binrestore {__version__} - binary to pseudo-C decompiler"

INTERACTIVE_MIN = 10


def warn(msg: str) -> None:
    """Warn on stderr, in yellow when the terminal can render it."""
    if sys.stderr.isatty():
        print(f"\033[33m[Warning]\033[0m {msg}", file=sys.stderr)
    else:
        print(f"[Warning] {msg}", file=sys.stderr)


def _hex(v: str) -> int:
    """Parse an address argument written in hex or decimal."""
    v = v.strip()
    if not v:
        return 0
    return int(v, 16) if v.lower().startswith("0x") else int(v)


def _loader_warnings(image, limit: int = 8) -> None:
    """Print loader degradations once, so a salvaged image never looks clean."""
    warnings = image.warnings
    for w in warnings[:limit]:
        warn(f"loader: {w}")
    if len(warnings) > limit:
        warn(f"loader: ... {len(warnings) - limit} more degradations")


def _reject_truncated(image, ignore: bool) -> bool:
    """Refuse an image whose section data is missing, unless told otherwise.

    A cut-short file still parses: the loader zero-fills the code bytes and the
    decompiler happily writes C for a function that never existed. That output
    looks authoritative and is pure fiction, so the default is to stop.
    """
    if not image.truncated or ignore:
        return False
    print(f"error: {os.path.basename(image.path)} is truncated: section data "
          "runs past the end of the file", file=sys.stderr)
    print("       re-copy the file, or pass --ignore-truncated to decompile "
          "the salvaged image anyway", file=sys.stderr)
    return True


def cmd_info(args) -> int:
    """Print sections, entry point, imports and exports."""
    d = Decompiler(args.file, mode=args.mode, bits=args.bits, arch=args.arch, strict_pe=getattr(args, "strict_pe", False),
                   base=_hex(args.base))
    _loader_warnings(d.image)
    if _reject_truncated(d.image, getattr(args, "ignore_truncated", False)):
        return 1
    print(d.image.summary())
    if args.max_funcs:
        fns = d.analyze()
        named = sum(1 for f in fns if not f.name.startswith("sub_"))
        print(f"\nfunctions: {len(fns)} (scan took {d.analyze_time:.2f}s)")
        print(f"named     : {named}")
    return 0


def cmd_funcs(args) -> int:
    """List the discovered functions with address, size and kind."""
    if args.limit < 0:
        print("error: --limit must be zero or positive", file=sys.stderr)
        return 2
    d = Decompiler(args.file, mode=args.mode, bits=args.bits, arch=args.arch, strict_pe=getattr(args, "strict_pe", False),
                   base=_hex(args.base))
    _loader_warnings(d.image)
    if _reject_truncated(d.image, getattr(args, "ignore_truncated", False)):
        return 1
    fns = d.analyze()
    print(f"{len(fns)} functions found in {d.analyze_time:.2f}s\n")
    print(f"{'address':>18}  {'size':>6}  {'insn':>5}  {'kind':<6}  name")
    shown = 0
    for f in fns:
        if args.limit is not None and shown >= args.limit:
            break
        if args.min_size and f.size < args.min_size:
            continue
        print(f"0x{f.start:016x}  {f.size:>6}  {len(f.insns):>5}  {f.kind:<6}  {f.name}")
        shown += 1
    return 0


def cmd_dis(args) -> int:
    """Disassemble a range around an address."""
    d = Decompiler(args.file, mode=args.mode, bits=args.bits, arch=args.arch, strict_pe=getattr(args, "strict_pe", False),
                   base=_hex(args.base))
    start = _hex(args.addr)
    insns = d.dis.decode_range(start, args.count * 8 + 16)
    if args.count > 0:
        insns = insns[: args.count]
    if not insns:
        print(f"no instructions at 0x{start:x}: address is not mapped in this "
              f"image", file=sys.stderr)
        return 1
    for ins in insns:
        name = d.image.name_at(ins.addr)
        mark = f"   ; {name}" if name else ""
        print(f"0x{ins.addr:x}: {ins.raw.hex():<20} {ins.mnem:<8} {ins.op_str}{mark}")
    return 0


def unique_output_path(out_dir: str, label: str, start: int, used: set,
                       suffix: str = ".c") -> str:
    """Return a path no earlier function in this run has taken.

    The label alone is not unique: two symbols can share a name, and mangled
    names can collapse onto the same sanitised spelling. The start address is
    appended unless the label already carries it, and a numeric tail is added
    when even that pair is taken, so a batch can never overwrite its own output.
    """
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in label)
    safe = safe or f"sub_{start:x}"
    stem = safe if f"{start:x}" in safe else f"{safe}_{start:x}"
    candidate = f"{stem}{suffix}"
    n = 1
    while candidate.lower() in used:
        candidate = f"{stem}_{n}{suffix}"
        n += 1
    used.add(candidate.lower())
    return os.path.join(out_dir, candidate)


def _confirm_unmodeled(r) -> bool:
    """Ask before showing a function whose model is mostly missing."""
    count = len(r.unmodeled)
    if count < INTERACTIVE_MIN or not sys.stdin.isatty():
        return True
    print(f"{count} unmodeled instructions in {r.fn.name}. Print anyway? [y/N] ",
          end="", flush=True)
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def _print_data_refs(result, lang: str) -> None:
    """Append the direct globals touched by one decompiled function."""
    if not result.data_refs:
        return
    comment = "#" if lang == "py" else "//"
    print(f"{comment} referenced globals:")
    for ref in result.data_refs:
        tail = ""
        if ref.text:
            text = ref.text.replace("\\", "\\\\").replace('"', '\\"')
            text = text.replace("\r", "\\r").replace("\n", "\\n")
            if len(text) > 32:
                text = text[:29] + "..."
            tail = f' "{text}"'
        print(f"{comment}   {ref.name} ({ref.access}) @ 0x{ref.addr:x}{tail}")


def report_code_map(d, path: str = "") -> int:
    """Print the code map and return how many findings it holds.

    Discovery stops for three reasons that a reader cannot tell apart in the
    output -- a branch into the middle of an instruction, a byte range two
    functions both claim, and a walk that ended on data. Each one used to be
    silent, so a wrong instruction could reach the call graph with nothing in
    the log to say so. They are counted here, printed once, and written to a
    file when --report asks for one.
    """
    walk = d.code_map.get("overlapping_code", [])
    branch_sites = set()
    for site, target in (d.branch_overlaps or []):
        branch_sites.add(target)
    walk = [w for w in walk if w["addr"] not in branch_sites]
    data = d.code_map.get("data", [])
    shared = d.code_map.get("sharedtail", [])
    anchors = d.code_map.get("anchor", [])
    branch = list(d.branch_overlaps or [])
    total = len(walk) + len(data) + len(shared) + len(branch)
    if data:
        first = data[0]
        warn(f"data: {len(data)} range(s) not decoded as code "
             f"(e.g. 0x{first['addr']:x} {first['reason']})")
    if walk or branch:
        bits = []
        if walk:
            bits.append(f"0x{walk[0]['addr']:x} inside an instruction of "
                        f"0x{walk[0]['owner']:x}")
        if branch:
            bits.append(f"0x{branch[0][1]:x} inside an instruction at 0x{branch[0][0]:x}")
        warn(f"overlapping_code: {len(walk) + len(branch)} site(s) "
             f"({'; '.join(bits)})")
    if shared:
        warn(f"sharedtail: {len(shared)} entry point(s) inside another "
             f"function (e.g. 0x{shared[0]['addr']:x} in 0x{shared[0]['owner']:x})")
    if anchors:
        warn(f"anchor: {len(anchors)} walk(s) stopped at the next known entry "
             f"point (e.g. 0x{anchors[0]['addr']:x})")
    if path:
        payload = {
            "schema_version": 1,
            "image": os.path.basename(d.image.path),
            "functions": len(d.functions),
            "overlapping_code": walk + [{"kind": "branch", "site": site, "target": target}
                                        for site, target in branch
                                        if target not in {w["addr"] for w in walk}],
            "data": data,
            "sharedtail": shared,
            "anchor": anchors,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=1, sort_keys=True)
            f.write("\n")
        print(f"wrote code map to {path}")
    return total


MATERIALIZE_TARGET_CAP = 512


def _write_global_defs(f, d, names: List[str], results) -> None:
    """Write byte-array storage for every global the emitted code references.

    Pointer-sized words that point at another emitted function or at another
    materialized data object are emitted as symbolic initializers, so tables of
    string pointers and function pointers keep pointing inside the recovered
    module instead of inheriting addresses from the original image.
    """
    image = d.image
    by_name = {}
    by_addr = {}
    for r in results:
        for addr, g in getattr(r.lifted, "globals", {}).items():
            raw = g.name or f"g_{addr:x}"
            shown = c_name(image.display_globals.get(raw, raw))
            by_name.setdefault(shown, (addr, raw))
            prev = by_addr.get(addr)
            if prev is None or shown < prev[0]:
                by_addr[addr] = (shown, raw)

    func_names = {}
    for r in results:
        if getattr(r, "error", ""):
            continue
        func_names.setdefault(r.fn.start, c_name(r.fn.name))
    for start, target in getattr(image, "thunk_targets", {}).items():
        if start in func_names:
            continue
        target_name = func_names.get(getattr(image, "plt_targets", {}).get(target, target))
        if target_name is None:
            slot = target if target in image.imports \
                else image.plt_imports.get(target)
            raw = image.imports[slot].name if slot in image.imports \
                else image.name_at(target)
            if raw:
                target_name = c_name(c_ident(raw, "", "g_"))
        if target_name is not None:
            func_names[start] = target_name

    def name_for_data(addr: int):
        """Consistent C name and raw key for a data address, or None."""
        if addr in by_addr:
            return by_addr[addr]
        if addr in image.display_strings:
            raw = f"g_{addr:x}"
            return c_name(image.display_globals.get(raw, raw)), raw
        raw = c_ident(image.name_at(addr) or "", "", "g_") or f"g_{addr:x}"
        return c_name(image.display_globals.get(raw, raw)), raw

    defs = {}
    queue: List[str] = []
    for name in sorted(set(names)):
        info = by_name.get(name)
        if info is None:
            defs[name] = {"addr": None, "blob": None, "detail": "unmapped",
                          "pointers": {}}
            continue
        addr, raw = info
        blob, detail = materialized_bytes(image, addr, name)
        defs[name] = {"addr": addr, "raw": raw, "blob": blob,
                      "detail": detail, "pointers": {}}
        queue.append(name)

    occupied = set(defs) | set(func_names.values())
    addr_to_name = {}
    for name in sorted(defs):
        info = defs[name]
        if info["addr"] is not None and info["blob"] is not None:
            addr_to_name.setdefault(info["addr"], name)
    func_targets = set()
    data_targets = set()
    added_targets = [0]
    range_cache = [None, -1, []]  # entries, def count, sorted starts

    def find_interior(value: int):
        """Containing materialized object name and byte offset, if any."""
        entries = range_cache[0]
        if range_cache[1] != len(defs):
            entries = []
            for name, info in defs.items():
                base = info["addr"]
                blob = info["blob"]
                if base is not None and blob:
                    entries.append((base, base + len(blob), name))
            entries.sort()
            range_cache[0] = entries
            range_cache[1] = len(defs)
            range_cache[2] = [item[0] for item in entries]
        starts = range_cache[2]
        pos = bisect.bisect_right(starts, value) - 1
        if pos >= 0:
            base, end, name = entries[pos]
            if base < value < end:
                return name, value - base
        return None

    def short_string_blob(addr: int):
        """Exact bytes for a short zero-terminated printable target."""
        sec = image.section_of(addr)
        if sec is None or sec.executable:
            return None
        off = addr - sec.va
        if off < 0 or off >= len(sec.data):
            return None
        raw = sec.data[off:off + 64]
        end = raw.find(b"\0")
        if end < 1:
            return None
        if not all(0x20 <= byte < 0x7F for byte in raw[:end]):
            return None
        return raw[:end + 1]

    def add_target(addr: int, name: str, blob_override=None,
                   detail_override=None):
        if name in defs:
            info = defs[name]
            if info["blob"] is not None:
                addr_to_name.setdefault(addr, name)
                return name
            return None
        prior = by_name.get(name)
        if prior is not None and prior[0] != addr:
            return None
        if name in occupied or added_targets[0] >= MATERIALIZE_TARGET_CAP:
            return None
        if blob_override is None:
            blob, detail = materialized_bytes(image, addr, name)
        else:
            blob, detail = blob_override, detail_override or "data"
        if blob is None:
            return None
        added_targets[0] += 1
        occupied.add(name)
        defs[name] = {"addr": addr, "raw": name, "blob": blob,
                      "detail": detail, "pointers": {}}
        addr_to_name.setdefault(addr, name)
        queue.append(name)
        return name

    anchors = list(getattr(d, "_data_anchors", []) or [])
    anchor_starts = [item[0] for item in anchors]

    def find_anchor(value: int):
        """Known symbol or string object containing value, plus its offset."""
        pos = bisect.bisect_right(anchor_starts, value) - 1
        if pos >= 0:
            base, end, _raw = anchors[pos]
            if base < value < end:
                return base, value - base
        return None

    def resolve_pointer(value: int):
        if not value:
            return None
        fname = func_names.get(value)
        if fname is not None:
            func_targets.add(fname)
            return f"(uint64_t)(uintptr_t)&{fname}"
        existing = addr_to_name.get(value)
        if existing is not None:
            data_targets.add(existing)
            return f"(uint64_t)(uintptr_t)&{existing}"
        interior = find_interior(value)
        if interior is not None:
            base_name, offset = interior
            data_targets.add(base_name)
            return f"(uint64_t)((uintptr_t)&{base_name} + 0x{offset:x})"
        anchor = find_anchor(value)
        if anchor is not None:
            base_addr, offset = anchor
            pair = name_for_data(base_addr)
            if pair is not None:
                base_name = add_target(base_addr, pair[0])
                if base_name is not None:
                    data_targets.add(base_name)
                    return (f"(uint64_t)((uintptr_t)&{base_name}"
                            f" + 0x{offset:x})")
        if value in by_addr:
            name = add_target(value, by_addr[value][0])
        elif value in image.display_strings:
            pair = name_for_data(value)
            name = add_target(value, pair[0]) if pair is not None else None
        elif value in image.symbols:
            sec = image.section_of(value)
            if sec is None or sec.executable:
                return None
            pair = name_for_data(value)
            name = add_target(value, pair[0]) if pair is not None else None
        else:
            blob = short_string_blob(value)
            if blob is None:
                return None
            pair = name_for_data(value)
            name = (add_target(value, pair[0], blob, "short string")
                    if pair is not None else None)
        if name is None:
            return None
        data_targets.add(name)
        return f"(uint64_t)(uintptr_t)&{name}"

    def resolve_data_region(value: int):
        """Fallback for a pointer into an unreferenced data object.

        Stripped images have no symbol for a static object that user code
        only reaches through an interior pointer. Materialize a fixed block
        around the target with symbolic offsets so the emitted pointer stays
        inside the recovered module and does not keep an image address.
        """
        sec = image.section_of(value)
        if sec is None or sec.executable:
            return None
        sec_start = sec.va
        sec_end = sec.va + len(sec.data)
        if not (sec_start <= value < sec_end):
            return None
        block = 256
        base = value - (value % block)
        prev_end = sec_start
        next_start = sec_end
        for name, info in defs.items():
            other = info.get("addr")
            blob = info.get("blob")
            if other is None or not blob:
                continue
            end = other + len(blob)
            if other <= value < end:
                data_targets.add(name)
                return (f"(uint64_t)((uintptr_t)&{name}"
                        f" + 0x{value - other:x})")
            if end <= value:
                prev_end = max(prev_end, end)
            elif other > value:
                next_start = min(next_start, other)
        if base < prev_end:
            base = max(prev_end, value & ~7)
            if base > value:
                base = value
        end = min(base + block + 8, next_start, sec_end)
        if end <= value:
            return None
        blob = sec.data[base - sec_start:end - sec_start]
        if not blob:
            return None
        pair = name_for_data(base)
        candidates = []
        if pair is not None:
            candidates.append(pair[0])
        candidates.append(f"g_{base:x}")
        candidate = None
        for label in candidates:
            candidate = add_target(base, label, blob, "data region")
            if candidate is not None:
                break
        if candidate is None:
            for n in range(1, 8):
                candidate = add_target(base, f"g_{base:x}_r{n}",
                                       blob, "data region")
                if candidate is not None:
                    break
        if candidate is None:
            return None
        data_targets.add(candidate)
        offset = value - base
        if offset:
            return (f"(uint64_t)((uintptr_t)&{candidate}" f" + 0x{offset:x})")
        return f"(uint64_t)(uintptr_t)&{candidate}"

    pending = []

    def scan_blob(info) -> None:
        blob = info["blob"]
        if not blob:
            return
        pointers = info.setdefault("pointers", {})
        for off in range(0, len(blob) - 7, 8):
            value = int.from_bytes(blob[off:off + 8], "little")
            expr = resolve_pointer(value)
            if expr is not None:
                pointers[off] = expr
            elif value:
                sec = image.section_of(value)
                if sec is not None and not sec.executable:
                    pending.append((info, off, value))
        info["pointers"] = pointers

    done = 0
    while True:
        while done < len(queue):
            name = queue[done]
            done += 1
            scan_blob(defs[name])
        if not pending:
            break
        pending_values = {}
        for info, off, value in pending:
            pending_values.setdefault(value, []).append((info, off))
        pending = []
        for value in sorted(pending_values):
            expr = resolve_pointer(value)
            if expr is None:
                expr = resolve_data_region(value)
            if expr is None:
                continue
            for info, off in pending_values[value]:
                info["pointers"][off] = expr

    target_decls = []
    for name in sorted(func_targets):
        target_decls.append(f"extern uint64_t {name}();")
    for name in sorted(data_targets):
        info = defs.get(name)
        if info is None or info["blob"] is None:
            continue
        if info["pointers"]:
            words = (len(info["blob"]) + 7) // 8
            target_decls.append(f"extern uint64_t {name}[{words}];")
        else:
            target_decls.append(f"extern unsigned char {name}[];")
    if target_decls:
        f.write("/* declarations needed by symbolic pointer initializers */\n")
        for line in target_decls:
            f.write(line + "\n")
        f.write("\n")

    ordered = []
    for name, info in defs.items():
        addr = info["addr"] if info["addr"] is not None else (1 << 64)
        ordered.append((addr, name, info))
    for addr, name, info in sorted(ordered, key=lambda item: (item[0], item[1])):
        if info["blob"] is None:
            f.write(f"/* {name}: {info['detail']}; zero placeholder */\n")
            f.write(f"_Alignas(16) unsigned char {name}[8] = {{0}};\n")
            continue
        blob = info["blob"]
        detail = info["detail"]
        pointers = info["pointers"]
        if pointers:
            words = (len(blob) + 7) // 8
            padded = blob + b"\0" * (words * 8 - len(blob))
            f.write(f"/* {name}: {len(blob)} byte(s) from {detail} @ 0x{addr:x}; "
                    "symbolic pointer(s) */\n")
            f.write(f"_Alignas(16) uint64_t {name}[{words}] = {{\n")
            for i in range(words):
                off = i * 8
                if off in pointers:
                    f.write(f"    {pointers[off]}, /* +0x{off:x} */\n")
                else:
                    value = int.from_bytes(padded[off:off + 8], "little")
                    f.write(f"    0x{value:016x}ull,\n")
            f.write("};\n")
            continue
        f.write(f"/* {name}: {len(blob)} byte(s) from {detail} @ 0x{addr:x} */\n")
        if not any(blob):
            f.write(f"_Alignas(16) unsigned char {name}[{len(blob)}] = {{0}};\n")
            continue
        f.write(f"_Alignas(16) unsigned char {name}[{len(blob)}] = {{\n")
        for i in range(0, len(blob), 16):
            row = blob[i:i + 16]
            f.write("    " + ", ".join(f"0x{b:02x}" for b in row) + ",\n")
        f.write("};\n")


def cmd_dec(args) -> int:
    """Decompile one function, or every function into a folder."""
    lang = getattr(args, "lang", "c")
    if args.timeout < 0:
        print("error: --timeout must be zero or positive", file=sys.stderr)
        return 2
    if args.llm:
        from .naming import llm_available, remote_allowed
        if not remote_allowed():
            print("error: --llm uploads the recovered code to a third-party "
                  "endpoint. Set BINRESTORE_ALLOW_REMOTE=1 to allow it.",
                  file=sys.stderr)
            return 2
        if not llm_available():
            print("error: --llm needs a key. Set BINRESTORE_API_KEY "
                  "(or OPENAI_API_KEY) and try again.", file=sys.stderr)
            return 2
    d = Decompiler(args.file, mode=args.mode, bits=args.bits, arch=args.arch, strict_pe=getattr(args, "strict_pe", False),
                   base=_hex(args.base), max_funcs=args.max_funcs,
                   abi=getattr(args, "abi", "auto"), lang=lang)
    _loader_warnings(d.image)
    if _reject_truncated(d.image, getattr(args, "ignore_truncated", False)):
        return 1
    fns = d.analyze(timeout=args.timeout or None,
                    prologue=getattr(args, "prologue", True))

    if args.all:
        targets = [f for f in fns if f.kind != "thunk" and f.size >= args.min_size]
        if args.limit:
            targets = targets[: args.limit]
        results = d.decompile_all(limit=args.limit or len(targets),
                                  min_size=args.min_size, annotate_asm=args.asm,
                                  timeout=args.timeout or None, strict=args.strict,
                                  opt_copy_prop=bool(getattr(args, "opt_copy_prop",
                                                             False)))
    else:
        query = args.func or (f"0x{_hex(args.addr):x}" if args.addr else "")
        if not query:
            if not fns:
                print("no function found", file=sys.stderr)
                return 1
            query = fns[0].name or f"0x{fns[0].start:x}"
        hits = d.find(query)
        if not hits:
            print(f"function not found: {query}", file=sys.stderr)
            return 1
        inline_strings = (bool(getattr(args, "string_comments", False))
                          and not args.out)
        results = [d.decompile(hits[0], annotate_asm=args.asm,
                               timeout=args.timeout or None, strict=args.strict,
                               string_comments=inline_strings,
                               opt_copy_prop=bool(getattr(args, "opt_copy_prop",
                                                          False)))]

    if args.interactive:
        results = [r for r in results if _confirm_unmodeled(r)]
    if not results:
        print(f"no function matched (min-size {args.min_size}); "
              "try --min-size 0", file=sys.stderr)
        return 1
    if lang == "c":
        d.apply_global_aliases(
            results, annotate_asm=args.asm,
            string_comments=bool(getattr(args, "string_comments", False))
            and not args.out and not args.all)
    total = sum(len(r.unmodeled) for r in results)
    if total:
        first = min(addr for r in results for addr, _, _ in r.unmodeled)
        warn(f"{total} unmodeled instructions found (e.g., at 0x{first:x}). "
             "Semantic accuracy may be degraded. Use --strict to abort on "
             "unknown instructions.")

    failed = [r for r in results if getattr(r, "error", "")]
    if failed:
        first = failed[0]
        more = "" if len(failed) == 1 else f" (first: 0x{first.fn.start:x} {first.fn.name})"
        reasons = sorted({r.error for r in failed})
        warn(f"{len(failed)} of {len(results)} function(s) could not be "
             f"decompiled{more}: {reasons[0]}")
        warn("those files hold a comment, not code; they are not recovered "
             "functions")

    overrun = [r for r in results if getattr(r, "timed_out", False)]
    if overrun:
        names = ", ".join(r.fn.name or f"0x{r.fn.start:x}" for r in overrun[:3])
        more = "" if len(overrun) <= 3 else f" (+{len(overrun) - 3} more)"
        warn(f"the {args.timeout:g}s budget was exhausted; output is truncated "
             f"for {len(overrun)} function(s): {names}{more}")

    if args.out and lang != "c":
        os.makedirs(args.out, exist_ok=True)
        suffix = ".rs" if lang == "rust" else ".py"
        comment = "//" if lang == "rust" else "#"
        used: set = set()
        written = 0
        for r in results:
            label = r.fn.display_name or r.fn.name
            path = unique_output_path(args.out, label, r.fn.start, used, suffix)
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"{comment} {os.path.basename(args.file)}  {label}  "
                        f"@ 0x{r.fn.start:x}\n")
                f.write(f"{comment} recovered by binrestore; {len(r.fn.insns)} "
                        f"instructions -> {len(r.code.splitlines())} lines\n\n")
                f.write(r.code + "\n")
            written += 1
        print(f"wrote {written} {lang} file(s) to {args.out}")
        return _finish_code_map(d, args)

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        prelude_path = write_prelude(args.out)
        externs = []
        used: set = set()
        written = 0
        for r in results:
            path = unique_output_path(args.out, r.fn.name, r.fn.start, used, ".c")
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"// {os.path.basename(args.file)}  {r.fn.name}  @ 0x{r.fn.start:x}\n")
                f.write(f"// recovered by binrestore; {len(r.fn.insns)} instructions "
                        f"-> {len(r.code.splitlines())} lines\n")
                f.write('#include "' + PRELUDE_NAME + '"\n\n')
                f.write(r.code + "\n")
            written += 1
            for line in r.code.splitlines():
                prefix = "extern unsigned char "
                if line.startswith(prefix) and line.endswith("[];"):
                    externs.append(line[len(prefix):-3])
        globals_c = os.path.join(args.out, "binrestore_globals.c")
        with open(globals_c, "w", encoding="utf-8") as f:
            f.write(f"// {os.path.basename(args.file)}  materialized storage for "
                    f"every global the module touches\n")
            f.write("// compile together with the function .c files; without this "
                    "file the link fails\n")
            f.write('#include "' + PRELUDE_NAME + '"\n\n')
            _write_global_defs(f, d, externs, results)
        if written != len(results):
            warn(f"wrote {written} file(s) for {len(results)} function(s)")
        print(f"wrote {written} file(s) + {os.path.basename(prelude_path)} "
              f"+ {os.path.basename(globals_c)} to {args.out}")
        return _finish_code_map(d, args)

    for r in results:
        print("=" * 78)
        abi = f"  [{r.abi}]" if r.abi else ""
        print(f"// {r.fn.name}  @ 0x{r.fn.start:x}   {len(r.fn.insns)} insn{abi}  "
              f"-> {len(r.code.splitlines())} lines  ({r.elapsed * 1000:.1f} ms)")
        if getattr(args, "abi_debug", False) and r.abi_debug:
            print(f"// [abi] {r.abi_debug}")
        print("=" * 78)
        code = r.code
        if args.llm:
            from .naming import extract_code, llm_enhance
            try:
                code = extract_code(llm_enhance(code))
                print("// enhanced by LLM naming\n")
            except Exception as exc:
                print(f"error: LLM enhancement failed: {exc}", file=sys.stderr)
                return 3
        print(code)
        if not args.all and getattr(args, "refs", True):
            _print_data_refs(r, lang)
        print()
    return _finish_code_map(d, args)


def _finish_code_map(d, args) -> int:
    """Report the code map, and fail the run when --strict-code-map asks for it."""
    total = report_code_map(d, getattr(args, "report", ""))
    if total and getattr(args, "strict_code_map", False):
        warn(f"{total} code-map finding(s); --strict-code-map turns that into a failure")
        return 6
    return 0


def cmd_strings(args) -> int:
    """Print the strings found in the data sections."""
    d = Decompiler(args.file, mode=args.mode, bits=args.bits, arch=args.arch, strict_pe=getattr(args, "strict_pe", False),
                   base=_hex(args.base))
    strings = d.strings(min_len=args.min)
    if args.max_len < 0:
        print("error: --max-len must be zero or positive", file=sys.stderr)
        return 2
    cap = args.max_len
    for addr, s in strings[: args.limit or len(strings)]:
        if cap and len(s) > cap:
            print(f"0x{addr:x}: {s[:cap]}...  (len={len(s)})")
        else:
            print(f"0x{addr:x}: {s}")
    print(f"\n{len(strings)} string(s)")
    return 0

def cmd_xref(args) -> int:
    """Print who references an address."""
    d = Decompiler(args.file, mode=args.mode, bits=args.bits, arch=args.arch, strict_pe=getattr(args, "strict_pe", False),
                   base=_hex(args.base))
    d.analyze()
    target = _hex(args.addr)
    if d.image.section_of(target) is None:
        print(f"no references at 0x{target:x}: address is not mapped in this "
              f"image", file=sys.stderr)
        return 1
    hits = d.xrefs(target)
    want_data = args.data or not d.image.is_executable(target)
    data = d.data_xrefs().get(target, {}) if want_data else {}
    if not hits and not data:
        print("no reference found")
        return 0
    for addr, text in hits:
        print(f"0x{addr:x}: {text}")
    if data:
        print("data reads : " + (", ".join(data.get("reads", [])) or "-"))
        print("data writes: " + (", ".join(data.get("writes", [])) or "-"))
    return 0


def cmd_graph(args) -> int:
    """Write the CFG of one function as Graphviz dot."""
    d = Decompiler(args.file, mode=args.mode, bits=args.bits, arch=args.arch, strict_pe=getattr(args, "strict_pe", False),
                   base=_hex(args.base))
    fns = d.analyze()
    query = args.func or (fns[0].name if fns else "")
    hits = d.find(query)
    if not hits:
        print("function not found", file=sys.stderr)
        return 1
    r = d.decompile(hits[0])
    lines = ["digraph cfg {", '  node [shape=box, fontname="Consolas"];']
    for va in r.cfg.order:
        b = r.cfg.blocks[va]
        lines.append(f'  B{b.id} [label="B{b.id}\\n0x{b.start:x}"];')
    for va in r.cfg.order:
        b = r.cfg.blocks[va]
        for s in b.succ:
            lines.append(f"  B{b.id} -> B{s};")
    lines.append("}")
    out = args.out or f"cfg_{hits[0].start:x}.dot"
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"wrote {out}")
    return 0


def cmd_prelude(args) -> int:
    """Print (or write) the C header that emitted sources include."""
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        print(f"wrote {write_prelude(args.out)}")
        return 0
    print(PRELUDE)
    return 0


def cmd_differ(args) -> int:
    """Differential execution: recovered code vs the original exports."""
    from .diffexec import main as differ_main
    argv = [args.file, "-n", str(args.limit), "--min-size", str(args.min_size),
            "--rounds", str(args.rounds), "--seed", str(args.seed),
            "--timeout", str(args.timeout), "--mode", args.mode,
            "--bits", str(args.bits), "--arch", args.arch, "--base", args.base]
    if args.cc:
        argv.extend(["--cc", args.cc])
    if args.keep:
        argv.extend(["--keep", args.keep])
    if args.json:
        argv.extend(["--json", args.json])
    if getattr(args, "opt_copy_prop", False):
        argv.append("--opt-copy-prop")
    if getattr(args, "explain", False):
        argv.append("--explain")
    if getattr(args, "ignore_truncated", False):
        argv.append("--ignore-truncated")
    if getattr(args, "strict_pe", False):
        argv.append("--strict-pe")
    return differ_main(argv)


def cmd_selftest(args) -> int:
    """Run the built-in regression samples."""
    from .selftest import run_selftest
    return run_selftest()


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse tree, one sub-command per verb."""
    p = argparse.ArgumentParser(
        prog="binrestore", description=BANNER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  binrestore info  C:\\Windows\\System32\\notepad.exe\n"
               "  binrestore funcs sample.exe -n 20\n"
               "  binrestore dec   sample.exe --all -n 5 --out out\n"
               "  binrestore dec   sample.exe --func main --asm\n",
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    p.add_argument("--version", action="version", version=BANNER)

    def common(sp):
        """Arguments every sub-command shares: file, mode, base, bits, arch."""
        sp.add_argument("file", help="target file (PE / ELF / raw binary)")
        sp.add_argument("--mode", default="auto", choices=["auto", "pe", "elf", "raw"])
        sp.add_argument("--base", default="0x1000", help="load base for raw mode")
        sp.add_argument("--bits", type=int, default=64, choices=[32, 64])
        sp.add_argument("--arch", default="x64")
        sp.add_argument("--ignore-truncated", action="store_true",
                        help="decompile an image whose section data is cut short")
        sp.add_argument("--strict-pe", action="store_true",
                        help="refuse a PE whose headers are unusable instead of "
                             "mapping the whole file as a flat image")

    sp = sub.add_parser("info", help="file structure overview")
    common(sp)
    sp.add_argument("--max-funcs", type=int, default=0,
                    help="also scan functions (0 = skip)")
    sp.set_defaults(handler=cmd_info)

    sp = sub.add_parser("funcs", help="list discovered functions")
    common(sp)
    sp.add_argument("-n", "--limit", type=int, default=50)
    sp.add_argument("--min-size", type=int, default=0)
    sp.set_defaults(handler=cmd_funcs)

    sp = sub.add_parser("dis", help="disassemble a range")
    common(sp)
    sp.add_argument("--addr", default="0x1000")
    sp.add_argument("-c", "--count", type=int, default=30)
    sp.set_defaults(handler=cmd_dis)

    sp = sub.add_parser("dec", help="recover pseudo C (main feature)")
    common(sp)
    sp.add_argument("--func", default="", help="function name")
    sp.add_argument("--addr", default="", help="function address")
    sp.add_argument("--all", action="store_true", help="decompile in batch")
    sp.add_argument("-n", "--limit", type=int, default=0)
    sp.add_argument("--min-size", type=int, default=16)
    sp.add_argument("--max-funcs", type=int, default=4000)
    sp.add_argument("--out", default="", help="output directory")
    sp.add_argument("--asm", action="store_true", help="keep raw asm as comments")
    sp.add_argument("--llm", action="store_true",
                    help="use an LLM to improve naming (needs BINRESTORE_ALLOW_REMOTE=1)")
    sp.add_argument("--strict", action="store_true",
                    help="abort on the first instruction the lifter cannot model")
    sp.add_argument("--interactive", action="store_true",
                    help="ask before printing a function with many unmodeled instructions")
    sp.add_argument("--timeout", type=float, default=0.0,
                    help="seconds per function before structuring gives up (0 = no limit)")
    sp.add_argument("--stall-timeout", type=float, default=120.0,
                    help="hard stop with exit code 124 when no progress is made "
                         "for this many seconds (0 = disabled; default: 120)")
    sp.add_argument("--stall-report", default="",
                    help="write watchdog stall diagnostics as JSON to this path")
    sp.add_argument("--abi", default="auto", choices=["auto", "win64", "sysv"],
                    help="calling convention for argument registers "
                         "(auto: PE=win64, ELF=sysv, raw=detected)")
    sp.add_argument("--lang", default="c", choices=["c", "rust", "py"],
                    help="output syntax: c (default), rust, or py")
    sp.add_argument("--abi-debug", action="store_true",
                    help="print the raw-mode ABI vote breakdown for each function")
    sp.add_argument("--no-refs", action="store_false", dest="refs",
                    help="omit the referenced-globals list for a single function")
    sp.add_argument("--string-comments", action="store_true",
                    help="append decoded string contents to lines of a "
                         "single-function decompilation (default: off; "
                         "ignored by --all and --out)")
    sp.add_argument("--opt-copy-prop", action="store_true",
                    help="enable conservative local constant/copy propagation "
                         "(default: off)")
    sp.add_argument("--no-prologue-scan", action="store_false", dest="prologue",
                    help="do not guess entry points from a prologue byte pattern")
    sp.add_argument("--report", default="",
                    help="write the code map (overlapping_code / data / sharedtail) "
                         "to a JSON file")
    sp.add_argument("--strict-code-map", action="store_true",
                    help="exit non-zero when discovery had to reject a branch or "
                         "stop on data; use in CI to keep the counts from growing")
    sp.set_defaults(handler=cmd_dec)

    sp = sub.add_parser("strings", help="extract strings")
    common(sp)
    sp.add_argument("--min", type=int, default=4)
    sp.add_argument("-n", "--limit", type=int, default=0)
    sp.add_argument("--max-len", type=int, default=200,
                    help="truncate each string to this many characters, "
                         "0 for the full text")
    sp.set_defaults(handler=cmd_strings)

    sp = sub.add_parser("xref", help="cross references to an address")
    common(sp)
    sp.add_argument("--addr", required=True)
    sp.add_argument("--data", action="store_true",
                    help="force data reads/writes even for a code address")
    sp.set_defaults(handler=cmd_xref)

    sp = sub.add_parser("graph", help="export the control flow graph")
    common(sp)
    sp.add_argument("--func", default="")
    sp.add_argument("--out", default="")
    sp.set_defaults(handler=cmd_graph)

    sp = sub.add_parser("differ",
                        help="run recovered functions against the original exports")
    common(sp)
    sp.add_argument("-n", "--limit", type=int, default=300)
    sp.add_argument("--min-size", type=int, default=0)
    sp.add_argument("--rounds", type=int, default=32,
                    help="random inputs per function")
    sp.add_argument("--seed", type=int, default=1)
    sp.add_argument("--cc", default="", help='compiler, e.g. "zig cc"')
    sp.add_argument("--timeout", type=float, default=20.0,
                    help="seconds per function before it counts as a hang")
    sp.add_argument("--keep", default="", help="keep the harness in this directory")
    sp.add_argument("--json", default="", help="write the full result table here")
    sp.add_argument("--opt-copy-prop", action="store_true",
                    help="test the code produced with constant/copy propagation")
    sp.add_argument("--explain", action="store_true",
                    help="list each skipped function with its reasons")
    sp.set_defaults(handler=cmd_differ)

    sp = sub.add_parser("prelude",
                        help="print the C helper header emitted sources need")
    sp.add_argument("--out", default="", help="write it into this directory")
    sp.set_defaults(handler=cmd_prelude)

    sp = sub.add_parser("selftest", help="run built-in regression samples")
    sp.set_defaults(handler=cmd_selftest)

    return p


def main(argv: List[str] | None = None) -> int:
    """Parse arguments and dispatch to the sub-command handler."""
    args = build_parser().parse_args(argv)
    stall = getattr(args, "stall_timeout", 0.0)
    if stall < 0 or stall != stall:
        print("error: --stall-timeout must be zero or positive", file=sys.stderr)
        return 2
    active = None
    if stall > 0:
        active = ProgressWatchdog(
            stall, report_path=getattr(args, "stall_report", "") or None)
        active.start()
    try:
        return args.handler(args)
    except UnsupportedFormat as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except StrictRejection as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except DiscoveryTimeout as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except BadImage as exc:
        print(f"Error: damaged image header: {exc}", file=sys.stderr)
        return 3
    except UnmodeledInstruction as exc:
        print(f"Error: Strict mode enabled. {exc}. Aborting.", file=sys.stderr)
        return 4
    except FileNotFoundError as exc:
        print(f"file not found: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except MemoryError:
        print("error: MemoryError: out of memory during decompilation. "
              "Try reducing --max-funcs or processing smaller files.",
              file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        if os.environ.get("BINRESTORE_DEBUG"):
            import traceback
            traceback.print_exc()
        return 1
    finally:
        if active is not None:
            active.stop()
