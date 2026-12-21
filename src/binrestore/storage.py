"""Byte extents and raw storage for materialized data objects."""

from __future__ import annotations

from bisect import bisect_left, bisect_right

MATERIALIZE_SYMBOL_CAP = 4096
MATERIALIZE_UNKNOWN_CAP = 256


def _storage_index(image) -> dict:
    """Cached sorted symbol and relocation indexes for one image.

    materialized_bytes is called once per data symbol while building anchors
    and once per lifted global while aliasing. Walking every symbol and every
    relocation on each call made that O(symbols^2) on large symbol tables such
    as libLLVM. The index is rebuilt if the underlying dictionaries change.
    """
    cache = getattr(image, "_storage_index_cache", None)
    symbols = image.symbols
    relocs = image.reloc_addends
    if (cache is not None
            and cache["symbols_id"] == id(symbols)
            and cache["symbols_len"] == len(symbols)
            and cache["relocs_id"] == id(relocs)
            and cache["relocs_len"] == len(relocs)):
        return cache
    by_section: dict = {}
    for va in symbols:
        sec = image.section_of(va)
        if sec is not None:
            by_section.setdefault(sec.va, []).append(va)
    for addrs in by_section.values():
        addrs.sort()
    rel_items = sorted(relocs.items()) if relocs else []
    cache = {
        "symbols_id": id(symbols),
        "symbols_len": len(symbols),
        "relocs_id": id(relocs),
        "relocs_len": len(relocs),
        "symbol_addrs": by_section,
        "reloc_items": rel_items,
        "reloc_addrs": [va for va, _target in rel_items],
    }
    setattr(image, "_storage_index_cache", cache)
    return cache


def materialized_bytes(image, addr: int, shown: str = ""):
    """Raw bytes for a global, or (None, reason) when no storage exists.

    Read-only strings use their exact decoded size. Known data symbols use
    their declared size when available; otherwise the gap to the next symbol
    (capped) or a small bounded slice is used. Imports and executable
    addresses stay symbolic.
    """
    if addr in image.imports:
        return None, "import slot"
    sec = image.section_of(addr)
    if sec is None:
        return None, "unmapped address"
    if sec.executable:
        return None, "executable address"
    off = addr - sec.va
    text = image.display_strings.get(addr)
    if text is not None:
        label = image.display_globals.get(f"g_{addr:x}", "")
        wide = label.startswith("wstr_")
        if not wide and text and off + 1 < len(sec.data):
            wide = (sec.data[off] == ord(text[0]) and sec.data[off + 1] == 0)
        if wide:
            utf32 = (off + 3 < len(sec.data) and sec.data[off + 1] == 0
                     and sec.data[off + 2] == 0 and sec.data[off + 3] == 0)
            if utf32:
                exact = text.encode("utf-32-le") + b"\0\0\0\0"
            else:
                exact = text.encode("utf-16-le") + b"\0\0"
        else:
            exact = text.encode("ascii", "replace") + b"\0"
        raw = sec.data[off:off + len(exact)]
        if len(raw) == len(exact):
            return raw, sec.name
    logical = sec.vsize or sec.raw_size or len(sec.data)
    avail = max(0, logical - off)
    declared = image.symbol_sizes.get(addr, 0)
    if declared > 0:
        size = min(declared, MATERIALIZE_SYMBOL_CAP)
    else:
        index = _storage_index(image)
        addrs = index["symbol_addrs"].get(sec.va, [])
        pos = bisect_right(addrs, addr)
        nxt = addrs[pos] if pos < len(addrs) else None
        if nxt is not None:
            size = min(nxt - addr, MATERIALIZE_SYMBOL_CAP)
        else:
            size = min(avail, MATERIALIZE_UNKNOWN_CAP)
    size = min(size, avail)
    if size <= 0:
        return None, "no file-backed or virtual bytes"
    raw = sec.data[off:off + size]
    if len(raw) < size:
        raw += b"\0" * (size - len(raw))
    if image.reloc_addends:
        index = _storage_index(image)
        rel_addrs = index["reloc_addrs"]
        rel_items = index["reloc_items"]
        pos = bisect_left(rel_addrs, addr)
        end = addr + size
        patched = None
        while pos < len(rel_addrs) and rel_addrs[pos] < end:
            rel_va, target = rel_items[pos]
            delta = rel_va - addr
            if delta + 8 <= size:
                if patched is None:
                    patched = bytearray(raw)
                patched[delta:delta + 8] = (target & ((1 << 64) - 1)).to_bytes(
                    8, "little")
            pos += 1
        if patched is not None:
            raw = bytes(patched)
    return raw, sec.name