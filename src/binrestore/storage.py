"""Byte extents and raw storage for materialized data objects."""

from __future__ import annotations

MATERIALIZE_SYMBOL_CAP = 4096
MATERIALIZE_UNKNOWN_CAP = 256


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
        nxt = None
        for va in image.symbols:
            if va <= addr:
                continue
            if image.section_of(va) is sec and (nxt is None or va < nxt):
                nxt = va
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
        patched = None
        for rel_va, target in image.reloc_addends.items():
            delta = rel_va - addr
            if delta >= 0 and delta + 8 <= size:
                if patched is None:
                    patched = bytearray(raw)
                patched[delta:delta + 8] = (target & ((1 << 64) - 1)).to_bytes(
                    8, "little")
        if patched is not None:
            raw = bytes(patched)
    return raw, sec.name