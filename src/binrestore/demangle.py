"""
Minimal, display-only symbol demangling.

This module deliberately does not try to be a complete ABI implementation. It
recognises the three prefixes the reverse-engineering path meets most often:

    _Z...   Itanium C++ ABI
    ??...   MSVC C++ ABI (also ?name@Class@@...)
    _R...   Rust v0 or legacy Rust symbols

The contract is one pure function, ``demangle``. Any malformed input, unknown
substitution, or unsupported encoding is returned byte-for-byte unchanged.
The result is a display name only: callers must never use it as an address
key, an index, or a cross-reference key.

Limitations are intentional. Template arguments, ABI substitutions, operator
overloads beyond the MSVC `??4` family, and arbitrary Rust v0 paths are not
fully expanded; those forms fall back to the original symbol instead of
guessing a plausible-looking but wrong name.
"""

from __future__ import annotations

import re

_ITANIUM_QUALIFIERS = frozenset("KVr")
_MSVC_SPECIAL = {
    "0": "{cls}::{cls}",
    "1": "{cls}::~{cls}",
    "2": "{cls}::operator new",
    "3": "{cls}::operator delete",
    "4": "{cls}::operator=",
    "8": "{cls}::operator==",
    "9": "{cls}::operator!=",
}
_RUST_MARKERS = frozenset({
    "N", "C", "M", "X", "Y", "K", "V", "I", "R", "L", "A", "T", "E",
})


def _length_name(text: str, start: int):
    """Read one Itanium length-prefixed identifier, or None."""
    end = start
    while end < len(text) and text[end].isdigit():
        end += 1
    if end == start:
        return None
    size = int(text[start:end])
    if size <= 0 or end + size > len(text):
        return None
    return text[end:end + size], end + size


def _itanium(name: str):
    """Decode the display-name part of an Itanium `_Z` symbol."""
    body = name[2:]
    if not body:
        return None
    i = 0
    nested = False
    if body[i] == "N":
        nested = True
        i += 1
    while i < len(body) and body[i] in _ITANIUM_QUALIFIERS:
        i += 1
    parts = []
    if body.startswith("St", i):
        parts.append("std")
        i += 2
    terminated = False
    while i < len(body):
        if body[i] == "E":
            i += 1
            terminated = True
            break
        code = body[i:i + 2]
        if code in ("C1", "C2", "C3", "D0", "D1", "D2"):
            if not parts:
                return None
            cls = parts[-1]
            parts.append(cls if code[0] == "C" else f"~{cls}")
            i += 2
            terminated = True
            break
        token = _length_name(body, i)
        if token is None:
            if nested:
                return None
            break
        part, i = token
        if not part:
            return None
        parts.append(part)
    if not parts:
        return None
    if nested and not terminated:
        return None
    if parts == ["std"]:
        return None
    return "::".join(parts)


def _msvc(name: str):
    """Decode the display-name part of an MSVC `??` / `?name@Class` symbol."""
    body = name[1:]
    if not body:
        return None
    special = ""
    if body.startswith("?"):
        if len(body) < 3:
            return None
        special = body[1]
        rest = body[2:]
    else:
        rest = body
    if special and special not in _MSVC_SPECIAL:
        return None
    fields = []
    for field in rest.split("@"):
        if not field:
            break
        fields.append(field)
    if not fields:
        return None
    if special:
        cls = fields[0]
        return _MSVC_SPECIAL[special].format(cls=cls)
    if len(fields) < 2:
        return None
    member = fields[0]
    owners = list(reversed(fields[1:]))
    return "::".join(owners + [member])


def _rust(name: str):
    """Decode enough Rust v0 path information for a readable display name."""
    body = name[2:]
    if not body:
        return None
    tokens = []
    i = 0
    while i < len(body):
        if not body[i].isdigit():
            i += 1
            continue
        end = i
        while end < len(body) and body[end].isdigit():
            end += 1
        size = int(body[i:end])
        token = body[end:end + size] if end + size <= len(body) else ""
        if token and len(token) == size and token.isidentifier() and token not in _RUST_MARKERS:
            tokens.append(token)
            i = end + size
        else:
            i = end
    if not tokens:
        return None
    return "::".join(tokens[-2:])


def demangle(name: str) -> str:
    """Return a display name for a mangled symbol, or the input unchanged."""
    if not isinstance(name, str) or not name:
        return name
    raw = name
    prefix = ""
    for candidate in ("__imp_", "imp_"):
        if raw.startswith(candidate):
            prefix = candidate
            raw = raw[len(candidate):]
            break
    try:
        if raw.startswith("_Z"):
            decoded = _itanium(raw)
        elif raw.startswith("??") or (raw.startswith("?") and "@" in raw):
            decoded = _msvc(raw)
        elif raw.startswith("_R"):
            decoded = _rust(raw)
        else:
            decoded = None
    except (IndexError, ValueError, TypeError):
        decoded = None
    if not decoded or decoded == raw:
        return name
    return prefix + decoded
