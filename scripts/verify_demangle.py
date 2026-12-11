"""
Regression checks for the display-only demangler.

Run with the project on PYTHONPATH:

    python scripts/verify_demangle.py

Five primary cases cover the three supported prefixes and the mandatory
fallback. A few malformed forms are checked separately; they must also come
back unchanged.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.demangle import demangle


CASES = [
    ("itanium_nested", "_ZN3Foo3barEv", "Foo::bar"),
    ("itanium_flat", "_Z3fooi", "foo"),
    ("msvc_constructor", "??0Widget@@QAE@XZ", "Widget::Widget"),
    ("rust_v0", "_RNvCs1234_7mycrate4main", "mycrate::main"),
    ("plain_c_fallback", "plain_c_function", "plain_c_function"),
]

EDGE_CASES = [
    ("empty", ""),
    ("bare_itanium", "_Z"),
    ("bare_std", "_ZSt"),
    ("truncated_msvc", "??"),
    ("truncated_rust", "_R"),
    ("imp_prefix", "__imp_?bar@Widget@@QEAAHXZ"),
]


def main() -> int:
    """Run the five primary checks plus the malformed-input guards."""
    failures = 0
    for label, raw, expected in CASES:
        got = demangle(raw)
        ok = got == expected
        print(f"{'OK  ' if ok else 'FAIL'} {label}: {raw!r} -> {got!r}")
        failures += 0 if ok else 1
    for label, raw in EDGE_CASES:
        got = demangle(raw)
        expected = raw if not raw.startswith("__imp_") else "__imp_Widget::bar"
        ok = got == expected
        print(f"{'OK  ' if ok else 'FAIL'} edge_{label}: {raw!r} -> {got!r}")
        failures += 0 if ok else 1
    print(f"result: {len(CASES) + len(EDGE_CASES) - failures} passed / "
          f"{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
