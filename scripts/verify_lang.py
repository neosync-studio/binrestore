"""
Cross-language render checks.

The C path must be byte-identical to the frozen `emit.render`; Rust and Python
must enter the new adapters without changing the analysis result. Run with the
project on PYTHONPATH:

    python scripts/verify_lang.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.emit import render as render_c
from binrestore.lang import render
from binrestore.pipeline import Decompiler


def main() -> int:
    """Render one sample through all three languages and check the seam."""
    sample = ROOT / "samples" / "loop.bin"
    dec = Decompiler(str(sample), mode="raw", base=0x1000)
    fns = dec.analyze()
    result = dec.decompile(fns[0])
    frozen = render_c(result.lifted, result.body, params=result.params)
    rust = render(result.lifted, result.body, params=result.params, lang="rust")
    py = render(result.lifted, result.body, params=result.params, lang="py")
    checks = [
        ("c_frozen", result.code == frozen),
        ("rust_enters_adapter", rust.startswith("fn ")),
        ("python_enters_adapter", py.startswith("def ")),
        ("rust_keeps_params", "a1: u64" in rust),
        ("python_keeps_params", "a1: int" in py),
    ]
    failures = 0
    for label, ok in checks:
        print(f"{'OK  ' if ok else 'FAIL'} {label}")
        failures += 0 if ok else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
