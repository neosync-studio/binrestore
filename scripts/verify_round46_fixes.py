"""
Regression checks for round forty-six Select condition parenthesisation.

Clang's -Wbitwise-conditional-parentheses rejects a ternary whose condition is
a top-level bitwise expression unless that condition has its own parentheses.
The C and language-neutral emitters previously rendered such a Select as
``(A) | (B) ? X : Y``; both now parenthesise composite conditions.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.emit import render as emit_render
from binrestore.ir import Binary, Const, Return, Select, Var
from binrestore.lang import render as lang_render
from binrestore.lift import LiftedFunction
from binrestore.prelude import write_into


def lifted(name: str) -> LiftedFunction:
    return LiftedFunction(
        fn=SimpleNamespace(name=name), cfg=None, blocks={}, stackvars={},
        globals={}, frame_size=0,
    )


def render_line(lf: LiftedFunction, cond, fn) -> str:
    body = [Return(value=Select(cond=cond, a=Const(3, width=32),
                                b=Const(4, width=32), width=32))]
    text = fn(lf, body, params=2)
    return next(line.strip() for line in text.splitlines() if "?" in line)


def main() -> int:
    checks = []
    a1 = Var(key="arg:0", name="a1", width=64, is_param=True)
    a2 = Var(key="arg:1", name="a2", width=64, is_param=True)
    lf = lifted("select_probe")

    cases = [
        ("bitwise or", Binary("|", a1, a2, width=64), "(a1 | a2) ? 3 : 4"),
        ("bitwise and", Binary("&", a1, a2, width=64), "(a1 & a2) ? 3 : 4"),
        ("bitwise xor", Binary("^", a1, a2, width=64), "(a1 ^ a2) ? 3 : 4"),
        ("logical and", Binary("&&", a1, a2, width=64), "(a1 && a2) ? 3 : 4"),
        ("comparison", Binary(">=", a1, a2, width=64), "(a1 >= a2) ? 3 : 4"),
        ("nested select",
         Select(cond=Binary("!=", a1, a2, width=64),
                a=Const(0, width=32), b=Const(1, width=32), width=32),
         "((a1 != a2) ? 0 : 1) ? 3 : 4"),
    ]
    for label, cond, expected in cases:
        line = render_line(lf, cond, emit_render)
        checks.append((f"emit.py {label} condition is parenthesised",
                       expected in line))
        line = render_line(lf, cond, lambda f, b, params: lang_render(
            f, b, params=params, lang="c"))
        checks.append((f"lang.py C {label} condition is parenthesised",
                       expected in line))
        line = render_line(lf, cond, lambda f, b, params: lang_render(
            f, b, params=params, lang="rust"))
        checks.append((f"lang.py Rust {label} condition is parenthesised",
                       expected in line))

    with tempfile.TemporaryDirectory(prefix="round46_") as td:
        td = Path(td)
        write_into(str(td))
        for label, cond, _ in cases[:3]:
            name = "sel_" + label.split()[-1]
            flf = lifted(name)
            body = [Return(value=Select(cond=cond, a=Const(3, width=32),
                                        b=Const(4, width=32), width=32))]
            cfile = td / f"{name}.c"
            cfile.write_text('#include "binrestore_prelude.h"\n\n'
                             + emit_render(flf, body, params=2), encoding="utf-8")
            proc = subprocess.run(
                ["gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                 "-I", str(td), "-c", str(cfile), "-o", str(td / f"{name}.o")],
                capture_output=True, text=True)
            checks.append((f"{label} condition compiles with -Wall -Wextra -Werror",
                           proc.returncode == 0))
            if proc.returncode:
                print(proc.stderr[:1500])

    failed = sum(1 for _, ok in checks if not ok)
    for label, ok in checks:
        print(("OK   " if ok else "FAIL ") + label)
    print()
    print(f"round46 checks={len(checks)} failures={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
