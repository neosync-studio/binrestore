"""
Regression checks for round forty-seven fixes.

Covers:
  * Select precedence as an operand of ||, && and StructField base;
  * diffexec.screen() reporting avoid_zero from IR-level division checks;
  * For statement traversal in the shared statement flatteners;
  * For and Switch traversal in naming, call collection and _flat helpers;
  * delayed annotations for Sequence in emit.py and Tuple in cfg.py.
"""

from __future__ import annotations

import ctypes
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import get_type_hints

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore import cfg as cfg_module
from binrestore.diffexec import screen
from binrestore.emit import _calls_setjmp, render as emit_render
from binrestore.ir import (
    Assign, Binary, Call, CallStmt, Const, For, Load, Return, Select,
    StructField, Switch, Var,
)
from binrestore.lang import render as lang_render
from binrestore.lift import LiftedFunction
from binrestore.naming import rename_locals
from binrestore.pipeline import Decompiler
from binrestore.prelude import write_into


def lifted(name: str) -> LiftedFunction:
    return LiftedFunction(
        fn=SimpleNamespace(name=name), cfg=None, blocks={}, stackvars={},
        globals={}, frame_size=0,
    )


def return_line(text: str, token: str = "return") -> str:
    return next(line.strip() for line in text.splitlines() if token in line)


def main() -> int:
    checks = []
    a1 = Var(key="arg:0", name="a1", width=64, is_param=True)
    a2 = Var(key="arg:1", name="a2", width=64, is_param=True)
    a3 = Var(key="arg:2", name="a3", width=64, is_param=True)
    sel = Select(cond=a1, a=Const(10, width=64), b=Const(20, width=64),
                 width=64)
    lf = lifted("select_probe")

    expected = [
        ("or right", Binary("||", a1, sel, width=64),
         "a1 || (a1 ? 0xa : 0x14)"),
        ("or left", Binary("||", sel, a1, width=64),
         "(a1 ? 0xa : 0x14) || a1"),
        ("and left", Binary("&&", sel, a2, width=64),
         "(a1 ? 0xa : 0x14) && a2"),
        ("and right", Binary("&&", a1, sel, width=64),
         "a1 && (a1 ? 0xa : 0x14)"),
    ]
    for label, expr, want in expected:
        body = [Return(value=expr)]
        line = return_line(emit_render(lf, body, params=2))
        checks.append((f"C emitter {label} parenthesises Select",
                       want in line))
        for lang in ("c", "rust", "py"):
            line = return_line(lang_render(lf, body, params=2, lang=lang))
            checks.append((f"lang.py {lang} {label} parenthesises Select",
                           want in line))

    field = StructField(base=sel, field_name="lo", width=32)
    line = return_line(emit_render(lf, [Return(value=field)], params=2))
    checks.append(("C emitter parenthesises Select as StructField base",
                   "(a1 ? 0xa : 0x14).lo" in line))

    with tempfile.TemporaryDirectory(prefix="round47_") as td:
        td = Path(td)
        write_into(str(td))
        cc = shutil.which("gcc") or shutil.which("cc")
        if cc is None:
            checks.append(("C compiler available", False))
        else:
            or_lf = lifted("or_probe")
            and_lf = lifted("and_probe")
            var_sel = Select(cond=a1, a=a2, b=a3, width=64)
            ctext = '#include "binrestore_prelude.h"\n\n'
            ctext += emit_render(
                or_lf,
                [Return(value=Binary("||", a1, var_sel, width=64))],
                params=3,
            )
            ctext += "\n" + emit_render(
                and_lf,
                [Return(value=Binary("&&", var_sel, a1, width=64))],
                params=3,
            )
            cfile = td / "probe.c"
            cfile.write_text(ctext, encoding="utf-8")
            lib = td / "probe.so"
            proc = subprocess.run(
                [cc, "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                 "-fPIC", "-shared", "-I", str(td), "-o", str(lib),
                 str(cfile)],
                capture_output=True, text=True)
            checks.append(("generated precedence probe compiles with -Werror",
                           proc.returncode == 0))
            if proc.returncode:
                print(proc.stderr[:1500])
            else:
                dll = ctypes.CDLL(str(lib))
                dll.or_probe.restype = ctypes.c_uint64
                dll.or_probe.argtypes = [ctypes.c_uint64] * 3
                dll.and_probe.restype = ctypes.c_uint64
                dll.and_probe.argtypes = [ctypes.c_uint64] * 3
                checks.append(("or_probe(1, 0, 7) keeps Select as rhs",
                               dll.or_probe(1, 0, 7) == 1))
                checks.append(("or_probe(0, 0, 7) evaluates Select false arm",
                               dll.or_probe(0, 0, 7) == 1))
                checks.append(("and_probe(1, 7, 9) keeps Select as lhs",
                               dll.and_probe(1, 7, 9) == 1))
                checks.append(("and_probe(1, 0, 9) evaluates logical and",
                               dll.and_probe(1, 0, 9) == 0))

    av = Var(key="t:0", name="a", width=64)
    r = screen([Return(value=Binary("/", av, av, width=64))], None, fn=None)
    checks.append(("screen flags IR division by variable as avoid_zero",
                   r["avoid_zero"] is True and r["reasons"] == []))
    r = screen([Return(value=Binary("%", av, av, width=64))], None, fn=None)
    checks.append(("screen flags IR remainder by variable as avoid_zero",
                   r["avoid_zero"] is True))
    r = screen([Return(value=Binary("/", av, Const(2, width=64), width=64))],
               None, fn=None)
    checks.append(("screen does not flag division by nonzero constant",
                   r["avoid_zero"] is False))

    for_lf = lifted("for_probe")
    for_body = [For(cond=Const(1, 64), body=[Return(value=Const(7, 32))])]
    c_text = emit_render(for_lf, for_body, params=0)
    checks.append(("C emit _flat sees Return inside For",
                   "return 7;" in c_text and "void for_probe" not in c_text))
    rust_text = lang_render(for_lf, for_body, params=0, lang="rust")
    checks.append(("Rust lang _flat sees Return inside For",
                   "return 7;" in rust_text and "-> u32" in rust_text))
    py_text = lang_render(for_lf, for_body, params=0, lang="py")
    checks.append(("Python lang _flat sees Return inside For",
                   "return 7" in py_text and "-> int" in py_text))

    v_for = Var(key="stk:-8", name="v_8", width=64)
    v_ptr = Var(key="stk:-16", name="v_16", width=64)
    v_case = Var(key="stk:-24", name="v_24", width=64)
    v_default = Var(key="stk:-32", name="v_32", width=64)
    name_body = [
        For(cond=Binary("==", v_for, Const(0, width=64), width=64),
            body=[Assign(dst=v_ptr,
                         src=Load(addr=v_ptr, width=64))]),
        Switch(value=Const(0, width=64),
               cases=[([0], [Assign(dst=v_case,
                                    src=Const(1, width=64))])],
               default=[Assign(dst=v_default, src=Const(2, width=64))]),
    ]
    rename_locals(None, name_body)
    checks.append(("naming scans For condition and body",
                   v_for.name == "v1" and v_ptr.name == "ptr2"))
    checks.append(("naming scans Switch case and default",
                   v_case.name == "v3" and v_default.name == "v4"))

    call_body = [
        For(cond=Const(1, 64),
            init=Assign(dst=Var(key="loop:i", name="i", width=64),
                        src=Call(target="init_call", width=64)),
            step=Assign(dst=Var(key="loop:i", name="i", width=64),
                        src=Call(target="step_call", width=64)),
            body=[CallStmt(call=Call(target="body_call", width=64))]),
        Switch(value=Const(1, 64),
               cases=[([1], [CallStmt(
                   call=Call(target="case_call", width=64))])],
               default=[CallStmt(
                   call=Call(target="default_call", width=64))]),
    ]
    calls = Decompiler._calls(None, call_body)
    targets = {c.target for c in calls}
    checks.append(("pipeline _calls collects For init/step/body",
                   {"init_call", "step_call", "body_call"} <= targets))
    checks.append(("pipeline _calls collects Switch case/default",
                   {"case_call", "default_call"} <= targets))

    try:
        hints = get_type_hints(_calls_setjmp)
        checks.append(("emit.Sequence imported for delayed annotation",
                       "lines" in hints))
    except Exception:
        checks.append(("emit.Sequence imported for delayed annotation", False))
    checks.append(("cfg.Tuple imported for delayed annotation",
                   hasattr(cfg_module, "Tuple")))

    failed = sum(1 for _, ok in checks if not ok)
    for label, ok in checks:
        print(("OK   " if ok else "FAIL ") + label)
    print()
    print(f"round47 checks={len(checks)} failures={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())