"""
Regression checks for round forty-two self-call argument type conversions.

The full libc compile sweep after the complex/variadic/atomic/aggregate ABI
update found two generated files where a direct self call passed a
br_v16_from_bits(xmmN) expression to a function parameter declared double.
The emitter already converted vector parameter variables to scalar argument
types, but non-variable vector expressions (such as br_v16_from_bits calls
produced for live XMM registers) were left unchanged and failed strict
-Werror compilation.

This script renders synthetic self-calling functions through the emitter,
checks that scalar and integer parameter types receive bit-exact conversions,
and compiles the generated C with strict -Werror using the real prelude.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.emit import render
from binrestore.ir import Call, Return, Var
from binrestore.lift import LiftedFunction
from binrestore.prelude import write_into


def make_var(i: int, fp: bool = False) -> Var:
    key = f"argf:{i}" if fp else f"arg:{i}"
    return Var(key=key, name=f"a{i + 1}", width=64, is_param=True)


def vcall(arg: Var) -> Call:
    return Call(target="br_v16_from_bits", args=[arg], width=128)


def main() -> int:
    td = Path(tempfile.mkdtemp(prefix="br_round42_"))
    checks = []
    try:
        write_into(str(td))
        rendered = []

        # Five integer parameters plus five double parameters, matching the
        # sub_dd620 shape: every XMM argument is a live vector expression.
        name = "selfscalar"
        ints = [make_var(i) for i in range(5)]
        args = ints + [vcall(ints[0]) for _ in range(5)]
        lf = LiftedFunction(
            fn=SimpleNamespace(name=name), cfg=None, blocks={},
            stackvars={}, globals={}, frame_size=0,
            float_params={5: 64, 6: 64, 7: 64, 8: 64, 9: 64},
        )
        text = render(lf, [Return(value=Call(target=name, args=args,
                                             width=64))], params=10)
        rendered.append(text)
        checks.append(("scalar self call has double parameters",
                       "double a6" in text and "double a10" in text))
        checks.append(("scalar self call converts vector expression",
                       text.count(
                           "br_f64_bits((uint64_t)br_v16_to_bits("
                           "br_v16_from_bits(") == 5))

        # A vector parameter next to scalar parameters, matching sub_fcbc0:
        # a3 is br_v16, a4 is double, and both receive vector expressions.
        name = "selfmixed"
        lf = LiftedFunction(
            fn=SimpleNamespace(name=name), cfg=None, blocks={},
            stackvars={}, globals={}, frame_size=0,
            float_params={3: 64}, vector_params={2: 128},
        )
        vs = [make_var(0), make_var(1), make_var(2), make_var(3)]
        args = [vs[0], vs[1], vcall(vs[0]), vcall(vs[0])]
        text = render(lf, [Return(value=Call(target=name, args=args,
                                             width=64))], params=4)
        rendered.append(text)
        checks.append(("mixed self call keeps vector parameter type",
                       "br_v16 a3" in text))
        checks.append(("mixed self call converts vector to double",
                       "br_f64_bits((uint64_t)br_v16_to_bits(" in text))

        # Integer and float scalar parameter targets also receive bit-exact
        # conversions from a br_v16_from_bits expression.
        name = "selftypes"
        lf = LiftedFunction(
            fn=SimpleNamespace(name=name), cfg=None, blocks={},
            stackvars={}, globals={}, frame_size=0,
            float_params={2: 32},
        )
        s = [make_var(0), make_var(1), make_var(2)]
        args = [vcall(s[0]), vcall(s[0]), vcall(s[0])]
        text = render(lf, [Return(value=Call(target=name, args=args,
                                             width=64))], params=3)
        rendered.append(text)
        checks.append(("integer self call extracts vector bits",
                       "(uint64_t)br_v16_to_bits(br_v16_from_bits(" in text))
        checks.append(("float self call converts low vector lane",
                       "br_f32_bits((uint32_t)(uint64_t)br_v16_to_bits("
                       "br_v16_from_bits(" in text))

        cfile = td / "round42.c"
        cfile.write_text('#include "binrestore_prelude.h"\n\n'
                         + "\n\n".join(rendered), encoding="utf-8")
        proc = subprocess.run(
            ["gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
             "-I", str(td), "-c", "-o", str(td / "round42.o"),
             str(cfile)],
            capture_output=True, text=True)
        checks.append(("generated C compiles with strict -Werror",
                       proc.returncode == 0))
        if proc.returncode:
            print(proc.stderr[:2000])

        failed = sum(1 for _, ok in checks if not ok)
        for label, ok in checks:
            print(("OK   " if ok else "FAIL ") + label)
        print()
        print(f"round42 checks={len(checks)} failures={failed}")
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())