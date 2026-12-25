"""
Regression checks for round seven adversarial fixes.

Covers the endbr64/ret empty-target no-op path for floating-point identity
functions, ELF .cold fragment reattachment for optimized switch loops, the
movhpd packed-store path seen at -O3, cross-block materialization of RBP used
as a general register (read through a memory operand at -O1), and emitter
handling of a callee called with inconsistent argument counts or floating-point
parameter widths. It also covers long-double returns with mixed long-double,
double, float and integer arguments (ld_mixed_args) against XMM0 return
forcing.
"""

from __future__ import annotations

import ctypes
import math
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.emit import render
from binrestore.ir import Assign, Call, Load, Return, Var
from binrestore.lift import LiftedFunction
from binrestore.prelude import write_into

OUT = ROOT / "out" / "verify" / "round7_fixes"
SRC = OUT / "round7.c"

FIXTURE = r"""/* built by scripts/verify_round7_fixes.py */
#include <stdint.h>
#define EX __attribute__((noinline, visibility("default")))

EX double d_id(double x) { return x; }
EX float f_id(float x) { return x; }
EX long double ld_id(long double x) { return x; }

EX double d_id_call(int n, double x) {
    for (int i = 0; i < (n & 7); i++) x = d_id(x) + 0.5;
    return d_id(x);
}

EX float f_id_call(float a, float b) {
    float x = f_id(a) * 0.5f + f_id(b);
    return f_id(x);
}

EX long double ld_id_call(long double x, int n) {
    for (int i = 0; i < (n & 3); i++) x = ld_id(x * 0.5L + 1.0L);
    return x;
}

EX long double ld_mixed_args(long double a0, long double a1, long double a2,
                             long double a3, long double a4, long double a5,
                             int64_t a6, double a7, float a8, int64_t a9) {
    return a0 + a1 + a2 * 2.0L + a3 * 0.5L + a4 - a5
           + (long double)a6 * 0.25L + (long double)a8
           + (long double)(a7 * 0.5) + (long double)a9;
}

EX double switch_d(int n, double x) {
    for (int i = 0; i < (n & 15); i++) {
        switch ((n + i) & 7) {
        case 0: x += 1.5; break;
        case 1: x *= 1.25; break;
        case 2: x -= 0.5; break;
        case 3: x += t_; break;
        case 4: x *= 0.5; break;
        case 5: x -= t_ * 0.25; break;
        case 6: x += 2.0; break;
        default: x = 0.0;
        }
    }
    return x;
}

EX double cold_h(double x) { return x * x * 0.25 + 1.0; }

EX double switch_hard(int n, double x) {
    for (int i = 0; i < (n & 15); i++) {
        switch ((n * 7 + i) & 15) {
        case 0: x += cold_h(x); break;
        case 1: x = x * 1.25 - cold_h(x * 0.5); break;
        case 2: if (x > 50) x -= cold_h(x * 0.1); else x += 1.5; break;
        case 3: x += 2.0; break;
        case 4: x *= 0.75; break;
        case 5: x -= x * 0.125; break;
        case 6: x += (double)(i & 3); break;
        case 7: x = -x; break;
        case 8: x += 3.25; break;
        case 9: x *= 1.5; break;
        case 10: x -= 0.5; break;
        case 11: x += cold_h(x * 0.25); break;
        case 12: x *= 0.5; break;
        case 13: if (x < 0) x = cold_h(-x); break;
        case 14: x += 1.0; break;
        default: if (x > 1000.0) x = cold_h(x * 0.01); else x -= 2.0; break;
        }
    }
    return x;
}

EX double d_array_ops(double x, int n) {
    double a[16];
    for (int i = 0; i < 16; i++) a[i] = x + i * 0.5;
    double s = 0;
    for (int i = 0; i < 16; i++) s += a[i] * a[(i * 3) & 15];
    for (int i = 0; i < 16; i++) a[i] += a[(i + 1) & 15] * 0.25;
    return s + a[n & 15];
}

EX float fp_switch_f(int n, float x) {
    float a[8];
    for (int i = 0; i < 8; i++) a[i] = x * (float)(i + 1) * 0.25f;
    float s = 0;
    for (int i = 0; i < (n & 7); i++) {
        switch ((n + i) & 7) {
        case 0: s += a[i]; break;
        case 1: s -= a[(i * 3) & 7]; break;
        case 2: s = s * 1.125f + 0.5f; break;
        case 3: a[i] = s * 0.5f; a[(i + 1) & 7] += 1.0f; break;
        case 4: s = (s < 0) ? -s : s; break;
        case 5: s -= 0.25f; continue;
        case 6: s += a[(i ^ 3) & 7]; break;
        default: s = 0;
        }
    }
    return s;
}
""".replace("t_", "x")

CT = {
    "double": ctypes.c_double,
    "float": ctypes.c_float,
    "long double": ctypes.c_longdouble,
    "int": ctypes.c_int,
}


def run(args: list) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def cc_compile(args: list) -> subprocess.CompletedProcess:
    return subprocess.run(["gcc"] + args, cwd=str(ROOT),
                          capture_output=True, text=True, errors="replace")


def same(a, b) -> bool:
    if isinstance(a, float) and isinstance(b, float):
        if math.isnan(a) and math.isnan(b):
            return True
        try:
            return math.isclose(float(a), float(b), rel_tol=2e-4,
                                abs_tol=2e-3)
        except Exception:
            return a == b
    return a == b


def exec_case(opt: str) -> list:
    checks = []
    tag = opt.replace("-", "")
    so = OUT / f"orig_{tag}.so"
    emdir = OUT / f"em_{tag}"
    built = cc_compile([opt, "-fPIC", "-shared", "-fno-stack-protector",
                        "-o", str(so), str(SRC)])
    checks.append((f"{opt} fixture builds", built.returncode == 0))
    if built.returncode != 0:
        return checks
    if emdir.exists():
        shutil.rmtree(emdir)
    proc = run(["dec", str(so), "--all", "--min-size", "0",
                "--out", str(emdir)])
    checks.append((f"{opt} decompiles", proc.returncode == 0))
    if proc.returncode != 0:
        return checks
    sources = sorted(emdir.glob("*.c"))
    emso = emdir / f"em_{tag}.so"
    compiled = cc_compile(["-std=gnu11", "-O1", "-fPIC", "-shared", "-w",
                           "-I", str(emdir), "-Wl,--allow-multiple-definition",
                           "-o", str(emso)] + [str(s) for s in sources])
    checks.append((f"{opt} emitted code links", compiled.returncode == 0))
    if compiled.returncode != 0:
        checks.append((f"{opt} link log",
                       compiled.stderr.splitlines()[0] if compiled.stderr else "?"))
        return checks
    werr = 0
    for f in sources:
        p = cc_compile(["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                        "-fPIC", "-I", str(emdir), "-c", str(f),
                        "-o", str(emdir / "_w.o")])
        if p.returncode != 0:
            werr += 1
            checks.append((f"{opt} werror {f.name}",
                           p.stderr.splitlines()[0] if p.stderr else "?"))
    checks.append((f"{opt} emitted code compiles -Werror", werr == 0))

    orig = ctypes.CDLL(str(so))
    mine = ctypes.CDLL(str(emso))
    rng = random.Random(707)
    sigs = {
        "d_id": ([CT["double"]], CT["double"]),
        "f_id": ([CT["float"]], CT["float"]),
        "ld_id": ([CT["long double"]], CT["long double"]),
        "d_id_call": ([CT["int"], CT["double"]], CT["double"]),
        "f_id_call": ([CT["float"], CT["float"]], CT["float"]),
        "ld_id_call": ([CT["long double"], CT["int"]], CT["long double"]),
        "ld_mixed_args": ([CT["long double"]] * 6
                          + [CT["int"], CT["double"], CT["float"], CT["int"]],
                          CT["long double"]),
        "switch_d": ([CT["int"], CT["double"]], CT["double"]),
        "d_array_ops": ([CT["double"], CT["int"]], CT["double"]),
        "switch_hard": ([CT["int"], CT["double"]], CT["double"]),
        "fp_switch_f": ([CT["int"], CT["float"]], CT["float"]),
    }
    for name, (atypes, rtype) in sigs.items():
        try:
            fo = getattr(orig, name)
            fm = getattr(mine, name)
        except Exception as exc:
            checks.append((f"{opt} {name} present", False))
            continue
        fo.argtypes = atypes
        fo.restype = rtype
        fm.argtypes = atypes
        fm.restype = rtype
        bad = 0
        cases = 12 if name == "fp_switch_f" else 5
        for it in range(cases):
            if name in ("d_id", "f_id", "ld_id"):
                args = [rng.uniform(-5, 5)]
            elif name in ("d_id_call", "switch_d", "switch_hard"):
                args = [rng.randint(-20, 20), rng.uniform(-4, 4)]
            elif name == "d_array_ops":
                args = [rng.uniform(-4, 4), rng.randint(-20, 20)]
            elif name == "f_id_call":
                args = [rng.uniform(-5, 5), rng.uniform(-5, 5)]
            elif name == "ld_mixed_args":
                args = ([rng.uniform(-5, 5) for _ in range(6)]
                        + [rng.randint(-20, 20), rng.uniform(-4, 4),
                           rng.uniform(-4, 4), rng.randint(-20, 20)])
            elif name == "fp_switch_f":
                ns = [0, 1, 2, 3, 4, 5, 6, 7, 85, 37, 22, 90]
                args = [ns[it], rng.uniform(-4, 4)]
            else:
                args = [rng.uniform(-5, 5), rng.randint(-9, 9)]
            try:
                a = fo(*args)
                b = fm(*args)
            except Exception:
                bad += 1
                break
            if not same(a, b):
                bad += 1
                break
        checks.append((f"{opt} {name} differential ({cases} cases)", bad == 0))
    return checks


def emitter_checks() -> list:
    checks = []
    write_into(str(OUT))

    def compile_unit(name: str, text: str) -> tuple:
        path = OUT / (name + ".c")
        path.write_text('#include "binrestore_prelude.h"\n\n' + text + "\n",
                        encoding="utf-8")
        proc = cc_compile(["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                           "-I", str(OUT), "-c", str(path),
                           "-o", str(OUT / (name + ".o"))])
        return proc.returncode == 0, proc.stderr

    lf = LiftedFunction(fn=SimpleNamespace(name="demo"), cfg=None, blocks={},
                        stackvars={}, globals={}, frame_size=0)
    x = Var(key="r:RAX", name="r_rax", width=64)
    rdi = Var(key="r:RDI", name="r_rdi", width=64)
    rcx = Var(key="r:RCX", name="r_rcx", width=64)
    rdx = Var(key="r:RDX", name="r_rdx", width=64)
    f32 = Load(addr=rcx, width=32, fp=True)
    f64 = Load(addr=rdx, width=64, fp=True)
    call14 = Call(target="callee",
                  args=[rdi] * 6 + [f32, f32] + [f64] * 6, width=64)
    call18 = Call(target="callee",
                  args=[rdi] * 6 + [f64] * 6 + [x] * 6, width=64)
    code = render(lf, [Assign(dst=x, src=call14),
                       Assign(dst=x, src=call18),
                       Return(value=x)])
    checks.append(("flexible callee uses generic declaration",
                   "extern char callee[];" in code))
    checks.append(("flexible callee casts both call sites",
                   code.count("(uintptr_t)callee") == 2))
    ok, log = compile_unit("flex_calls", code)
    checks.append(("flexible callee unit compiles", ok))
    if not ok:
        checks.append(("flexible callee error",
                       log.splitlines()[0] if log else "?"))

    call_a = Call(target="helper",
                  args=[rdi] * 6 + [f32, f32] + [f64] * 6, width=64)
    call_b = Call(target="helper",
                  args=[rdi] * 6 + [f32, f32] + [f64] * 6, width=64)
    code2 = render(lf, [Assign(dst=x, src=call_a),
                        Assign(dst=x, src=call_b),
                        Return(value=x)])
    checks.append(("consistent float callee keeps prototype",
                   "extern uint64_t helper(uint64_t, uint64_t, uint64_t, "
                   "uint64_t, uint64_t, uint64_t, float, float, double, "
                   "double, double, double, double, double);" in code2))
    ok2, log2 = compile_unit("consistent_calls", code2)
    checks.append(("consistent float callee compiles", ok2))
    if not ok2:
        checks.append(("consistent float error",
                       log2.splitlines()[0] if log2 else "?"))

    self_call_a = Call(target="demo", args=[rdi] * 18, width=64)
    self_call_b = Call(target="demo", args=[rdi] * 4, width=64)
    code3 = render(lf, [Assign(dst=x, src=self_call_a),
                        Assign(dst=x, src=self_call_b),
                        Return(value=x)], params=2)
    checks.append(("recursive calls are not opaque",
                   "extern char demo" not in code3
                   and "demo(r_rdi, r_rdi)" in code3))
    ok3, log3 = compile_unit("self_calls", code3)
    checks.append(("recursive calls unit compiles", ok3))
    if not ok3:
        checks.append(("recursive calls error",
                       log3.splitlines()[0] if log3 else "?"))
    return checks


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    checks = []
    for opt in ("-O1", "-O2", "-O3"):
        checks.extend(exec_case(opt))
    checks.extend(emitter_checks())
    bad = 0
    for name, passed in checks:
        print(("OK   " if passed else "FAIL ") + name)
        if not passed:
            bad += 1
    print()
    print("result: %d passed / %d failed" % (len(checks) - bad, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
