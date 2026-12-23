"""
Regression checks for the fourth adversarial bug-hunt round.

Covers Win64 calling-convention lifting defects found with differential
execution: stack-passed integer arguments beyond four registers, caller stack
slots that overlap live locals, floating-point stack slots and XMM0 return
values, tail and indirect floating-point calls, mixed integer/float argument
order, float32 calls through default-promoted prototypes, copied XMM scalars,
and partial-width writes of wide stack slots.

The fixture is compiled as a Windows x64 DLL with zig cc and linked with GNU
ld.  The emitted C is compiled natively and executed against a native copy of
the same fixture through ctypes.
"""

from __future__ import annotations

import ctypes
import math
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

OUT = ROOT / "out" / "verify" / "round4_fixes"
SRC = OUT / "round4.c"
REF_SRC = OUT / "round4_ref.c"
U64 = ctypes.c_uint64
F64 = ctypes.c_double
F32 = ctypes.c_float

FIXTURE = r"""/* built by scripts/verify_round4_fixes.py */
typedef unsigned long long u64;
typedef double f64;
typedef float f32;
#if defined(_WIN32)
#define EX __declspec(dllexport)
#else
#define EX __attribute__((visibility("default")))
#endif
#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

NOINLINE EX u64 sink10(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                       u64 g, u64 h, u64 i, u64 j) {
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8
         + i * 9 + j * 10;
}

NOINLINE EX u64 sink4(u64 a, u64 b, u64 c, u64 d) {
    return a + b * 2 + c * 4 + d * 8;
}

EX u64 caller10(u64 a, u64 b) {
    return sink10(a, b, a + 1, b + 2, a + 3, b + 4, a + 5, b + 6,
                  a + 7, b + 8) + 7;
}

EX u64 locals_call4(u64 a, u64 b) {
    volatile u64 loc[12];
    loc[0] = a; loc[1] = b; loc[2] = a + 1; loc[3] = b + 1;
    loc[4] = a + 2; loc[5] = b + 2; loc[6] = a + 3; loc[7] = b + 3;
    loc[8] = a + 4; loc[9] = b + 4; loc[10] = a + 5; loc[11] = b + 5;
    u64 r = sink4(a, b, loc[0], loc[1]);
    return r + loc[2] + loc[3] + loc[4] + loc[5] + loc[6] + loc[7]
         + loc[8] + loc[9] + loc[10] + loc[11];
}

NOINLINE EX f64 nine_double(f64 a, f64 b, f64 c, f64 d, f64 e, f64 f,
                             f64 g, f64 h, f64 i) {
    return a + b + c + d + e + f + g + h + i;
}

EX f64 caller_double(f64 x, f64 y) {
    return nine_double(x, y, x + 1, y + 2, x + 3, y + 4, x + 5, y + 6,
                       x + 7) + 0.5;
}

EX f64 tail_double(f64 x, f64 y) {
    return nine_double(x, y, x + 1, y + 2, x + 3, y + 4, x + 5, y + 6,
                       x + 7);
}

NOINLINE EX f64 mix4(f64 x, u64 a, f64 y, u64 b, f64 z) {
    volatile f64 s = x + (f64)a + y + (f64)b + z;
    return s;
}

EX f64 caller_mix(f64 x, u64 a, f64 y, u64 b) {
    return mix4(x, a, y, b, x + y);
}

EX f64 caller_i_f(u64 a, f64 x, u64 b, f64 y) {
    return mix4(x, a, y, b, (f64)(a + b));
}

NOINLINE EX f64 add2(f64 a, f64 b) {
    return a + b * 2;
}

EX f64 call_indirect(f64 x, f64 y) {
    f64 (*fp)(f64, f64) = add2;
    return fp(x, y) + 0.25;
}

EX f64 tail_indirect(f64 x, f64 y) {
    f64 (*fp)(f64, f64) = add2;
    return fp(x, y + 1);
}

NOINLINE EX f32 addf(f32 a, f32 b) {
    volatile f32 s = a + b;
    return s;
}

EX f32 callf(f32 x, f32 y) {
    return addf(x, y) + 0.5f;
}

NOINLINE EX f32 mixf(f32 x, u64 a, f64 y, f32 z) {
    volatile f32 s = x + (f32)a + (f32)y + z;
    return s;
}

EX f32 call_mixf(f32 x, u64 a, f64 y, f32 z) {
    return mixf(x, a, y, z) + 1.0f;
}

EX f64 cond_tail(f64 x, f64 y, u64 k) {
    if (k) return add2(x, y);
    return x - y;
}

EX f64 assign_then_tail(f64 x, f64 y, u64 k) {
    f64 r;
    if (k) r = add2(x, y);
    else r = x - y;
    return r + 0.25;
}

EX f64 assign_ind(f64 x, f64 y, u64 k) {
    f64 r;
    if (k) {
        f64 (*fp)(f64, f64) = add2;
        r = fp(x, y);
    } else {
        r = x - y;
    }
    return r + 0.25;
}

NOINLINE EX f64 mix5(f64 a, u64 b, f64 c, u64 d, f64 e, u64 g, f64 h,
                      u64 i, f64 j, f64 k, u64 l) {
    volatile f64 s = a + (f64)b + c + (f64)d + e + (f64)g + h + (f64)i
                   + j + k + (f64)l;
    return s;
}

EX f64 caller5x(f64 x, u64 y) {
    return mix5(x, y, x + 1, y + 2, x + 3, y + 4, x + 5, y + 6,
                x + 7, x + 8, y + 9);
}

NOINLINE EX f32 mixf5(f32 a, u64 b, f32 c, u64 d, f32 e, u64 g, f32 h,
                       u64 i, f32 j, f32 k, u64 l) {
    volatile f32 s = a + (f32)b + c + (f32)d + e + (f32)g + h + (f32)i
                   + j + k + (f32)l;
    return s;
}

EX f32 callerf5(f32 x, u64 y) {
    return mixf5(x, y, x + 1.0f, y + 2, x + 3.0f, y + 4, x + 5.0f, y + 6,
                 x + 7.0f, x + 8.0f, y + 9);
}

EX f64 ind_branch(f64 x, f64 y, f64 (*fp)(f64, f64), u64 k) {
    if (k) return fp(x, y);
    return x - y;
}

EX f32 ind_branchf(f32 x, f32 y, f32 (*fp)(f32, f32), u64 k) {
    if (k) return fp(x, y);
    return x - y;
}

NOINLINE EX f64 branchy(f64 x, f64 y, u64 k) {
    if (k) return x + y * 2.0;
    return x - y;
}

EX f64 thunk_tail(f64 x, f64 y, u64 k) {
    return branchy(x, y, k);
}

NOINLINE EX f32 branchyf(f32 x, f32 y, u64 k) {
    if (k) return x + y * 2.0f;
    return x - y;
}

EX f32 thunk_tailf(f32 x, f32 y, u64 k) {
    return branchyf(x, y, k);
}

NOINLINE EX f64 br3(f64 x, f64 y, u64 k) {
    if (k) y = x + 1.0;
    return x + y;
}

EX f64 thunk3(f64 x, f64 y, u64 k) {
    return br3(x, y, k);
}

NOINLINE EX u64 bri(u64 a, u64 b, u64 k) {
    if (k) b = a + 1;
    return a + b * 2;
}

EX u64 thunki(u64 a, u64 b, u64 k) {
    return bri(a, b, k);
}

NOINLINE EX f64 br4(f64 a, f64 b, f64 c, u64 k) {
    if (k) b = a + c;
    return a + b * c;
}

EX f64 thunk4(f64 a, f64 b, f64 c, u64 k) {
    return br4(a, b, c, k);
}

NOINLINE EX u64 target6(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6;
}

EX u64 thunk6(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    return target6(a, b, c, d, e, f);
}

NOINLINE EX f64 tdouble6(f64 a, f64 b, f64 c, f64 d, f64 e, f64 f) {
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6;
}

EX f64 thunkd6(f64 a, f64 b, f64 c, f64 d, f64 e, f64 f) {
    return tdouble6(a, b, c, d, e, f);
}

NOINLINE EX u64 targetmix(u64 a, f64 b, u64 c, f64 d, u64 e, u64 f) {
    volatile f64 s = b + d + (f64)e + (f64)f;
    return a + c + (u64)s;
}

EX u64 thunkmix(u64 a, f64 b, u64 c, f64 d, u64 e, u64 f) {
    return targetmix(a, b, c, d, e, f);
}

NOINLINE EX u64 sink6(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6;
}

EX u64 tail_ind6(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                  u64 (*fp)(u64, u64, u64, u64, u64, u64)) {
    return fp(a, b, c, d, e, f);
}

EX u64 call_ind6(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                  u64 (*fp)(u64, u64, u64, u64, u64, u64)) {
    return fp(a, b, c, d, e, f) + 7;
}

EX u64 tail_ind6_const(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f,
                        u64 (*fp)(u64, u64, u64, u64, u64, u64)) {
    return fp(a, b, c, d, e + 1, f + 2);
}

NOINLINE EX f64 sum6d(f64 a, f64 b, f64 c, f64 d, f64 e, f64 f) {
    return a + b + c + d + e + f;
}

EX f64 call6d(f64 a, f64 b, f64 c, f64 d, f64 e, f64 f) {
    return sum6d(a, b, c, d, e, f) + 0.5;
}

EX f64 tail6d(f64 a, f64 b, f64 c, f64 d, f64 e, f64 f) {
    return sum6d(a, b, c, d, e, f);
}
"""

# Native reference: same arithmetic, renamed and without Windows attributes.
REF_FIXTURE = FIXTURE.replace("__declspec(dllexport)", "").replace(
    "__attribute__((visibility(\"default\")))", "")
_REF_NAMES = ("sink10", "sink4", "caller10", "locals_call4", "nine_double",
              "caller_double", "tail_double", "mix4", "caller_mix",
              "caller_i_f", "add2", "addf2", "call_indirect", "tail_indirect", "addf",
              "callf", "mixf", "call_mixf", "cond_tail", "assign_then_tail",
              "assign_ind", "mix5", "caller5x", "mixf5", "callerf5",
              "ind_branch", "ind_branchf", "branchy", "thunk_tail", "branchyf",
              "thunk_tailf", "br3", "thunk3", "bri", "thunki", "br4",
              "thunk4", "target6", "thunk6", "tdouble6", "thunkd6", "targetmix",
              "thunkmix", "sink6", "tail_ind6", "call_ind6", "tail_ind6_const",
              "sum6d", "call6d", "tail6d")
REF_FIXTURE = re.sub(
    r"\b(" + "|".join(sorted(_REF_NAMES, key=len, reverse=True)) + r")\b",
    r"ref_\1", REF_FIXTURE)
REF_FIXTURE = REF_FIXTURE.replace(
    "typedef float f32;", "typedef float f32;\n#define EX\n")


def zig_prefix() -> list:
    return [sys.executable, "-m", "ziglang", "cc"]


def run_cli(args: list) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def build_dll(opt: str, lib: Path) -> tuple[bool, str]:
    obj = lib.with_suffix(".obj")
    cmd = zig_prefix() + ["-target", "x86_64-windows-gnu", opt,
                          "-fno-sanitize=all", "-c", "-nostdlib",
                          "-o", str(obj), str(SRC)]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if proc.returncode != 0:
        return False, proc.stderr[-2000:]
    ld = shutil.which("ld")
    if not ld:
        return False, "GNU ld with i386pep support is required"
    proc = subprocess.run(
        [ld, "-mi386pep", "-shared", "--export-all-symbols", "-o", str(lib),
         str(obj), "--entry", "caller10"],
        capture_output=True, text=True, errors="replace")
    return proc.returncode == 0, proc.stderr[-2000:]


def same_f32(a: float, b: float) -> bool:
    return struct.pack("<f", a) == struct.pack("<f", b)


def same_f64(a: float, b: float) -> bool:
    if math.isnan(a) or math.isnan(b):
        return math.isnan(a) and math.isnan(b)
    return struct.pack("<d", a) == struct.pack("<d", b)


def main() -> int:
    checks = 0
    bad = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, bad
        checks += 1
        if not ok:
            bad += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    REF_SRC.write_text(REF_FIXTURE, encoding="utf-8")

    ref_lib = OUT / "ref.so"
    proc = subprocess.run(
        ["gcc", "-std=gnu11", "-O1", "-fPIC", "-shared", "-o", str(ref_lib),
         str(REF_SRC)],
        capture_output=True, text=True, errors="replace")
    check("native reference builds", proc.returncode == 0,
          proc.stderr[-2000:])
    if proc.returncode != 0:
        print("result: %d passed / %d failed" % (checks - bad, bad))
        return 1

    ref = ctypes.CDLL(str(ref_lib))
    for opt in ("-O0", "-O1", "-O2"):
        lib = OUT / ("orig_%s.dll" % opt[1:])
        built, err = build_dll(opt, lib)
        check("fixture builds %s" % opt, built, err)
        if not built:
            continue

        em = OUT / ("emitted_%s" % opt[1:])
        if em.exists():
            shutil.rmtree(em)
        em.mkdir()
        dec = run_cli(["dec", str(lib), "--all", "--min-size", "0",
                       "--out", str(em)])
        check("decompile all %s" % opt, dec.returncode == 0,
              (dec.stderr or dec.stdout)[-1500:])
        if dec.returncode != 0:
            continue

        sources = sorted(em.glob("*.c"))
        out_lib = em / "emitted.so"
        comp = subprocess.run(
            ["gcc", "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wall",
             "-Wextra", "-Werror", "-Wl,--allow-multiple-definition",
             "-I", str(em), "-o", str(out_lib)] + [str(p) for p in sources],
            capture_output=True, text=True, errors="replace")
        check("emitted compiles -Werror %s" % opt, comp.returncode == 0,
              comp.stderr[-2500:])
        if comp.returncode != 0:
            continue

        mine = ctypes.CDLL(str(out_lib))

        def compare_u64(name: str, args_list: list) -> None:
            fo = getattr(ref, "ref_" + name)
            fm = getattr(mine, name)
            fo.restype = fm.restype = U64
            fo.argtypes = fm.argtypes = [U64] * len(args_list[0])
            mismatch = None
            for args in args_list:
                want = int(fo(*args))
                got = int(fm(*args))
                if want != got:
                    mismatch = (args, want, got)
                    break
            check("%s agrees %s" % (name, opt), mismatch is None,
                  "" if mismatch is None else "%r" % (mismatch,))

        def compare_fp(name: str, restype, argtypes, args_list: list,
                       same) -> None:
            fo = getattr(ref, "ref_" + name)
            fm = getattr(mine, name)
            fo.restype = fm.restype = restype
            fo.argtypes = fm.argtypes = argtypes
            mismatch = None
            for args in args_list:
                want = fo(*args)
                got = fm(*args)
                if not same(float(want), float(got)):
                    mismatch = (args, want, got)
                    break
            check("%s agrees %s" % (name, opt), mismatch is None,
                  "" if mismatch is None else "%r" % (mismatch,))

        u64_args = [(0, 0), (1, 2), (0x123456789ABCDEF, 0x7), (7, 13),
                    (0xFFFFFFFFFFFFFFFF, 3)]
        compare_u64("caller10", u64_args)
        compare_u64("locals_call4", u64_args)

        f64_2 = [(-3.5, 7.25), (0.0, 0.0), (1.5, -2.25), (1e12, -1e10)]
        compare_fp("caller_double", F64, [F64, F64], f64_2, same_f64)
        compare_fp("tail_double", F64, [F64, F64], f64_2, same_f64)
        compare_fp("call_indirect", F64, [F64, F64], f64_2, same_f64)
        compare_fp("tail_indirect", F64, [F64, F64], f64_2, same_f64)
        compare_fp("caller_mix", F64, [F64, U64, F64, U64],
                   [(1.5, 3, 2.5, 4), (-0.25, 9, 8.0, 2), (0.0, 0, 1.0, 1)],
                   same_f64)
        compare_fp("caller_i_f", F64, [U64, F64, U64, F64],
                   [(3, 1.5, 4, 2.5), (9, -0.25, 2, 8.0), (0, 0.0, 1, 1.0)],
                   same_f64)

        f32_2 = [(1.0, 2.0), (0.25, -0.5), (-3.5, 7.75), (1e6, -2e5)]
        compare_fp("callf", F32, [F32, F32], f32_2, same_f32)
        compare_fp("call_mixf", F32, [F32, U64, F64, F32],
                   [(1.0, 3, 2.0, 0.5), (0.25, 9, -1.5, 4.0),
                    (-3.5, 100, 7.25, 0.125)],
                   same_f32)
        cond_args = [(1.5, 2.0, 0), (1.5, 2.0, 1), (-2.25, 4.5, 2)]
        compare_fp("cond_tail", F64, [F64, F64, U64], cond_args, same_f64)
        compare_fp("assign_then_tail", F64, [F64, F64, U64], cond_args,
                   same_f64)
        compare_fp("assign_ind", F64, [F64, F64, U64], cond_args, same_f64)
        compare_fp("caller5x", F64, [F64, U64],
                   [(1.5, 3), (-2.25, 7), (0.0, 0)], same_f64)
        compare_fp("callerf5", F32, [F32, U64],
                   [(1.5, 3), (-2.25, 7), (0.0, 0)], same_f32)
        fp64 = ctypes.cast(ref.ref_add2, ctypes.c_void_p)
        fp32 = ctypes.cast(ref.ref_addf, ctypes.c_void_p)
        compare_fp("ind_branch", F64, [F64, F64, ctypes.c_void_p, U64],
                   [(1.5, 2.0, fp64, 0), (1.5, 2.0, fp64, 1),
                    (-2.25, 4.5, fp64, 2)], same_f64)
        compare_fp("ind_branchf", F32, [F32, F32, ctypes.c_void_p, U64],
                   [(1.5, 2.0, fp32, 0), (1.5, 2.0, fp32, 1),
                    (-2.25, 4.5, fp32, 2)], same_f32)
        compare_fp("thunk_tail", F64, [F64, F64, U64], cond_args, same_f64)
        compare_fp("thunk_tailf", F32, [F32, F32, U64], cond_args, same_f32)
        compare_fp("thunk3", F64, [F64, F64, U64], cond_args, same_f64)
        compare_u64("thunki", [(1, 5, 0), (1, 5, 1), (7, 13, 2)])
        compare_fp("thunk4", F64, [F64, F64, F64, U64],
                   [(1.5, 2.0, 3.0, 0), (1.5, 2.0, 3.0, 1),
                    (-2.25, 4.5, 0.5, 2)], same_f64)
        compare_u64("thunk6",
                    [(1, 2, 3, 4, 5, 6), (7, 0, 1, 9, 2, 8),
                     (0xFFFFFFFFFFFFFFFF, 3, 4, 5, 6, 7)])
        compare_fp("thunkd6", F64, [F64] * 6,
                   [(1.5, 2.25, -0.5, 7.0, 3.25, -4.0),
                    (0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                    (1e6, -2e5, 3.5, -4.5, 5.25, 6.125)], same_f64)
        fo = ref.ref_thunkmix
        fm = mine.thunkmix
        fo.restype = fm.restype = U64
        mix_t = [U64, F64, U64, F64, U64, U64]
        fo.argtypes = fm.argtypes = mix_t
        mix_mismatch = None
        for args in [(1, 2.5, 3, -4.5, 5, 6), (9, -0.25, 7, 8.0, 100, 200),
                     (0, 0.0, 0, 1.0, 2, 3)]:
            want = int(fo(*args))
            got = int(fm(*args))
            if want != got:
                mix_mismatch = (args, want, got)
                break
        check("thunkmix agrees %s" % opt, mix_mismatch is None,
              "" if mix_mismatch is None else "%r" % (mix_mismatch,))

        fp_sink = ctypes.cast(ref.ref_sink6, ctypes.c_void_p)
        ind6_t = [U64, U64, U64, U64, U64, U64, ctypes.c_void_p]
        for name in ("tail_ind6", "call_ind6", "tail_ind6_const"):
            fo = getattr(ref, "ref_" + name)
            fm = getattr(mine, name)
            fo.restype = fm.restype = U64
            fo.argtypes = fm.argtypes = ind6_t
            ind_mismatch = None
            for vals in [(1, 2, 3, 4, 5, 6), (10, 20, 30, 40, 50, 60),
                         (0, 0, 0, 0, 1, 1)]:
                args = vals + (fp_sink,)
                want = int(fo(*args))
                got = int(fm(*args))
                if want != got:
                    ind_mismatch = (vals, want, got)
                    break
            check("%s agrees %s" % (name, opt), ind_mismatch is None,
                  "" if ind_mismatch is None else "%r" % (ind_mismatch,))
        d6_args = [(1.0, 2.0, 3.0, 4.0, 5.0, 6.0),
                   (0.5, 1.5, 2.5, 3.5, 4.5, 5.5),
                   (-1.0, 2.0, -3.0, 4.0, -5.0, 6.0)]
        compare_fp("call6d", F64, [F64] * 6, d6_args, same_f64)
        compare_fp("tail6d", F64, [F64] * 6, d6_args, same_f64)

    print("result: %d passed / %d failed" % (checks - bad, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())