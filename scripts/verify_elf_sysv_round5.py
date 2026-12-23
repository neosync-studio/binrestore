"""
Linux ELF SysV ABI regression checks for the fifth adversarial round.

Covers local .plt.got GLOB_DAT symbol resolution, frameless push rbp stack
offsets, XMM scalar moves through movq/movd, movapd return-value detection
after indirect calls, unknown internal wrapper argument forwarding, prologue
push slots not becoming stack arguments, canonical ABI register seeding for
optimized global indirect calls, and tail calls through global pointers with
stack-passed doubles.
"""

from __future__ import annotations

import ctypes
import math
import os
import platform
import random
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "verify" / "elf_sysv_round5"

CALLEE = r"""
typedef long long i64;
typedef double f64;
typedef float f32;
#define EX __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))

EX NOINLINE f64 sink_d3(f64 a, f64 b, f64 c) { return a*1.5 - b*0.5 + c*2.25; }
EX NOINLINE f32 sink_f4(f32 a, f32 b, f32 c, f32 d) {
    return a*1.25f + b*2.5f - c*0.75f + d*3.0f;
}
EX NOINLINE i64 sink_i7(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g) {
    return a + 2*b + 3*c + 4*d + 5*e + 6*f + 7*g;
}
EX NOINLINE f64 sink_mix(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g,
                         f64 x, f64 y, f64 z) {
    return (f64)(a + 2*b + 3*c + 4*d + 5*e + 6*f + 7*g)
         + x*1.1 + y*2.2 + z*3.3;
}
EX NOINLINE f64 sink_d10(f64 a0, f64 a1, f64 a2, f64 a3, f64 a4,
                         f64 a5, f64 a6, f64 a7, f64 a8, f64 a9) {
    return a0 + 2*a1 + 3*a2 + 4*a3 + 5*a4 + 6*a5 + 7*a6 + 8*a7
         + 9*a8 + 10*a9;
}
EX NOINLINE f64 sink_d12(f64 a0, f64 a1, f64 a2, f64 a3, f64 a4, f64 a5,
                         f64 a6, f64 a7, f64 a8, f64 a9, f64 a10, f64 a11) {
    return a0 + 2*a1 + 3*a2 + 4*a3 + 5*a4 + 6*a5 + 7*a6 + 8*a7
         + 9*a8 + 10*a9 + 11*a10 + 12*a11;
}
EX NOINLINE f64 sink_d2(f64 a, f64 b) { return a*2.5 + b*0.5; }
EX NOINLINE i64 sink_i2(i64 a, i64 b) { return a*3 - b; }
typedef f64 (*fd2)(f64, f64);
typedef i64 (*fi2)(i64, i64);
EX fd2 g_fp_d = sink_d2;
EX fi2 g_fp_i = sink_i2;
EX NOINLINE f64 wrap_global_d(f64 x, f64 y) {
    g_fp_d = sink_d2;
    return g_fp_d(x, y);
}
EX NOINLINE f64 wrap_local_slot(f64 (*f)(f64, f64), f64 x, f64 y) {
    fd2 p = f;
    return p(x, y);
}
EX NOINLINE f64 wrap_array(fd2 *arr, f64 x, f64 y) { return arr[0](x, y); }
EX NOINLINE f64 wrap_d_many(fd2 f, f64 a0, f64 a1, f64 a2, f64 a3, f64 a4,
                            f64 a5, f64 a6, f64 a7, f64 a8, f64 a9,
                            f64 a10, f64 a11) {
    return f(a0, a1) + f(a2, a3) + f(a4, a5)
         + f(a6, a7) + f(a8, a9) + f(a10, a11);
}

typedef f64 (*fd3)(f64, f64, f64);
typedef f32 (*ff4)(f32, f32, f32, f32);
typedef i64 (*fi7)(i64, i64, i64, i64, i64, i64, i64);
typedef f64 (*fmix)(i64, i64, i64, i64, i64, i64, i64, f64, f64, f64);
typedef f64 (*fd10)(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64);
typedef f64 (*fd12)(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64,
                    f64, f64);
EX fd3 g_fd3 = sink_d3;
EX fd12 g_fd12 = sink_d12;
EX fi7 g_fi7 = sink_i7;

EX NOINLINE f64 w_d3(fd3 f, f64 x, f64 y, f64 z) { return f(x, y, z); }
EX NOINLINE f64 w_d3_arith(fd3 f, f64 x, f64 y, f64 z) {
    return f(x, y, z) + x*2.0;
}
EX NOINLINE f64 w_d3_mid(f64 x, fd3 f, f64 y, f64 z) {
    return f(x, y, z) + y*4.0;
}
EX NOINLINE f64 w_d3_last(f64 x, f64 y, f64 z, fd3 f) {
    return f(x, y, z) + z*8.0;
}
EX NOINLINE f64 w_d3_global(f64 x, f64 y, f64 z) {
    return g_fd3(x, y, z) + 1.5;
}
EX NOINLINE f64 w_d3_slot(fd3 *arr, f64 x, f64 y, f64 z) {
    return arr[0](x, y, z);
}
EX NOINLINE f32 w_f4(ff4 f, f32 a, f32 b, f32 c, f32 d) {
    return f(a, b, c, d) + a*0.5f;
}
EX NOINLINE i64 w_i7(fi7 f, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f6,
                     i64 g) {
    return f(a, b, c, d, e, f6, g) + a;
}
EX NOINLINE i64 w_i7_global(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f6,
                            i64 g) {
    return g_fi7(a, b, c, d, e, f6, g) + b;
}
EX NOINLINE f64 w_mix(fmix f, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f6,
                      i64 g, f64 x, f64 y, f64 z) {
    return f(a, b, c, d, e, f6, g, x, y, z) + c;
}
EX NOINLINE f64 w_d10(fd10 f, f64 a0, f64 a1, f64 a2, f64 a3, f64 a4,
                      f64 a5, f64 a6, f64 a7, f64 a8, f64 a9) {
    return f(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9) + a8;
}
EX NOINLINE f64 w_d12(fd12 f, f64 a0, f64 a1, f64 a2, f64 a3, f64 a4,
                      f64 a5, f64 a6, f64 a7, f64 a8, f64 a9, f64 a10,
                      f64 a11) {
    return f(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11) + a11;
}
EX NOINLINE f64 w_d12_global(f64 a0, f64 a1, f64 a2, f64 a3, f64 a4, f64 a5,
                             f64 a6, f64 a7, f64 a8, f64 a9, f64 a10,
                             f64 a11) {
    return g_fd12(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
}
"""

CALLER = r"""
typedef long long i64;
typedef double f64;
typedef float f32;
#define EX __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))
typedef f64 (*fd3)(f64, f64, f64);
typedef f32 (*ff4)(f32, f32, f32, f32);
typedef i64 (*fi7)(i64, i64, i64, i64, i64, i64, i64);
typedef f64 (*fmix)(i64, i64, i64, i64, i64, i64, i64, f64, f64, f64);
typedef f64 (*fd10)(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64);
typedef f64 (*fd12)(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64,
                    f64, f64);
extern f64 sink_d3(f64, f64, f64);
extern f32 sink_f4(f32, f32, f32, f32);
extern i64 sink_i7(i64, i64, i64, i64, i64, i64, i64);
extern f64 sink_mix(i64, i64, i64, i64, i64, i64, i64, f64, f64, f64);
extern f64 sink_d10(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64);
extern f64 sink_d12(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64,
                    f64, f64);
extern f64 w_d3(fd3, f64, f64, f64);
extern f64 w_d3_arith(fd3, f64, f64, f64);
extern f64 w_d3_mid(f64, fd3, f64, f64);
extern f64 w_d3_last(f64, f64, f64, fd3);
extern f64 w_d3_global(f64, f64, f64);
extern f32 w_f4(ff4, f32, f32, f32, f32);
extern i64 w_i7(fi7, i64, i64, i64, i64, i64, i64, i64);
extern i64 w_i7_global(i64, i64, i64, i64, i64, i64, i64);
extern f64 w_mix(fmix, i64, i64, i64, i64, i64, i64, i64, f64, f64, f64);
extern f64 w_d10(fd10, f64, f64, f64, f64, f64, f64, f64, f64, f64, f64);
extern f64 w_d12(fd12, f64, f64, f64, f64, f64, f64, f64, f64, f64, f64,
                 f64, f64);
extern f64 w_d12_global(f64, f64, f64, f64, f64, f64, f64, f64, f64, f64,
                        f64, f64);
EX NOINLINE f64 c_d3(f64 x) { return w_d3(sink_d3, x, 2.5, 4.5); }
EX NOINLINE f64 c_d3_arith(f64 x) { return w_d3_arith(sink_d3, x, 2.5, 4.5); }
EX NOINLINE f64 c_d3_mid(f64 x) { return w_d3_mid(x, sink_d3, 2.5, 4.5); }
EX NOINLINE f64 c_d3_last(f64 x) { return w_d3_last(x, 2.5, 4.5, sink_d3); }
EX NOINLINE f64 c_d3_global(f64 x) { return w_d3_global(x, 2.5, 4.5); }
EX NOINLINE f32 c_f4(f32 x) { return w_f4(sink_f4, x, 1.5f, 2.5f, 3.5f); }
EX NOINLINE i64 c_i7(i64 x) { return w_i7(sink_i7, x, 2, 3, 4, 5, 6, 7); }
EX NOINLINE i64 c_i7_global(i64 x) { return w_i7_global(x, 2, 3, 4, 5, 6, 7); }
EX NOINLINE f64 c_mix(i64 x) {
    return w_mix(sink_mix, x, 2, 3, 4, 5, 6, 7, 1.5, 2.5, 3.5);
}
EX NOINLINE f64 c_d10(f64 x) {
    return w_d10(sink_d10, x, 2, 3, 4, 5, 6, 7, 8, 9, 10);
}
EX NOINLINE f64 c_d12(f64 x) {
    return w_d12(sink_d12, x, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
}
EX NOINLINE f64 c_d12_global(f64 x) {
    return w_d12_global(x, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
}
"""

I64 = ctypes.c_int64
F64 = ctypes.c_double
F32 = ctypes.c_float
VP = ctypes.c_void_p

SIGS = {
    "sink_d3": ([F64]*3, F64), "sink_f4": ([F32]*4, F32),
    "sink_i7": ([I64]*7, I64), "sink_mix": ([I64]*7+[F64]*3, F64),
    "sink_d10": ([F64]*10, F64), "sink_d12": ([F64]*12, F64),
    "sink_d2": ([F64, F64], F64), "sink_i2": ([I64, I64], I64),
    "wrap_global_d": ([F64, F64], F64),
    "wrap_local_slot": ([VP, F64, F64], F64),
    "wrap_array": ([VP, F64, F64], F64),
    "wrap_d_many": ([VP]+[F64]*12, F64),
    "w_d3": ([VP, F64, F64, F64], F64),
    "w_d3_arith": ([VP, F64, F64, F64], F64),
    "w_d3_mid": ([F64, VP, F64, F64], F64),
    "w_d3_last": ([F64, F64, F64, VP], F64),
    "w_d3_global": ([F64, F64, F64], F64),
    "w_d3_slot": ([VP, F64, F64, F64], F64),
    "w_f4": ([VP, F32, F32, F32, F32], F32),
    "w_i7": ([VP]+[I64]*7, I64),
    "w_i7_global": ([I64]*7, I64),
    "w_mix": ([VP]+[I64]*7+[F64]*3, F64),
    "w_d10": ([VP]+[F64]*10, F64),
    "w_d12": ([VP]+[F64]*12, F64),
    "w_d12_global": ([F64]*12, F64),
    "c_d3": ([F64], F64), "c_d3_arith": ([F64], F64),
    "c_d3_mid": ([F64], F64), "c_d3_last": ([F64], F64),
    "c_d3_global": ([F64], F64), "c_f4": ([F32], F32),
    "c_i7": ([I64], I64), "c_i7_global": ([I64], I64),
    "c_mix": ([I64], F64), "c_d10": ([F64], F64),
    "c_d12": ([F64], F64), "c_d12_global": ([F64], F64),
}


def same(a, b) -> bool:
    if isinstance(a, float) and isinstance(b, float):
        return abs(a - b) <= 1e-5 * max(1.0, abs(a), abs(b))
    return a == b


def args_for(orig, name, rng):
    if name in ("sink_d3",):
        return [rng.uniform(-3, 3) for _ in range(3)]
    if name == "sink_f4":
        return [rng.uniform(-3, 3) for _ in range(4)]
    if name == "sink_i7" or name == "w_i7_global":
        return [rng.randint(-20, 20) for _ in range(7)]
    if name == "sink_mix":
        return [rng.randint(-10, 10) for _ in range(7)] + [rng.uniform(-3, 3) for _ in range(3)]
    if name in ("sink_d10",):
        return [rng.uniform(-3, 3) for _ in range(10)]
    if name in ("sink_d12", "w_d12_global"):
        return [rng.uniform(-3, 3) for _ in range(12)]
    if name == "sink_d2":
        return [rng.uniform(-3, 3) for _ in range(2)]
    if name == "sink_i2":
        return [rng.randint(-20, 20) for _ in range(2)]
    if name == "wrap_global_d":
        return [rng.uniform(-3, 3) for _ in range(2)]
    if name == "wrap_local_slot":
        return [ctypes.cast(orig.sink_d2, VP).value, rng.uniform(-3, 3), rng.uniform(-3, 3)]
    if name == "wrap_array":
        arr = (VP * 1)()
        arr[0] = ctypes.cast(orig.sink_d2, VP)
        return [ctypes.cast(arr, VP).value, rng.uniform(-3, 3), rng.uniform(-3, 3)]
    if name == "wrap_d_many":
        return [ctypes.cast(orig.sink_d2, VP).value] + [rng.uniform(-3, 3) for _ in range(12)]
    if name in ("w_d3", "w_d3_arith"):
        return [ctypes.cast(orig.sink_d3, VP).value] + [rng.uniform(-3, 3) for _ in range(3)]
    if name == "w_d3_slot":
        arr = (VP * 1)()
        arr[0] = ctypes.cast(orig.sink_d3, VP)
        return [ctypes.cast(arr, VP).value] + [rng.uniform(-3, 3) for _ in range(3)]
    if name == "w_d3_mid":
        return [rng.uniform(-3, 3), ctypes.cast(orig.sink_d3, VP).value,
                rng.uniform(-3, 3), rng.uniform(-3, 3)]
    if name == "w_d3_last":
        return [rng.uniform(-3, 3), rng.uniform(-3, 3), rng.uniform(-3, 3),
                ctypes.cast(orig.sink_d3, VP).value]
    if name == "w_d3_global":
        return [rng.uniform(-3, 3) for _ in range(3)]
    if name == "w_f4":
        return [ctypes.cast(orig.sink_f4, VP).value] + [rng.uniform(-3, 3) for _ in range(4)]
    if name == "w_i7":
        return [ctypes.cast(orig.sink_i7, VP).value] + [rng.randint(-20, 20) for _ in range(7)]
    if name == "w_mix":
        return [ctypes.cast(orig.sink_mix, VP).value] + [rng.randint(-10, 10) for _ in range(7)] + [rng.uniform(-3, 3) for _ in range(3)]
    if name == "w_d10":
        return [ctypes.cast(orig.sink_d10, VP).value] + [rng.uniform(-3, 3) for _ in range(10)]
    if name == "w_d12":
        return [ctypes.cast(orig.sink_d12, VP).value] + [rng.uniform(-3, 3) for _ in range(12)]
    if name in ("c_f4",):
        return [rng.uniform(-3, 3)]
    if name in ("c_i7", "c_i7_global", "c_mix"):
        return [rng.randint(-20, 20)]
    return [rng.uniform(-3, 3)]


def check_opt(cc, opt):
    d = OUT / opt[1:]
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    (d / "callee.c").write_text(CALLEE)
    (d / "caller.c").write_text(CALLER)
    objs = []
    for stem in ("callee", "caller"):
        obj = d / f"{stem}.o"
        subprocess.run([cc, opt, "-fPIC", "-fno-stack-protector", "-Wall",
                        "-Wextra", "-Werror", "-c", str(d / f"{stem}.c"),
                        "-o", str(obj)], check=True)
        objs.append(str(obj))
    lib = d / "orig.so"
    subprocess.run([cc, "-shared", "-o", str(lib)] + objs, check=True)
    emitted = d / "emitted"
    emitted.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    subprocess.run([sys.executable, "-m", "binrestore", "dec", str(lib),
                    "--all", "--min-size", "0", "--out", str(emitted)],
                   cwd=str(ROOT), env=env, check=True, capture_output=True, text=True)
    sources = sorted(emitted.glob("*.c"))
    text = "\n".join(p.read_text() for p in sources)
    if "sub_1030" in text:
        raise AssertionError(f"{opt}: unresolved local .plt.got symbol sub_1030")
    out_so = emitted / "emitted.so"
    subprocess.run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wall",
                    "-Wextra", "-Werror", "-I", str(emitted),
                    "-Wl,--allow-multiple-definition", "-o", str(out_so)]
                   + [str(p) for p in sources], check=True)
    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(out_so))
    for name, (at, rt) in SIGS.items():
        for obj in (orig, mine):
            fn = getattr(obj, name)
            fn.argtypes = at
            fn.restype = rt
    rng = random.Random(20261223)
    for name in SIGS:
        for _ in range(4):
            args = args_for(orig, name, rng)
            a = getattr(orig, name)(*args)
            b = getattr(mine, name)(*args)
            if not same(a, b):
                raise AssertionError(f"{opt} {name}: {a!r} != {b!r} for {args}")
    print(f"ok {opt}")


def main():
    if platform.system() != "Linux":
        print("skip: ELF SysV round5 verify runs on Linux only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for opt in ("-O0", "-O1", "-O2"):
        check_opt(cc, opt)
    print("PASS elf sysv round5")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
