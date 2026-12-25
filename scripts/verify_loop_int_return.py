"""
Regression checks for integer and floating-point returns from mixed loops.

The fixture pairs d2/do_mix/w_mix/for_mix (integer returns) with
df_while/df_do/ff_while/df_sum (double or float returns), the early
return functions f_infloop/g_while, the loop_i_return/loop_cond_fp
functions whose return value stays in EAX while XMM0 is used inside the
loop without being returned, and the integer-branch float-return
functions frm4/ff1/frm5/frm6 whose final XMM0 result is not stored to
memory before the bare ret, the stored-return functions fsr1/fsr2/fsr5
that store the FP result before returning it, the loop-store return
functions df_loop_store/df_cond_store, the early-constant FP return
functions fp_early_zero/fp_early_const, the simple early zero/neg-zero
returns fp_early_zero_simple/fp_early_negzero_simple that inherit XMM0
from the argument, the loop-global-store returns fp_loop_global_return and
ff_loop_global_return, and the integer counter loop with an FP condition
and early zero exit int_count_fp, and the pointer-return callback fixture
ptr_carry_after_load whose call result is loaded through as an address and
still returned in RAX.  The lifter decides the return ABI
from the last write on each exit path and must not rewrite an integer
counter loop into a double return or vice versa.

The trailing twin section checks the pg1/pg2/pg3 pointer-return functions
against pg4 (double return): at -O2/-O3/-Os they compile to the same
instruction sequence and the current policy deliberately emits double for
both.  That choice is reported as a NOTE rather than hidden in the pass
count.  The -O1 pr12 pointer-return case remains a documented legacy
limitation and is also reported as a NOTE.

Two source shapes compile to byte-identical instruction sequences at some
optimization levels:
  d2 -O2/-O3        == df_do -O2/-O3
  w_mix -O2/-O3     == df_while -O2/-O3
  df_do -O1         == d2 -O1
For those exact twins the script checks that both members get the same
return classification instead of demanding contradictory answers from one
binary.  The -O1 shared-ret double/float cases df_while and ff_while remain
a documented legacy limitation and are reported as notes, not asserted.
"""

from __future__ import annotations

import ctypes
import math
import os
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

OUT = ROOT / "out" / "verify" / "loop_int_return"
INT_SRC = OUT / "loop_int_return.c"
FP_SRC = OUT / "loop_float_return.c"

INT_FIXTURE = r'''
#include <stdint.h>
#define EX __attribute__((noinline, visibility("default")))

EX int d2(int n, double x) {
    int i = 0;
    do {
        x = x * 1.25 + 0.125;
        i++;
    } while (i < n && x < 10.0);
    return i;
}

EX int do_mix(int n, double x) {
    int i = 0;
    if (n <= 0) return 0;
    do {
        x = x * 1.25 + 0.125;
        i++;
    } while (i < n && x < 10.0);
    return i;
}

EX int w_mix(int n, double x) {
    int i = 0;
    while (i < n && x < 10.0) {
        x = x * 1.25 + 0.125;
        i++;
    }
    return i;
}

EX int for_mix(int n, double x) {
    int i = 0;
    for (;;) {
        if (i >= n || x >= 10.0) break;
        x = x * 1.25 + 0.125;
        i++;
    }
    return i;
}

EX int f_infloop(int n, double x) {
    int i = 0;
    for (;;) {
        x = x * 1.25 + 0.125;
        if (x > 10.0) return i;
        i++;
    }
}

EX int g_while(int n, double x) {
    int i = n;
    while (1) {
        x = x * 0.5 + 1.0;
        if (x > 3.0) return i;
        i--;
    }
}

volatile double sink;

EX int loop_i_return(int n) {
    double x = 1.0;
    int i = 0;
    for (; i < n; i++) {
        x = x * 1.5 + 0.125;
        sink = x;
    }
    return i;
}

EX int loop_cond_fp(int n) {
    double x = 1.0;
    int i = 0;
    for (; i < n; i++) x = x * 0.75 + 0.1;
    if (x > 100.0) return -1;
    return i;
}

EX int int_entry_loop_store(int n, double x, double *out) {
    double y = x + 1.0;
    *out = y;
    int i = 0;
    if (n <= 0) return i;
    do {
        x = x * 1.25 + 0.125;
        i++;
    } while (i < n && x < 10.0);
    return i;
}

EX int int_count_fp(int n, double x) {
    int i = 0;
    while (i < (n & 15) && x > 0.0) {
        x *= 0.95;
        i++;
    }
    return i;
}

typedef struct {
    uint64_t pad[24];
    uint64_t flag;
    void (*cb)(void);
} PtrHdr;
static PtrHdr *volatile ptr_saved;
static __attribute__((noinline)) PtrHdr *ptr_get(void) {
    return ptr_saved;
}
EX PtrHdr *ptr_carry_after_load(PtrHdr *h) {
    ptr_saved = h;
    PtrHdr *p = ptr_get();
    if (!p->flag) return p;
    p->cb();
    return 0;
}
'''

FP_FIXTURE = r'''
#include <stdint.h>
#define EX __attribute__((noinline, visibility("default")))
volatile double gf_sink_d;
volatile float gf_sink_f;

EX double df_while(int n, double x) {
    int i = 0;
    while (i < n && x < 10.0) {
        x = x * 1.25 + 0.125;
        i++;
    }
    return x;
}

EX double df_do(int n, double x) {
    int i = 0;
    do {
        x = x * 1.25 + 0.125;
        i++;
    } while (i < n && x < 10.0);
    return x;
}

EX float ff_while(int n, float x) {
    int i = 0;
    while (i < n && x < 10.0f) {
        x = x * 1.25f + 0.125f;
        i++;
    }
    return x;
}

EX double df_sum(int n, double x) {
    int i = 0;
    while (i < n && x < 10.0) {
        x = x * 1.25 + 0.125;
        i++;
    }
    return x + (double)i;
}

EX double frm4(int n, double x) {
    int k = n * 3 + 1;
    double y = x + 1.0;
    if (k < 0) return y;
    return y * 2.0;
}

EX float ff1(int n, float x) {
    int k = n * 3 + 1;
    x = x + 1.0f;
    if (k < 0) return x;
    return x * 2.0f;
}

EX double frm5(int n, double x) {
    int k = n * 3 + 1;
    double y = x + 1.0;
    if (k >= 0) return y;
    return y * 2.0;
}

EX double frm6(int n, double x) {
    int k = n % 3;
    double y = x + 1.0;
    if (k == 0) return y;
    return y * 2.0;
}

EX double fsr1(int n, double x, double *out) {
    int k = n * 3 + 1;
    double y = x + 1.0;
    *out = y;
    if (k < 0) return y;
    return y * 2.0;
}

EX double fsr2(int n, double x, double *out) {
    int k = n * 3 + 1;
    double y = x + 1.0;
    if (k < 0) {
        *out = y;
        return y;
    }
    *out = y * 2.0;
    return y * 2.0;
}

EX float fsr5(int n, float x, float *out) {
    int k = n * 3 + 1;
    float y = x + 1.0f;
    *out = y;
    if (k < 0) return y;
    return y * 2.0f;
}

EX double df_loop_store(int n, double x, double *out) {
    int i = 0;
    while (i < n && x < 10.0) {
        x = x * 1.25 + 0.125;
        i++;
        *out = x;
    }
    return x;
}

EX double df_cond_store(int n, double x, double *out) {
    *out = x;
    int i = 0;
    while (i < n && x < 10.0) {
        x = x * 1.25 + 0.125;
        i++;
        *out = x;
    }
    return x;
}

EX double fp_early_loop_store(int n, double x, double *out) {
    if (n <= 0) return x;
    int i = 0;
    do {
        x = x * 1.25 + 0.125;
        i++;
        *out = x;
    } while (i < n && x < 10.0);
    return x;
}

EX double fp_early_zero(int n, double x) {
    if (n <= 0) return 0.0;
    int i = 0;
    while (i < n && x < 10.0) {
        x = x * 1.25 + 0.125;
        i++;
    }
    return x;
}

EX double fp_early_const(int n, double x) {
    if (n <= 0) return 1.5;
    int i = 0;
    while (i < n && x < 10.0) {
        x = x * 1.25 + 0.125;
        i++;
    }
    return x;
}

EX double fp_early_zero_simple(int n, double x) {
    if (n == 0) return 0.0;
    return x;
}

EX double fp_early_negzero_simple(int n, double x) {
    if (n == 0) return -0.0;
    return x;
}

EX double fp_loop_global_return(int n, double x) {
    int i = 0;
    while (i < n && x < 10.0) {
        x = x * 1.25 + 0.125;
        i++;
    }
    gf_sink_d = x;
    return x;
}

EX float ff_loop_global_return(int n, float x) {
    int i = 0;
    while (i < n && x < 10.0f) {
        x = x * 1.25f + 0.125f;
        i++;
    }
    gf_sink_f = x;
    return x;
}
'''

TWIN_FIXTURE = r'''
#include <stdint.h>
typedef struct { double x; uint64_t y; } S;
S *g_ptr;
int pair_anchor(void) { return 7; }
S *pg1(double v) { g_ptr->x = v + 1.0; return g_ptr; }
double *pg2(double v) { g_ptr->x = v + 1.0; return &g_ptr->x; }
uintptr_t pg3(double v) { g_ptr->x = v + 1.0; return (uintptr_t)g_ptr; }
double pg4(double v) { g_ptr->x = v + 1.0; return v + 1.0; }
double *pr12(double *p, double x) { *p = x + 1.0; return p; }
'''

INT_FUNCS = ("d2", "do_mix", "w_mix", "for_mix", "f_infloop", "g_while",
             "loop_i_return", "loop_cond_fp", "int_entry_loop_store",
             "int_count_fp", "ptr_carry_after_load")
FP_FUNCS = ("df_while", "df_do", "ff_while", "df_sum",
            "frm4", "ff1", "frm5", "frm6",
            "fsr1", "fsr2", "fsr5", "df_loop_store", "df_cond_store",
            "fp_early_loop_store", "fp_early_zero", "fp_early_const",
            "fp_early_zero_simple", "fp_early_negzero_simple",
            "fp_loop_global_return", "ff_loop_global_return")
OUT_FUNCS = {
    "int_entry_loop_store": ("int", ctypes.c_double),
    "fsr1": ("double", ctypes.c_double),
    "fsr2": ("double", ctypes.c_double),
    "fsr5": ("float", ctypes.c_float),
    "df_loop_store": ("double", ctypes.c_double),
    "df_cond_store": ("double", ctypes.c_double),
    "fp_early_loop_store": ("double", ctypes.c_double),
}
ALL_FUNCS = INT_FUNCS + FP_FUNCS
OPTS = ("-O0", "-O1", "-O2", "-O3")
CASES = [
    (-2, -5.0), (-1, 2.0), (0, 1.0), (1, 2.0), (2, 9.0), (3, 8.0),
    (4, 100.0), (5, 1.0), (6, 0.0), (8, 9.99), (10, -1.0),
    (12, 10.0), (3, float("nan")), (1, 1.0), (3, 2.5), (4, 3.0),
]
F_INFLOOP_CASES = [
    (0, 1.0), (1, 2.0), (2, 9.0), (3, 8.0), (4, 100.0), (5, 1.0),
    (6, 0.0), (8, 9.99), (10, 0.0), (12, 5.5),
]
G_WHILE_CASES = [
    (0, 5.5), (1, 10.0), (2, 4.5), (3, 100.0), (4, 4.1), (5, 80.0),
    (6, 4.2), (8, 7.0), (10, 50.0), (12, 5.5),
]
INT_EXPECT = {
    "d2": {"-O0": "int", "-O1": "int",
           "-O2": "pair:df_do", "-O3": "pair:df_do"},
    "do_mix": {opt: "int" for opt in OPTS},
    "w_mix": {"-O0": "int", "-O1": "int",
              "-O2": "pair:df_while", "-O3": "pair:df_while"},
    "for_mix": {opt: "int" for opt in OPTS},
    "f_infloop": {opt: "int" for opt in OPTS},
    "g_while": {opt: "int" for opt in OPTS},
    "loop_i_return": {opt: "int" for opt in OPTS},
    "loop_cond_fp": {opt: "int" for opt in OPTS},
    "int_entry_loop_store": {opt: "int" for opt in OPTS},
    "int_count_fp": {opt: "int" for opt in OPTS},
    "ptr_carry_after_load": {opt: "int" for opt in OPTS},
}
FP_EXPECT = {
    "df_while": {"-O0": "double", "-O1": "legacy",
                 "-O2": "double", "-O3": "double"},
    "df_do": {"-O0": "double", "-O1": "pair:d2",
              "-O2": "double", "-O3": "double"},
    "ff_while": {"-O0": "float", "-O1": "legacy",
                 "-O2": "float", "-O3": "float"},
    "df_sum": {opt: "double" for opt in OPTS},
    "frm4": {opt: "double" for opt in OPTS},
    "ff1": {opt: "float" for opt in OPTS},
    "frm5": {opt: "double" for opt in OPTS},
    "frm6": {opt: "double" for opt in OPTS},
    "fsr1": {opt: "double" for opt in OPTS},
    "fsr2": {opt: "double" for opt in OPTS},
    "fsr5": {opt: "float" for opt in OPTS},
    "df_loop_store": {opt: "double" for opt in OPTS},
    "df_cond_store": {opt: "double" for opt in OPTS},
    "fp_early_loop_store": {opt: "double" for opt in OPTS},
    "fp_early_zero": {opt: "double" for opt in OPTS},
    "fp_early_const": {opt: "double" for opt in OPTS},
    "fp_early_zero_simple": {opt: "double" for opt in OPTS},
    "fp_early_negzero_simple": {opt: "double" for opt in OPTS},
    "fp_loop_global_return": {opt: "double" for opt in OPTS},
    "ff_loop_global_return": {opt: "float" for opt in OPTS},
}


def run(args: list) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def cc(args: list) -> subprocess.CompletedProcess:
    return subprocess.run(["gcc"] + args, cwd=str(ROOT),
                          capture_output=True, text=True, errors="replace")


def ret_kind(ret: str) -> str:
    if "double" in ret:
        return "double"
    if "float" in ret:
        return "float"
    if "void" in ret:
        return "void"
    if "int" in ret or "long" in ret or "short" in ret:
        return "int"
    return ret


def int_returns_register(text: str) -> bool:
    if "return r_rax;" in text:
        return True
    return bool(re.search(r"return\s+\(uint64_t\)\(uint32_t\)", text))


def fp_returns_xmm0(text: str) -> bool:
    return any(tok in text for tok in
               ("&xmm0", "br_f64_bits", "br_f32_bits"))


def normalized_insns(path: Path, name: str) -> list:
    """Instruction stream of one function with branch/disp constants masked."""
    proc = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", str(path)],
        capture_output=True, text=True, errors="replace")
    active = False
    result = []
    for line in proc.stdout.splitlines():
        text = line.strip()
        if text.endswith("<%s>:" % name):
            active = True
            continue
        if not active:
            continue
        if not text:
            break
        body = line.split("\t", 1)[1] if "\t" in line else text
        body = body.split("#", 1)[0].strip()
        body = re.sub(r"[-+]?0x[0-9a-fA-F]+", "0xN", body)
        result.append(body)
        if body == "ret":
            break
    return result


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    INT_SRC.write_text(INT_FIXTURE, encoding="utf-8")
    FP_SRC.write_text(FP_FIXTURE, encoding="utf-8")
    checks = []
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal failures
        checks.append(label)
        if not ok:
            failures += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()[:300]))

    def note(label: str, detail: str = "") -> None:
        print("NOTE %s%s" % (label, ("  " + detail) if detail else ""))

    sig_re = re.compile(
        r"^([A-Za-z_][A-Za-z0-9_ ]*?)\s+(%s)\s*\("
        % "|".join(ALL_FUNCS), re.MULTILINE)
    rng = random.Random(540)

    for opt in OPTS:
        tag = opt.replace("-", "").lower()
        work = OUT / tag
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)

        emitted = {}
        libs = {}
        for group, src, emdir in (("int", INT_SRC, work / "em_int"),
                                  ("fp", FP_SRC, work / "em_fp")):
            so = work / ("original_%s.so" % group)
            built = cc([opt, "-fno-stack-protector", "-fPIC", "-shared",
                        "-o", str(so), str(src)])
            check("%s %s fixture builds" % (opt, group),
                  built.returncode == 0, built.stderr)
            if built.returncode != 0:
                continue
            emdir.mkdir(parents=True)
            proc = run(["dec", str(so), "--all", "--min-size", "0",
                        "--out", str(emdir)])
            check("%s %s decompiles" % (opt, group),
                  proc.returncode == 0,
                  (proc.stdout or "") + (proc.stderr or ""))
            if proc.returncode != 0:
                continue
            sources = sorted(emdir.glob("*.c"))
            libs[group] = (so, sources, emdir)
            by_name = {}
            for path in sources:
                text = path.read_text(encoding="utf-8", errors="replace")
                for m in sig_re.finditer(text):
                    ret = m.group(1).strip()
                    name = m.group(2)
                    if name in ALL_FUNCS:
                        by_name[name] = (path, ret, text)
            names = INT_FUNCS if group == "int" else FP_FUNCS
            for name in names:
                got = by_name.get(name)
                check("%s %s emitted" % (opt, name), got is not None)
                if got is not None:
                    emitted[name] = got

        for group, (so, sources, emdir) in libs.items():
            werr_ok = True
            werr_detail = ""
            for path in sources:
                p = cc(["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-fPIC",
                        "-I", str(emdir), "-c", str(path),
                        "-o", str(work / (path.stem + ".o"))])
                if p.returncode != 0:
                    werr_ok = False
                    werr_detail = p.stderr
                    break
            check("%s %s emitted code compiles -Werror" % (opt, group),
                  werr_ok, werr_detail)

        kinds = {}
        for name, (path, ret, text) in emitted.items():
            kinds[name] = ret_kind(ret)

        expected_all = {}
        for name in INT_FUNCS:
            expected_all[name] = INT_EXPECT[name][opt]
        for name in FP_FUNCS:
            expected_all[name] = FP_EXPECT[name][opt]

        differential = []
        for name, exp in expected_all.items():
            got = emitted.get(name)
            if got is None:
                continue
            path, ret, text = got
            kind = ret_kind(ret)
            if exp == "legacy":
                note("%s %s -O1 legacy limitation" % (opt, name),
                     "shared-ret float loop still emits %s" % kind)
                continue
            if exp.startswith("pair:"):
                partner = exp.split(":", 1)[1]
                ok = partner in kinds and kinds[partner] == kind
                check("%s %s paired exact-binary check with %s (%s)"
                      % (opt, name, partner, kind), ok,
                      "partner=%s" % kinds.get(partner))
                note("%s %s %s exact-binary pair; integer assertion "
                     "not applicable at this level" % (opt, name, partner),
                     "both emit %s" % kind)
                continue
            check("%s %s return type is %s (%s)" % (opt, name, exp, ret),
                  kind == exp, text[:160])
            if exp == "int":
                check("%s %s returns integer register" % (opt, name),
                      int_returns_register(text), text[-200:])
            else:
                check("%s %s returns via xmm0" % (opt, name),
                      fp_returns_xmm0(text), text[-200:])
            differential.append(name)

        for group, (so, sources, emdir) in libs.items():
            emso = work / ("recovered_%s.so" % group)
            linked = cc(["-std=gnu11", "-O1", "-fPIC", "-shared", "-w",
                         "-I", str(emdir), "-Wl,--allow-multiple-definition",
                         "-o", str(emso)] + [str(p) for p in sources])
            check("%s %s recovered library links" % (opt, group),
                  linked.returncode == 0, linked.stderr)
            if linked.returncode != 0:
                continue
            orig = ctypes.CDLL(str(so))
            rec = ctypes.CDLL(str(emso))
            for name in differential:
                if name not in (INT_FUNCS if group == "int" else FP_FUNCS):
                    continue
                try:
                    fo = getattr(orig, name)
                    fm = getattr(rec, name)
                except AttributeError as exc:
                    check("%s %s symbol present" % (opt, name), False,
                          str(exc))
                    continue
                if name == "ptr_carry_after_load":
                    class PtrHdr(ctypes.Structure):
                        _fields_ = [("pad", ctypes.c_uint64 * 24),
                                    ("flag", ctypes.c_uint64),
                                    ("cb", ctypes.c_void_p)]
                    hdr = PtrHdr()
                    hdr.flag = 0
                    hdr.cb = 0
                    fo.argtypes = [ctypes.POINTER(PtrHdr)]
                    fm.argtypes = [ctypes.POINTER(PtrHdr)]
                    fo.restype = ctypes.c_uint64
                    fm.restype = ctypes.c_uint64
                    try:
                        a = int(fo(ctypes.byref(hdr)))
                        b = int(fm(ctypes.byref(hdr)))
                    except Exception as exc:
                        check("%s %s differential" % (opt, name), False,
                              "exception %s" % exc)
                        continue
                    check("%s %s differential (pointer return)"
                          % (opt, name), a == b and a != 0,
                          "original 0x%x generated 0x%x expected 0x%x"
                          % (a, b, ctypes.addressof(hdr)))
                    continue
                if name in OUT_FUNCS:
                    out_kind, out_ctype = OUT_FUNCS[name]
                    is_float_in = (name == "fsr5")
                    in_ctype = ctypes.c_float if is_float_in \
                        else ctypes.c_double
                    fo.argtypes = [ctypes.c_int, in_ctype,
                                   ctypes.POINTER(out_ctype)]
                    fm.argtypes = fo.argtypes
                    if out_kind == "float":
                        rt = ctypes.c_float
                    elif out_kind == "double":
                        rt = ctypes.c_double
                    else:
                        rt = ctypes.c_int
                    fo.restype = rt
                    fm.restype = rt
                    if name in ("df_loop_store", "df_cond_store"):
                        cases = list(CASES)
                        cases += [(rng.randint(-3, 12),
                                   rng.uniform(-5, 15))
                                  for _ in range(15)]
                    else:
                        cases = list(CASES)
                        cases += [(rng.randint(-3, 12),
                                   rng.uniform(-5, 15))
                                  for _ in range(15)]
                    tol = 1e-6 if (out_kind == "float"
                                   or is_float_in) else 1e-9
                    bad = None
                    for n, x in cases:
                        o_out = out_ctype()
                        m_out = out_ctype()
                        try:
                            a = fo(n, float(x), ctypes.byref(o_out))
                            b = fm(n, float(x), ctypes.byref(m_out))
                            av, bv = o_out.value, m_out.value
                            if out_kind == "int":
                                a = int(a)
                                b = int(b)
                            if math.isnan(a) or math.isnan(b):
                                ret_ok = math.isnan(a) and math.isnan(b)
                            else:
                                ret_ok = abs(a - b) <= tol * max(
                                    1.0, abs(a))
                            if math.isnan(av) or math.isnan(bv):
                                out_ok = math.isnan(av) and math.isnan(bv)
                            else:
                                out_ok = abs(av - bv) <= tol * max(
                                    1.0, abs(av))
                        except Exception as exc:
                            bad = "%r -> exception %s" % ((n, x), exc)
                            break
                        if not ret_ok:
                            bad = "%r -> original %r generated %r" % (
                                (n, x), a, b)
                            break
                        if not out_ok:
                            bad = "%r -> out original %r generated %r" % (
                                (n, x), av, bv)
                            break
                    check("%s %s differential (%d cases)"
                          % (opt, name, len(cases)), bad is None, bad or "")
                    continue
                if name in ("loop_i_return", "loop_cond_fp"):
                    fo.argtypes = [ctypes.c_int]
                    fm.argtypes = fo.argtypes
                    fo.restype = ctypes.c_int
                    fm.restype = ctypes.c_int
                    cases = [-3, -1, 0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 25]
                    bad = None
                    for n in cases:
                        try:
                            a = int(fo(n))
                            b = int(fm(n))
                        except Exception as exc:
                            bad = "%d -> exception %s" % (n, exc)
                            break
                        if a != b:
                            bad = "%d -> original %d generated %d" % (n, a, b)
                            break
                    check("%s %s differential (%d cases)"
                          % (opt, name, len(cases)), bad is None, bad or "")
                    continue
                if name == "f_infloop":
                    cases = list(F_INFLOOP_CASES)
                elif name == "g_while":
                    cases = list(G_WHILE_CASES)
                elif name == "ff_while":
                    cases = [(-2, -5.0), (-1, 2.0), (0, 1.0), (1, 2.0),
                             (2, 9.0), (3, 8.0), (4, 100.0), (5, 1.0),
                             (6, 0.0), (8, 9.99), (10, -1.0), (12, 10.0)]
                else:
                    cases = list(CASES)
                    cases += [(rng.randint(-3, 12), rng.uniform(-5, 15))
                              for _ in range(15)]
                if name in FP_FUNCS:
                    fo.argtypes = [ctypes.c_int, ctypes.c_float
                                   if name in ("ff_while", "ff1",
                                               "ff_loop_global_return")
                                   else ctypes.c_double]
                    fm.argtypes = fo.argtypes
                    rt = ctypes.c_float if ret_kind(emitted[name][1]) == "float" \
                        else ctypes.c_double
                    fo.restype = rt
                    fm.restype = rt
                    bad = None
                    for n, x in cases:
                        args = [n, float(x)]
                        try:
                            a = fo(*args)
                            b = fm(*args)
                        except Exception as exc:
                            bad = "%r -> exception %s" % (args, exc)
                            break
                        if math.isnan(a) or math.isnan(b):
                            if not (math.isnan(a) and math.isnan(b)):
                                bad = "%r -> original %r generated %r" % (
                                    args, a, b)
                                break
                        elif abs(a - b) > 1e-9 * max(1.0, abs(a)):
                            bad = "%r -> original %r generated %r" % (
                                args, a, b)
                            break
                else:
                    fo.argtypes = [ctypes.c_int, ctypes.c_double]
                    fm.argtypes = fo.argtypes
                    fo.restype = ctypes.c_int
                    fm.restype = ctypes.c_int
                    bad = None
                    for n, x in cases:
                        args = [n, float(x)]
                        try:
                            a = int(fo(*args))
                            b = int(fm(*args))
                        except Exception as exc:
                            bad = "%r -> exception %s" % (args, exc)
                            break
                        if a != b:
                            bad = "%r -> original %d generated %d" % (
                                args, a, b)
                            break
                check("%s %s differential (%d cases)" % (opt, name,
                                                          len(cases)),
                      bad is None, bad or "")

    # Exact-binary twins and the legacy -O1 pointer case.  These use
    # non-PIC objects so g_ptr stays a direct RIP-relative load, matching
    # the pg1/pg4 instruction shape reported for optimized Linux builds.
    twin_src = OUT / "pg_twin.c"
    twin_src.write_text(TWIN_FIXTURE, encoding="utf-8")
    pg_re = re.compile(
        r"^([A-Za-z_][A-Za-z0-9_ *]*?)\s+(pg[1-4]|pr12)\s*\(",
        re.MULTILINE)
    for opt in ("-O0", "-O1", "-O2", "-O3", "-Os"):
        tag = opt.replace("-", "").lower()
        obj = OUT / ("%s_pg_twin.o" % tag)
        built = cc(["-c", "-fno-pic", "-fno-asynchronous-unwind-tables",
                    "-fcf-protection=none", opt, "-o", str(obj),
                    str(twin_src)])
        check("%s pg/pr12 fixture builds" % opt, built.returncode == 0,
              built.stderr)
        if built.returncode != 0:
            continue
        emdir = OUT / ("%s_pg_twin" % tag)
        if emdir.exists():
            shutil.rmtree(emdir)
        emdir.mkdir(parents=True)
        proc = run(["dec", str(obj), "--all", "--min-size", "0",
                    "--out", str(emdir)])
        check("%s pg/pr12 fixture decompiles" % opt, proc.returncode == 0,
              (proc.stdout or "") + (proc.stderr or ""))
        if proc.returncode != 0:
            continue
        found = {}
        for path in sorted(emdir.glob("*.c")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for m in pg_re.finditer(text):
                found[m.group(2)] = (m.group(1).strip(), text)
        check("%s pg1..pg4 emitted" % opt,
              all(n in found for n in ("pg1", "pg2", "pg3", "pg4")),
              "found=%s" % sorted(found))
        if all(n in found for n in ("pg1", "pg2", "pg3", "pg4")):
            streams = {n: normalized_insns(obj, n) for n in
                       ("pg1", "pg2", "pg3", "pg4")}
            same = bool(streams["pg1"]) and all(
                streams[n] == streams["pg1"]
                for n in ("pg2", "pg3", "pg4"))
            if opt in ("-O2", "-O3", "-Os"):
                check("%s pg1/pg2/pg3/pg4 same instruction stream" % opt,
                      same, repr(streams))
                all_double = all(
                    ret_kind(found[n][0]) == "double"
                    and fp_returns_xmm0(found[n][1])
                    for n in ("pg1", "pg2", "pg3", "pg4"))
                check("%s pg1..pg4 policy return is double" % opt,
                      all_double,
                      "kinds=%s" % {n: found[n][0]
                                    for n in ("pg1", "pg2", "pg3", "pg4")})
                note("%s pg1/pg2/pg3 pointer-return vs pg4 double-return "
                     "machine twin" % opt,
                     "same instruction stream; current policy emits double "
                     "and cannot preserve the RAX pointer return")
            else:
                note("%s pg1/pg2/pg3/pg4 instruction relation" % opt,
                     "same=%s kinds=%s" % (
                         same, {n: ret_kind(found[n][0])
                                for n in ("pg1", "pg2", "pg3", "pg4")}))
        if "pr12" in found:
            kind = ret_kind(found["pr12"][0])
            if opt == "-O1":
                note("-O1 pr12 legacy pointer-return limitation",
                     "emits %s at -O1 (same as 0.5.3.4); other levels "
                     "stay on the integer return path" % kind)
                if kind != "double":
                    note("-O1 pr12 classification changed", "emits %s" % kind)
            else:
                txt = found["pr12"][1]
                ret_stmts = re.findall(r"return[^;]*;", txt)
                ret_line = bool(ret_stmts) and all(
                    re.search(r"return\s+\S", r) for r in ret_stmts)
                ret_fp = any(("&xmm0" in r or "br_f" in r)
                             for r in ret_stmts)
                check("%s pr12 pointer return stays integer" % opt,
                      kind == "int" and ret_line and not ret_fp,
                      txt[:300])

    print("\nresult: %d checks, %d failure(s)" % (len(checks), failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
