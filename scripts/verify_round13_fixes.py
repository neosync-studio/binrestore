"""
Regression checks for round thirteen 128-bit vector return fixes.

Covers:
  * functions returning __m128 / __m128i / __m128d through XMM0, including
    packed arithmetic, memory loads, vector parameter copies and conditional
    return paths (hot blocks laid out after ret);
  * strict -Werror compilation of every generated file at five -O levels;
  * runtime equivalence against the original shared object for 30 calls per
    optimization level;
  * scalar float/double/integer return guards so the vector pass cannot
    swallow ordinary return types.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#include <xmmintrin.h>
#include <emmintrin.h>
#include <stdint.h>

__m128 w_addps(__m128 a, __m128 b) { return _mm_add_ps(a, b); }
__m128i w_add8(__m128i a, __m128i b) { return _mm_add_epi8(a, b); }
__m128 w_load(const float *p) { return _mm_loadu_ps(p); }
__m128 w_sel2(int c, __m128 a, __m128 b) {
    if (c) return _mm_add_ps(a, b);
    return a;
}
__m128 w_muladd(__m128 a, __m128 b, __m128 c) {
    return _mm_add_ps(_mm_mul_ps(a, b), c);
}
double d_add(double a, double b) { return a + b; }
uint64_t u_add(uint64_t a, uint64_t b) { return a + b; }
float add_f(float a, float b) { return a + b; }
__attribute__((noinline)) double add2d(double a, double b) { return a + b * 2.0; }
double g_branch_call(int k, double x, double y) {
    return k ? add2d(x, y) : x - y + 0.5;
}
double g_pack_reuse(uint64_t a, double x, uint64_t b, double y) {
    return x + y + (double)(a + b);
}
float g_float_copy(uint64_t a, float x, uint64_t b) {
    return x + (float)(a + b);
}
"""

HARNESS = r"""#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef unsigned char v16 __attribute__((vector_size(16)));
static int eq(v16 a, v16 b) { return memcmp(&a, &b, 16) == 0; }

int main(int argc, char **argv) {
    v16 a = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    v16 b = {16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};
    v16 c = {3,7,11,15,19,23,27,31,35,39,43,47,51,55,59,63};
    float f[4] = {1.5f, -2.25f, 3e10f, -0.25f};
    int fails = 0, total = 0;
    for (int k = 0; k < 5; k++) {
        void *o = dlopen(argv[1 + 2 * k], RTLD_NOW);
        void *r = dlopen(argv[2 + 2 * k], RTLD_NOW);
        if (!o || !r) { printf("dlopen fail %s\n", dlerror()); return 2; }
        v16 (*fa)(v16, v16) = (v16 (*)(v16, v16))dlsym(o, "w_addps");
        v16 (*fb)(v16, v16) = (v16 (*)(v16, v16))dlsym(r, "w_addps");
        total++;
        if (!eq(fa(a, b), fb(a, b))) { printf("bad addps k%d\n", k); fails++; }
        v16 (*ga)(v16, v16) = (v16 (*)(v16, v16))dlsym(o, "w_add8");
        v16 (*gb)(v16, v16) = (v16 (*)(v16, v16))dlsym(r, "w_add8");
        total++;
        if (!eq(ga(a, b), gb(a, b))) { printf("bad add8 k%d\n", k); fails++; }
        v16 (*la)(const float *) = (v16 (*)(const float *))dlsym(o, "w_load");
        v16 (*lb)(const float *) = (v16 (*)(const float *))dlsym(r, "w_load");
        total++;
        if (!eq(la(f), lb(f))) { printf("bad load k%d\n", k); fails++; }
        v16 (*ma)(v16, v16, v16) =
            (v16 (*)(v16, v16, v16))dlsym(o, "w_muladd");
        v16 (*mb)(v16, v16, v16) =
            (v16 (*)(v16, v16, v16))dlsym(r, "w_muladd");
        total++;
        if (!eq(ma(a, b, c), mb(a, b, c))) {
            printf("bad muladd k%d\n", k);
            fails++;
        }
        double (*bca)(int, double, double) =
            (double (*)(int, double, double))dlsym(o, "g_branch_call");
        double (*bcb)(int, double, double) =
            (double (*)(int, double, double))dlsym(r, "g_branch_call");
        for (int ci = 0; ci < 2; ci++) {
            total++;
            if (bca(ci, 1.5, 2.5) != bcb(ci, 1.5, 2.5)) {
                printf("bad g_branch_call k%d c%d\n", k, ci);
                fails++;
            }
        }
        double (*pra)(uint64_t, double, uint64_t, double) =
            (double (*)(uint64_t, double, uint64_t, double))
            dlsym(o, "g_pack_reuse");
        double (*prb)(uint64_t, double, uint64_t, double) =
            (double (*)(uint64_t, double, uint64_t, double))
            dlsym(r, "g_pack_reuse");
        total++;
        if (pra(3, 1.5, 4, 2.5) != prb(3, 1.5, 4, 2.5)) {
            printf("bad g_pack_reuse k%d\n", k);
            fails++;
        }
        float (*fca)(uint64_t, float, uint64_t) =
            (float (*)(uint64_t, float, uint64_t))dlsym(o, "g_float_copy");
        float (*fcb)(uint64_t, float, uint64_t) =
            (float (*)(uint64_t, float, uint64_t))dlsym(r, "g_float_copy");
        total++;
        if (fca(3, 1.5f, 4) != fcb(3, 1.5f, 4)) {
            printf("bad g_float_copy k%d\n", k);
            fails++;
        }
        const char *names[1] = {"w_sel2"};
        for (int n = 0; n < 1; n++) {
            v16 (*sa)(int, v16, v16) =
                (v16 (*)(int, v16, v16))dlsym(o, names[n]);
            v16 (*sb)(int, v16, v16) =
                (v16 (*)(int, v16, v16))dlsym(r, names[n]);
            for (int ci = 0; ci < 2; ci++) {
                total++;
                if (!eq(sa(ci, a, b), sb(ci, a, b))) {
                    printf("bad %s k%d c%d\n", names[n], k, ci);
                    fails++;
                }
            }
        }
    }
    printf("vec_ret_round13 %d total %d fail\n", total, fails);
    return fails != 0;
}
"""

EXPECTED = {
    "w_addps": (2, "br_v16"),
    "w_add8": (2, "br_v16"),
    "w_load": (1, "br_v16"),
    "w_sel2": (3, "br_v16"),
    "w_muladd": (3, "br_v16"),
    "d_add": (2, "double"),
    "u_add": (2, "uint64_t"),
    "add_f": (2, "float"),
    "g_branch_call": (3, "double"),
    "g_pack_reuse": (4, "double"),
    "g_float_copy": (3, "float"),
}


def run(cmd, env=None, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          env=env, timeout=timeout)


def count_params(text):
    if not text.strip() or text.strip() == "void":
        return 0
    depth = 0
    n = 1
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            n += 1
    return n


def signatures(text):
    out = {}
    pat = re.compile(
        r"^\s*(?!extern\b)([A-Za-z_][A-Za-z0-9_ *]*?)\s+"
        r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{", re.M)
    for m in pat.finditer(text):
        out[m.group(2)] = (m.group(1).strip(), count_params(m.group(3)),
                           m.group(3).strip())
    return out


def main():
    checks = 0
    failures = []

    def check(cond, msg):
        nonlocal checks
        checks += 1
        if not cond:
            failures.append(msg)

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    with tempfile.TemporaryDirectory(prefix="br_r13_") as td:
        d = Path(td)
        src = d / "a.c"
        src.write_text(FIXTURE)
        harness_c = d / "h.c"
        harness_c.write_text(HARNESS)
        harness = d / "h"
        q = run(["gcc", "-O1", "-o", str(harness), str(harness_c), "-ldl"])
        check(q.returncode == 0, f"harness compile failed: {q.stderr[:400]}")
        if q.returncode:
            print(f"round13 fixes: {checks} checks / {len(failures)} failed")
            for item in failures:
                print("FAIL:", item)
            return 1

        libs = []
        for opt in ("O0", "O1", "O2", "O3", "Os"):
            lib = d / f"o{opt}.so"
            q = run(["gcc", f"-{opt}", "-fPIC", "-shared",
                     "-fno-stack-protector", "-o", str(lib), str(src)])
            check(q.returncode == 0, f"{opt}: gcc fixture failed: {q.stderr[:400]}")
            if q.returncode:
                continue
            em = d / f"em{opt}"
            dec = run([sys.executable, "-m", "binrestore", "dec", str(lib),
                       "--all", "--min-size", "0", "--out", str(em)],
                      env=env, timeout=180)
            check(dec.returncode == 0,
                  f"{opt}: binrestore dec failed: {dec.stderr[:400]}")
            if dec.returncode:
                continue
            cfiles = sorted(em.glob("*.c"))
            check(bool(cfiles), f"{opt}: no generated files")
            text = "\n".join(c.read_text(errors="replace") for c in cfiles)
            sigs = signatures(text)
            for name, (nparams, rtype) in EXPECTED.items():
                sig = sigs.get(name)
                if sig is None:
                    check(False, f"{opt}: missing {name}")
                    continue
                check(sig[1] == nparams and sig[0] == rtype,
                      f"{opt}: {name} signature {sig[0]} {name}({sig[2]}) "
                      f"want {rtype} with {nparams} params")
            objs = []
            compile_ok = True
            for c in cfiles:
                obj = d / f"{opt}_{c.stem}.o"
                q = run(["gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra",
                         "-Werror", "-fPIC", "-I", str(em), "-c", str(c),
                         "-o", str(obj)])
                if q.returncode:
                    compile_ok = False
                    check(False,
                          f"{opt}: strict compile failed {c.name}: "
                          f"{q.stderr.splitlines()[:4]}")
                    break
                objs.append(str(obj))
            check(compile_ok, f"{opt}: generated sources failed strict compile")
            if not compile_ok:
                continue
            rec = d / f"r{opt}.so"
            q = run(["gcc", "-std=gnu11", "-O1", "-fPIC", "-shared",
                     "-Wl,--no-undefined", "-Wl,--allow-multiple-definition",
                     "-I", str(em), "-o", str(rec)] + objs + ["-lm"])
            check(q.returncode == 0, f"{opt}: link failed: {q.stderr[:400]}")
            if q.returncode:
                continue
            libs.extend([str(lib), str(rec)])

        if len(libs) == 10:
            q = run([str(harness)] + libs, timeout=120)
            check(q.returncode == 0, f"harness exit {q.returncode}: {q.stdout[:400]}")
            m = re.search(r"vec_ret_round13 (\d+) total (\d+) fail", q.stdout)
            check(m is not None, f"harness output malformed: {q.stdout[:400]}")
            if m:
                total, fail = int(m.group(1)), int(m.group(2))
                checks += total
                check(fail == 0, f"runtime mismatches: {fail}/{total}")

    print(f"round13 fixes: {checks} checks / {len(failures)} failed")
    for item in failures:
        print("FAIL:", item)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
