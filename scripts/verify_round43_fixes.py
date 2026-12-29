"""
Regression checks for round forty-three strict-aliasing, indirect-tail CFG,
aggregate-return passthrough, prelude diagnostic and stack-probe fixes.

Covers:
  * br_frame_load / br_frame_store perform unaligned byte-exact accesses under
    -O2 -fstrict-aliasing -Werror, and the prelude keeps the
    -Wstringop-overflow suppression around br_frame_store;
  * a conditional function-pointer tail call at -O2 -fstack-protector-all no
    longer creates a fallthrough edge into the canary failure block, still
    recovers the aggregate return type, compiles with strict -Werror and
    produces the same results as the original shared object;
  * an -O1 -fstack-protector-all aggregate dispatcher with a split fast/canary
    return keeps the br_sse_int return ABI and runtime values;
  * a stack-clash probe loop is rejected as a comment-only stub instead of
    emitting out-of-range frame accesses.
"""

from __future__ import annotations

import os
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


FIXTURE = r'''typedef struct { double a; long b; } SD;
__attribute__((noinline)) static SD mk1(double x, long y) {
    SD r = {x + 1.0, y + 2};
    return r;
}
__attribute__((noinline)) static SD mk2(double x, long y) {
    SD r = {x - 3.0, y + 7};
    return r;
}
typedef SD (*fn)(double, long);
static fn arr1[2] = { mk1, mk2 };
static fn arr2[2] = { mk2, mk1 };
SD dispatch_arr(double x, long y, long i, int c) {
    fn *a = c ? arr1 : arr2;
    return a[i & 1](x, y);
}
SD dispatch_ptr(double x, long y, int c) {
    fn f = c ? mk1 : mk2;
    return f(x, y);
}
'''

PROBE = r'''__attribute__((noinline)) int bigframe(int x) {
    volatile char buf[16384];
    buf[x & 1023] = (char)x;
    return buf[(x * 7) & 1023];
}
'''

CHK = r'''extern void __chk_fail(void) __attribute__((noreturn));
char *chk_copy(char *d, const char *s, unsigned long n) {
    char *r = d;
    for (;;) {
        char c = *s++;
        *d++ = c;
        if (c == 0) break;
        if ((unsigned long)(d - r) == n) __chk_fail();
    }
    return r;
}
'''

HARNESS = r'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

typedef struct { double a; long b; } SD;

int main(int ac, char **av) {
    if (ac < 3) return 2;
    void *ho = dlopen(av[1], RTLD_NOW | RTLD_LOCAL);
    void *hr = dlopen(av[2], RTLD_NOW | RTLD_LOCAL);
    if (!ho || !hr) {
        printf("DLERR %s\n", dlerror());
        return 2;
    }
    typedef SD (*arrfn)(double, long, long, int);
    typedef SD (*ptrfn)(double, long, int);
    arrfn oa = (arrfn)dlsym(ho, "dispatch_arr");
    arrfn ra = (arrfn)dlsym(hr, "dispatch_arr");
    ptrfn op = (ptrfn)dlsym(ho, "dispatch_ptr");
    ptrfn rp = (ptrfn)dlsym(hr, "dispatch_ptr");
    if (!oa || !ra || !op || !rp) {
        printf("SYMERR %s\n", dlerror());
        return 2;
    }
    int total = 0, bad = 0;
    double xs[] = {0.5, -1.25, 3.75};
    long ys[] = {0, 5, -3};
    for (int k = 0; k < 3; k++) {
        for (int c = 0; c < 2; c++) {
            for (int i = 0; i < 2; i++) {
                SD a = oa(xs[k], ys[k], i, c);
                SD b = ra(xs[k], ys[k], i, c);
                total += 2;
                if (a.a != b.a) bad++;
                if (a.b != b.b) bad++;
                a = op(xs[k], ys[k], c);
                b = rp(xs[k], ys[k], c);
                total += 2;
                if (a.a != b.a) bad++;
                if (a.b != b.b) bad++;
            }
        }
    }
    printf("bad=%d total=%d\n", bad, total);
    return bad ? 1 : 0;
}
'''

ALIAS_C = r'''#include "binrestore_prelude.h"
#include <stdio.h>

static volatile unsigned char sink[16];

static void put8(unsigned char *p, uint64_t v) {
    br_frame_store((void *)(uintptr_t)p, (br_u128)v, 8);
}
static uint64_t get8(const unsigned char *p) {
    return (uint64_t)br_frame_load((const void *)(uintptr_t)p, 8);
}

int main(void) {
    unsigned char buf[16];
    for (int i = 0; i < 16; i++) buf[i] = 0;
    put8(buf + 1, 0x1122334455667788ull);
    if (buf[0] != 0 || buf[1] != 0x88 || buf[2] != 0x77 || buf[8] != 0x11)
        return 1;
    if (buf[9] != 0 || get8(buf + 1) != 0x1122334455667788ull)
        return 2;
    br_frame_store((void *)(uintptr_t)(buf + 3), (br_u128)0xaabbccddull, 4);
    if (buf[3] != 0xdd || buf[6] != 0xaa || buf[7] != 0x22)
        return 3;
    if ((uint32_t)br_frame_load((const void *)(uintptr_t)(buf + 3), 4) !=
        0xaabbccddu)
        return 4;
    for (int i = 0; i < 16; i++) sink[i] = buf[i];
    printf("ok=%u\n", (unsigned)sink[1]);
    return 0;
}
'''

NULL_STORE_C = r'''#include "binrestore_prelude.h"
void null_store(void) {
    br_frame_store((void *)(uintptr_t)0, (br_u128)1, 4);
}
'''


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def decompile(so: Path, outdir: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return run([sys.executable, "-m", "binrestore", "dec", str(so), "--all",
                "--min-size", "0", "--out", str(outdir)], env=env)


def strict_compile_all(emdir: Path, work: Path) -> subprocess.CompletedProcess:
    work.mkdir(exist_ok=True)
    objs = []
    for src in sorted(emdir.glob("*.c")):
        obj = work / (src.stem + ".o")
        proc = run(["gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                    "-Wno-builtin-declaration-mismatch", "-I", str(emdir),
                    "-c", str(src), "-o", str(obj)])
        if proc.returncode:
            return proc
        objs.append(obj)
    return run(["true"]) if objs else run(["false"])


def main() -> int:
    td = Path(tempfile.mkdtemp(prefix="br_round43_"))
    checks = []
    try:
        prelude_dir = td / "prelude"
        prelude_dir.mkdir()
        write_into(str(prelude_dir))
        header = (prelude_dir / "binrestore_prelude.h").read_text()
        checks.append(("prelude suppresses stringop-overflow around store",
                       "#pragma GCC diagnostic push" in header and
                       'ignored "-Wstringop-overflow"' in header))

        null_c = td / "null.c"
        null_c.write_text(NULL_STORE_C, encoding="utf-8")
        proc = run(["gcc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-I", str(prelude_dir), "-c", str(null_c),
                    "-o", str(td / "null.o")])
        checks.append(("prelude null-store path compiles with strict -O2",
                       proc.returncode == 0))
        if proc.returncode:
            print(proc.stderr[:1500])

        name = "selfpad"
        lf = LiftedFunction(
            fn=SimpleNamespace(name=name), cfg=None, blocks={},
            stackvars={}, globals={}, frame_size=0,
            vector_params={6: 128, 7: 128, 8: 128, 9: 128,
                           10: 128, 11: 128, 12: 128, 13: 128},
        )
        var_args = [Var(key=f"arg:{i}", name=f"a{i + 1}", width=64,
                        is_param=True) for i in range(11)]
        text = render(lf, [Return(value=Call(target=name, args=var_args,
                                             width=64))], params=19)
        checks.append(("omitted vector self-call params get vector zeros",
                       text.count("br_v16_from_bits((br_u128)0)") == 3))
        self_c = td / "self.c"
        self_c.write_text('#include "binrestore_prelude.h"\n\n' + text,
                          encoding="utf-8")
        proc = run(["gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                    "-I", str(prelude_dir), "-c", str(self_c),
                    "-o", str(td / "self.o")])
        checks.append(("padded vector self call compiles with -Werror",
                       proc.returncode == 0))
        if proc.returncode:
            print(proc.stderr[:1500])

        alias_c = td / "alias.c"
        alias_c.write_text(ALIAS_C, encoding="utf-8")
        alias_bin = td / "alias"
        proc = run(["gcc", "-std=gnu11", "-O2", "-fstrict-aliasing",
                    "-Wall", "-Wextra", "-Werror", "-I", str(prelude_dir),
                    str(alias_c), "-o", str(alias_bin)])
        checks.append(("strict-aliasing helper program compiles",
                       proc.returncode == 0))
        if proc.returncode:
            print(proc.stderr[:1500])
        else:
            proc = run([str(alias_bin)])
            checks.append(("unaligned byte helpers behave exactly",
                           proc.returncode == 0 and "ok=136" in proc.stdout))

        fx_c = td / "fx.c"
        fx_c.write_text(FIXTURE, encoding="utf-8")
        h_c = td / "h.c"
        h_c.write_text(HARNESS, encoding="utf-8")
        h_bin = td / "h"
        proc = run(["gcc", "-O1", "-o", str(h_bin), str(h_c), "-ldl"])
        checks.append(("fixture harness compiles", proc.returncode == 0))

        for label, opt in (("O1", "-O1"), ("O2", "-O2")):
            so = td / f"fx_{label}.so"
            proc = run(["gcc", opt, "-fstack-protector-all", "-fPIC",
                        "-shared", "-o", str(so), str(fx_c)])
            checks.append((f"{label} fixture builds", proc.returncode == 0))
            if proc.returncode:
                print(proc.stderr[:1500])
                continue
            emdir = td / f"em_{label}"
            proc = decompile(so, emdir)
            checks.append((f"{label} decompile succeeds", proc.returncode == 0))
            if proc.returncode:
                print(proc.stderr[:1500])
                continue

            proc = strict_compile_all(emdir, td / f"objs_{label}")
            checks.append((f"{label} generated C compiles with strict -Werror",
                           proc.returncode == 0))
            if proc.returncode:
                print(proc.stderr[:1500])

            all_code = "\n".join(p.read_text() for p in
                                 sorted(emdir.glob("*.c")))
            dispatch_text = "\n".join(
                p.read_text() for p in sorted(emdir.glob("dispatch_*.c")))
            if label == "O2":
                checks.append(("indirect tail CFG keeps dispatch body",
                               "dynamic stack allocation" not in all_code and
                               "br_sse_int dispatch_arr" in dispatch_text))
            checks.append((f"{label} dispatch uses byte-safe helpers and "
                           "sse_int return",
                           "br_frame_load(" in dispatch_text and
                           "br_sse_int dispatch_" in dispatch_text and
                           ("br_frame_store(" in dispatch_text or
                            label == "O2")))

            rec_so = td / f"rec_{label}.so"
            proc = run(["gcc", "-std=gnu11", "-O1", "-fPIC", "-shared",
                        "-Wl,--allow-multiple-definition", "-I", str(emdir),
                        "-o", str(rec_so)] + [str(p) for p in
                                              sorted(emdir.glob("*.c"))])
            checks.append((f"{label} recovered module links",
                           proc.returncode == 0))
            if proc.returncode:
                print(proc.stderr[:1500])
                continue
            proc = run([str(h_bin), str(so), str(rec_so)])
            checks.append((f"{label} recovered dispatch matches original",
                           proc.returncode == 0 and "bad=0 total=48" in
                           proc.stdout))
            if proc.returncode:
                print(proc.stdout[:1500], proc.stderr[:1500])

        probe_c = td / "probe.c"
        probe_c.write_text(PROBE, encoding="utf-8")
        probe_so = td / "probe.so"
        proc = run(["gcc", "-O2", "-fstack-clash-protection",
                    "-fstack-protector-all", "-fPIC", "-shared",
                    "-o", str(probe_so), str(probe_c)])
        checks.append(("stack-probe fixture builds", proc.returncode == 0))
        if proc.returncode == 0:
            pdir = td / "em_probe"
            proc = decompile(probe_so, pdir)
            checks.append(("stack-probe decompile completes",
                           proc.returncode == 0))
            files = sorted(pdir.glob("bigframe*.c"))
            text = files[0].read_text() if files else ""
            checks.append(("stack-probe refuses body safely",
                           bool(files) and
                           "dynamic stack allocation" in text and
                           "body omitted rather than emitting wrong code"
                           in text and "br_frame_" not in text))
            if not checks[-1][1]:
                print(text[:1000])

        chk_c = td / "chk.c"
        chk_c.write_text(CHK, encoding="utf-8")
        chk_so = td / "chk.so"
        proc = run(["gcc", "-O2", "-fPIC", "-shared", "-o", str(chk_so),
                    str(chk_c)])
        checks.append(("__chk_fail fixture builds", proc.returncode == 0))
        if proc.returncode == 0:
            cdir = td / "em_chk"
            proc = decompile(chk_so, cdir)
            checks.append(("__chk_fail CFG decompiles",
                           proc.returncode == 0))
            files = sorted(cdir.glob("chk_copy*.c"))
            text = files[0].read_text() if files else ""
            checks.append(("noreturn __chk_fail path is recognized",
                           bool(files) and
                           "dynamic stack allocation" not in text and
                           "__chk_fail(" in text))
            if proc.returncode == 0:
                proc = strict_compile_all(cdir, td / "objs_chk")
                checks.append(("__chk_fail fixture compiles with -Werror",
                               proc.returncode == 0))
                if proc.returncode:
                    print(proc.stderr[:1500])

        failed = sum(1 for _, ok in checks if not ok)
        for label, ok in checks:
            print(("OK   " if ok else "FAIL ") + label)
        print()
        print(f"round43 checks={len(checks)} failures={failed}")
        return 1 if failed else 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())