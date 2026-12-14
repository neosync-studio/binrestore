"""A function the scan had to cut short must be reported, not written as code.

`Function.truncated` was set in three places in `funcs.py` and read in none: a
body that hit `MAX_INSNS` was simply shorter than the binary's function, and the
emitted file looked like a complete recovery. `Decompiler.decompile` refuses
such a function now, and `decompile_all` turns the refusal into a placeholder
file -- but the placeholder is a comment that compiles, and the run still ended
with `wrote 3 file(s)` and no warning at all, so the only honest signal was
missing.

This drives both halves with a deliberately lowered limit: the scan flags the
function, `decompile` refuses it, and the CLI says so on stderr while still
leaving a file behind.
"""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

OUT = ROOT / "out" / "verify" / "truncated_scan"
SUFFIX = ".dll" if os.name == "nt" else ".so"
LIB = OUT / ("trunc_fixture" + SUFFIX)
SRC = OUT / "trunc_fixture.c"

BODY = "\n".join("    x = x * 2654435761u + (uint64_t)volatile_sink;" for _ in range(120))
FIXTURE = """/* built by scripts/verify_truncated_scan.py */
#include <stdint.h>

volatile uint64_t volatile_sink = 0;

uint64_t long_chain(uint64_t a) {
    uint64_t x = a;
%s
    return x;
}

uint64_t small_one(uint64_t a) { return a + 1; }
""" % BODY


def find_cc() -> str:
    """Compiler for the fixture: zig from site-packages, else gcc."""
    zig = Path(sys.prefix) / "Lib" / "site-packages" / "ziglang" / "zig.exe"
    if zig.exists():
        return str(zig)
    for cand in ("gcc", "clang", "cc"):
        if shutil.which(cand):
            return cand
    raise SystemExit("no C compiler for the fixture")


def build() -> bool:
    """Write and compile the fixture; False if the library is already there."""
    if LIB.exists():
        return True
    OUT.mkdir(parents=True, exist_ok=True)
    SRC.write_text(FIXTURE, encoding="utf-8")
    cc = find_cc()
    cmd = [cc]
    if cc.endswith("zig.exe"):
        cmd += ["cc", "-target", "x86_64-windows-gnu"]
    cmd += ["-std=gnu11", "-O1", "-shared", "-fPIC", "-o", str(LIB), str(SRC)]
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        print("fixture build failed:\n%s" % (p.stderr or p.stdout)[-800:])
        return False
    return True


def main() -> int:
    """Scan cut short, decompile refused, CLI warning present."""
    if not build():
        return 1

    from binrestore import funcs as funcs_mod
    from binrestore.pipeline import Decompiler

    checks = 0
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, failures
        checks += 1
        if not ok:
            failures += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    saved = funcs_mod.MAX_INSNS
    try:
        funcs_mod.MAX_INSNS = 40
        d = Decompiler(str(LIB))
        fns = d.analyze()
        cut = [f for f in fns if "long_chain" in (f.name or "")]
        check("the scan marks a function it cut short",
              bool(cut) and all(f.truncated for f in cut),
              "found %d candidate(s), truncated=%s"
              % (len(cut), [f.truncated for f in cut]))
        check("the cut function stopped at the limit",
              bool(cut) and len(cut[0].insns) < 200,
              "insns=%d" % (len(cut[0].insns) if cut else -1))

        refused = ""
        if cut:
            try:
                d.decompile(cut[0])
            except Exception as exc:
                refused = str(exc)
        check("decompile refuses it instead of inventing a body",
              "truncated" in refused, refused or "no exception")

        out_dir = OUT / "rec"
        if out_dir.exists():
            shutil.rmtree(out_dir)
        err = io.StringIO()
        from binrestore import cli
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(["dec", str(LIB), "--all", "-n", "40",
                           "--out", str(out_dir)])
        text = err.getvalue()
        check("the CLI exits 0 and still writes files", rc == 0, "rc=%d" % rc)
        check("the CLI says a function could not be decompiled",
              "could not be decompiled" in text, text.strip()[-200:])
        stubs = list(out_dir.glob("*long_chain*.c")) if out_dir.exists() else []
        body = stubs[0].read_text(encoding="utf-8", errors="replace") if stubs else ""
        check("the placeholder says so in the file too",
              bool(stubs) and "decompilation failed" in body,
              "file=%s" % (stubs[0].name if stubs else "missing"))
    finally:
        funcs_mod.MAX_INSNS = saved

    d = Decompiler(str(LIB))
    whole = [f for f in d.analyze() if "long_chain" in (f.name or "")]
    ok = bool(whole) and not whole[0].truncated
    name = ""
    if ok:
        r = d.decompile(whole[0])
        name = r.fn.name
        ok = (not r.error and len(r.code) > 2000
              and len(whole[0].insns) > 200)
    check("with the real limit the same function lifts whole", ok,
          "func=%s insns=%d error=%r chars=%d"
          % (name, len(whole[0].insns) if whole else -1, r.error,
             len(r.code) if name else -1))

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())