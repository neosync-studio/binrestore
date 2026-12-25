"""
Regression checks for round ten libc ABI fixes.

Covers:
  * difftime returning a double in XMM0 even though both arguments are
    integer time_t values;
  * open/fcntl/ioctl variadic wrappers preserving an untouched third
    integer or pointer argument at every optimization level;
  * two-argument open wrappers (including __open_2 fortify lowering) and
    constant-mode open wrappers not gaining a spurious third parameter.
"""

from __future__ import annotations

import ctypes
import fcntl
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = r"""#include <time.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <stdint.h>

double diff3(time_t a, time_t b) { return difftime(a, b); }
double diff4(time_t a, time_t b) { time_t d = a - b; return (double)d; }
double diff5(time_t a, time_t b) { return difftime(b, a); }
double diff6(time_t a, time_t b) { return difftime(a, b) + 1.5; }
int op2(const char *p, int fl, int mode) { return open(p, fl, mode); }
int opx(const char *p, int fl) { return open(p, fl, 0600); }
int op3(const char *p, int fl) { return open(p, fl); }
int fc2(int fd, int cmd, int arg) { return fcntl(fd, cmd, arg); }
int io2(int fd, unsigned long req, void *arg) { return ioctl(fd, req, arg); }
"""

D = ctypes.c_double
I = ctypes.c_int
U = ctypes.c_uint64
VP = ctypes.c_void_p


def run(cmd, env=None, timeout=240):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          env=env, timeout=timeout)


def find_source(em: Path, name: str) -> Path:
    for p in sorted(em.glob("*.c")):
        t = p.read_text(errors="replace")
        if re.search(r"^\s*(?!extern\b)[A-Za-z_][A-Za-z0-9_ *]*?\b"
                     + re.escape(name) + r"\s*\(", t, re.M):
            return p
    raise AssertionError(f"missing generated source for {name}")


def signature(text: str, name: str):
    m = re.search(r"^\s*(?!extern\b)([A-Za-z_][A-Za-z0-9_ *]*?)\s+"
                  + re.escape(name) + r"\s*\(([^;{}]*)\)\s*\{", text, re.M)
    if not m:
        return None
    return m.group(1).strip(), m.group(2).strip()


def param_count(params: str) -> int:
    p = params.strip()
    if not p or p == "void":
        return 0
    return len([x for x in p.split(",") if x.strip()])


def call_args(text: str, name: str, target: str):
    pat = re.escape(name) + r"\s*\([^;{}]*\)\s*\{([^}]*)\}"
    m = re.search(pat, text, re.M | re.S)
    if not m:
        raise AssertionError(f"missing {name} body")
    body = m.group(1)
    cm = re.search(r"\b" + re.escape(target) + r"\s*\(", body)
    if not cm:
        raise AssertionError(f"{name} does not call {target}")
    start = cm.end()
    depth = 1
    end = start
    while end < len(body) and depth:
        if body[end] == "(":
            depth += 1
        elif body[end] == ")":
            depth -= 1
        end += 1
    if depth:
        raise AssertionError(f"{name}: unterminated call to {target}")
    inner = body[start:end - 1]
    parts = []
    depth = 0
    cur = []
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur and "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def check_opt(cc: str, opt: str, tmp: Path) -> int:
    d = tmp / opt.replace("-", "")
    d.mkdir(parents=True, exist_ok=True)
    src = d / "fixture.c"
    src.write_text(FIXTURE)
    lib = d / "orig.so"
    p = run([cc, opt, "-fPIC", "-shared", "-fno-stack-protector",
             "-Wall", "-Wextra", "-Werror", "-o", str(lib), str(src)])
    if p.returncode:
        raise AssertionError(f"{opt}: fixture build failed: {p.stderr}")
    em = d / "emitted"
    em.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    p = run([sys.executable, "-m", "binrestore", "dec", str(lib),
             "--all", "--min-size", "0", "--out", str(em)], env=env)
    if p.returncode:
        raise AssertionError(f"{opt}: dec failed: {p.stdout[-300:]} {p.stderr[-300:]}")
    srcs = sorted(em.glob("*.c"))
    checks = 0
    for c in srcs:
        q = run([cc, "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                 "-fPIC", "-I", str(em), "-c", str(c), "-o",
                 str(d / (c.stem + ".o"))])
        if q.returncode:
            raise AssertionError(f"{opt}: strict compile failed for {c.name}: "
                                 f"{q.stderr.splitlines()[:4]}")
        checks += 1
    rec = d / "rec.so"
    objs = [str(d / (c.stem + ".o")) for c in srcs]
    q = run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wl,--no-undefined",
             "-Wl,--allow-multiple-definition", "-I", str(em), "-o", str(rec)]
            + objs)
    if q.returncode:
        raise AssertionError(f"{opt}: link failed: {q.stderr[:400]}")
    checks += 1

    text = "\n".join(c.read_text(errors="replace") for c in srcs)
    for name in ("diff3", "diff4", "diff5", "diff6"):
        sig = signature(text, name)
        if sig is None or "double" not in sig[0] or param_count(sig[1]) != 2:
            raise AssertionError(f"{opt}: bad difftime wrapper {name}: {sig}")
        checks += 1
    if "extern double imp_difftime" not in text:
        raise AssertionError(f"{opt}: difftime is not declared returning double")
    checks += 1
    for name, target, want in (("op2", "open", 3), ("fc2", "fcntl", 3),
                               ("io2", "ioctl", 3)):
        sig = signature(text, name)
        if sig is None or param_count(sig[1]) != want:
            raise AssertionError(f"{opt}: {name} signature {sig}, want {want} params")
        got = len(call_args(text, name, target))
        if got < want:
            raise AssertionError(f"{opt}: {name} calls {target} with {got} args, want >= {want}")
        checks += 1
    for name in ("opx", "op3"):
        sig = signature(text, name)
        if sig is None or param_count(sig[1]) != 2:
            raise AssertionError(f"{opt}: {name} signature {sig}, want 2 params")
        checks += 1

    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(rec))
    for lib_obj in (orig, mine):
        for name in ("diff3", "diff4", "diff5", "diff6"):
            fn = getattr(lib_obj, name)
            fn.argtypes = [ctypes.c_long, ctypes.c_long]
            fn.restype = D
    for a, b in ((100, 40), (40, 100), (-5, 7), (0, 0), (1000000000, 1)):
        for name, want in (("diff3", float(a - b)),
                           ("diff4", float(a - b)),
                           ("diff5", float(b - a)),
                           ("diff6", float(a - b) + 1.5)):
            got_o = getattr(orig, name)(a, b)
            got_m = getattr(mine, name)(a, b)
            if got_o != want or got_m != want:
                raise AssertionError(
                    f"{opt}: {name}({a},{b}) = {got_o}, {got_m}, want {want}")
            checks += 1

    fo, fm = orig.op2, mine.op2
    fo.argtypes = [ctypes.c_char_p, I, I]
    fo.restype = I
    fm.argtypes = [ctypes.c_char_p, U, U]
    fm.restype = U
    for label, fn, argt in (("orig", fo, None), ("mine", fm, None)):
        path = os.path.join(str(d), f"op2_{label}.bin")
        if os.path.exists(path):
            os.unlink(path)
        fd = fn(path.encode(), I(os.O_WRONLY | os.O_CREAT | os.O_TRUNC),
                I(0o600)) if label == "orig" else fn(
                    path.encode(), U(os.O_WRONLY | os.O_CREAT | os.O_TRUNC), U(0o600))
        if fd < 0:
            raise AssertionError(f"{opt}: op2 {label} open failed: {fd}")
        os.close(int(fd))
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode != 0o600:
            raise AssertionError(f"{opt}: op2 {label} created mode {oct(mode)}")
        checks += 1

    fo, fm = orig.opx, mine.opx
    fo.argtypes = [ctypes.c_char_p, I]
    fo.restype = I
    fm.argtypes = [ctypes.c_char_p, U]
    fm.restype = U
    for label, fn in (("orig", fo), ("mine", fm)):
        path = os.path.join(str(d), f"opx_{label}.bin")
        if os.path.exists(path):
            os.unlink(path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = fn(path.encode(), I(flags)) if label == "orig" else fn(path.encode(), U(flags))
        if fd < 0:
            raise AssertionError(f"{opt}: opx {label} open failed: {fd}")
        os.close(int(fd))
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode != 0o600:
            raise AssertionError(f"{opt}: opx {label} created mode {oct(mode)}")
        checks += 1

    fo, fm = orig.op3, mine.op3
    fo.argtypes = [ctypes.c_char_p, I]
    fo.restype = I
    fm.argtypes = [ctypes.c_char_p, U]
    fm.restype = U
    existing = os.path.join(str(d), "op3_existing.bin")
    with open(existing, "wb") as fh:
        fh.write(b"x")
    for label, fn in (("orig", fo), ("mine", fm)):
        fd = fn(existing.encode(), I(os.O_RDONLY)) if label == "orig" else fn(
            existing.encode(), U(os.O_RDONLY))
        if fd < 0:
            raise AssertionError(f"{opt}: op3 {label} open failed: {fd}")
        os.close(int(fd))
        checks += 1

    fo, fm = orig.fc2, mine.fc2
    fo.argtypes = [I, I, I]
    fo.restype = I
    fm.argtypes = [U, U, U]
    fm.restype = U
    for label, fn in (("orig", fo), ("mine", fm)):
        rfd, wfd = os.pipe()
        nfd = int(fn(I(rfd), I(0), I(50))) if label == "orig" else int(
            fn(U(rfd), U(0), U(50)))
        if nfd < 50 or nfd == rfd:
            raise AssertionError(f"{opt}: fc2 {label} F_DUPFD returned {nfd}")
        os.write(wfd, b"q")
        if os.read(nfd, 1) != b"q":
            raise AssertionError(f"{opt}: fc2 {label} duplicate does not share pipe")
        os.close(rfd); os.close(wfd); os.close(nfd)
        checks += 1

    fo, fm = orig.io2, mine.io2
    fo.argtypes = [I, ctypes.c_ulong, VP]
    fo.restype = I
    fm.argtypes = [U, U, VP]
    fm.restype = U
    fionbio = 0x5421
    for label, fn in (("orig", fo), ("mine", fm)):
        rfd, wfd = os.pipe()
        one = I(1)
        rc = int(fn(rfd, fionbio, ctypes.byref(one)))
        flags = fcntl.fcntl(rfd, fcntl.F_GETFL)
        os.close(rfd); os.close(wfd)
        if rc != 0 or not (flags & os.O_NONBLOCK):
            raise AssertionError(f"{opt}: io2 {label} FIONBIO rc={rc} flags={flags}")
        checks += 1
    return checks


def main() -> int:
    if platform.system() != "Linux":
        print("skip: Linux ELF only")
        return 0
    cc = os.environ.get("CC") or shutil.which("gcc")
    if not cc:
        print("skip: gcc not found")
        return 0
    total = 0
    with tempfile.TemporaryDirectory(prefix="br_round10_") as td:
        for opt in ("-O0", "-O1", "-O2", "-O3", "-Os"):
            n = check_opt(cc, opt, Path(td))
            total += n
            print(f"OK   {opt} ({n} checks)")
    print(f"result: {total} checks, 0 failure(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())