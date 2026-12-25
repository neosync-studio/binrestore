"""
Regression checks for round eleven libc wrapper ABI fixes.

Covers:
  * a broad set of libc wrappers whose trailing integer parameters were
    dropped at -O1 and above (three to seven arguments, including pure
    tail-jump thunks and target addresses recovered from PLT slots);
  * long double, double and float conversions returning through x87 ST0,
    XMM0 or XMM0-low32 instead of RAX;
  * variadic err/error/warn/syscall wrappers keeping their fixed and
    optional argument registers;
  * unknown external non-tail calls keeping their argument positions;
  * runtime equivalence for selected wrappers at every optimization level.
"""

from __future__ import annotations

import ctypes
import os
import platform
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

EXT_SRC = r"""long ext_add3(long a, long b, long c) { return a * 100 + b * 10 + c; }
"""

FIXTURE = r"""#define _GNU_SOURCE
#include <assert.h>
#include <ctype.h>
#include <err.h>
#include <error.h>
#include <fcntl.h>
#include <math.h>
#include <netdb.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

long ext_add3(long, long, long);

char *f_strpbrk(const char *a, const char *b) { return strpbrk(a, b); }
char *f_strcasestr(const char *a, const char *b) { return strcasestr(a, b); }
char *f_strsep(char **s, const char *d) { return strsep(s, d); }
void *f_rawmemchr(const void *s, int c) { return rawmemchr(s, c); }
void *f_memrchr(const void *s, int c, size_t n) { return memrchr(s, c, n); }
void *f_memccpy(void *d, const void *s, int c, size_t n) { return memccpy(d, s, c, n); }
int f_strncmp3(const char *a, const char *b, size_t n) { return strncmp(a, b, n); }
char *f_strncpy3(char *d, const char *s, size_t n) { return strncpy(d, s, n); }
char *f_strncat3(char *d, const char *s, size_t n) { return strncat(d, s, n); }
int f_strncasecmp3(const char *a, const char *b, size_t n) { return strncasecmp(a, b, n); }
char *f_stpncpy3(char *d, const char *s, size_t n) { return stpncpy(d, s, n); }
int f_getopt3(int argc, char **argv, const char *opt) { return getopt(argc, argv, opt); }
long double f_strtold(const char *s, char **e) { return strtold(s, e); }
double f_strtod(const char *s, char **e) { return strtod(s, e); }
float f_strtof(const char *s, char **e) { return strtof(s, e); }
double f_atof(const char *s) { return atof(s); }
double f_nan(const char *s) { return nan(s); }
float f_nanf(const char *s) { return nanf(s); }
long double f_nanl(const char *s) { return nanl(s); }
double f_wcstod(const wchar_t *s, wchar_t **e) { return wcstod(s, e); }
long double f_wcstold(const wchar_t *s, wchar_t **e) { return wcstold(s, e); }
float f_wcstof(const wchar_t *s, wchar_t **e) { return wcstof(s, e); }
ssize_t f_getrandom(void *b, size_t n, unsigned flags) { return getrandom(b, n, flags); }
ssize_t f_send(int fd, const void *b, size_t n, int fl) { return send(fd, b, n, fl); }
ssize_t f_recv(int fd, void *b, size_t n, int fl) { return recv(fd, b, n, fl); }
ssize_t f_sendto(int fd, const void *b, size_t n, int fl, const struct sockaddr *a, socklen_t l) { return sendto(fd, b, n, fl, a, l); }
ssize_t f_recvfrom(int fd, void *b, size_t n, int fl, struct sockaddr *a, socklen_t *l) { return recvfrom(fd, b, n, fl, a, l); }
int f_pselect(int nfds, fd_set *r, fd_set *w, fd_set *e, const struct timespec *t, const sigset_t *m) { return pselect(nfds, r, w, e, t, m); }
int f_getnameinfo(const struct sockaddr *a, socklen_t l, char *h, socklen_t hl, char *s, socklen_t sl, int fl) { return getnameinfo(a, l, h, hl, s, sl, fl); }
int f_getnameinfo_nt(const struct sockaddr *a, socklen_t l, char *h, socklen_t hl, char *s, socklen_t sl, int fl) { int r = getnameinfo(a, l, h, hl, s, sl, fl); if (r == 0) return 0; return r; }
int f_epoll_ctl(int ep, int op, int fd, struct epoll_event *ev) { return epoll_ctl(ep, op, fd, ev); }
int f_sem_init(sem_t *s, int p, unsigned v) { return sem_init(s, p, v); }
int f_pthread_attr_init(pthread_attr_t *a) { return pthread_attr_init(a); }
double diff7b(time_t a, time_t b) { double d = difftime(a, b); if (d > 0) return d * 2.0; return d - 1.0; }
int opat4(int fd, const char *p, int fl, int mode) { return openat(fd, p, fl, mode); }
long call_ext3(long a, long b, long c) {
    long t = ext_add3(a, b, c);
    return t + a + b + c;
}
int c_isupper(int c) { return isupper(c); }
int c_tolower(int c) { return tolower(c); }
void w_clearerr(FILE *f) { clearerr(f); }
void w_longjmp(jmp_buf j, int v) { longjmp(j, v); }
int c_getc_unlocked(FILE *f) { return getc_unlocked(f); }
long w_syscall(long n, long a, long b) { return syscall(n, a, b); }
void w_err(int e, const char *fmt) { err(e, fmt); }
void w_errx(int e, const char *fmt) { errx(e, fmt); }
void w_warn(const char *fmt) { warn(fmt); }
void w_warnx(const char *fmt) { warnx(fmt); }
void w_error(int st, int en, const char *fmt) { error(st, en, fmt); }
void w_error_at_line(int st, int en, const char *file, unsigned int line,
                     const char *fn, const char *fmt) {
    error_at_line(st, en, file, line, fn, fmt);
}
void w_assert_fail(const char *a, const char *b, unsigned int c, const char *d) {
    __assert_fail(a, b, c, d);
}
int w_sigqueue(int pid, int sig, int val) {
    union sigval sv;
    sv.sival_int = val;
    return sigqueue(pid, sig, sv);
}
void w_verr(int e, const char *fmt, va_list ap) { verr(e, fmt, ap); }
void w_vwarn(const char *fmt, va_list ap) { vwarn(fmt, ap); }
void w_vwarnx(const char *fmt, va_list ap) { vwarnx(fmt, ap); }
"""

# Expected wrapper parameter counts (all layouts, generated code only).
EXPECTED = {
    "f_strpbrk": 2, "f_strcasestr": 2, "f_strsep": 2, "f_rawmemchr": 2,
    "f_memrchr": 3, "f_memccpy": 4, "f_strncmp3": 3, "f_strncpy3": 3,
    "f_strncat3": 3, "f_strncasecmp3": 3, "f_stpncpy3": 3, "f_getopt3": 3,
    "f_strtold": 2, "f_strtod": 2, "f_strtof": 2, "f_atof": 1,
    "f_nan": 1, "f_nanf": 1, "f_nanl": 1,
    "f_wcstod": 2, "f_wcstold": 2, "f_wcstof": 2,
    "f_getrandom": 3, "f_send": 4, "f_recv": 4, "f_sendto": 6,
    "f_recvfrom": 6, "f_pselect": 6, "f_getnameinfo": 7,
    "f_getnameinfo_nt": 7,
    "f_epoll_ctl": 4, "f_sem_init": 3, "f_pthread_attr_init": 1,
    "diff7b": 2, "opat4": 4, "call_ext3": 3,
    "c_isupper": 1, "c_tolower": 1, "w_clearerr": 1, "c_getc_unlocked": 1,
    "w_longjmp": 2,
    "w_syscall": 6, "w_err": 2, "w_errx": 2, "w_warn": 1, "w_warnx": 1,
    "w_error": 3, "w_error_at_line": 6, "w_assert_fail": 4,
    "w_sigqueue": 3, "w_verr": 3, "w_vwarn": 2, "w_vwarnx": 2,
    }
# At -O0 every argument is moved explicitly, so syscall keeps its source
# parameter count (three in this fixture).
EXPECTED_O0 = dict(EXPECTED)
EXPECTED_O0["w_syscall"] = 3

RETURNS = {
    "f_strtold": "long double", "f_nanl": "long double",
    "f_wcstold": "long double", "f_strtod": "double",
    "f_strtof": "float", "f_atof": "double", "f_nan": "double",
    "f_nanf": "float", "f_wcstod": "double", "f_wcstof": "float",
    "diff7b": "double",
}

D = ctypes.c_double
LD = ctypes.c_longdouble
I = ctypes.c_int
U = ctypes.c_uint64
VP = ctypes.c_void_p


def run(cmd, env=None, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          env=env, timeout=timeout)


def count_params(s: str) -> int:
    if not s.strip() or s.strip() == "void":
        return 0
    depth = 0
    n = 1
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            n += 1
    return n


def signatures(text: str):
    out = {}
    pat = re.compile(
        r"^\s*(?!extern\b)([A-Za-z_][A-Za-z0-9_ *]*?)\s+"
        r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{", re.M)
    for m in pat.finditer(text):
        out[m.group(2)] = (m.group(1).strip(), count_params(m.group(3)),
                           m.group(3).strip())
    return out


class SockaddrIn(ctypes.Structure):
    _fields_ = [("sin_family", ctypes.c_ushort), ("sin_port", ctypes.c_ushort),
                ("sin_addr", ctypes.c_uint32), ("sin_zero", ctypes.c_ubyte * 8)]


class EpollEvent(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("events", ctypes.c_uint32), ("data", ctypes.c_uint64)]


def check_opt(cc: str, opt: str, tmp: Path, ext_dir: Path) -> int:
    d = tmp / opt.replace("-", "")
    d.mkdir(parents=True, exist_ok=True)
    src = d / "fixture.c"
    src.write_text(FIXTURE)
    lib = d / "orig.so"
    p = run([cc, opt, "-fPIC", "-shared", "-fno-stack-protector",
             "-Wall", "-Wextra", "-Wno-error=format-security", "-o", str(lib), str(src),
             "-L", str(ext_dir), "-lext", "-Wl,-rpath,$ORIGIN", "-lm"])
    if p.returncode:
        raise AssertionError(f"{opt}: fixture build failed: {p.stderr[:800]}")
    shutil.copy2(ext_dir / "libext.so", d / "libext.so")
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
                                 f"{q.stderr.splitlines()[:6]}")
        checks += 1
    rec = d / "rec.so"
    objs = [str(d / (c.stem + ".o")) for c in srcs]
    q = run([cc, "-std=gnu11", "-O1", "-fPIC", "-shared", "-Wl,--no-undefined",
             "-Wl,--allow-multiple-definition", "-I", str(em), "-o", str(rec)]
            + objs + ["-L", str(d), "-lext", "-Wl,-rpath,$ORIGIN", "-lm"])
    if q.returncode:
        raise AssertionError(f"{opt}: link failed: {q.stderr[:500]}")
    checks += 1

    text = "\n".join(c.read_text(errors="replace") for c in srcs)
    sigs = signatures(text)
    want = EXPECTED_O0 if opt == "-O0" else EXPECTED
    for name, count in want.items():
        sig = sigs.get(name)
        if sig is None:
            raise AssertionError(f"{opt}: missing generated function {name}")
        if sig[1] != count:
            raise AssertionError(f"{opt}: {name} has {sig[1]} params ({sig[0]}), "
                                 f"want {count}: {sig[2]}")
        checks += 1
    for name, rtype in RETURNS.items():
        sig = sigs.get(name)
        if sig is None or sig[0] != rtype:
            raise AssertionError(f"{opt}: {name} return type {sig and sig[0]}, "
                                 f"want {rtype}")
        checks += 1

    orig = ctypes.CDLL(str(lib))
    mine = ctypes.CDLL(str(rec))

    # Floating return through XMM0 / x87 ST0.
    for name in ("f_strtod", "f_strtof", "f_strtold", "f_atof"):
        for lib_obj in (orig, mine):
            fn = getattr(lib_obj, name)
            fn.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
            fn.restype = LD if "strtold" in name else (ctypes.c_float if "strtof" in name else D)
        for text_in, value in ((b"12.5", 12.5), (b"-3.25", -3.25), (b"0", 0.0)):
            end = ctypes.c_char_p()
            go = orig.__getattribute__(name)(text_in, ctypes.byref(end))
            gm = mine.__getattribute__(name)(text_in, ctypes.byref(end))
            if abs(float(go) - value) > 1e-6 or abs(float(gm) - value) > 1e-6:
                raise AssertionError(f"{opt}: {name}({text_in}) = {go}, {gm}, want {value}")
            checks += 1
    for name in ("f_nan", "f_nanf", "f_nanl"):
        for lib_obj in (orig, mine):
            fn = getattr(lib_obj, name)
            fn.argtypes = [ctypes.c_char_p]
            fn.restype = LD if name.endswith("l") else (ctypes.c_float if name.endswith("f") else D)
        for label, lib_obj in (("orig", orig), ("mine", mine)):
            v = getattr(lib_obj, name)(b"0")
            if v == v:  # NaN must not equal itself
                raise AssertionError(f"{opt}: {label} {name} returned non-NaN {v}")
        checks += 1
    for name, restype in (("f_wcstod", D), ("f_wcstold", LD), ("f_wcstof", ctypes.c_float)):
        for lib_obj in (orig, mine):
            fn = getattr(lib_obj, name)
            fn.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
            fn.restype = restype
        end = ctypes.c_void_p()
        go = getattr(orig, name)("42.5", ctypes.byref(end))
        gm = getattr(mine, name)("42.5", ctypes.byref(end))
        if abs(float(go) - 42.5) > 1e-5 or abs(float(gm) - 42.5) > 1e-5:
            raise AssertionError(f"{opt}: {name} = {go}, {gm}, want 42.5")
        checks += 1

    # difftime wrapper with extra control flow.
    for lib_obj in (orig, mine):
        fn = lib_obj.diff7b
        fn.argtypes = [ctypes.c_long, ctypes.c_long]
        fn.restype = D
    for a, b, value in ((100, 40, 120.0), (10, 40, -31.0), (0, 0, -1.0)):
        go = orig.diff7b(a, b)
        gm = mine.diff7b(a, b)
        if abs(go - value) > 1e-9 or abs(gm - value) > 1e-9:
            raise AssertionError(f"{opt}: diff7b({a},{b}) = {go}, {gm}, want {value}")
        checks += 1

    # getrandom retains all three arguments.
    for lib_obj in (orig, mine):
        fn = lib_obj.f_getrandom
        fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint]
        fn.restype = ctypes.c_ssize_t
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        for size in (0, 1, 16, 64):
            buf = ctypes.create_string_buffer(max(size, 1))
            got = int(getattr(lib_obj, "f_getrandom")(buf, size, 0))
            if got != size:
                raise AssertionError(f"{opt}: {label} f_getrandom({size}) = {got}")
            checks += 1

    # socket send / recv wrappers.
    for name in ("f_send", "f_recv"):
        for lib_obj in (orig, mine):
            fn = getattr(lib_obj, name)
            fn.argtypes = [I, VP, ctypes.c_size_t, I]
            fn.restype = ctypes.c_ssize_t
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        a, b = socket.socketpair()
        try:
            payload = b"binrestore-r11"
            nb = getattr(lib_obj, "f_send")(a.fileno(), payload, len(payload), 0)
            if nb != len(payload):
                raise AssertionError(f"{opt}: {label} f_send sent {nb}")
            buf = ctypes.create_string_buffer(len(payload))
            nr = getattr(lib_obj, "f_recv")(b.fileno(), buf, len(payload), 0)
            if nr != len(payload) or buf.raw[:nr] != payload:
                raise AssertionError(f"{opt}: {label} f_recv got {nr} {buf.raw[:nr]!r}")
            checks += 2
        finally:
            a.close(); b.close()

    # sendto / recvfrom six arguments on UDP loopback.
    for name in ("f_sendto", "f_recvfrom"):
        for lib_obj in (orig, mine):
            fn = getattr(lib_obj, name)
            fn.restype = ctypes.c_ssize_t
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            rx.bind(("127.0.0.1", 0))
            port = rx.getsockname()[1]
            sa = SockaddrIn(2, socket.htons(port),
                            int.from_bytes(socket.inet_aton("127.0.0.1"), "little"), (ctypes.c_ubyte * 8)())
            msg = b"udp-r11"
            fn_s = getattr(lib_obj, "f_sendto")
            fn_s.argtypes = [I, VP, ctypes.c_size_t, I, VP, ctypes.c_uint32]
            ns = fn_s(tx.fileno(), msg, len(msg), 0, ctypes.byref(sa), ctypes.sizeof(sa))
            if ns != len(msg):
                raise AssertionError(f"{opt}: {label} f_sendto sent {ns}")
            fn_r = getattr(lib_obj, "f_recvfrom")
            fn_r.argtypes = [I, VP, ctypes.c_size_t, I, VP, VP]
            buf = ctypes.create_string_buffer(len(msg))
            from_sa = SockaddrIn()
            from_len = ctypes.c_uint32(ctypes.sizeof(from_sa))
            nr = fn_r(rx.fileno(), buf, len(msg), 0, ctypes.byref(from_sa), ctypes.byref(from_len))
            if nr != len(msg) or buf.raw[:nr] != msg:
                raise AssertionError(f"{opt}: {label} f_recvfrom got {nr}")
            checks += 2
        finally:
            rx.close(); tx.close()

    # pselect with a ready pipe descriptor.
    for lib_obj in (orig, mine):
        fn = lib_obj.f_pselect
        fn.argtypes = [I, VP, VP, VP, VP, VP]
        fn.restype = I
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        rfd, wfd = os.pipe()
        try:
            os.write(wfd, b"z")
            fds = (ctypes.c_ulong * (1024 // (8 * ctypes.sizeof(ctypes.c_ulong))))()
            fds[rfd // (8 * ctypes.sizeof(ctypes.c_ulong))] |= 1 << (rfd % (8 * ctypes.sizeof(ctypes.c_ulong)))
            ts = (ctypes.c_long * 2)(0, 0)
            rc = int(getattr(lib_obj, "f_pselect")(rfd + 1, ctypes.byref(fds), None, None,
                                                    ctypes.byref(ts), None))
            if rc != 1:
                raise AssertionError(f"{opt}: {label} f_pselect rc={rc}")
            checks += 1
        finally:
            os.close(rfd); os.close(wfd)

    # getnameinfo seven arguments, both tail and non-tail calls.
    for fname in ("f_getnameinfo", "f_getnameinfo_nt"):
        for lib_obj in (orig, mine):
            fn = getattr(lib_obj, fname)
            fn.argtypes = [VP, ctypes.c_uint32, VP, ctypes.c_uint32, VP, ctypes.c_uint32, I]
            fn.restype = I
        for label, lib_obj in (("orig", orig), ("mine", mine)):
            sa = SockaddrIn(2, socket.htons(80),
                            int.from_bytes(socket.inet_aton("127.0.0.1"), "little"), (ctypes.c_ubyte * 8)())
            host = ctypes.create_string_buffer(64)
            serv = ctypes.create_string_buffer(32)
            rc = int(getattr(lib_obj, fname)(
                ctypes.byref(sa), ctypes.sizeof(sa), host, 64, serv, 32,
                socket.NI_NUMERICHOST | socket.NI_NUMERICSERV))
            if rc != 0 or host.value != b"127.0.0.1" or serv.value != b"80":
                raise AssertionError(f"{opt}: {label} {fname} rc={rc} "
                                     f"host={host.value!r} serv={serv.value!r}")
            checks += 1

    # epoll_ctl four arguments.
    for lib_obj in (orig, mine):
        fn = lib_obj.f_epoll_ctl
        fn.argtypes = [I, I, I, VP]
        fn.restype = I
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        ep = select.epoll()
        rfd, wfd = os.pipe()
        try:
            ev = EpollEvent(1, rfd)
            rc = int(getattr(lib_obj, "f_epoll_ctl")(ep.fileno(), 1, rfd, ctypes.byref(ev)))
            if rc != 0:
                raise AssertionError(f"{opt}: {label} f_epoll_ctl rc={rc}")
            checks += 1
        finally:
            os.close(rfd); os.close(wfd); ep.close()

    # sem_init and pthread_attr_init wrappers.
    libc = ctypes.CDLL(None)
    for lib_obj in (orig, mine):
        fn = lib_obj.f_sem_init
        fn.argtypes = [VP, I, ctypes.c_uint]
        fn.restype = I
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        sem = (ctypes.c_long * 8)()
        rc = int(getattr(lib_obj, "f_sem_init")(ctypes.byref(sem), 0, 7))
        if rc != 0:
            raise AssertionError(f"{opt}: {label} f_sem_init rc={rc}")
        val = ctypes.c_int(0)
        libc.sem_getvalue.argtypes = [VP, ctypes.POINTER(ctypes.c_int)]
        libc.sem_getvalue(ctypes.byref(sem), ctypes.byref(val))
        libc.sem_destroy.argtypes = [VP]
        libc.sem_destroy(ctypes.byref(sem))
        if val.value != 7:
            raise AssertionError(f"{opt}: {label} sem value {val.value}, want 7")
        checks += 1
    for lib_obj in (orig, mine):
        fn = lib_obj.f_pthread_attr_init
        fn.argtypes = [VP]
        fn.restype = I
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        attr = (ctypes.c_long * 8)()
        rc = int(getattr(lib_obj, "f_pthread_attr_init")(ctypes.byref(attr)))
        libc.pthread_attr_destroy.argtypes = [VP]
        libc.pthread_attr_destroy(ctypes.byref(attr))
        if rc != 0:
            raise AssertionError(f"{opt}: {label} f_pthread_attr_init rc={rc}")
        checks += 1

    # variadic syscall wrapper: 1-arg and 4-arg uses.
    for lib_obj in (orig, mine):
        fn = lib_obj.w_syscall
        fn.argtypes = [ctypes.c_long] * 6
        fn.restype = ctypes.c_long
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        pid = int(getattr(lib_obj, "w_syscall")(ctypes.c_long(39), 0, 0, 0, 0, 0))
        if pid != os.getpid():
            raise AssertionError(f"{opt}: {label} syscall getpid={pid}, want {os.getpid()}")
        uid = int(getattr(lib_obj, "w_syscall")(
            ctypes.c_long(102), 0, 0, 0, 0, 0))
        if uid != os.getuid():
            raise AssertionError(f"{opt}: {label} syscall getuid={uid}, want {os.getuid()}")
        checks += 2

    # openat with explicit mode.
    for lib_obj in (orig, mine):
        fn = lib_obj.opat4
        fn.argtypes = [I, ctypes.c_char_p, I, I]
        fn.restype = I
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        path = f"opat4_{label}.bin"
        fd = int(getattr(lib_obj, "opat4")(os.open(str(d), os.O_RDONLY),
                                           path.encode(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600))
        if fd < 0:
            raise AssertionError(f"{opt}: {label} opat4 failed {fd}")
        os.close(fd)
        mode = stat.S_IMODE(os.stat(str(d / path)).st_mode)
        if mode != 0o600:
            raise AssertionError(f"{opt}: {label} opat4 mode {oct(mode)}")
        checks += 1

    # unknown external non-tail call keeps argument positions.
    for lib_obj in (orig, mine):
        fn = lib_obj.call_ext3
        fn.argtypes = [ctypes.c_long] * 3
        fn.restype = ctypes.c_long
    for a, b, c in ((1, 2, 3), (0, 0, 0), (-1, 5, 7), (9, -4, 2)):
        go = int(orig.call_ext3(a, b, c))
        gm = int(mine.call_ext3(a, b, c))
        want_v = (a * 100 + b * 10 + c) + a + b + c
        if go != want_v or gm != want_v:
            raise AssertionError(f"{opt}: call_ext3({a},{b},{c}) = {go}, {gm}, want {want_v}")
        checks += 1

    # ctype / unlocked stdio wrappers keep their single argument.
    for lib_obj in (orig, mine):
        fn = lib_obj.c_isupper
        fn.argtypes = [I]
        fn.restype = I
    for label, lib_obj in (("orig", orig), ("mine", mine)):
        if int(getattr(lib_obj, "c_isupper")(ord("A"))) == 0 or int(getattr(lib_obj, "c_isupper")(ord("a"))) != 0:
            raise AssertionError(f"{opt}: {label} c_isupper mismatch")
        if int(getattr(lib_obj, "c_tolower")(ord("Q"))) != ord("q"):
            raise AssertionError(f"{opt}: {label} c_tolower mismatch")
        checks += 2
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
    with tempfile.TemporaryDirectory(prefix="br_round11_") as td:
        tmp = Path(td)
        ext_dir = tmp / "ext"
        ext_dir.mkdir()
        ext_c = ext_dir / "ext.c"
        ext_c.write_text(EXT_SRC)
        p = run([cc, "-O2", "-fPIC", "-shared", "-o", str(ext_dir / "libext.so"), str(ext_c)])
        if p.returncode:
            raise AssertionError(f"ext build failed: {p.stderr}")
        for opt in ("-O0", "-O1", "-O2", "-O3", "-Os"):
            n = check_opt(cc, opt, tmp, ext_dir)
            total += n
            print(f"OK   {opt} ({n} checks)")
    print(f"result: {total} checks, 0 failure(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
