"""
Packed integer unpack checks.

punpck* used to be unmodeled, so every SSE interleave fell back to an
asm comment. The lifts now call __v_punpck* helpers. Two things are pinned
here: the helpers must match the hardware lane order bit-for-bit, and the
lifter must reach for them instead of giving up.
"""

from __future__ import annotations

import ctypes
import os
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "simd_unpack"
HELPER_DLL = OUT / "unpack_compare.dll"
FIXTURE_DLL = OUT / "unpack_fixture.dll"
CASES = 200

HELPER_SOURCE = """#include <stdint.h>
#include <immintrin.h>
#include "binrestore_prelude.h"
#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

#define MAKE128(lo, hi) ((br_u128)(lo) | ((br_u128)(hi) << 64))
#define STORE(out, r) do { (out)[0] = (uint64_t)(r); \\
                           (out)[1] = (uint64_t)((r) >> 64); } while (0)

#define WRAP(name, intr)                                                      \\
    BR_EXPORT void t_##name(uint64_t alo, uint64_t ahi,           \\
                                        uint64_t blo, uint64_t bhi,           \\
                                        uint64_t *out)                        \\
    {                                                                         \\
        br_u128 r = __v_##name(MAKE128(alo, ahi), MAKE128(blo, bhi));         \\
        STORE(out, r);                                                        \\
    }                                                                         \\
    BR_EXPORT void n_##name(uint64_t alo, uint64_t ahi,           \\
                                        uint64_t blo, uint64_t bhi,           \\
                                        uint64_t *out)                        \\
    {                                                                         \\
        __m128i a = _mm_set_epi64x((long long)ahi, (long long)alo);           \\
        __m128i b = _mm_set_epi64x((long long)bhi, (long long)blo);           \\
        __m128i r = intr(a, b);                                               \\
        _mm_storeu_si128((__m128i *)out, r);                                  \\
    }

WRAP(punpcklbw, _mm_unpacklo_epi8)
WRAP(punpckhbw, _mm_unpackhi_epi8)
WRAP(punpcklwd, _mm_unpacklo_epi16)
WRAP(punpckhwd, _mm_unpackhi_epi16)
WRAP(punpckldq, _mm_unpacklo_epi32)
WRAP(punpckhdq, _mm_unpackhi_epi32)
WRAP(punpcklqdq, _mm_unpacklo_epi64)
WRAP(punpckhqdq, _mm_unpackhi_epi64)
"""

FIXTURE_SOURCE = """#include <stdint.h>
#include <immintrin.h>
#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

BR_EXPORT uint64_t spread(uint64_t a, uint64_t b, int which)
{
    __m128i x = _mm_set_epi64x((long long)(a * 3 + 1), (long long)a);
    __m128i y = _mm_set_epi64x((long long)(b * 5 + 2), (long long)b);
    __m128i r;
    switch (which) {
    case 0: r = _mm_unpacklo_epi8(x, y); break;
    case 1: r = _mm_unpackhi_epi8(x, y); break;
    case 2: r = _mm_unpacklo_epi16(x, y); break;
    case 3: r = _mm_unpackhi_epi16(x, y); break;
    case 4: r = _mm_unpacklo_epi32(x, y); break;
    case 5: r = _mm_unpackhi_epi32(x, y); break;
    case 6: r = _mm_unpacklo_epi64(x, y); break;
    default: r = _mm_unpackhi_epi64(x, y); break;
    }
    return (uint64_t)_mm_cvtsi128_si64(r) ^ (uint64_t)_mm_extract_epi64(r, 1);
}
"""

NAMES = ("punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd",
         "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq")


def cc_command() -> list:
    """Compiler command line with the Windows target when zig is used."""
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run the CLI with the source tree first on the path."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def build() -> None:
    """Write the header and both DLLs the checks need."""
    OUT.mkdir(parents=True, exist_ok=True)
    proc = run_cli(["prelude", "--out", str(OUT)])
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or "prelude failed")
    base = cc_command() + ["-std=gnu11", "-O1", "-fPIC", "-msse4.1", "-shared",
                            "-I", str(OUT)]
    for text, name, target in ((HELPER_SOURCE, "helper.c", HELPER_DLL),
                               (FIXTURE_SOURCE, "fixture.c", FIXTURE_DLL)):
        src = OUT / name
        src.write_text(text, encoding="utf-8")
        proc = subprocess.run(base + ["-o", str(target), str(src)],
                              cwd=str(ROOT), capture_output=True, text=True)
        if proc.returncode != 0:
            raise SystemExit(proc.stderr or "compile failed")


def compare_helpers() -> tuple:
    """Compare every helper against the matching intrinsic."""
    lib = ctypes.CDLL(str(HELPER_DLL))
    sig = [ctypes.c_uint64] * 4 + [ctypes.POINTER(ctypes.c_uint64)]
    for name in NAMES:
        for prefix in ("t_", "n_"):
            fn = getattr(lib, prefix + name)
            fn.argtypes = sig
            fn.restype = None
    random.seed(1213)
    checked = 0
    bad = 0
    for _ in range(CASES):
        a = (random.getrandbits(64), random.getrandbits(64))
        b = (random.getrandbits(64), random.getrandbits(64))
        for name in NAMES:
            got = (ctypes.c_uint64 * 2)()
            want = (ctypes.c_uint64 * 2)()
            getattr(lib, "t_" + name)(a[0], a[1], b[0], b[1], got)
            getattr(lib, "n_" + name)(a[0], a[1], b[0], b[1], want)
            checked += 1
            if list(got) != list(want):
                bad += 1
    return checked, bad


def lift_mapping() -> tuple:
    """Decompile a switch over all eight ops and look for the helper calls."""
    rec = OUT / "rec"
    proc = run_cli(["dec", str(FIXTURE_DLL), "--func", "spread",
                    "--out", str(rec)])
    if proc.returncode != 0:
        return False, "dec failed"
    files = sorted(rec.glob("spread*.c"))
    if not files:
        return False, "no output file"
    text = files[0].read_text(encoding="utf-8")
    missing = [n for n in NAMES
               if n != "punpckhqdq" and "__v_" + n not in text]
    if missing:
        return False, "missing " + ",".join(missing)
    header = (OUT / "binrestore_prelude.h").read_text(encoding="utf-8")
    if "__v_punpckhqdq" not in header:
        return False, "prelude misses punpckhqdq"
    return True, text


def compiles(path: Path, include: Path) -> tuple:
    """Compile one generated file with warnings as errors."""
    cmd = cc_command() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                          "-I", str(include), "-c", "-o", str(path) + ".o",
                          str(path)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    return proc.returncode == 0, (proc.stderr or proc.stdout)


def main() -> int:
    """Run the helper and lifter checks, then print a summary."""
    build()
    checks = []
    checked, bad = compare_helpers()
    checks.append(("helper lanes match intrinsics (%d cases)" % checked,
                   bad == 0))
    ok, text = lift_mapping()
    checks.append(("lifter emits __v_punpck*", ok))
    if not ok:
        print("lift:", text)
    else:
        src = sorted((OUT / "rec").glob("spread*.c"))[0]
        built, log = compiles(src, OUT / "rec")
        checks.append(("recovered file compiles", built))
        if not built:
            print(log.splitlines()[0] if log else "compile failed")
    failed = 0
    for name, passed in checks:
        print(("OK   " if passed else "FAIL ") + name)
        failed += 0 if passed else 1
    print()
    print("result: %d passed / %d failed" % (len(checks) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

