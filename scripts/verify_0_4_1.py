"""
Regression checks for the three defects recorded against 0.4.0.

Issue 1: minsd / maxsd / minss / maxss had no lifter handler, so
--strict aborted and non-strict output lost the floating-point return value.
The helpers are now compared bit for bit against the intrinsics, including NaN,
signed zero and equal operands.

Issue 2: int3 ended a function scan even when the byte was not padding, and
the instructions after it were dropped without a warning. The fixture below has
four live instructions after the trap.

Issue 3: batch --out built paths from the function name alone and could
overwrite an earlier file. The path helper is exercised with colliding labels,
and an end-to-end batch run is checked against the number of files on disk.
"""

from __future__ import annotations

import ctypes
import os
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.cli import unique_output_path
from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "defects"
MIN_SRC = OUT / "minmax.c"
INT3_SRC = OUT / "int3.c"
CMP_SRC = OUT / "cmp.c"


def cc_prefix() -> list:
    """Compiler command line with the Windows target when zig is in use."""
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def build(src: Path, dll: Path, extra: list | None = None) -> None:
    """Compile one shared library, raising with the compiler output on failure."""
    cmd = cc_prefix() + ["-O1", "-fPIC", "-shared", "-o", str(dll), str(src)]
    if extra:
        cmd += extra
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run the checkout through python -m binrestore."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True, text=True,
                          errors="replace")


def bitsof(value: float) -> int:
    """Reinterpret a double as its 64 raw bits so NaN and -0.0 compare exactly."""
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def make_fixtures() -> None:
    """Write the source files the checks compile."""
    OUT.mkdir(parents=True, exist_ok=True)
    MIN_SRC.write_text(
        "#include <emmintrin.h>\n"
        "#if defined(_WIN32)\n"
        "#define BR_EXPORT __declspec(dllexport)\n"
        "#else\n"
        "#define BR_EXPORT __attribute__((visibility(\"default\")))\n"
        "#endif\n"
        "BR_EXPORT double min_sd(double a, double b) "
        "{ return _mm_cvtsd_f64(_mm_min_sd(_mm_set_sd(a), _mm_set_sd(b))); }\n"
        "BR_EXPORT double max_sd(double a, double b) "
        "{ return _mm_cvtsd_f64(_mm_max_sd(_mm_set_sd(a), _mm_set_sd(b))); }\n"
        "BR_EXPORT float min_ss(float a, float b) "
        "{ return _mm_cvtss_f32(_mm_min_ss(_mm_set_ss(a), _mm_set_ss(b))); }\n"
        "BR_EXPORT float max_ss(float a, float b) "
        "{ return _mm_cvtss_f32(_mm_max_ss(_mm_set_ss(a), _mm_set_ss(b))); }\n",
        encoding="ascii")
    INT3_SRC.write_text(
        '#if defined(_WIN32)\n'
        '#define BR_EXPORT __declspec(dllexport)\n'
        '#else\n'
        '#define BR_EXPORT __attribute__((visibility("default")))\n'
        '#endif\n'
        'BR_EXPORT int trap_mid(int a) {\n'
        '    asm volatile("int3");\n'
        "    return a * 3 + 1;\n"
        "}\n",
        encoding="ascii")


def make_compare(prelude: Path) -> Path:
    """Emit a DLL that exports helper and intrinsic forms of the four ops."""
    ladder = ["0.0", "-0.0", "1.0", "-1.0", "2.5", "-2.5", "1e300", "-1e300"]
    rows = []
    for op, ctype, lane, suffix in (("minsd", "double", "df", "sd"),
                                    ("maxsd", "double", "df", "sd"),
                                    ("minss", "float", "f", "ss"),
                                    ("maxss", "float", "f", "ss")):
        intrinsic = {"minsd": "_mm_min_sd", "maxsd": "_mm_max_sd",
                     "minss": "_mm_min_ss", "maxss": "_mm_max_ss"}[op]
        conv = "_mm_cvtsd_f64" if suffix == "sd" else "_mm_cvtss_f32"
        rows.append(
            f"{ctype} t_{op}({ctype} a, {ctype} b) {{ br_vec x = {{.q = 0}}, y = {{.q = 0}}; "
            f"x.{lane}[0] = a; y.{lane}[0] = b; br_vec r = {{.q = __v_{op}(x.q, y.q)}}; "
            f"return r.{lane}[0]; }}\n")
        rows.append(
            f"{ctype} n_{op}({ctype} a, {ctype} b) {{ "
            f"return {conv}({intrinsic}(_mm_set_{suffix}(a), _mm_set_{suffix}(b))); }}\n")
    CMP_SRC.write_text(
        "#include <emmintrin.h>\n"
        "#include <math.h>\n"
        f'#include "{prelude.name}"\n' + "".join(rows),
        encoding="ascii")
    dll = OUT / "cmp.dll"
    build(CMP_SRC, dll, extra=["-I", str(OUT), "-Wno-unused-function"])
    return dll


def check_minmax() -> list:
    """Issue 1: strict mode passes and the helpers match the hardware."""
    checks = []
    dll = OUT / "minmax.dll"
    build(MIN_SRC, dll)
    proc = run_cli(["dec", str(dll), "--func", "min_sd", "--strict"])
    checks.append(("strict accepts minsd", proc.returncode == 0))
    checks.append(("lifter emits __v_minsd", "__v_minsd(" in proc.stdout))
    checks.append(("signature keeps double",
                   "double min_sd(double" in proc.stdout))

    proc = run_cli(["dec", str(dll), "--func", "min_ss", "--strict"])
    checks.append(("signature keeps float", "float min_ss(float" in proc.stdout))

    prelude_dir = OUT
    run_cli(["prelude", "--out", str(prelude_dir)])
    cmp_dll = make_compare(prelude_dir / "binrestore_prelude.h")
    lib = ctypes.CDLL(str(cmp_dll))
    rng = random.Random(20260401)
    values = [0.0, -0.0, 1.0, -1.0, 2.5, float("nan"), float("inf"),
              float("-inf"), 1e300, -1e300]
    values += [rng.uniform(-1000.0, 1000.0) for _ in range(40)]
    mismatches = 0
    pairs = 0
    for op, ctype in (("minsd", ctypes.c_double), ("maxsd", ctypes.c_double),
                      ("minss", ctypes.c_float), ("maxss", ctypes.c_float)):
        helper = getattr(lib, "t_" + op)
        native = getattr(lib, "n_" + op)
        helper.argtypes = [ctype, ctype]
        helper.restype = ctype
        native.argtypes = [ctype, ctype]
        native.restype = ctype
        for a in values[:24]:
            for b in values[:24]:
                pairs += 1
                want = bitsof(float(native(ctype(a), ctype(b))))
                got = bitsof(float(helper(ctype(a), ctype(b))))
                if want != got:
                    mismatches += 1
    checks.append((f"helpers match intrinsics ({pairs} pairs)", mismatches == 0))
    return checks


def check_int3() -> list:
    """Issue 2: the instructions after a trap are lifted, not dropped."""
    checks = []
    dll = OUT / "int3.dll"
    build(INT3_SRC, dll)
    proc = run_cli(["dec", str(dll), "--func", "trap_mid"])
    checks.append(("int3 no longer truncates",
                   proc.returncode == 0 and "insn" in proc.stdout
                   and "0 insn" not in proc.stdout))
    checks.append(("code after the trap is recovered", "* 2" in proc.stdout
                   or "a1 * 3" in proc.stdout))
    checks.append(("body is not empty", "return" in proc.stdout
                   and "return;" not in proc.stdout))
    return checks


def check_unique_paths() -> list:
    """Issue 3: colliding labels get distinct files and the count is honest."""
    checks = []
    used: set = set()
    first = unique_output_path(str(OUT), "o_exit", 0x180001000, used)
    second = unique_output_path(str(OUT), "o_exit", 0x180001000, used)
    third = unique_output_path(str(OUT), "o_exit", 0x180001010, used)
    checks.append(("same label and address differs once", first != second))
    checks.append(("three calls give three paths",
                   len({first, second, third}) == 3))

    target = OUT / "batch"
    shutil.rmtree(target, ignore_errors=True)
    proc = run_cli(["dec", str(OUT / "minmax.dll"), "--all", "--min-size", "0",
                    "--out", str(target)])
    reported = 0
    for line in proc.stdout.splitlines():
        if line.startswith("wrote "):
            reported = int(line.split()[1])
    on_disk = len([p for p in target.glob("*.c") if p.name != "binrestore_globals.c"])
    checks.append(("batch reports the files it wrote", reported == on_disk))
    checks.append(("batch wrote every function", on_disk >= 4))
    return checks


def main() -> int:
    """Run the three groups and print one line per check."""
    if not OUT.exists():
        OUT.mkdir(parents=True)
    make_fixtures()
    checks = []
    checks += check_minmax()
    checks += check_int3()
    checks += check_unique_paths()

    failures = 0
    for label, passed in checks:
        print(f"{'OK  ' if passed else 'FAIL'} {label}")
        failures += 0 if passed else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
