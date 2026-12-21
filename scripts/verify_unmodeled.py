"""
Multiply overflow branches and hlt.

jo / jno after an imul used to fall out as unmodeled instructions: CF and
OF were only tracked for add/sub and the logic ops, and the flag state was
cleared again before the branch could read it. hlt had no case at all and
took the generic fallback. Both lift now -- the multiply flags become a
__mulhi_* comparison against the sign extension of the truncated product,
and hlt becomes br_fastfail. Three things are pinned here: --strict no
longer aborts on such functions, the emitted files compile with -Werror, and
the recovered predicates agree with the real hardware on live inputs.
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

OUT = ROOT / "out" / "verify" / "unmodeled"
REC = OUT / "rec"
ASM = OUT / "ovf.s"
FIXTURE = OUT / "ovf.dll"
CASES = 400

FUNCS = ("mul32_ovf", "mul64_ovf", "mul1_ovf", "imul3_ovf", "imul2_mov_ovf",
         "has_hlt")

def cc_command() -> list:
    """Compiler command line with the Windows target when zig is used."""
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    return cmd


def asm_source() -> str:
    """Assembly fixture using the argument registers of the active ABI."""
    win = os.name == "nt" or "windows" in " ".join(cc_command())
    a32, b32 = ("%ecx", "%edx") if win else ("%edi", "%esi")
    a64, b64 = ("%rcx", "%rdx") if win else ("%rdi", "%rsi")

    def sym(name: str) -> str:
        typ = "" if win else f"    .type {name}, @function\n"
        return f"    .globl {name}\n{typ}{name}:\n"

    lines = [
        ".text",
        "",
        sym("mul32_ovf"),
        f"    movl {a32}, %eax",
        f"    imull {b32}, %eax",
        "    jo 1f",
        "    ret",
        "1:",
        "    movl $0xdeadbeef, %eax",
        "    ret",
        "",
        sym("mul64_ovf"),
        f"    movq {a64}, %rax",
        f"    imulq {b64}, %rax",
        "    jo 1f",
        "    ret",
        "1:",
        "    movq $-1, %rax",
        "    ret",
        "",
        sym("mul1_ovf"),
        f"    movq {a64}, %rax",
        f"    imulq {b64}",
        "    jno 1f",
        "    movq $-1, %rax",
        "1:",
        "    ret",
        "",
        sym("imul3_ovf"),
        f"    shrq $1, {a64}",
        f"    imulq $8, {a64}, %rax",
        "    jo 1f",
        "    ret",
        "1:",
        "    movq $-1, %rax",
        "    ret",
        "",
        sym("imul2_mov_ovf"),
        f"    movq {a64}, %rax",
        f"    imulq {b64}, %rax",
        "    movq %rax, %rcx",
        "    jno 1f",
        "    movq $-2, %rax",
        "1:",
        "    ret",
        "",
        sym("has_hlt"),
        "    xorl %eax, %eax",
        "    hlt",
        "    ret",
        "",
    ]
    if win:
        lines += [
            '    .section .drectve,"yn"',
            '    .ascii " -export:mul32_ovf"',
            '    .ascii " -export:mul64_ovf"',
            '    .ascii " -export:mul1_ovf"',
            '    .ascii " -export:imul3_ovf"',
            '    .ascii " -export:imul2_mov_ovf"',
            '    .ascii " -export:has_hlt"',
        ]
    else:
        lines += ['    .section .note.GNU-stack,"",@progbits']
    return "\n".join(lines) + "\n"


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run the CLI with the source tree first on the path."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def build_fixture() -> None:
    """Assemble the DLL that carries the four reference functions."""
    OUT.mkdir(parents=True, exist_ok=True)
    ASM.write_text(asm_source(), encoding="utf-8")
    cmd = cc_command() + ["-fPIC", "-shared", "-o", str(FIXTURE), str(ASM)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or "fixture build failed")
    proc = run_cli(["prelude", "--out", str(OUT)])
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or "prelude failed")


def decompile(name: str) -> tuple:
    """Decompile one function in strict mode and return (file, diagnostics)."""
    proc = run_cli(["dec", str(FIXTURE), "--func", name, "--strict",
                    "--out", str(REC)])
    files = sorted(REC.glob(name + "*.c"))
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout).strip().splitlines()[-1:]
    if not files:
        return None, ["no output file"]
    return files[0], []


def compiles(path: Path) -> tuple:
    """Compile one generated file with warnings as errors."""
    cmd = cc_command() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                          "-I", str(REC), "-c", "-o", str(path) + ".o", str(path)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    return proc.returncode == 0, (proc.stderr or proc.stdout)


def build_recovered(path: Path, name: str) -> Path:
    """Link one generated file into a DLL so its behaviour can be observed."""
    dll = OUT / (name + "_rec.dll")
    cmd = cc_command() + ["-std=gnu11", "-O1", "-fPIC", "-shared"]
    if os.name == "nt":
        cmd += ["-Wl,--export-all-symbols"]
    cmd += ["-I", str(REC), "-o", str(dll), str(path)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or "recovered build failed")
    return dll


def inputs(width: int) -> list:
    """Edge cases plus random pairs for one operand width."""
    mask = (1 << width) - 1
    edge = [0, 1, 2, 3, 10, 255, 256, 65535, 65536,
            (1 << (width - 1)) - 1, 1 << (width - 1), mask, mask - 1]
    pairs = [(x, y) for x in edge for y in edge]
    random.seed(520)
    pairs += [(random.getrandbits(width), random.getrandbits(width))
              for _ in range(CASES)]
    pairs += [(random.getrandbits(width // 2), random.getrandbits(width // 2))
              for _ in range(CASES // 4)]
    return [(a & mask, b & mask) for a, b in pairs]


def compare(name: str, width: int) -> tuple:
    """Compare the recovered function against the original on live inputs."""
    src = sorted(REC.glob(name + "*.c"))[0]
    dll = build_recovered(src, name)
    original = ctypes.CDLL(str(FIXTURE))
    recovered = ctypes.CDLL(str(dll))
    ret = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
    args = [ctypes.c_uint64] * 2
    want = getattr(original, name)
    got = getattr(recovered, name)
    want.argtypes, want.restype = args, ret
    got.argtypes, got.restype = args, ret
    checked = 0
    bad = 0
    for a, b in inputs(width):
        checked += 1
        if want(a, b) != got(a, b):
            bad += 1
    return checked, bad


def main() -> int:
    """Build the fixture, lift every function and compare the results."""
    build_fixture()
    checks = []
    texts = {}
    for name in FUNCS:
        path, errors = decompile(name)
        checks.append((name + " lifts under --strict", path is not None))
        if path is None:
            print("  " + (errors[0] if errors else "failed"))
            continue
        text = path.read_text(encoding="utf-8")
        texts[name] = text
        checks.append((name + " has no unmodeled comment",
                       "Unmodeled instruction" not in text))
        ok, log = compiles(path)
        checks.append((name + " compiles with -Werror", ok))
        if not ok:
            print("  " + (log.splitlines()[0] if log else "compile failed"))
        if name != "has_hlt":
            checked, bad = compare(name, 32 if name == "mul32_ovf" else 64)
            checks.append((f"{name} matches hardware ({checked} cases)", bad == 0))
    if "has_hlt" in texts:
        checks.append(("hlt becomes br_fastfail", "br_fastfail" in texts["has_hlt"]))
    failed = 0
    for label, passed in checks:
        print(("OK   " if passed else "FAIL ") + label)
        failed += 0 if passed else 1
    print()
    print("result: %d passed / %d failed" % (len(checks) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())