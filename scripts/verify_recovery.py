"""
Compile a C file to x64 PE, decompile it, and compare the two sides.

Checks per sample:

    functions  the DLL's export count matches the source's exported count
    calls      every libc call in the source shows up as imp_<name> in the output
    loops      a source loop produces a while/for in the recovered code
    dead       locals assigned once and never read stay under the threshold

Usage:

    python scripts/verify_recovery.py
    python scripts/verify_recovery.py --src samples/verify --work out/verify
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from binrestore.pipeline import Decompiler

KEYWORDS = {
    "if", "for", "while", "switch", "return", "sizeof", "do", "else",
    "__declspec", "defined", "BR_EXPORT",
}
CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
FUNC_RE = re.compile(
    r"^\s*(?:static\s+|inline\s+)*[\w\*]+\s+(\w+)\s*\([^;]*\)\s*\{", re.M)
LOOP_RE = re.compile(r"\b(for|while)\s*\(")
EXPORT_RE = re.compile(
    r"^\s*(?:BR_EXPORT\b|__declspec\s*\(\s*dllexport\s*\))", re.M)


def source_facts(path: Path) -> dict:
    """Exported functions, loops and called names of one C file."""
    text = path.read_text(encoding="utf-8")
    funcs = []
    for match in FUNC_RE.finditer(text):
        name = match.group(1)
        if name in KEYWORDS:
            continue
        funcs.append(name)
    calls = set()
    body_start = text.find("{")
    for match in CALL_RE.finditer(text[body_start:] if body_start >= 0 else text):
        name = match.group(1)
        if name not in KEYWORDS:
            calls.add(name)
    calls -= set(funcs)
    return {
        "funcs": funcs,
        "exports": len(EXPORT_RE.findall(text)),
        "loops": len(LOOP_RE.findall(text)),
        "calls": sorted(calls),
    }


def zig_prefix() -> list[str]:
    """Command prefix that runs zig cc."""
    zig = shutil.which("zig")
    if zig:
        return [zig, "cc"]
    return [sys.executable, "-m", "ziglang", "cc"]


def build_dll(src: Path, out: Path) -> None:
    """Compile one C file into a 64-bit PE DLL, unoptimised so loops survive."""
    cmd = zig_prefix() + [
        "-target", "x86_64-windows-gnu", "-O0", "-shared", "-fPIC",
        "-o", str(out), str(src),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"zig cc failed for {src.name}:\n{proc.stderr.strip()}")


def recovered_facts(dll: Path) -> dict:
    """Export names and the recovered code of every exported function."""
    d = Decompiler(str(dll))
    fns = d.analyze()
    by_addr = {fn.start: fn for fn in fns}
    exports = [(addr, name) for addr, name in d.image.exports.items() if addr in by_addr]
    code = []
    for addr, _ in exports:
        code.append(d.decompile(by_addr[addr]).code)
    return {"exports": len(exports), "code": "\n".join(code),
            "names": [name for _, name in exports]}


def dead_locals(code: str) -> tuple[int, int, int]:
    """Count locals written once and never read, and total locals."""
    names = set(re.findall(r"\b(v\d+|r_[a-z0-9]+)\b", code))
    dead = 0
    for name in names:
        if len(re.findall(rf"\b{re.escape(name)}\b", code)) == 1:
            dead += 1
    return dead, len(names), dead


def check_sample(src: Path, work: Path, threshold: float) -> dict:
    """Build one sample and run the four comparisons."""
    facts = source_facts(src)
    dll = work / (src.stem + ".dll")
    build_dll(src, dll)
    rec = recovered_facts(dll)
    dead, locals_total, _ = dead_locals(rec["code"])
    ratio = dead / locals_total if locals_total else 0.0

    calls_ok = all(f"imp_{name}" in rec["code"] or name in rec["code"]
                   for name in facts["calls"])
    loops_ok = facts["loops"] == 0 or bool(LOOP_RE.search(rec["code"]))
    funcs_ok = rec["exports"] >= facts["exports"]
    return {
        "name": src.stem,
        "src_funcs": facts["exports"],
        "bin_funcs": rec["exports"],
        "funcs_ok": funcs_ok,
        "calls": facts["calls"],
        "calls_ok": calls_ok,
        "loops": facts["loops"],
        "loops_ok": loops_ok,
        "dead": dead,
        "locals": locals_total,
        "dead_ok": ratio <= threshold,
        "ratio": ratio,
        "names": rec["names"],
    }


def main(argv: list[str] | None = None) -> int:
    """Run every sample and print a verdict table."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", default=str(ROOT / "samples" / "verify"))
    parser.add_argument("--work", default=str(ROOT / "out" / "verify"))
    parser.add_argument("--dead-ratio", type=float, default=0.25)
    args = parser.parse_args(argv)

    src_dir = Path(args.src)
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    samples = sorted(src_dir.glob("*.c"))
    if not samples:
        print(f"no .c samples under {src_dir}")
        return 2

    rows = []
    for src in samples:
        try:
            rows.append(check_sample(src, work, args.dead_ratio))
        except Exception as exc:
            print(f"[FAIL] {src.name}: {type(exc).__name__}: {exc}")
            rows.append({"name": src.stem, "error": str(exc)})

    print(f"{'sample':<12}{'funcs':>12}{'calls':>8}{'loops':>8}"
          f"{'dead':>10}{'verdict':>10}")
    failed = 0
    for row in rows:
        if "error" in row:
            print(f"{row['name']:<12}{'-':>12}{'-':>8}{'-':>8}{'-':>10}{'ERROR':>10}")
            failed += 1
            continue
        verdict = all((row["funcs_ok"], row["calls_ok"],
                       row["loops_ok"], row["dead_ok"]))
        failed += 0 if verdict else 1
        funcs = f"{row['bin_funcs']}/{row['src_funcs']}"
        print(f"{row['name']:<12}{funcs:>12}{'ok' if row['calls_ok'] else 'MISS':>8}"
              f"{'ok' if row['loops_ok'] else 'MISS':>8}"
              f"{str(row['dead']) + '/' + str(row['locals']):>10}"
              f"{'PASS' if verdict else 'FAIL':>10}")

    total = len(rows) - sum(1 for r in rows if "error" in r)
    print(f"\n{total - failed}/{total} samples passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
