"""
Compile-gate whitelist.

The gate fails on every diagnostic unless the file and the diagnostic are both
listed, and a whitelist that silently swallows unrelated errors is worse than
none. These checks build a tiny corpus, force a known warning into one file, and
assert that only the recorded diagnostic is tolerated.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc

OUT = ROOT / "out" / "verify" / "expected_failures"
TARGET = OUT / ("corpus" + (".dll" if os.name == "nt" else ".so"))
WHITELIST = ROOT / "scripts" / "expected_failures.json"
GATE = ROOT / "scripts" / "compile_gate.py"


def build() -> None:
    """Compile a tiny shared library with two trivial exports."""
    OUT.mkdir(parents=True, exist_ok=True)
    source = OUT / "corpus.c"
    source.write_text("\n".join([
        "#include <stdint.h>",
        "#if defined(_WIN32)",
        "#define BR_EXPORT __declspec(dllexport)",
        "#else",
        "#define BR_EXPORT __attribute__((visibility(\"default\")))",
        "#endif",
        "",
        "BR_EXPORT uint64_t br_one(uint64_t a) { return a + 1; }",
        "",
        "BR_EXPORT uint64_t br_two(uint64_t a) { return a + 2; }",
        "",
        "#if defined(_WIN32)",
        "int DllMainCRTStartup(void *h, unsigned r, void *p) "
        "{ (void)h; (void)r; (void)p; return 1; }",
        "#endif",
        "",
    ]), encoding="utf-8")
    cc = find_cc("")
    cmd = cc.split()
    extra = []
    if "ziglang" in cc and os.name == "nt":
        cmd += ["-target", "x86_64-windows-gnu"]
    if os.name == "nt":
        extra = ["-nostdlib"]
    cmd += ["-O0", "-fPIC", "-shared"] + extra + ["-o", str(TARGET), str(source)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def run_gate(extra: list, cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Invoke the gate as a subprocess so its exit code is the result.

    Keep runs are pointed at a directory inside OUT: the gate writes its
    sources under gate_out relative to the working directory and deletes
    whatever was already there, which must never be the repository root.
    """
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, str(GATE), str(TARGET)] + extra,
                          cwd=str(cwd or ROOT), env=env, capture_output=True,
                          text=True, errors="replace")


def main() -> int:
    """Run every check and report one line each."""
    build()
    checks = []

    whitelist = json.loads(WHITELIST.read_text(encoding="utf-8"))
    entries = whitelist.get("entries", [])
    names = {e.get("file", "").lower() for e in entries}
    checks.append(("whitelist has four entries", len(entries) == 4))
    checks.append(("whitelist names libc files",
                   "ttyname_r.c" in names and "xdrrec_skiprecord.c" in names))
    checks.append(("every entry names a diagnostic",
                   all(e.get("diagnostic") for e in entries)))
    checks.append(("every entry names a reason",
                   all(len(e.get("reason", "")) > 40 for e in entries)))
    checks.append(("every entry points at an issue",
                   all(isinstance(e.get("issue"), int) for e in entries)))

    clean = run_gate([])
    checks.append(("clean corpus passes", clean.returncode == 0))
    checks.append(("clean corpus reports zero expected",
                   "0 failed, 0 expected" in clean.stdout))

    work = OUT / "run"
    kept = work / "gate_out"
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)
    first = run_gate(["--keep"], cwd=work)
    produced = sorted(kept.rglob("*.c")) if kept.exists() else []
    checks.append(("keep writes sources", first.returncode == 0 and bool(produced)))

    if produced:
        victims = [f for f in produced if f.name.startswith("sub_")]
        victim = victims[0] if victims else produced[0]
        text = victim.read_text(encoding="utf-8")
        inject = ("\nuint64_t br_probe(uint64_t a) " + "{ " + "uint64_t spare = 3; return a; }\n")
        victim.write_text(text + inject, encoding="utf-8")
        broken = run_gate(["--keep", "--no-emit"], cwd=work)
        checks.append(("unlisted failure fails the gate", broken.returncode == 1))
        checks.append(("unlisted failure is printed", "FAIL" in broken.stdout))

        temp = OUT / "temp_whitelist.json"
        temp.write_text(json.dumps({
            "version": 1,
            "entries": [{
                "file": victim.name,
                "diagnostic": "unused-variable",
                "reason": "Synthetic entry used only to exercise the whitelist path.",
                "issue": 8,
            }],
        }), encoding="utf-8")
        allowed = run_gate(["--keep", "--no-emit", "--expected", str(temp)], cwd=work)
        checks.append(("listed failure is tolerated", allowed.returncode == 0))
        checks.append(("tolerated failure is printed", "EXPECT " in allowed.stdout))
        checks.append(("tolerated failure is counted",
                       "1 expected" in allowed.stdout))

        wrong = OUT / "wrong_whitelist.json"
        wrong.write_text(json.dumps({
            "version": 1,
            "entries": [{
                "file": victim.name,
                "diagnostic": "comparison-always-true",
                "reason": "Synthetic entry with a diagnostic that will not appear.",
                "issue": 8,
            }],
        }), encoding="utf-8")
        mismatched = run_gate(["--keep", "--no-emit", "--expected", str(wrong)], cwd=work)
        checks.append(("wrong diagnostic still fails", mismatched.returncode == 1))

        ignored = run_gate(["--keep", "--no-emit", "--no-expected"], cwd=work)
        checks.append(("--no-expected ignores the list", ignored.returncode == 1))

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
