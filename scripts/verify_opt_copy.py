"""
Opt-in copy/constant propagation checks.

--opt-copy-prop rewrites single-write locals into their uses, so it has two
failure modes worth pinning down: it must actually replace something on
straight-line code, and it must stay away from escaped slots, doubly written
slots, branch bodies and parameters. This script covers both directions on
samples/verify/opt_copy.c, then drives the CLI, the batch path and the
compile gate.
"""

from __future__ import annotations

import copy
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.cli import main as cli_main
from binrestore.diffexec import find_cc
from binrestore.opt import CopyPropStats, const_copy_prop
from binrestore.pipeline import Decompiler

SOURCE = ROOT / "samples" / "verify" / "opt_copy.c"
OUT = ROOT / "out" / "verify" / "opt_copy"
TARGET = OUT / "opt_copy.dll"
HEADER = re.compile(r"^// .*-> \d+ lines")

POSITIVE = ("copy_arg", "copy_chain", "const_chain", "twice_use")
NEGATIVE = ("keep_escape", "keep_two_writes", "keep_branch", "keep_param")


def build() -> None:
    """Compile the sample DLL used by every CLI check."""
    OUT.mkdir(parents=True, exist_ok=True)
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O0", "-fPIC", "-shared", "-fwrapv", "-fno-sanitize=all",
            "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def body_lines(text: str) -> list:
    """Function text without separators, headers or the referenced-globals block."""
    out = []
    for line in text.splitlines():
        if set(line.strip()) == {"="} or HEADER.match(line):
            continue
        if line.startswith("// referenced globals:") or line.startswith("# referenced"):
            break
        out.append(line)
    while out and not out[-1].strip():
        out.pop()
    return out


def count_stores(text: str) -> int:
    """How many plain vN =  statements a function body still has."""
    return len(re.findall(r"^\s+v\d+ = ", text, re.MULTILINE))


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run python -m binrestore with the source tree on the path."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True, text=True)


def optimize(d: Decompiler, name: str) -> tuple:
    """Body text of one function, before and after the pass, plus its stats."""
    hit = d.find(name)[0]
    plain = d.decompile(hit, opt_copy_prop=False)
    rich = d.decompile(hit, opt_copy_prop=True)
    body = copy.deepcopy(plain.body)
    stats = const_copy_prop(body)
    return plain.code, rich.code, stats


def compile_one(source: Path, header_dir: Path, cc: str) -> tuple:
    """Compile one emitted file against the prelude from --out."""
    obj = OUT / "_gate.o"
    cmd = cc.split() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                        "-I", str(header_dir), "-c", "-o", str(obj), str(source)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          errors="replace")
    return proc.returncode == 0, (proc.stderr or proc.stdout).strip()


def main() -> int:
    """Check the pass, the CLI wiring and the emitted C."""
    checks = []
    build()

    d = Decompiler(str(TARGET))
    d.analyze()

    stats = {}
    text = {}
    for name in POSITIVE + NEGATIVE + ("keep_loop",):
        text[name] = optimize(d, name)
        stats[name] = text[name][2]

    for name in POSITIVE:
        checks.append((f"{name} replaces uses", stats[name].replaced > 0))
        checks.append((f"{name} drops dead stores", stats[name].removed > 0))

    checks.append(("copy_arg removes the first slot",
                   "v1 = a1;" in text["copy_arg"][0]
                   and "v1 = a1;" not in text["copy_arg"][1]))
    checks.append(("copy_chain leaves one store",
                   count_stores(text["copy_chain"][1]) == 1))
    checks.append(("const_chain needs no locals",
                   "uint32_t v1" not in text["const_chain"][1]))
    checks.append(("const_chain folds the literal",
                   "v2" not in text["const_chain"][1]
                   and ("5 + (uint64_t)(uint32_t)a1" in text["const_chain"][1]
                        or "(uint64_t)(uint32_t)a1 + 5" in text["const_chain"][1])))
    checks.append(("twice_use folds both uses",
                   "v2" not in text["twice_use"][1]
                   and ("7 * (uint64_t)(uint32_t)a1" in text["twice_use"][1]
                        and "+ 7)" in text["twice_use"][1]
                        or "* 7)" in text["twice_use"][1])))

    checks.append(("keep_branch identical",
                   text["keep_branch"][0] == text["keep_branch"][1]))
    checks.append(("keep_two_writes keeps both stores",
                   count_stores(text["keep_two_writes"][1]) == 2))
    checks.append(("keep_param keeps both stores",
                   count_stores(text["keep_param"][1]) == 2))
    taken = [a or b for a, b in
             re.findall(r"&(?:\((\w+)\)|(\w+))", text["keep_escape"][1])]
    taken = [name for name in taken if name.startswith("v") and name[1:].isdigit()]
    checks.append(("escape target still stored",
                   bool(taken)
                   and all(f"{name} = " in text["keep_escape"][1]
                           for name in taken)))
    checks.append(("keep_loop keeps its loop", "while" in text["keep_loop"][1]))

    dll = str(TARGET)
    plain = run_cli(["dec", dll, "--func", "copy_arg", "--no-refs"])
    flag = run_cli(["dec", dll, "--func", "copy_arg", "--no-refs", "--opt-copy-prop"])
    batch = run_cli(["dec", dll, "--all", "--min-size", "0"])
    batch_flag = run_cli(["dec", dll, "--all", "--min-size", "0", "--opt-copy-prop"])

    checks.append(("cli ok", plain.returncode == 0 and flag.returncode == 0))
    checks.append(("flag changes output", plain.stdout != flag.stdout))
    checks.append(("default output untouched", "v1 = a1;" in plain.stdout))
    checks.append(("flag removes the slot", "v1 = a1;" not in flag.stdout))
    checks.append(("batch ok", batch.returncode == 0 and batch_flag.returncode == 0))
    checks.append(("batch honours the flag", batch.stdout != batch_flag.stdout))

    dec_help = run_cli(["dec", "--help"])
    diff_help = run_cli(["differ", "--help"])
    checks.append(("dec flag documented", "--opt-copy-prop" in dec_help.stdout))
    checks.append(("differ flag documented", "--opt-copy-prop" in diff_help.stdout))

    differ = run_cli(["differ", dll, "--opt-copy-prop", "--rounds", "8"])
    checks.append(("differ accepts the flag",
                   "mismatch" in differ.stdout
                   and "0 mismatch" in differ.stdout))

    folder = OUT / "gate"
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    for name in POSITIVE + NEGATIVE + ("keep_loop",):
        try:
            cli_main(["dec", dll, "--func", name, "--out", str(folder),
                      "--opt-copy-prop"])
        except SystemExit as exc:
            if exc.code not in (0, None):
                raise
    files = sorted(folder.glob("*.c"))
    cc = find_cc("")
    bad = []
    for item in files:
        ok, log = compile_one(item, folder, cc)
        if not ok:
            bad.append((item.name, log))
    checks.append(("gate emitted files", len(files) >= len(POSITIVE) + len(NEGATIVE)))
    checks.append(("gate compiles clean", not bad))
    for name, log in bad[:2]:
        print(f"  compiler said ({name}):")
        print("\n".join("    " + line for line in log.splitlines()[:6]))

    checks.append(("stats type", isinstance(stats["copy_arg"], CopyPropStats)))

    failures = 0
    for label, passed in checks:
        print(f"{'OK  ' if passed else 'FAIL'} {label}")
        failures += 0 if passed else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
