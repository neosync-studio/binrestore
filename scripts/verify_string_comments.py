"""
Opt-in string-comment checks.

`--string-comments` is a render-time decoration: the annotator only appends
text to the finished function body, so the default path, batch output and
`--out` files must stay byte-identical. This script unit-tests the annotator
with synthetic maps and then drives the CLI on a real read-only string sample.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore.diffexec import find_cc
from binrestore.emit import annotate_string_comments
from binrestore.pipeline import Decompiler

SOURCE = ROOT / "samples" / "verify" / "display_strings.c"
OUT = ROOT / "out" / "verify" / "string_comments"
TARGET = OUT / "display_strings.dll"
ASCII = "hello from rdata"
WIDE = "wide hello"
HEADER = re.compile(r"^// .*-> \d+ lines")


def build() -> None:
    """Compile the sample DLL that carries both string kinds."""
    OUT.mkdir(parents=True, exist_ok=True)
    cc = find_cc("")
    cmd = cc.split()
    if "ziglang" in cc:
        cmd += ["-target", "x86_64-windows-gnu"]
    cmd += ["-O0", "-shared", "-o", str(TARGET), str(SOURCE)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "compiler failed")


def unit_globals() -> dict:
    """A small raw/shown map covering ascii, wide and a duplicate label."""
    return {
        "g_1000": "str_1000",
        "g_1012": "wstr_1012",
        "g_1020": "str_1020",
        "g_1030": "str_1020",
        "g_1040": "g_1040",
        "g_1050": "str_1050",
        "g_1060": "str_1060",
    }


def unit_strings() -> dict:
    """String text for the unit map, including control and escape cases."""
    return {
        0x1000: ASCII,
        0x1012: WIDE,
        0x1020: "duplicate label",
        0x1040: "not a string label",
        0x1050: 'q " b \\ t \t x',
        0x1060: "\n\r\x07",
    }


def annotate(code: str, comment: str = "//") -> str:
    """Run the annotator over one synthetic snippet."""
    return annotate_string_comments(code, unit_globals(), unit_strings(), comment)


def hash_file(path: Path) -> str:
    """SHA-256 of one file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_hashes(folder: Path) -> dict:
    """Every file hash under a folder, keyed by relative name."""
    return {p.name: hash_file(p) for p in sorted(folder.glob("*")) if p.is_file()}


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


def strip_comments(lines: list, comment: str) -> list:
    """Drop the appended annotations, leaving the original code text."""
    marker = f"  {comment} \""
    out = []
    for line in lines:
        cut = line.find(marker)
        out.append(line[:cut] if cut >= 0 else line)
    return out


def run_cli(args: list) -> subprocess.CompletedProcess:
    """Run `python -m binrestore` with the source tree on the path."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), env=env, capture_output=True, text=True)


def compile_one(code: str, header_dir: Path) -> tuple:
    """Compile annotated output against the prelude written by `--out`."""
    source = OUT / "annotated.c"
    source.write_text('#include "binrestore_prelude.h"\n\n' + code + "\n",
                      encoding="utf-8")
    cc = find_cc("")
    obj = OUT / "annotated.o"
    cmd = cc.split() + ["-std=gnu11", "-Wall", "-Wextra", "-Werror",
                        "-I", str(header_dir), "-c", "-o", str(obj), str(source)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          errors="replace")
    return proc.returncode == 0, (proc.stderr or proc.stdout).strip()


def main() -> int:
    """Check the annotator and the CLI wiring."""
    checks = []

    plain = "v1 = str_1000;"
    checks.append(("ascii annotated", '// "hello from rdata"' in annotate(plain)))
    checks.append(("wide annotated", '// "wide hello"' in annotate("v2 = wstr_1012;")))

    both = annotate("x = str_1000; y = wstr_1012;")
    checks.append(("two strings joined",
                   '"hello from rdata" | "wide hello"' in both))

    twice = annotate("x = str_1000; y = str_1000;")
    checks.append(("repeated name once",
                   twice.count('"hello from rdata"') == 1))

    long_text = "0123456789" * 4
    truncated = annotate_string_comments(
        "v = str_2000;", {"g_2000": "str_2000"}, {0x2000: long_text})
    checks.append(("truncated to 32", f'"{long_text[:29]}..."' in truncated))

    escaped = annotate("v = str_1050;")
    checks.append(("escapes applied", 'q \\" b \\\\ t \\t x' in escaped))
    controls = annotate("v = str_1060;")
    checks.append(("control chars replaced", '\\n\\r?' in controls))

    checks.append(("unknown name untouched", annotate("v = str_ffff;") == "v = str_ffff;"))
    checks.append(("plain global untouched",
                   annotate("v = g_1040;") == "v = g_1040;"))
    checks.append(("extern line untouched",
                   annotate("extern uint64_t str_1000;")
                   == "extern uint64_t str_1000;"))
    checks.append(("comment line untouched",
                   annotate("    // str_1000") == "    // str_1000"))
    checks.append(("existing comment untouched",
                   annotate("v = str_1000;  // keep") == "v = str_1000;  // keep"))
    checks.append(("identifier boundary",
                   annotate("v = str_1000_extra;") == "v = str_1000_extra;"))
    checks.append(("duplicate label dropped",
                   annotate("v = str_1020;") == "v = str_1020;"))
    checks.append(("python prefix", '# "hello from rdata"' in annotate(plain, "#")))
    checks.append(("empty maps", annotate_string_comments(plain, {}, {}) == plain))

    build()
    dll = str(TARGET)
    base = run_cli(["dec", dll, "--func", "strings_demo"])
    flag = run_cli(["dec", dll, "--func", "strings_demo", "--string-comments"])
    quiet = run_cli(["dec", dll, "--func", "strings_demo", "--no-refs",
                     "--string-comments"])
    batch = run_cli(["dec", dll, "--all", "--min-size", "0"])
    batch_flag = run_cli(["dec", dll, "--all", "--min-size", "0", "--string-comments"])

    out_a = OUT / "c_plain"
    out_b = OUT / "c_flag"
    for folder in (out_a, out_b):
        if folder.exists():
            shutil.rmtree(folder)
    run_cli(["dec", dll, "--func", "strings_demo", "--out", str(out_a)])
    run_cli(["dec", dll, "--func", "strings_demo", "--out", str(out_b),
             "--string-comments"])

    base_lines = body_lines(base.stdout)
    flag_lines = body_lines(flag.stdout)

    checks.append(("cli ok", base.returncode == 0 and flag.returncode == 0))
    checks.append(("default has no annotation",
                   not any('// "' in line for line in base_lines)))
    checks.append(("ascii in cli output",
                   any("str_" in line and ASCII in line for line in flag_lines)))
    checks.append(("wide in cli output",
                   any("wstr_" in line and WIDE in line for line in flag_lines)))
    checks.append(("only comments added",
                   strip_comments(flag_lines, "//") == base_lines))
    checks.append(("no-refs keeps annotations",
                   quiet.returncode == 0
                   and "referenced globals" not in quiet.stdout
                   and ASCII in quiet.stdout))
    checks.append(("batch output identical",
                   batch.returncode == 0
                   and body_lines(batch.stdout) == body_lines(batch_flag.stdout)))
    checks.append(("out tree identical",
                   tree_hashes(out_a) == tree_hashes(out_b) and bool(tree_hashes(out_a))))

    rust = run_cli(["dec", dll, "--func", "strings_demo", "--no-refs",
                    "--lang", "rust", "--string-comments"])
    py = run_cli(["dec", dll, "--func", "strings_demo", "--no-refs",
                  "--lang", "py", "--string-comments"])
    checks.append(("rust prefix", '// "hello from rdata"' in rust.stdout))
    checks.append(("python prefix cli", '# "hello from rdata"' in py.stdout))

    code = "\n".join(flag_lines)
    ok, log = compile_one(code, out_a)
    checks.append(("annotated code compiles", ok))
    if not ok:
        print("  compiler said:")
        print("\n".join("    " + line for line in log.splitlines()[:6]))

    failures = 0
    for label, passed in checks:
        print(f"{'OK  ' if passed else 'FAIL'} {label}")
        failures += 0 if passed else 1
    print(f"result: {len(checks) - failures} passed / {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
