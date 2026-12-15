"""
Discovery must not report data as code, and must say so when it cannot tell.

`/bin/ls` behaved like this before this fixture existed:

    0x154c8  be 20 00 00 00     mov $0x20,%esi        the real instruction
    0x154ca      20 00 00 00 e8  add byte ptr [rax],al  the walk starts mid-instruction
    0x154ce               7e f4  jle 0x154c4           and again, one instruction later
    0x154d0                fe     .byte 0xfe           a skipdata pseudo instruction

Nothing in the discovery path noticed. `sub_98f0` claimed 54 489 bytes where the
next entry point is 653 bytes away, `0x154d0` reached the stack analysis and the
call graph, and the 25 functions behind it were rejected as overlapping a range
a misaligned walk had already taken.

The checks here are the ones that would have failed then:

1. `0x154d0` and `0x154d4` are in no function's instruction list.
2. The walk that starts at `0x98f0` ends before the next known entry point.
3. A branch into the middle of an instruction is reported (`overlapping_code`),
   not dropped -- the hand-written blob below does exactly that at 0x1008.
4. `--report` writes a code map with a schema version, so the counts can be
   compared between runs, and `--strict-code-map` turns a finding into a status.
5. `/bin/ls` keeps its current numbers: no overlapping site, and the data and
   shared-tail counts do not grow past the values recorded here.

The blob is raw bytes rather than C on purpose: a compiler will not emit a
jump into the middle of an instruction, and the shape being tested is exactly
the one no compiler produces and every obfuscator does.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

OUT = ROOT / "out" / "verify" / "code_map"
FIXTURE = OUT / "mid.bin"

BASE = 0x1000
FIXTURE_BYTES = (
    b"\x55"                  # push rbp
    b"\x48\x89\xe5"          # mov rbp, rsp
    b"\x48\x83\xec\x08"      # sub rsp, 8
    b"\xeb\xfb"              # jmp 0x1005 -- the third byte of the sub above
)

HOST_BINARY = "/bin/ls"
HOST_FUNCTION = 0x98f0
HOST_NEXT_ENTRY = 0x9b7d
HOST_DATA_MAX = 16
HOST_SHARED_MAX = 3


def run(args: list) -> subprocess.CompletedProcess:
    """Run the CLI against the current interpreter."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run([sys.executable, "-m", "binrestore"] + args,
                          cwd=str(ROOT), capture_output=True, text=True, env=env)


def code_map(binary: str, extra: list) -> dict:
    """Decompile everything and return the written code map."""
    report = OUT / "map.json"
    if report.exists():
        report.unlink()
    proc = run(["dec", binary, "--all", "--min-size", "0", "--out",
                str(OUT / "rec"), "--report", str(report)] + extra)
    if not report.exists():
        raise SystemExit("code map was not written:\n" + proc.stdout + proc.stderr)
    return json.loads(report.read_text())


def main() -> int:
    """Check the fixture, then the numbers on a real ELF."""
    OUT.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_bytes(FIXTURE_BYTES)

    checks = 0
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks, failures
        checks += 1
        if not ok:
            failures += 1
        print("%-4s %s%s" % ("OK" if ok else "FAIL", label,
                             "" if ok else "  <- " + detail.strip()))

    mid = code_map(str(FIXTURE), ["--mode", "raw", "--base", hex(BASE)])
    overlap = mid.get("overlapping_code", [])
    targets = {row.get("target", row.get("addr")) for row in overlap}
    check("a branch into the middle of an instruction is reported",
          (BASE + 5) in targets, str(overlap))
    check("the report names the branch that does it",
          any(row.get("kind") == "branch" and row.get("site") == BASE + 8
              for row in overlap), str(overlap))
    check("the fixture is reported once, not once per side",
          len(overlap) == 1, str(overlap))
    check("the code map carries a schema version", mid.get("schema_version") == 1,
          str(mid.get("schema_version")))

    strict = run(["dec", str(FIXTURE), "--all", "--min-size", "0", "--mode", "raw",
                  "--base", hex(BASE), "--out", str(OUT / "rec"),
                  "--strict-code-map"])
    check("--strict-code-map turns a finding into a status",
          strict.returncode == 6, "rc=%d" % strict.returncode)

    if not os.path.exists(HOST_BINARY):
        print("(no %s on this host; skipped the host checks)" % HOST_BINARY)
        print("\nresult: %d checks, %d failure(s)" % (checks, failures))
        return 1 if failures else 0

    host = code_map(HOST_BINARY, [])
    proc = run(["dec", HOST_BINARY, "--all", "--out", str(OUT / "host")])
    text = proc.stdout + proc.stderr
    check("the host binary still decompiles", proc.returncode == 0,
          text.splitlines()[-1] if text else "")

    from binrestore.pipeline import Decompiler

    d = Decompiler(HOST_BINARY)
    d.analyze()
    stray = [fn.name for fn in d.functions
             if any(i.addr in (0x154d0, 0x154d4) for i in fn.insns)]
    check("0x154d0 is in no function", not stray, ", ".join(stray))

    walk = [fn for fn in d.functions if fn.start == HOST_FUNCTION]
    inside = (HOST_NEXT_ENTRY - HOST_FUNCTION) if walk else 0
    check("0x%x stops before the next entry point" % HOST_FUNCTION,
          bool(walk) and walk[0].size <= inside,
          "size=%d limit=%d" % (walk[0].size if walk else -1, inside))

    check("no branch overlaps on the host binary",
          not host.get("overlapping_code"), str(host.get("overlapping_code")))
    check("data ranges do not grow past %d" % HOST_DATA_MAX,
          len(host.get("data", [])) <= HOST_DATA_MAX,
          "%d" % len(host.get("data", [])))
    check("shared tail count does not grow past %d" % HOST_SHARED_MAX,
          len(host.get("sharedtail", [])) <= HOST_SHARED_MAX,
          "%d" % len(host.get("sharedtail", [])))

    print("\nresult: %d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())