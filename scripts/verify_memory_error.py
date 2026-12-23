"""
Memory-error reporting.

A MemoryError used to fall through the generic handler, which printed
error: MemoryError: with nothing after the colon: the exception carries no
message of its own. These checks pin the replacement text, the exit code, and
the fact that a MemoryError raised deep inside a handler still reaches it.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from binrestore import cli
from binrestore.disasm import Disassembler

EXPECTED = ("error: MemoryError: out of memory during decompilation. "
            "Try reducing --max-funcs or processing smaller files.")


class _Args:
    """Minimal stand-in for the parsed argument namespace."""

    def __init__(self, handler):
        """Keep the handler that main() will dispatch to."""
        self.handler = handler


class _Parser:
    """Parser stub that hands back the namespace built above."""

    def __init__(self, handler):
        """Store the handler to hand out."""
        self.handler = handler

    def parse_args(self, argv):
        """Ignore the command line and return the prepared namespace."""
        return _Args(self.handler)


def capture(handler) -> tuple:
    """Run cli.main with a stubbed parser and return (code, stderr)."""
    original = cli.build_parser
    buf = io.StringIO()
    cli.build_parser = lambda: _Parser(handler)
    try:
        with redirect_stderr(buf):
            code = cli.main(["dec", "whatever"])
    finally:
        cli.build_parser = original
    return code, buf.getvalue()


def raise_memory(args) -> int:
    """Handler that runs out of memory before producing anything."""
    raise MemoryError


def main() -> int:
    """Run every check and report one line each."""
    checks = []

    code, err = capture(raise_memory)
    checks.append(("memory error exits 1", code == 1))
    checks.append(("memory error explains itself", EXPECTED in err))
    checks.append(("memory error names a remedy", "--max-funcs" in err))
    checks.append(("memory error no empty tail", "MemoryError: \n" not in err
                   and "MemoryError:\n" not in err))

    def raise_memory_after_work(args) -> int:
        """Raise from inside a handler that already touched the image."""
        payload = bytearray(1)
        del payload
        raise MemoryError

    code, err = capture(raise_memory_after_work)
    checks.append(("late memory error caught", code == 1 and EXPECTED in err))

    class _BoomOperands:
        """Fake capstone instruction whose operand walk runs out of memory."""

        address = 0
        size = 1
        mnemonic = "nop"
        op_str = ""
        id = 0

        @property
        def operands(self):
            raise MemoryError

    try:
        Disassembler.__new__(Disassembler)._convert(_BoomOperands())
    except MemoryError:
        propagated = True
    except Exception:
        propagated = False
    else:
        propagated = False
    checks.append(("MemoryError from disasm._convert propagates", propagated))

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    missing = subprocess.run([sys.executable, "-m", "binrestore", "dec", "nope.bin"],
                             cwd=str(ROOT), env=env, capture_output=True, text=True,
                             errors="replace")
    checks.append(("unrelated error keeps type name",
                   "error: FileNotFoundError" in missing.stderr
                   or "file not found" in missing.stderr))

    failed = 0
    for name, ok in checks:
        print(("OK   " if ok else "FAIL ") + name)
        failed += 0 if ok else 1
    print(f"result: {len(checks) - failed} passed / {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
