r"""
Call-loss audit
===============
Checks that every call the lifter saw in the basic blocks still appears in the
emitted text.

The compile gate cannot see this class of bug: a dropped `call` produces code
that compiles and runs, it just does something else. The audit walks the lifted
statements of each function, collects every call target, and matches it against
the function names present in the printed C.

    python scripts/audit_calls.py C:\Windows\System32\notepad.exe
    python scripts/audit_calls.py a.dll b.exe -n 200
"""

import argparse
import dataclasses
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from binrestore.pipeline import Decompiler


def collect_targets(node, out):
    """Walk a dataclass tree and collect every integer `target` attribute."""
    if isinstance(node, (list, tuple)):
        for item in node:
            collect_targets(item, out)
        return
    if dataclasses.is_dataclass(node):
        for f in dataclasses.fields(node):
            val = getattr(node, f.name)
            if f.name == "target" and isinstance(val, int) and val:
                out.add(val)
            elif not isinstance(val, (int, str, bytes, type(None))):
                collect_targets(val, out)


def audit(path, limit):
    """Return the number of functions whose emitted text lost a call target."""
    dec = Decompiler(path)
    dec.analyze()
    funcs = dec.functions[:limit] if limit else dec.functions
    bad = 0
    for fn in funcs:
        res = dec.decompile(fn)
        want = set()
        for blk in res.lifted.blocks.values():
            collect_targets(list(blk.stmts), want)
        lost = {t for t in want
                if ("sub_%x" % t) not in res.code and ("g_%x" % t) not in res.code}
        if lost:
            bad += 1
            print(f"  {fn.name} lost {[hex(t) for t in sorted(lost)]}")
    return bad, len(funcs)


def main():
    """Run the audit over every path given on the command line."""
    ap = argparse.ArgumentParser(description="report functions that lost a call")
    ap.add_argument("targets", nargs="+", help="PE / ELF / raw binaries")
    ap.add_argument("-n", "--limit", type=int, default=0, help="only the first N functions")
    args = ap.parse_args()

    for path in args.targets:
        bad, total = audit(path, args.limit)
        print(f"{os.path.basename(path)}: {bad}/{total} functions lost a call")
    return 0


if __name__ == "__main__":
    sys.exit(main())
