"""
audit
=====
Quick output-quality audit on a real PE.
"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
from binrestore.pipeline import Decompiler

path = sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\notepad.exe"
d = Decompiler(path)
fns = d.analyze()
print(f"file: {path}")
print(f"arch: {d.image.arch}  bits={d.image.bits}  funcs={len(fns)}")

t0 = time.time()
stats = dict(
    ok=0, empty=0, leftover=0, gotos=0, asm_only=0, selfcmp=0,
    tailcall=0, huge=0, call_dup=0,
)
insn_total = 0
bad = []
for f in fns:
    try:
        r = d.decompile(f)
    except Exception as exc:
        bad.append((f.name, f"{type(exc).__name__}: {exc}"))
        continue
    code = r.code
    body = code[code.find("{") + 1:code.rfind("}")]
    n_stmt = len([l for l in body.splitlines() if l.strip() and not l.strip().startswith("//")])
    insn_total += len(r.insns) if hasattr(r, "insns") else 0

    if n_stmt == 0:
        stats["empty"] += 1
    else:
        stats["ok"] += 1
    if "remaining blocks" in code or "block not expanded" in code:
        stats["leftover"] += 1
    stats["gotos"] += len(re.findall(r"\bgoto\b", code))
    if re.search(r"// asm:", code):
        stats["asm_only"] += 1
    if re.search(r"(g_\w+|\bv\d+)\s*(!=|==)\s*\1\b", code):
        stats["selfcmp"] += 1
    if f.size > 4000:
        stats["huge"] += 1

print(f"decompiled {len(fns)} funcs in {time.time() - t0:.2f}s")
print("--- quality ---")
total = len(fns)
for k, v in stats.items():
    if k == "gotos":
        continue
    print(f"  {k:<10} {v:5d}  ({v / max(total,1) * 100:5.1f}%)")
print(f"  goto lines total: {stats['gotos']}")
print(f"  exceptions: {len(bad)}")
for name, msg in bad[:5]:
    print(f"    {name}: {msg}")
