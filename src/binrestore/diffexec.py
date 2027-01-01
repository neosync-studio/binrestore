"""
binrestore.diffexec
===================
Differential execution: run a recovered function and the original binary's
export side by side, on identical inputs, and compare what comes back.

This is the only check in the project that answers "does it compute the same
thing", as opposed to "does it compile". Everything else -- the compile gate,
the prelude self-check -- proves syntax and helper semantics; this proves the
lift.

Only functions that are safe to call blind are eligible, and the screen is
deliberately brutal:

    * no memory access except the function's own stack slots and read-only
      globals, whose initial bytes the harness reproduces from the image
    * no writable globals (the two sides would each mutate their own copy and
      drift apart for reasons that have nothing to do with the lift)
    * no calls except the prelude's pure helpers (no I/O, no allocator)
    * no vector registers (the driver passes integer arguments only)
    * no loop that can only be left by a memory condition

What survives is a few percent of a module, and every survivor can be executed
without emulating the guest's address space. That is the point: a mismatch is
then a real defect in the lift, not an artefact of the harness.

Comparison is done at four widths because the C prototype is a guess: a real
int f(int) leaves the upper half of rax undefined, while the recovered C
sign-extends it, so the honest question is "does it agree to the width the
function actually returns". Each function is reported at the widest width where
every round agrees.

    binrestore differ C:\\Windows\\System32\\msvcrt.dll -n 300 --rounds 32
    binrestore differ module.dll --json results.json --keep work/
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .ir import (
    AddrOf, Assign, Binary, Break, Call, CallStmt, Const, For, Global, If, Load,
    Return, Stmt, Switch, Var, While, walk_expr,
)
from .loader import Image
from .pipeline import Decompiler
from .prelude import PRELUDE, PRELUDE_NAME

PURE_CALLS = ("__v_", "__mulhi_", "__sar", "__bsr", "__ctz",
              "__builtin_bswap", "br_f32_bits", "br_f64_bits", "br_f80_bits",
              "br_rnd_", "br_trunc_", "br_cpuid")

EDGE_VALUES = [
    0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 4095,
    0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xffffffff,
    0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff,
]

SIGNATURE_RE = re.compile(
    r"^(void|(?:unsigned\s+)?(?:__int128|u?int(?:8|16|32|64)_t))\s+(\w+)\s*\(",
    re.MULTILINE,
)
EXTERN_RE = re.compile(r"^extern unsigned char (\w+)\[\];$", re.MULTILINE)


def _walk_stmts(sts: Sequence[Stmt]):
    """Yield every statement of the tree, nested bodies included."""
    for s in sts:
        yield s
        for attr in ("then_body", "else_body", "body", "default"):
            inner = getattr(s, attr, None)
            if isinstance(inner, list):
                yield from _walk_stmts(inner)
        for _values, body in getattr(s, "cases", []) or []:
            yield from _walk_stmts(body)
        for attr in ("init", "step"):
            inner = getattr(s, attr, None)
            if isinstance(inner, Stmt):
                yield inner


def _has_break(sts: Sequence[Stmt]) -> bool:
    """True when the body contains a break, which needs a loop around it."""
    return any(isinstance(s, Break) for s in _walk_stmts(sts))


def _global_value(image: Image, node: Global) -> Optional[int]:
    """Initial 8 bytes of a global the harness may reproduce, or None.

    A read-only table can be copied verbatim. A writable slot is only usable
    when the file image holds zero there: that is the .bss/uninitialised case,
    where the loader's value is zero as well. Anything else may have been set
    up by the CRT before our first call, and guessing would produce noise.
    """
    if node.addr in image.imports:
        return None
    sec = image.section_of(node.addr)
    if sec is None:
        return None
    raw = image.read(node.addr, 8)
    if not raw or len(raw) < 8:
        return None
    value = int.from_bytes(raw, "little")
    if sec.writable and value:
        return None
    return value


def _screen_insns(fn, image: Image, allow_indirect_jump: bool = False) -> Tuple[Set[str], bool]:
    """Reject a function whose machine code touches anything we cannot supply.

    This runs on the instruction stream rather than on the emitted body on
    purpose: the lifter folds reads into registers and drops registers at merge
    points, so a body-only check reports "no memory access" for a function that
    starts with movsxd rax, dword ptr [rdx].

    The second return value says whether the arguments must avoid zero: a
    hardware divide traps on a zero divisor, and INT64_MIN / -1 traps as well.

    allow_indirect_jump is set for functions whose structured body contains a
    switch. A jump-table dispatch is an indirect jump whose targets the switch
    recognizer has already proved to be inside the function; treating it like a
    tail call would exclude every switch from differential testing.
    """
    reasons: Set[str] = set()
    avoid_zero = False
    stack_bases = {"RSP", "RBP", "ESP", "EBP"}
    for insn in fn.insns:
        m = (insn.mnem or "").lower()
        if m.startswith("nop"):
            continue
        if m in ("div", "idiv"):
            op = insn.ops[0] if insn.ops else None
            if not (op is not None and op.kind == "imm" and op.imm != 0):
                avoid_zero = True
        if m in {
            "movsb", "movsw", "movsd", "movsq", "stosb", "stosw", "stosd", "stosq",
            "lodsb", "lodsw", "lodsd", "lodsq", "cmpsb", "cmpsw", "cmpsd", "cmpsq",
            "scasb", "scasw", "scasd", "scasq",
        } and not insn.ops:
            reasons.add("string op")
            continue
        if m in ("call", "ljmp"):
            reasons.add("call")
            continue
        if m == "jmp":
            op = insn.ops[0] if insn.ops else None
            if allow_indirect_jump and op is not None and op.kind in ("reg", "mem"):
                continue
            if op is not None and op.kind == "reg":
                reasons.add("indirect call")
            elif op is not None and op.kind == "imm" and not (fn.start <= op.imm < fn.end):
                reasons.add("call")
            continue
        for op in insn.ops:
            if op.kind == "reg":
                r = (op.reg or "").upper()
                if r.startswith(("XMM", "YMM", "ZMM", "ST", "MM", "K")):
                    reasons.add("vector")
            elif op.kind == "mem":
                mem = op.mem
                if mem is None:
                    continue
                if allow_indirect_jump and mem.index and mem.scale in (4, 8):
                    continue
                base = (mem.base or "").upper()
                if m == "lea":
                    continue
                if base in stack_bases:
                    continue
                if base == "RIP" or (not base and not mem.index):
                    if mem.index:
                        reasons.add("memory")
                        continue
                    addr = (insn.end + mem.disp) if base == "RIP" else mem.disp
                    if _global_value(image, Global(addr=addr, name="g_%x" % addr)) is None:
                        reasons.add("global")
                    continue
                reasons.add("memory")
    return reasons, avoid_zero


def screen(body: Sequence[Stmt], image: Image, fn=None) -> dict:
    """Decide whether this body can be executed blind.

    Two layers, and both must pass:

    * the instructions, because that is ground truth. A read the lifter folded
      into a register that later got dropped appears in no statement at all, so
      a body-only screen would call movsxd rax, [rdx] "pure" and then crash
      the process by handing it a made-up pointer;
    * the IR, which knows about ROM globals, division and helper calls.

    Returns {"reasons": [...], "avoid_zero": bool, "globals": {name: value}};
    an empty reason list means eligible.
    """
    reasons: Set[str] = set()
    globals_: Dict[str, int] = {}
    avoid_zero = False

    if fn is not None:
        has_switch = any(isinstance(s, Switch) for s in _walk_stmts(body))
        insn_reasons, insn_avoid_zero = _screen_insns(fn, image, has_switch)
        reasons |= insn_reasons
        avoid_zero = avoid_zero or insn_avoid_zero

    def allow_global(node: Global) -> None:
        """Accept a global only when the harness can reproduce its bytes."""
        value = _global_value(image, node)
        if value is None:
            reasons.add("global")
            return
        globals_[node.name or "g_%x" % node.addr] = value

    def check_expr(e) -> None:
        """Reject the function when an expression touches memory we cannot model."""
        nonlocal avoid_zero
        for node in walk_expr(e):
            if isinstance(node, Global):
                allow_global(node)
            elif isinstance(node, Load):
                inner = node.addr
                if isinstance(inner, AddrOf) and isinstance(inner.target, Var):
                    continue
                if isinstance(inner, Global):
                    allow_global(inner)
                    continue
                if any(isinstance(x, Var) and x.key == "frame:base"
                       for x in walk_expr(inner)):
                    continue
                reasons.add("memory")
            elif isinstance(node, Call):
                if not getattr(node, "indirect", "") and node.target.startswith(PURE_CALLS):
                    continue
                reasons.add("call")
            elif isinstance(node, Var):
                name = (node.name or "").lower()
                if name.startswith(("xmm", "ymm", "zmm", "st", "k")):
                    reasons.add("vector")
            elif isinstance(node, Binary) and node.op in ("/", "%"):
                rhs = node.right
                if not (isinstance(rhs, Const) and rhs.value != 0):
                    avoid_zero = True

    for s in _walk_stmts(body):
        if isinstance(s, While):
            if isinstance(s.cond, Const) and s.cond.value and not _has_break(s.body):
                reasons.add("unbounded loop")
            check_expr(s.cond)
        elif isinstance(s, If):
            check_expr(s.cond)
        elif isinstance(s, For):
            check_expr(s.cond)
        elif isinstance(s, Switch):
            check_expr(s.value)
        elif isinstance(s, Assign):
            check_expr(s.src)
            check_expr(s.dst)
            if isinstance(s.dst, Load) and isinstance(s.dst.addr, Global):
                reasons.add("global write")
        elif isinstance(s, CallStmt):
            check_expr(s.call)
        elif isinstance(s, Return):
            if s.value is not None:
                check_expr(s.value)

    return {"reasons": sorted(reasons), "avoid_zero": avoid_zero, "globals": globals_}


def _signature(code: str) -> Optional[Tuple[str, bool]]:
    """(defined identifier, returns void) of an emitted function."""
    m = SIGNATURE_RE.search(code)
    if not m:
        return None
    return m.group(2), m.group(1) == "void"


_SYSTEM_WORD_READS = frozenset({"stmxcsr", "fnstcw", "fstcw"})

_IMPLICIT_RAX_WRITERS = frozenset({
    "mul", "imul", "div", "idiv", "cpuid", "rdtsc", "rdtscp", "rdpmc",
    "xgetbv", "lahf", "cbw", "cwde", "cdqe", "call",
})

_OP0_IS_READ = frozenset({
    "cmp", "test", "bt", "push", "ljmp", "ret", "retf", "iret",
    "nop", "int3", "ud2", "hlt", "enter", "leave",
})


def _writes_rax(insn) -> bool:
    """True when this instruction defines the Function's return register."""
    m = (insn.mnem or "").lower()
    if m in _IMPLICIT_RAX_WRITERS:
        return True
    if m.startswith("j") or m in _OP0_IS_READ:
        return False
    ops = insn.ops or []
    if not ops:
        return False
    first = ops[0]
    if first.kind == "reg" and (first.reg or "").upper() == "RAX":
        return True
    if m == "xchg" and len(ops) > 1:
        second = ops[1]
        return second.kind == "reg" and (second.reg or "").upper() == "RAX"
    return False


def _semantic_gap(fn) -> Optional[str]:
    """Reason a function cannot be compared although the screen let it through.

    Two gaps are properties of the machine code, not of the screen's list:

    * known_unmodeled: the function reads the SSE control/status word
      (stmxcsr) or the x87 control word (fnstcw). The lifter keeps both in a
      local variable that starts at zero on purpose -- the model must not
      invent a value for live CPU state -- so the recovered code returns the
      status of the harness process, not the word the original read.
    * undefined_return: no instruction in the function writes rax. A bare
      ret returns whatever the caller left in the register; the lift's own
      return 0 is its placeholder for an untouched register, and the original
      side hands back the harness's stale rax. Neither number is a result.
    """
    writes_rax = False
    for insn in fn.insns:
        if (insn.mnem or "").lower() in _SYSTEM_WORD_READS:
            return "known_unmodeled"
        if _writes_rax(insn):
            writes_rax = True
    if not writes_rax:
        return "undefined_return"
    return None


def harness_source(items: Sequence[dict]) -> str:
    """Render the harness .c: prelude, the function's own code, one wrapper."""
    out = [
        "/* differential harness -- built by binrestore differ, never read by a",
        "   human. Read-only globals are defined with the bytes the image holds,",
        "   everything else in the module is deliberately absent. */",
        "#if defined(_WIN32)",
        "#define BR_EXPORT __declspec(dllexport)",
        "#else",
        '#define BR_EXPORT __attribute__((visibility("default")))',
        "#endif",
        '#include "%s"' % PRELUDE_NAME,
        "",
    ]
    defined: Dict[str, int] = {}
    for it in items:
        for name, value in it["globals"].items():
            defined.setdefault(name, value)
    for name in sorted(defined):
        value = defined[name]
        raw = ", ".join("0x%02x" % ((value >> (8 * i)) & 0xff)
                        for i in range(8))
        out.append("_Alignas(16) unsigned char %s[32] = { %s };" % (name, raw))
    if defined:
        out.append("")
    for it in items:
        out.append("/* 0x%x %s */" % (it["addr"], it["name"]))
        out.append(it["code"])
        out.append("")
    for it in items:
        args = ", ".join("uint64_t a%d" % (i + 1) for i in range(it["params"]))
        call = ", ".join("a%d" % (i + 1) for i in range(it["params"]))
        body = "%s(%s); return 0;" % (it["cname"], call) if it["void"] \
            else "return %s(%s);" % (it["cname"], call)
        out.append("BR_EXPORT uint64_t br_test_%x(%s) { %s }"
                   % (it["addr"], args, body))
        out.append("")
    return "\n".join(out)


def find_cc(explicit: str) -> str:
    """Compiler to use: the explicit argument, BINRESTORE_CC, then gcc/clang/cc/zig."""
    if explicit:
        return explicit
    env = os.environ.get("BINRESTORE_CC")
    if env:
        return env
    for cand in ("gcc", "clang", "cc"):
        if shutil.which(cand):
            return cand
    try:
        out = subprocess.run([sys.executable, "-m", "ziglang", "cc", "--version"],
                             capture_output=True, text=True, timeout=30)
        if out.returncode == 0:
            return "%s -m ziglang cc" % sys.executable
    except Exception:
        pass
    raise SystemExit("no C compiler found: install gcc/clang or pip install ziglang")


def build_harness(items: Sequence[dict], workdir: str, cc: str) -> str:
    """Write the harness source next to the prelude and build a shared library."""
    with open(os.path.join(workdir, PRELUDE_NAME), "w", encoding="utf-8") as f:
        f.write(PRELUDE)
    csrc = os.path.join(workdir, "diff_harness.c")
    with open(csrc, "w", encoding="utf-8") as f:
        f.write(harness_source(items))
    suffix = ".dll" if os.name == "nt" else ".so"
    dll = os.path.join(workdir, "diff_harness" + suffix)
    cmd = cc.split() + ["-std=gnu11", "-O1", "-shared", "-fPIC", "-o", dll,
                        "-I", workdir, csrc]
    if "zig" in cc and os.name == "nt":
        pos = cmd.index("cc") + 1
        cmd[pos:pos] = ["-target", "x86_64-windows-gnu"]
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        raise SystemExit("harness build failed:\n" + (p.stderr or "")[-2000:])
    return dll


def _args_for(rng: random.Random, n: int, avoid_zero: bool) -> List[int]:
    """Build one argument vector: mostly random, with edge values mixed in."""
    pool = [v for v in EDGE_VALUES
            if not (avoid_zero and (v == 0 or v == 0x8000000000000000))]
    out = []
    for _ in range(n):
        r = rng.random()
        if r < 0.45:
            out.append(rng.getrandbits(64))
        elif r < 0.80:
            out.append(rng.choice(pool))
        else:
            out.append(rng.getrandbits(8))
    if avoid_zero:
        out = [v or 1 for v in out]
    return out


def _mask(v: int, bits: int) -> int:
    """Truncate a value to the given width."""
    return v & ((1 << bits) - 1)


def _compare_rounds(orig, mine, nparams: int, rounds: int, seed: int,
                    addr: int, avoid_zero: bool,
                    deadline: Optional[float] = None) -> dict:
    """Run both sides for N rounds and report which widths agree."""
    rng = random.Random(seed ^ addr)
    agree = {64: True, 32: True, 16: True, 8: True}
    detail = []
    started = time.monotonic()
    for done in range(rounds):
        if deadline is not None and time.monotonic() >= deadline:
            return {"status": "timeout", "phase": "differ", "where": "compute",
                    "elapsed": round(time.monotonic() - started, 3),
                    "rounds": done, "agree": 0}
        args = _args_for(rng, nparams, avoid_zero)
        try:
            a = int(orig(*[ctypes.c_uint64(x) for x in args]))
        except Exception as exc:
            return {"status": "skip", "where": "original",
                    "reason": "original_unprobeable",
                    "detail": "original raised on a random argument: %s" % exc,
                    "agree": 0, "rounds": done}
        try:
            b = int(mine(*[ctypes.c_uint64(x) for x in args]))
        except Exception as exc:
            return {"status": "error", "detail": "ours raised: %s" % exc,
                    "agree": 0, "rounds": done}
        if a != b and len(detail) < 3:
            detail.append({"args": [hex(x) for x in args], "orig": hex(a), "mine": hex(b)})
        for bits in (64, 32, 16, 8):
            if agree[bits] and _mask(a, bits) != _mask(b, bits):
                agree[bits] = False
    width = 0
    for bits in (64, 32, 16, 8):
        if agree[bits]:
            width = bits
            break
    return {"status": "ok", "agree": width, "rounds": rounds, "detail": detail}


def _compare_original(orig, nparams: int, rounds: int, seed: int,
                      addr: int, avoid_zero: bool,
                      deadline: Optional[float] = None) -> dict:
    """Run only the original over the same inputs, to see whether it is slow too."""
    rng = random.Random(seed ^ addr)
    t0 = time.perf_counter()
    for done in range(rounds):
        if deadline is not None and time.monotonic() >= deadline:
            return {"status": "timeout", "phase": "differ", "where": "compute",
                    "elapsed": round(time.monotonic() - t0, 3),
                    "seconds": round(time.perf_counter() - t0, 3), "rounds": done}
        orig(*[ctypes.c_uint64(x) for x in _args_for(rng, nparams, avoid_zero)])
    return {"status": "ok", "seconds": round(time.perf_counter() - t0, 3)}


def _set_proto(fn, nparams: int) -> None:
    """Give a loaded symbol the guessed prototype."""
    fn.restype = ctypes.c_uint64
    fn.argtypes = [ctypes.c_uint64] * nparams


def run_worker(job_path: str) -> int:
    """Child process: load both libraries and compare one function."""
    with open(job_path, "r", encoding="utf-8") as f:
        job = json.load(f)
    started = time.monotonic()
    ready = job.get("ready")
    if ready:
        with open(ready, "w", encoding="utf-8") as f:
            f.write("%.3f" % started)
    budget = job.get("budget") or 0.0
    deadline = (started + budget) if budget > 0 else None
    orig = ctypes.CDLL(job["orig"])
    try:
        ofn = getattr(orig, job["export"])
    except AttributeError:
        result = {"status": "missing"}
    else:
        _set_proto(ofn, job["params"])
        if job.get("mode") == "orig":
            result = _compare_original(ofn, job["params"], job["rounds"],
                                       job["seed"], job["addr"],
                                       job["avoid_zero"], deadline)
        else:
            mine = ctypes.CDLL(job["harness"])
            mfn = getattr(mine, "br_test_%x" % job["addr"])
            _set_proto(mfn, job["params"])
            result = _compare_rounds(ofn, mfn, job["params"], job["rounds"],
                                     job["seed"], job["addr"], job["avoid_zero"],
                                     deadline)
    with open(job["out"], "w", encoding="utf-8") as f:
        json.dump(result, f)
    return 0


def _kill_tree(pid: int) -> None:
    """Kill a worker and everything it started.

    A ctypes call into a loop that never returns cannot be interrupted from
    Python, so the deadline the worker checks between rounds is a courtesy and
    this is the guarantee. Killing only the direct child would leave the
    harness's own children (a compiler, a loader) holding the pipes open, and
    the read after the kill would block on them.
    """
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                       capture_output=True, timeout=30)
        return
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _spawn(python: str, job: dict, timeout: float, src_root: str) -> dict:
    """Run one worker in a subprocess with a hard deadline and parse its reply.

    Returns a structured row in every case. A timeout carries phase: "start"
    when the worker never reached its first line of work (so the budget is too
    small to say anything about the code) and "compute" when it did and then ran
    over. The caller has to be able to tell those apart, because the first is
    the machine being slow and the second is the function.
    """
    fd, path = tempfile.mkstemp(suffix=".json", prefix="br_diff_")
    os.close(fd)
    job = dict(job)
    job["ready"] = path + ".ready"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(job, f)
    env = dict(os.environ)
    env["PYTHONPATH"] = src_root + os.pathsep + env.get("PYTHONPATH", "")
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    started = time.monotonic()
    p = subprocess.Popen([python, "-m", "binrestore.diffexec", "--worker", path],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, env=env, **kwargs)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(p.pid)
        try:
            out, err = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out, err = "", ""
        phase = "compute" if os.path.exists(job["ready"]) else "start"
        return {"status": "timeout", "phase": "differ", "where": phase,
                "elapsed": round(time.monotonic() - started, 3)}
    finally:
        for stream in (p.stdout, p.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass
    try:
        if p.returncode != 0:
            tail = (err or "").strip().splitlines()
            return {"status": "crash",
                    "detail": tail[-1] if tail else "no output",
                    "elapsed": round(time.monotonic() - started, 3)}
        with open(job["out"], "r", encoding="utf-8") as f:
            res = json.load(f)
        res.setdefault("elapsed", round(time.monotonic() - started, 3))
        return res
    finally:
        for p_ in (path, job["ready"], job.get("out")):
            try:
                if p_ and os.path.exists(p_):
                    os.unlink(p_)
            except OSError:
                pass


def _classify_timeout(job: dict, workdir: str, timeout: float,
                      src_root: str) -> dict:
    """Decide whether a timeout says anything about the recovered code.

    A random 64-bit argument can make a legitimate function run for centuries
    (a factorial turned into a loop over almost the whole range), and then both
    sides are slow. That is not a disagreement, so the function is skipped.
    Only when the original finishes inside the budget and ours does not is the
    recovered code actually at fault, and only then does it count as a mismatch.

    A budget small enough that the worker never reached its first round says
    nothing at all: the interpreter and the two library loads are all that ran.
    That case is reported as its own skip so a tight --timeout cannot be read
    as a hang.
    """
    if job.get("where") == "start":
        return {"status": "skip", "phase": "differ", "where": "start",
                "detail": "worker did not start inside %.2fs" % timeout}
    probe = dict(job)
    probe["mode"] = "orig"
    probe["where"] = None
    probe["out"] = os.path.join(workdir, "probe.json")
    side = _spawn(sys.executable, probe, timeout, src_root)
    if side.get("status") == "timeout" and side.get("where") == "start":
        return {"status": "skip", "phase": "differ", "where": "start",
                "detail": "worker did not start inside %.2fs" % timeout}
    if side.get("status") == "ok":
        return {"status": "timeout", "phase": "differ", "where": "compute",
                "detail": "original finished in %.2fs, ours did not (%.0fs budget)"
                          % (side.get("seconds", 0.0), timeout)}
    if side.get("status") == "timeout":
        return {"status": "skip", "phase": "differ", "where": "compute",
                "detail": "timeout on both sides (%.0fs budget)" % timeout}
    return {"status": "skip", "phase": "differ", "where": "compute",
            "detail": "original could not be probed (%s)" % side.get("status")}


def collect(d: Decompiler, limit: int, min_size: int,
            timeout: float, opt_copy_prop: bool = False,
            details: Optional[List[dict]] = None
            ) -> Tuple[List[dict], Dict[str, int]]:
    """Decompile and screen; returns the eligible functions and skip counts.

    Pass a list as details to collect one row per rejected function, which is
    what differ --explain prints.
    """
    skipped: Dict[str, int] = {}

    def skip(reason: str) -> None:
        """Count a rejected function under the reason that rejected it."""
        skipped[reason] = skipped.get(reason, 0) + 1

    items: List[dict] = []
    targets = [f for f in d.functions if f.kind != "thunk" and f.size >= min_size]
    if limit:
        targets = targets[:limit]
    for fn in targets:
        try:
            r = d.decompile(fn, timeout=timeout or None,
                            opt_copy_prop=opt_copy_prop)
        except Exception:
            skip("decompile failed")
            if details is not None:
                details.append({"name": fn.name, "addr": fn.start, "size": fn.size,
                                "reasons": ["decompile failed"]})
            continue
        if r.lifted is None:
            skip("decompile failed")
            if details is not None:
                details.append({"name": fn.name, "addr": fn.start, "size": fn.size,
                                "reasons": ["decompile failed"]})
            continue
        verdict = screen(r.body, d.image, fn)
        if verdict["reasons"]:
            for why in verdict["reasons"]:
                skip(why)
            if details is not None:
                details.append({"name": fn.name, "addr": fn.start, "size": fn.size,
                                "reasons": sorted(verdict["reasons"])})
            continue
        sig = _signature(r.code)
        if sig is None:
            skip("no signature")
            if details is not None:
                details.append({"name": fn.name, "addr": fn.start, "size": fn.size,
                                "reasons": ["no signature"]})
            continue
        export = d.image.exports.get(fn.start)
        if not export:
            skip("not exported")
            if details is not None:
                details.append({"name": fn.name, "addr": fn.start, "size": fn.size,
                                "reasons": ["not exported"]})
            continue
        cname, is_void = sig
        if is_void:
            skip("void")
            if details is not None:
                details.append({"name": fn.name, "addr": fn.start, "size": fn.size,
                                "reasons": ["void"]})
            continue
        gap = _semantic_gap(fn)
        if gap:
            skip(gap)
            if details is not None:
                details.append({"name": fn.name, "addr": fn.start, "size": fn.size,
                                "reasons": [gap]})
            continue
        unique = "br_g_%x" % fn.start
        code = re.sub(r"\b%s\b" % re.escape(cname), unique, r.code)
        items.append({
            "addr": fn.start, "name": fn.name, "cname": unique, "void": is_void,
            "export": export, "params": r.params, "code": code,
            "globals": verdict["globals"], "avoid_zero": verdict["avoid_zero"],
        })
    return items, skipped


def main(argv: Sequence[str]) -> int:
    """Entry point of binrestore differ."""
    ap = argparse.ArgumentParser(
        prog="binrestore differ",
        description="run recovered functions against the original exports")
    ap.add_argument("file", nargs="?", default="",
                    help="PE/ELF file to decompile and test")
    ap.add_argument("-n", "--limit", type=int, default=300, help="functions to consider")
    ap.add_argument("--min-size", type=int, default=16)
    ap.add_argument("--rounds", type=int, default=32, help="random inputs per function")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cc", default="", help='compiler, e.g. "zig cc"')
    ap.add_argument("--timeout", type=float, default=20.0,
                    help="seconds a single function may run (a hang is reported)")
    ap.add_argument("--keep", default="", help="keep the harness in this directory")
    ap.add_argument("--json", default="", help="write the full result table here")
    ap.add_argument("--worker", default="", help=argparse.SUPPRESS)
    ap.add_argument("--opt-copy-prop", action="store_true",
                    help="test the code produced with constant/copy propagation")
    ap.add_argument("--explain", action="store_true",
                    help="list each skipped function with its reasons")
    ap.add_argument("--ignore-truncated", action="store_true",
                    help="compare against an image whose section data is cut short")
    ap.add_argument("--strict-pe", action="store_true",
                    help="refuse a PE whose headers are unusable instead of "
                         "mapping it as a flat image")
    ap.add_argument("--mode", default="auto", choices=["auto", "pe", "elf", "raw"])
    ap.add_argument("--bits", type=int, default=64, choices=[32, 64])
    ap.add_argument("--arch", default="x64")
    ap.add_argument("--base", default="0x1000")
    args = ap.parse_args(argv)

    if args.worker:
        return run_worker(args.worker)

    if not args.file:
        raise SystemExit("differ: a target file is required")

    if args.bits != 64 or not sys.maxsize > 2 ** 32:
        raise SystemExit("differential execution needs a 64-bit target and a 64-bit Python")

    d = Decompiler(args.file, mode=args.mode, bits=args.bits, arch=args.arch,
                   base=int(args.base, 0), strict_pe=args.strict_pe)
    host_fmt = "PE" if sys.platform == "win32" else "ELF"
    if d.image.fmt != host_fmt:
        raise SystemExit(
            "differ: %s is %s, but this host can only load %s; run the "
            "comparison on a %s machine or pick a matching target"
            % (os.path.basename(args.file), d.image.fmt, host_fmt,
               "Windows" if d.image.fmt == "PE" else "Linux"))
    if d.image.truncated and not args.ignore_truncated:
        raise SystemExit("differ: %s is truncated: section data runs past the "
                         "end of the file (pass --ignore-truncated to continue)"
                         % os.path.basename(args.file))
    t0 = time.time()
    fns = d.analyze()
    print("target  : %s  (%d functions, %.2fs)"
          % (os.path.basename(args.file), len(fns), time.time() - t0))

    details: List[dict] = [] if args.explain else None
    items, skipped = collect(d, args.limit, args.min_size, 0.0,
                             opt_copy_prop=args.opt_copy_prop, details=details)
    print("screen  : %d eligible, %d skipped" % (len(items), sum(skipped.values())))
    if skipped:
        top = sorted(skipped.items(), key=lambda kv: -kv[1])
        print("          " + ", ".join("%s %d" % (k, v) for k, v in top))
    if details:
        print("skipped :")
        for row in details[:60]:
            print("          0x%x %-24s %5d bytes  %s"
                  % (row["addr"], row["name"], row["size"],
                     ", ".join(row["reasons"])))
        if len(details) > 60:
            print("          ... %d more" % (len(details) - 60))
    if not items:
        print("nothing to compare: no pure integer function survived the screen")
        return 0

    workdir = args.keep or tempfile.mkdtemp(prefix="binrestore_diff_")
    os.makedirs(workdir, exist_ok=True)
    cc = find_cc(args.cc)
    t1 = time.time()
    dll = build_harness(items, workdir, cc)
    print("harness : %s (%d functions, %d KB, %.1fs)"
          % (os.path.basename(dll), len(items), os.path.getsize(dll) // 1024,
             time.time() - t1))

    src_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rows = []
    t2 = time.time()
    for it in items:
        job = {
            "orig": os.path.abspath(args.file), "harness": dll, "export": it["export"],
            "addr": it["addr"], "params": it["params"], "rounds": args.rounds,
            "seed": args.seed, "out": os.path.join(workdir, "result.json"),
            "avoid_zero": it["avoid_zero"], "budget": args.timeout,
        }
        res = _spawn(sys.executable, job, args.timeout, src_root)
        if res.get("status") == "timeout":
            res = _classify_timeout(dict(job, where=res.get("where")), workdir,
                                    args.timeout, src_root)
        rows.append({"item": it, "result": res})
    elapsed = time.time() - t2

    exact = sum(1 for r in rows if r["result"].get("agree") == 64)
    low32 = sum(1 for r in rows if r["result"].get("agree") == 32)
    narrower = sum(1 for r in rows if r["result"].get("agree") in (16, 8))
    skipped = [r for r in rows if r["result"].get("status") == "skip"]
    bad = [r for r in rows if r["result"].get("status") != "skip"
           and (r["result"].get("agree") == 0
                or r["result"].get("status") != "ok")]
    print("run     : %d functions x %d rounds, %.1fs" % (len(rows), args.rounds, elapsed))
    print("          exact 64-bit agree : %d" % exact)
    print("          agree in low 32    : %d" % low32)
    print("          agree in low 16/8  : %d" % narrower)
    print("          disagree           : %d" % len(bad))
    print("          skipped            : %d" % len(skipped))

    for r in skipped:
        it, res = r["item"], r["result"]
        if res.get("reason") == "original_unprobeable":
            print("[SKIP] function %s original unprobeable (0x%x): %s"
                  % (it["name"], it["addr"], str(res.get("detail", ""))[:120]))
        elif res.get("where") == "start":
            print("[SKIP] function %s worker did not start (0x%x)"
                  % (it["name"], it["addr"]))
        elif res.get("reason"):
            print("[SKIP] function %s %s (0x%x)"
                  % (it["name"], res["reason"], it["addr"]))
        else:
            print("[SKIP] function %s timeout on both sides (0x%x)"
                  % (it["name"], it["addr"]))

    for r in bad[:8]:
        it, res = r["item"], r["result"]
        print("  ! 0x%-10x %-30s %s" % (it["addr"], it["name"],
                                         res.get("status", "?") +
                                         (" agree=%d" % res["agree"] if "agree" in res else "")))
        detail = res.get("detail")
        if isinstance(detail, list):
            for det in detail[:1]:
                print("      args %s -> orig %s, ours %s"
                      % (" ".join(det["args"]), det["orig"], det["mine"]))
        elif isinstance(detail, str):
            print("      " + detail[:160])

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump([{"addr": r["item"]["addr"], "name": r["item"]["name"],
                        "params": r["item"]["params"], "result": r["result"]}
                       for r in rows], f, indent=1)
        print("wrote %s" % args.json)

    if not args.keep:
        shutil.rmtree(workdir, ignore_errors=True)

    print("\n%s: %d function(s), %d exact, %d mismatch(es), %d skipped"
          % ("FAIL" if bad else "OK", len(rows), exact, len(bad), len(skipped)))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
