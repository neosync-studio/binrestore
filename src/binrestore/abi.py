"""
binrestore.abi
==============
Register tables for the two x86-64 calling conventions we can meet.

The lifter needs more than "which register holds argument N": it also needs to
know which registers are *not* arguments at all, so a function that reads
`rdi` without ever writing it is not silently promoted to a parameter under
Win64, and a SysV function that reads `rdi` first is not left as a plain
register. Raw blobs carry no format, so `resolve` returns None there and the
lifter votes per function using the first argument register each convention
would read.
"""

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

XMM_ARGS = tuple(f"XMM{i}" for i in range(16))


@dataclass(frozen=True)
class Abi:
    """One x86-64 calling convention, integer and SSE argument order included."""

    name: str
    int_args: Tuple[str, ...]
    float_args: Tuple[str, ...]
    stack_arg_offset: int
    shadow_space: int
    stack_arg_start_rbp: int
    stack_arg_start_rsp: int
    stack_slot_size: int = 8

    @property
    def capacity(self) -> int:
        """Upper bound on distinct register argument slots."""
        return len(self.int_args) + len(self.float_args)


WIN64 = Abi(name="win64",
            int_args=("RCX", "RDX", "R8", "R9"),
            float_args=XMM_ARGS[:4],
            stack_arg_offset=0x28,
            shadow_space=0x20,
            stack_arg_start_rbp=0x30,
            stack_arg_start_rsp=0x28)

SYSV = Abi(name="sysv",
           int_args=("RDI", "RSI", "RDX", "RCX", "R8", "R9"),
           float_args=XMM_ARGS[:8],
           stack_arg_offset=0x08,
           shadow_space=0x00,
           stack_arg_start_rbp=0x10,
           stack_arg_start_rsp=0x08)

CHOICES = ("auto", "win64", "sysv")


@dataclass(frozen=True)
class DetectWeights:
    """Point values used by `detect`; one place to tune raw-blob voting."""

    rdi: int = 3
    rsi: int = 2
    sysv_stack: int = 2
    rcx: int = 2
    r8: int = 1
    r9: int = 1
    home: int = 3
    shadow: int = 1
    win_stack: int = 2


WEIGHTS = DetectWeights()


def resolve(override: str, fmt: str) -> Optional[Abi]:
    """Abi implied by the format, or None when the caller must detect one."""
    choice = (override or "auto").strip().lower()
    if choice == "win64":
        return WIN64
    if choice == "sysv":
        return SYSV
    if fmt == "ELF":
        return SYSV
    if fmt == "PE":
        return WIN64
    return None


def score(first_read: Dict[str, Optional[int]],
          evidence: Optional[Dict[str, int]] = None,
          weights: DetectWeights = WEIGHTS) -> Tuple[int, int]:
    """Return `(sysv, win64)` point totals for one function."""
    ev = evidence or {}
    sysv = weights.rdi * (first_read.get("RDI") is not None)
    sysv += weights.rsi * (first_read.get("RSI") is not None)
    sysv += weights.sysv_stack * ev.get("sysv_stack", 0)
    win = weights.rcx * (first_read.get("RCX") is not None)
    win += weights.r8 * (first_read.get("R8") is not None)
    win += weights.r9 * (first_read.get("R9") is not None)
    win += weights.home * ev.get("home", 0)
    win += min(ev.get("shadow", 0), 1) * weights.shadow
    win += weights.win_stack * ev.get("win_stack", 0)
    return sysv, win


def detect(first_read: Dict[str, Optional[int]],
           evidence: Optional[Dict[str, int]] = None,
           weights: DetectWeights = WEIGHTS) -> Abi:
    """Pick the convention a raw blob most likely follows.

    Two families of hints, weighted because none is conclusive alone:

    * argument registers read before any write. `rdi`/`rsi` only mean an
      argument under SysV; `rcx`/`r8`/`r9` lean Win64, though SysV also uses
      them (`rcx` is the fourth argument, `r8`/`r9` the fifth and sixth).
    * stack furniture. A store into `[rsp+8..0x20]` is Win64 home space, a
      `sub rsp, 0x20..0x80` is its shadow space, `[rbp+0x30]` is the first
      Win64 stack argument, and `[rbp+0x10]` is the first SysV one.

    A tie stays with Win64: raw dumps come from Windows more often than not.
    """
    sysv, win = score(first_read, evidence, weights)
    return SYSV if sysv > win else WIN64
