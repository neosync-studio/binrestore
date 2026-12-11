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


WIN64 = Abi(name="win64",
            int_args=("RCX", "RDX", "R8", "R9"),
            float_args=XMM_ARGS[:4],
            stack_arg_offset=0x28,
            shadow_space=0x20)

SYSV = Abi(name="sysv",
           int_args=("RDI", "RSI", "RDX", "RCX", "R8", "R9"),
           float_args=XMM_ARGS[:8],
           stack_arg_offset=0x08,
           shadow_space=0x00)

CHOICES = ("auto", "win64", "sysv")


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


def detect(first_read: Dict[str, Optional[int]]) -> Abi:
    """Pick the convention a raw blob most likely follows.

    `rdi`/`rsi` are the only registers that mean "argument" under SysV and
    nothing under Win64, so a read before any write is the one hint that can
    outvote the Windows default. Every other argument register exists in both
    conventions (`rdx` is the third argument in both, `rcx` the first in Win64
    and the fourth in SysV), so reading one proves nothing.
    """
    sysv_only = tuple(r for r in SYSV.int_args if r not in WIN64.int_args)
    for reg in sysv_only:
        if first_read.get(reg) is not None:
            return SYSV
    return WIN64
