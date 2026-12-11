"""
binrestore -- binary to pseudo-C decompiler
===========================================
Turn a compiled binary back into readable, high-level pseudo C.

Usage:
    python -m binrestore info  <file>
    python -m binrestore funcs <file>
    python -m binrestore dec   <file> --all -n 5
    python -m binrestore selftest
"""

__version__ = "0.3.0+mt11"

from .pipeline import Decompiler, DecompiledFunction
from .loader import Image, load
