"""
binrestore.loader
=================
Normalise PE / ELF / raw binaries into a single Image object.

Key points:
    * Everything is addressed by virtual address (VA); a VA -> bytes map is
      maintained internally.
    * Symbol, import and export tables are preserved -- they are the cheapest
      source of readability later on.
    * PE and ELF are parsed defensively: damaged headers, truncated sections and
      out-of-range tables degrade into warnings instead of tracebacks.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .demangle import demangle

MAX_SECTION_BYTES = 0x1000000
MAX_TABLE_ROWS = 1 << 16

SHT_SYMTAB, SHT_DYNSYM = 2, 11
SHT_RELA, SHT_REL = 4, 9
SHT_NOBITS = 8
STT_OBJECT = 1
STT_FUNC = 2
STB_GLOBAL, STB_WEAK = 1, 2
SHF_ALLOC = 0x2
SHF_WRITE = 0x1
SHF_EXECINSTR = 0x4
PF_X, PF_W = 0x1, 0x2
PT_LOAD = 1
ET_DYN = 3


@dataclass
class Section:
    name: str
    va: int
    vsize: int
    raw_off: int
    raw_size: int
    data: bytes
    executable: bool = False
    writable: bool = False

    @property
    def end(self) -> int:
        """End of the section in virtual address space."""
        return self.va + max(self.vsize, self.raw_size, len(self.data))


@dataclass
class Import:
    addr: int
    name: str
    dll: str = ""
    weak: bool = False


@dataclass
class Image:
    path: str
    fmt: str
    bits: int
    arch: str
    image_base: int
    entry: int
    sections: List[Section] = field(default_factory=list)
    symbols: Dict[int, str] = field(default_factory=dict)
    display_symbols: Dict[int, str] = field(default_factory=dict)
    display_globals: Dict[str, str] = field(default_factory=dict)
    display_strings: Dict[int, str] = field(default_factory=dict)
    imports: Dict[int, Import] = field(default_factory=dict)
    exports: Dict[int, str] = field(default_factory=dict)
    is_dll: bool = False
    subsystem: str = ""
    relocs: Dict[int, int] = field(default_factory=dict)
    reloc_addends: Dict[int, int] = field(default_factory=dict)
    plt_targets: Dict[int, int] = field(default_factory=dict)
    plt_names: Dict[int, str] = field(default_factory=dict)
    plt_imports: Dict[int, int] = field(default_factory=dict)
    init_array: List[int] = field(default_factory=list)
    unwind_ranges: List[Tuple[int, int]] = field(default_factory=list)
    symbol_sizes: Dict[int, int] = field(default_factory=dict)
    thunk_targets: Dict[int, int] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    truncated: bool = False
    loader: str = ""

    def section_of(self, va: int) -> Optional[Section]:
        """Section that contains a VA, or None."""
        for s in self.sections:
            if s.va <= va < s.end:
                return s
        return None

    def read(self, va: int, size: int) -> Optional[bytes]:
        """Read at a VA. Returns fewer bytes than requested near a section end."""
        s = self.section_of(va)
        if s is None:
            return None
        off = va - s.va
        if off < 0 or off >= len(s.data):
            return None
        chunk = s.data[off:off + size]
        return chunk or None

    def is_executable(self, va: int) -> bool:
        """True when the VA lies in an executable section."""
        s = self.section_of(va)
        return bool(s and s.executable)

    def is_plt(self, va: int) -> bool:
        """True when the VA belongs to a PLT stub section."""
        if va in self.plt_targets or va in self.plt_names:
            return True
        s = self.section_of(va)
        return bool(s and s.name.startswith(".plt"))

    def name_at(self, va: int) -> Optional[str]:
        """Best known name for a VA: symbol, export or import."""
        if va in self.symbols:
            return self.symbols[va]
        if va in self.plt_names:
            return self.plt_names[va]
        if va in self.exports:
            return self.exports[va]
        if va in self.imports:
            return self.imports[va].name
        return None

    def display_name_at(self, va: int) -> Optional[str]:
        """Demangled name for presentation; the raw name remains the key."""
        if va in self.display_symbols:
            return self.display_symbols[va]
        raw = self.name_at(va)
        return demangle(raw) if raw else None

    def va_to_offset(self, va: int) -> Optional[int]:
        """File offset backing a VA, or None when the VA has no file data."""
        s = self.section_of(va)
        if s is None:
            return None
        return s.raw_off + (va - s.va)

    def summary(self) -> str:
        """Multi-line description of the image, printed by binrestore info."""
        entry_name = self.name_at(self.entry)
        lines = [
            f"file       : {os.path.basename(self.path)}",
            f"format     : {self.fmt}  ({self.bits}-bit, {self.arch})",
            f"loader     : {self.loader or 'default'}",
            f"image base : 0x{self.image_base:x}",
            f"entry point: 0x{self.entry:x}" + (f"  ({entry_name})" if entry_name else ""),
            f"sections   : {len(self.sections)}",
            f"symbols    : {len(self.symbols)}",
            f"imports    : {len(self.imports)}",
            f"exports    : {len(self.exports)}",
            f"relocs     : {len(self.relocs)}",
        ]
        if self.subsystem:
            lines.append(f"subsystem  : {self.subsystem}")
        if self.is_dll:
            lines.append("type       : DLL")
        if self.warnings:
            lines.append(f"warnings   : {len(self.warnings)}")
        lines.append("")
        lines.append(f"{'name':<12}{'virtual addr':>18}{'virtual size':>14}{'raw offset':>14}  flags")
        for s in self.sections:
            perm = ("R" if not s.writable else "W") + ("X" if s.executable else " ")
            lines.append(
                f"{s.name:<12}{f'0x{s.va:x}':>18}{f'0x{s.vsize:x}':>14}"
                f"{f'0x{s.raw_off:x}':>14}  {perm}"
            )
        return "\n".join(lines)


class BadImage(ValueError):
    """Raised when a header is damaged beyond what the fallbacks can repair."""


class StrictRejection(ValueError):
    """Raised when --strict-pe refuses a damaged header instead of salvaging it."""


UNSUPPORTED_FORMAT = ("error: unsupported file format; binrestore only supports "
                      "PE, ELF, and Raw binaries")


class UnsupportedFormat(ValueError):
    """Raised when the header matches neither PE nor ELF in auto mode."""


def _u16(buf: bytes, off: int, endian: str = "<") -> int:
    """Read one unsigned 16-bit field, or 0 when it is out of bounds."""
    if off < 0 or off + 2 > len(buf):
        return 0
    return struct.unpack_from(endian + "H", buf, off)[0]


def _u32(buf: bytes, off: int, endian: str = "<") -> int:
    """Read one unsigned 32-bit field, or 0 when it is out of bounds."""
    if off < 0 or off + 4 > len(buf):
        return 0
    return struct.unpack_from(endian + "I", buf, off)[0]


def _u64(buf: bytes, off: int, endian: str = "<") -> int:
    """Read one unsigned 64-bit field, or 0 when it is out of bounds."""
    if off < 0 or off + 8 > len(buf):
        return 0
    return struct.unpack_from(endian + "Q", buf, off)[0]


def _cstr(buf: bytes, off: int, limit: int = 512) -> str:
    """NUL-terminated string inside a buffer; empty when the offset is invalid."""
    if not buf or off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + limit))
    raw = buf[off:end if end != -1 else min(len(buf), off + limit)]
    return raw.decode("utf-8", "replace")


def _clamp_section(blob: bytes, name: str, raw_off: int, raw_size: int,
                   vsize: int, executable: bool, warnings: List[str],
                   damaged: Optional[List[str]] = None) -> Tuple[int, bytes]:
    """Return a file-bounded (raw_size, data) pair for one section header.

    damaged collects the names of sections whose file data is missing, cut
    short or out of range, which is how a truncated image is recognised later.
    """
    size = len(blob)
    if raw_size == 0 or raw_off >= size:
        if vsize and executable:
            fill = min(vsize, MAX_SECTION_BYTES)
            warnings.append(f"{name}: no file data for 0x{vsize:x} code bytes, zero-filled")
            if damaged is not None:
                damaged.append(name)
            return 0, b"\x00" * fill
        if raw_off >= size and raw_off and raw_size:
            warnings.append(f"{name}: raw offset 0x{raw_off:x} past EOF")
            if damaged is not None:
                damaged.append(name)
        return 0, b""
    avail = size - raw_off
    if raw_size > avail:
        warnings.append(f"{name}: raw size 0x{raw_size:x} clamped to 0x{avail:x}")
        if damaged is not None:
            damaged.append(name)
        raw_size = avail
    return raw_size, blob[raw_off:raw_off + raw_size]


def _check_overlaps(sections: List[Section], warnings: List[str]) -> None:
    """Warn about sections whose virtual ranges intersect."""
    ordered = sorted(sections, key=lambda s: s.va)
    prev: Optional[Section] = None
    for s in ordered:
        if prev is not None and s.va < prev.end and s.va != 0:
            warnings.append(
                f"{prev.name} and {s.name} overlap at 0x{s.va:x}")
        prev = s


class _PeMap:
    """RVA -> file offset translation for hand-rolled PE tables."""

    def __init__(self, blob: bytes, sections: List[Section], base: int):
        """Bind the mapper to one image's section list."""
        self.blob = blob
        self.base = base
        self.sections = sections

    def offset(self, rva: int) -> Optional[int]:
        """File offset backing an RVA, or None when it is not file-backed."""
        va = self.base + rva
        for s in self.sections:
            if not (s.va <= va < s.va + max(s.vsize, s.raw_size)):
                continue
            delta = va - s.va
            if delta >= s.raw_size:
                return None
            off = s.raw_off + delta
            if 0 <= off < len(self.blob):
                return off
            return None
        return None

    def cstr(self, rva: int, limit: int = 512) -> str:
        """NUL-terminated string at an RVA."""
        off = self.offset(rva)
        if off is None:
            return ""
        return _cstr(self.blob, off, limit)


def _pe_header(blob: bytes) -> dict:
    """Validate the DOS and NT headers and return the fields the loader needs."""
    size = len(blob)
    if size < 0x40 or blob[:2] != b"MZ":
        raise BadImage("missing DOS header (MZ)")
    e_lfanew = _u32(blob, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 0x18 > size:
        raise BadImage(f"NT header offset 0x{e_lfanew:x} is outside the file")
    if blob[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise BadImage("missing PE signature")
    coff = e_lfanew + 4
    machine = _u16(blob, coff)
    nsec = _u16(blob, coff + 2)
    size_opt = _u16(blob, coff + 16)
    opt = coff + 20
    if size_opt < 0x60 or opt + size_opt > size:
        raise BadImage("optional header truncated")
    magic = _u16(blob, opt)
    if magic not in (0x10B, 0x20B):
        raise BadImage(f"unknown optional-header magic 0x{magic:x}")
    bits = 64 if magic == 0x20B else 32
    entry_rva = _u32(blob, opt + 16)
    base = _u64(blob, opt + 24) if bits == 64 else _u32(blob, opt + 28)
    size_headers = _u32(blob, opt + 60)
    dir_count = _u32(blob, opt + (108 if bits == 64 else 92))
    dir_off = opt + (112 if bits == 64 else 96)
    dirs: List[Tuple[int, int]] = []
    for i in range(min(dir_count, 16)):
        pos = dir_off + i * 8
        if pos + 8 > opt + size_opt:
            break
        dirs.append((_u32(blob, pos), _u32(blob, pos + 4)))
    return {
        "pe_off": e_lfanew, "coff": coff, "machine": machine, "nsec": nsec,
        "size_opt": size_opt, "opt": opt, "magic": magic, "bits": bits,
        "entry_rva": entry_rva, "base": base, "size_headers": size_headers,
        "dirs": dirs,
    }


def _pe_sections(blob: bytes, info: dict, warnings: List[str],
                 damaged: Optional[List[str]] = None) -> List[Section]:
    """Build sections straight from the 40-byte section headers."""
    base = info["base"]
    start = info["opt"] + info["size_opt"]
    count = info["nsec"]
    if count > 96:
        warnings.append(f"section count {count} looks corrupt, first 96 kept")
        count = 96
    sections: List[Section] = []
    for i in range(count):
        off = start + i * 40
        if off + 40 > len(blob):
            warnings.append(f"section table truncated after {i} entries")
            break
        name = blob[off:off + 8].rstrip(b"\x00").decode("latin-1", "replace") or f"sec_{i}"
        vsize, va_rva, raw_size, raw_off = struct.unpack_from("<IIII", blob, off + 8)
        chars = _u32(blob, off + 36)
        executable = bool(chars & 0x20000000)
        raw_size, body = _clamp_section(blob, name, raw_off, raw_size, vsize,
                                        executable, warnings, damaged)
        sections.append(Section(
            name=name, va=base + va_rva, vsize=vsize, raw_off=raw_off,
            raw_size=raw_size, data=body, executable=executable,
            writable=bool(chars & 0x80000000),
        ))
    return sections


def _pe_imports(blob: bytes, sections: List[Section], base: int, dirs, bits: int,
                imports: Dict[int, Import], warnings: List[str]) -> None:
    """Walk the import directory and fill the IAT slot map."""
    if len(dirs) < 2 or not dirs[1][0]:
        return
    mapper = _PeMap(blob, sections, base)
    off = mapper.offset(dirs[1][0])
    if off is None:
        warnings.append("import directory is not file-backed")
        return
    psize = 8 if bits == 64 else 4
    for i in range(4096):
        pos = off + i * 20
        if pos + 20 > len(blob):
            break
        oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", blob, pos)
        if not any((oft, name_rva, ft)):
            break
        dll = mapper.cstr(name_rva)
        thunk_rva = oft or ft
        for j in range(MAX_TABLE_ROWS):
            toff = mapper.offset(thunk_rva + j * psize)
            if toff is None or toff + psize > len(blob):
                break
            value = _u64(blob, toff) if bits == 64 else _u32(blob, toff)
            if value == 0:
                break
            flagged = value >> (psize * 8 - 1)
            if flagged:
                name = f"ord_{value & 0xffff}"
            else:
                name = mapper.cstr((value & 0x7FFFFFFF) + 2)
                if not name:
                    name = f"ord_{value & 0xffff}"
            slot = base + ft + j * psize
            imports[slot] = Import(addr=slot, name=name, dll=dll)
        if not dll and not ft:
            break


def _pe_relocation_addends(image: Image) -> None:
    """Record the pointer stored at each base relocation slot.

    For PE images the relocated slot holds an absolute VA based on the
    preferred image base, unlike ELF RELA files which store an addend.  The
    lifter uses this map to recover function-pointer tables and conditional
    table-base selects whose entries are base-relocated.
    """
    for va, rtype in image.relocs.items():
        size = 8 if rtype == 10 else 4 if rtype == 3 else 0
        if not size:
            continue
        raw = image.read(va, size)
        if raw is None or len(raw) < size:
            continue
        value = struct.unpack_from("<Q" if size == 8 else "<I", raw)[0]
        if value:
            image.reloc_addends[va] = value


def _pe_relocations(blob: bytes, sections: List[Section], base: int, dirs,
                    relocs: Dict[int, int], warnings: List[str]) -> None:
    """Walk the base relocation directory into a VA -> type map."""
    if len(dirs) < 6 or not dirs[5][0] or not dirs[5][1]:
        return
    mapper = _PeMap(blob, sections, base)
    off = mapper.offset(dirs[5][0])
    if off is None:
        warnings.append("relocation directory is not file-backed")
        return
    end = min(off + dirs[5][1], len(blob))
    pos = off
    blocks = 0
    while pos + 8 <= end:
        page, block_size = struct.unpack_from("<II", blob, pos)
        if block_size < 8 or pos + block_size > end:
            warnings.append("relocation block size invalid, tail ignored")
            break
        for entry in range(pos + 8, pos + block_size - 1, 2):
            raw = _u16(blob, entry)
            rtype, delta = raw >> 12, raw & 0xFFF
            if rtype in (3, 10):
                relocs[base + page + delta] = rtype
        pos += block_size
        blocks += 1
        if blocks > MAX_TABLE_ROWS:
            warnings.append("too many relocation blocks, tail ignored")
            break


def _pe_unwind_ranges(blob: bytes, image: Image, info: dict) -> List[Tuple[int, int]]:
    """Function ranges from the PE x64 exception directory (.pdata)."""
    if image.bits != 64:
        return []
    dirs = info.get("dirs") or []
    if len(dirs) < 4 or not dirs[3][0] or dirs[3][1] < 12:
        return []
    base = image.image_base
    rva, size = dirs[3][0], dirs[3][1]

    def rva_to_file(r: int) -> Optional[int]:
        for sec in image.sections:
            s_rva = sec.va - base
            span = max(sec.vsize, sec.raw_size, len(sec.data))
            if s_rva <= r < s_rva + span:
                delta = r - s_rva
                if 0 <= delta < sec.raw_size and sec.raw_off + delta < len(blob):
                    return sec.raw_off + delta
                return None
        return None

    off = rva_to_file(rva)
    if off is None:
        return []
    count = min(size // 12, MAX_TABLE_ROWS)
    out: List[Tuple[int, int]] = []
    seen = set()
    for i in range(count):
        pos = off + i * 12
        if pos + 12 > len(blob):
            break
        begin = int.from_bytes(blob[pos:pos + 4], "little")
        end = int.from_bytes(blob[pos + 4:pos + 8], "little")
        if end <= begin:
            continue
        va = base + begin
        if not image.is_executable(va):
            continue
        item = (va, end - begin)
        if item not in seen:
            seen.add(item)
            out.append(item)
    return sorted(out)


def _finish_pe(path: str, blob: bytes, info: dict, sections: List[Section],
               warnings: List[str], loader: str,
               damaged: Optional[List[str]] = None) -> Image:
    """Add the header mapping, run the sanity checks and build the Image."""
    base = info["base"]
    entry = base + info["entry_rva"]
    if not sections:
        size = min(len(blob), MAX_SECTION_BYTES * 4)
        sections.append(Section(
            name=".flat", va=base, vsize=size, raw_off=0, raw_size=size,
            data=blob[:size], executable=True, writable=True,
        ))
        warnings.append("no usable section table, mapped the whole file as .flat")
    if sections:
        first = min(s.va for s in sections)
    else:
        first = base + info["size_headers"]
    if entry < first and info["size_headers"]:
        size = min(info["size_headers"], len(blob), MAX_SECTION_BYTES)
        sections.insert(0, Section(
            name=".headers", va=base, vsize=size, raw_off=0,
            raw_size=size, data=blob[:size], executable=True,
        ))
        warnings.append("entry point lies in the headers, mapped .headers")
    _check_overlaps(sections, warnings)
    sections.sort(key=lambda s: s.va)
    subsystem = {2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 1: "NATIVE"}.get(
        _u16(blob, info["opt"] + 68), "")
    is_dll = bool(_u16(blob, info["coff"] + 18) & 0x2000)
    bits = info["bits"]
    image = Image(
        path=path, fmt="PE", bits=bits, arch="x64" if bits == 64 else "x86",
        image_base=base, entry=entry, sections=sections,
        is_dll=is_dll, subsystem=subsystem, warnings=warnings, loader=loader,
        truncated=bool(damaged),
    )
    image.unwind_ranges = _pe_unwind_ranges(blob, image, info)
    return image


def _load_pe_manual(path: str, blob: bytes, info: dict,
                    warnings: List[str], reason: str) -> Image:
    """Salvage a PE whose headers pefile refuses: sections, IAT and relocations."""
    warnings.append(f"header fallback: {reason}")
    damaged: List[str] = []
    sections = _pe_sections(blob, info, warnings, damaged)
    base = info["base"]
    image = _finish_pe(path, blob, info, sections, warnings, "pe-manual", damaged)
    _pe_imports(blob, image.sections, base, info["dirs"], info["bits"],
                image.imports, warnings)
    _pe_relocations(blob, image.sections, base, info["dirs"],
                    image.relocs, warnings)
    _pe_relocation_addends(image)
    if len(info["dirs"]) > 0 and info["dirs"][0][0]:
        warnings.append("export directory not recovered in fallback mode")
    return image


def _load_pe_flat(path: str, blob: bytes, reason: str) -> Image:
    """Last resort: map the whole file as one executable blob."""
    base = 0x400000
    size = min(len(blob), MAX_SECTION_BYTES * 4)
    sec = Section(name=".flat", va=base, vsize=size, raw_off=0, raw_size=size,
                  data=blob[:size], executable=True, writable=True)
    return Image(path=path, fmt="PE", bits=64, arch="x64", image_base=base,
                 entry=base, sections=[sec],
                 warnings=[f"headers unusable ({reason}), mapped as flat image"],
                 loader="pe-flat")


def _load_pe(path: str, strict: bool = False) -> Image:
    """Parse a PE image: sections, imports, exports and base relocations."""
    with open(path, "rb") as f:
        blob = f.read()
    try:
        info = _pe_header(blob)
    except BadImage as exc:
        if strict:
            raise StrictRejection(
                f"{os.path.basename(path)} has an MZ signature but its PE headers "
                f"are unusable ({exc}). --strict-pe refuses to map it as a flat "
                f"image, because the recovered code would be mostly zero fill. "
                f"Drop the flag to load the whole file as one blob at 0x400000"
            ) from None
        return _load_pe_flat(path, blob, str(exc))
    warnings: List[str] = []
    try:
        import pefile
    except ImportError:
        return _load_pe_manual(path, blob, info, warnings, "pefile is not installed")
    try:
        pe = pefile.PE(data=blob, fast_load=False)
    except Exception as exc:
        return _load_pe_manual(path, blob, info, warnings,
                               f"pefile rejected it ({exc.__class__.__name__})")

    try:
        base = info["base"]
        sections: List[Section] = []
        damaged: List[str] = []
        for s in getattr(pe, "sections", []):
            name = s.Name.rstrip(b"\x00").decode("latin-1", "replace") or f"sec_{len(sections)}"
            executable = bool(s.Characteristics & 0x20000000)
            raw_size, body = _clamp_section(
                blob, name, s.PointerToRawData, s.SizeOfRawData,
                s.Misc_VirtualSize, executable, warnings, damaged)
            sections.append(Section(
                name=name, va=base + s.VirtualAddress, vsize=s.Misc_VirtualSize,
                raw_off=s.PointerToRawData, raw_size=raw_size, data=body,
                executable=executable, writable=bool(s.Characteristics & 0x80000000),
            ))
        if not sections:
            return _load_pe_manual(path, blob, info, warnings,
                                   "pefile found no sections")

        image = _finish_pe(path, blob, info, sections, warnings, "pefile", damaged)

        for desc in list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))[:4096]:
            dll = (getattr(desc, "dll", b"") or b"").decode("utf-8", "replace")
            for imp in list(getattr(desc, "imports", []))[:MAX_TABLE_ROWS]:
                slot = imp.address
                if slot < base:
                    slot += base
                iname = (imp.name or b"").decode("utf-8", "replace")
                if not iname:
                    iname = f"ord_{imp.ordinal}"
                image.imports[slot] = Import(addr=slot, name=iname, dll=dll)

        export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        forwarded = 0
        for sym in list(getattr(export_dir, "symbols", []))[:MAX_TABLE_ROWS]:
            if not sym.address:
                continue
            name = (sym.name or b"").decode("utf-8", "replace") or f"ord_{sym.ordinal}"
            if getattr(sym, "forwarder", None):
                forwarded += 1
                continue
            va = base + sym.address
            image.exports[va] = name
            image.symbols.setdefault(va, name)
        image.display_symbols = {
            va: demangle(name) for va, name in image.symbols.items()
        }
        if forwarded:
            image.warnings.append(
                f"{forwarded} forwarded exports point into other modules and were skipped")

        for entry in list(getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []))[:MAX_TABLE_ROWS]:
            for rel in list(getattr(entry, "entries", []))[:MAX_TABLE_ROWS]:
                if rel.type in (3, 10):
                    image.relocs[base + rel.rva] = rel.type
        if not image.relocs:
            _pe_relocations(blob, image.sections, base, info["dirs"],
                            image.relocs, image.warnings)
        _pe_relocation_addends(image)

        image.symbol_sizes = {
            va: max(0, nxt - va)
            for va, nxt in zip(sorted(image.exports), sorted(image.exports)[1:])
        }
        return image
    finally:
        try:
            pe.close()
        except Exception:
            pass


def _elf_sections_from_shdr(blob: bytes, raw: List[tuple], bits: int,
                            shstr: bytes, warnings: List[str],
                            damaged: List[str]) -> List[Section]:
    """Turn 64/32-bit section headers into allocatable Sections."""
    sections: List[Section] = []
    for i, rs in enumerate(raw):
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = rs[0], rs[1], rs[2], rs[3], rs[4], rs[5]
        name = _cstr(shstr, sh_name) or f"sec_{i}"
        if not (sh_flags & SHF_ALLOC):
            continue
        if sh_type == SHT_NOBITS:
            data = b""
            raw_size = 0
        else:
            if sh_offset >= len(blob):
                warnings.append(f"{name}: section offset past EOF")
                damaged.append(f"{name}: section offset past EOF")
                data = b""
                raw_size = 0
            else:
                avail = min(sh_size, len(blob) - sh_offset)
                if avail < sh_size:
                    warnings.append(f"{name}: size 0x{sh_size:x} clamped to 0x{avail:x}")
                    damaged.append(f"{name}: size 0x{sh_size:x} clamped to 0x{avail:x}")
                data = blob[sh_offset:sh_offset + avail]
                raw_size = avail
        sections.append(Section(
            name=name, va=sh_addr, vsize=sh_size, raw_off=sh_offset,
            raw_size=raw_size, data=data,
            executable=bool(sh_flags & SHF_EXECINSTR),
            writable=bool(sh_flags & SHF_WRITE),
        ))
    return sections


def _elf_sections_from_phdr(blob: bytes, endian: str, bits: int, phoff: int,
                            phentsize: int, phnum: int,
                            warnings: List[str], damaged: List[str]) -> List[Section]:
    """Build sections from PT_LOAD program headers when section headers are gone."""
    if not phoff or not phnum:
        raise BadImage("ELF has neither section nor program headers")
    sections: List[Section] = []
    for i in range(min(phnum, 256)):
        off = phoff + i * phentsize
        if bits == 64:
            if off + 56 > len(blob):
                break
            p_type, p_flags = struct.unpack_from(endian + "II", blob, off)
            p_offset, p_vaddr = struct.unpack_from(endian + "QQ", blob, off + 8)
            p_filesz, p_memsz = struct.unpack_from(endian + "QQ", blob, off + 32)
        else:
            if off + 32 > len(blob):
                break
            p_type = _u32(blob, off, endian)
            p_offset, p_vaddr = struct.unpack_from(endian + "II", blob, off + 4)
            p_filesz, p_memsz = struct.unpack_from(endian + "II", blob, off + 16)
            p_flags = _u32(blob, off + 24, endian)
        if p_type != PT_LOAD:
            continue
        avail = min(p_filesz, max(0, len(blob) - p_offset))
        if avail < p_filesz:
            warnings.append(f"PT_LOAD {i}: file size truncated to 0x{avail:x}")
            damaged.append(f"PT_LOAD {i}: file size truncated to 0x{avail:x}")
        sections.append(Section(
            name=f"LOAD{i}", va=p_vaddr, vsize=p_memsz, raw_off=p_offset,
            raw_size=avail, data=blob[p_offset:p_offset + avail],
            executable=bool(p_flags & PF_X), writable=bool(p_flags & PF_W),
        ))
    if not sections:
        raise BadImage("no PT_LOAD segments found")
    return sections


def _elf_symbols(blob: bytes, raw: List[tuple], bits: int, endian: str,
                 warnings: List[str]) -> Dict[int, List[Tuple[str, int, int, int, int]]]:
    """Parse every symbol table into rows of (name, value, size, info, shndx)."""
    tables: Dict[int, List[Tuple[str, int, int, int, int]]] = {}
    for idx, rs in enumerate(raw):
        sh_type, sh_offset, sh_size, sh_link, sh_entsize = rs[1], rs[4], rs[5], rs[6], rs[8]
        if sh_type not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        if not (0 <= sh_link < len(raw)):
            warnings.append(f"symbol table {idx}: bogus string-table link")
            continue
        str_off, str_size = raw[sh_link][4], raw[sh_link][5]
        strtab = blob[str_off:str_off + str_size] if str_off < len(blob) else b""
        ent = sh_entsize or (24 if bits == 64 else 16)
        if ent < (24 if bits == 64 else 16):
            ent = 24 if bits == 64 else 16
        rows: List[Tuple[str, int, int, int, int]] = []
        count = min(sh_size // ent, MAX_TABLE_ROWS) if ent else 0
        for j in range(count):
            off = sh_offset + j * ent
            if off + ent > len(blob):
                break
            if bits == 64:
                st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from(
                    endian + "IBBHQQ", blob, off)
            else:
                st_name, st_value, st_size, st_info, _other, st_shndx = struct.unpack_from(
                    endian + "IIIBBH", blob, off)
            rows.append((_cstr(strtab, st_name), st_value, st_size, st_info, st_shndx))
        tables[idx] = rows
    return tables


def _elf_relocations(blob: bytes, raw: List[tuple],
                     tables: Dict[int, List[Tuple[str, int, int, int, int]]],
                     bits: int, endian: str, imports: Dict[int, Import],
                     relocs: Dict[int, int], addends: Dict[int, int],
                     warnings: List[str]) -> None:
    """Map GOT slots to imported names and record everything else.

    ET_DYN files leave relative pointer slots zero and store the target in an
    explicit RELA addend. Record that value so materialized data keeps its
    pointers instead of looking like all-zero bytes.
    """
    for rs in raw:
        sh_type, sh_offset, sh_size = rs[1], rs[4], rs[5]
        sh_link, sh_entsize = rs[6], rs[8]
        if sh_type not in (SHT_RELA, SHT_REL):
            continue
        rows = tables.get(sh_link, [])
        default = (24 if sh_type == SHT_RELA else 16) if bits == 64 else (
            12 if sh_type == SHT_RELA else 8)
        ent = sh_entsize or default
        if ent < default:
            ent = default
        count = min(sh_size // ent, MAX_TABLE_ROWS) if ent else 0
        mask = (1 << bits) - 1
        for j in range(count):
            off = sh_offset + j * ent
            if off + ent > len(blob):
                break
            r_addend = None
            if bits == 64:
                r_offset, r_info = struct.unpack_from(endian + "QQ", blob, off)
                r_type, r_sym = r_info & 0xFFFFFFFF, r_info >> 32
                if sh_type == SHT_RELA:
                    r_addend = struct.unpack_from(endian + "q", blob, off + 16)[0]
            else:
                r_offset, r_info = struct.unpack_from(endian + "II", blob, off)
                r_type, r_sym = r_info & 0xFF, r_info >> 8
                if sh_type == SHT_RELA:
                    r_addend = struct.unpack_from(endian + "i", blob, off + 8)[0]
            name = rows[r_sym][0] if 0 <= r_sym < len(rows) else ""
            defined = (0 <= r_sym < len(rows) and rows[r_sym][4] != 0
                       and rows[r_sym][1])
            if r_type in (6, 7) and name and not defined:
                weak = (0 <= r_sym < len(rows)
                        and ((rows[r_sym][3] >> 4) & 0xF) == 2)
                imports[r_offset] = Import(addr=r_offset, name=name,
                                           weak=weak)
                continue
            relocs[r_offset] = r_type
            if defined and r_type in (1, 6, 7):
                addends[r_offset] = (
                    rows[r_sym][1] + (r_addend or 0)) & mask
            elif r_addend is not None and r_type == 8:
                addends[r_offset] = r_addend & mask


def _elf_plt(image: Image) -> None:
    """Name the PLT stubs by the GOT slot each one jumps through."""
    for sec in image.sections:
        if not sec.name.startswith(".plt"):
            continue
        data = sec.data
        for base in range(0, max(0, len(data) - 6), 16):
            start = -1
            if data[base:base + 2] == b"\xff\x25":
                start = base
            elif data[base + 4:base + 6] == b"\xff\x25":
                start = base + 4
            elif data[base + 4:base + 6] == b"\xf2\xff" and data[base + 6:base + 7] == b"\x25":
                start = base + 5
            if start < 0 or start + 6 > len(data):
                continue
            disp = struct.unpack_from("<i", data, start + 2)[0]
            target = sec.va + start + 6 + disp
            imp = image.imports.get(target)
            name = imp.name if imp else None
            if name is None and image.relocs.get(target) in (6, 7):
                addend = image.reloc_addends.get(target)
                if addend:
                    name = image.symbols.get(addend)
            if name:
                addend = image.reloc_addends.get(target)
                if addend:
                    image.plt_targets.setdefault(sec.va + base, addend)
                    image.plt_names.setdefault(sec.va + base, name)
                elif imp:
                    image.symbols.setdefault(sec.va + base, name)
                    image.plt_imports.setdefault(sec.va + base, target)


def _load_elf(path: str) -> Image:
    """Parse an ELF image by hand: headers, symbols, relocations, PLT stubs."""
    with open(path, "rb") as f:
        blob = f.read()

    if len(blob) < 0x34 or blob[:4] != b"\x7fELF":
        raise BadImage("not an ELF file")
    ei_class, ei_data = blob[4], blob[5]
    bits = 64 if ei_class == 2 else 32
    endian = "<" if ei_data == 1 else ">"
    if bits == 64 and len(blob) < 0x40:
        raise BadImage("ELF header truncated")

    e_type = _u16(blob, 0x10, endian)
    e_machine = _u16(blob, 0x12, endian)
    arch = {0x3E: "x64", 0x03: "x86", 0xB7: "arm64", 0x28: "arm"}.get(
        e_machine, f"m{e_machine}")

    if bits == 64:
        e_entry = _u64(blob, 0x18, endian)
        e_phoff = _u64(blob, 0x20, endian)
        e_shoff = _u64(blob, 0x28, endian)
        e_phentsize = _u16(blob, 0x36, endian)
        e_phnum = _u16(blob, 0x38, endian)
        e_shentsize = _u16(blob, 0x3A, endian)
        e_shnum = _u16(blob, 0x3C, endian)
        e_shstrndx = _u16(blob, 0x3E, endian)
    else:
        e_entry = _u32(blob, 0x18, endian)
        e_phoff = _u32(blob, 0x1C, endian)
        e_shoff = _u32(blob, 0x20, endian)
        e_phentsize = _u16(blob, 0x2A, endian)
        e_phnum = _u16(blob, 0x2C, endian)
        e_shentsize = _u16(blob, 0x2E, endian)
        e_shnum = _u16(blob, 0x30, endian)
        e_shstrndx = _u16(blob, 0x32, endian)

    warnings: List[str] = []
    raw: List[tuple] = []
    if e_shoff and e_shnum and e_shoff < len(blob):
        count = min(e_shnum, 4096)
        entsize = e_shentsize or (64 if bits == 64 else 40)
        for i in range(count):
            off = e_shoff + i * entsize
            if bits == 64:
                if off + 64 > len(blob):
                    warnings.append(f"section header {i} is truncated")
                    break
                sh_name, sh_type, sh_flags = struct.unpack_from(endian + "IIQ", blob, off)
                sh_addr, sh_offset, sh_size = struct.unpack_from(endian + "QQQ", blob, off + 16)
                sh_link, sh_info, sh_entsize = struct.unpack_from(endian + "IIQ", blob, off + 40)
            else:
                if off + 40 > len(blob):
                    warnings.append(f"section header {i} is truncated")
                    break
                sh_name, sh_type, sh_flags = struct.unpack_from(endian + "III", blob, off)
                sh_addr, sh_offset, sh_size = struct.unpack_from(endian + "III", blob, off + 12)
                sh_link, sh_info, sh_entsize = struct.unpack_from(endian + "IIQ", blob, off + 24)
            raw.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                        sh_link, sh_info, sh_entsize))

    shstr = b""
    if raw and 0 <= e_shstrndx < len(raw):
        off, size = raw[e_shstrndx][4], raw[e_shstrndx][5]
        shstr = blob[off:off + size] if off < len(blob) else b""

    sections: List[Section] = []
    damaged: List[str] = []
    if raw:
        sections = _elf_sections_from_shdr(blob, raw, bits, shstr, warnings,
                                           damaged)
    if not sections:
        if raw:
            warnings.append("no allocatable sections, falling back to program headers")
        sections = _elf_sections_from_phdr(blob, endian, bits, e_phoff,
                                           e_phentsize or (56 if bits == 64 else 32),
                                           e_phnum, warnings, damaged)
        loader = "elf-phdr"
    else:
        loader = "elf-shdr"

    tables = _elf_symbols(blob, raw, bits, endian, warnings)
    symbols: Dict[int, str] = {}
    exports: Dict[int, str] = {}
    sizes: Dict[int, int] = {}
    for rows in tables.values():
        for name, value, size, info, shndx in rows:
            if not value or shndx == 0:
                continue
            kind = info & 0xF
            if kind == STT_OBJECT:
                label = name or f"data_{value:x}"
                symbols.setdefault(value, label)
                if size:
                    sizes.setdefault(value, size)
                continue
            if kind != STT_FUNC:
                continue
            label = name or f"sub_{value:x}"
            symbols.setdefault(value, label)
            if size:
                sizes.setdefault(value, size)
            if (info >> 4) in (STB_GLOBAL, STB_WEAK):
                exports.setdefault(value, label)

    image = Image(
        path=path, fmt="ELF", bits=bits, arch=arch, image_base=0,
        entry=e_entry, sections=sections, symbols=symbols, exports=exports,
        is_dll=(e_type == ET_DYN), subsystem="PIE" if e_type == ET_DYN and e_entry else "",
        symbol_sizes=sizes, warnings=warnings, loader=loader,
        truncated=bool(damaged),
    )
    _elf_relocations(blob, raw, tables, bits, endian, image.imports,
                     image.relocs, image.reloc_addends, warnings)
    _elf_plt(image)
    image.init_array = _elf_init_array(image, bits, endian)
    image.unwind_ranges = _elf_eh_frame(image, bits, endian)
    image.display_symbols = {
        va: demangle(name) for va, name in image.symbols.items()
    }
    return image


def _elf_init_array(image: Image, bits: int, endian: str) -> List[int]:
    """Pointers stored in .init_array: functions the loader calls, not code called by code.

    These are real function entry points that nothing in .text references, so a
    recursive descent over call targets cannot reach them, and a byte pattern
    scan guesses at them. The section is a plain array of pointers; read it and
    keep the values that land in an executable section.
    """
    out: List[int] = []
    width = bits // 8
    byteorder = "little" if endian in ("<", "little") else "big"
    for sec in image.sections:
        if not sec.name.startswith(".init_array"):
            continue
        data = sec.data
        for off in range(0, len(data) - width + 1, width):
            value = int.from_bytes(data[off:off + width], byteorder)
            if value and image.is_executable(value):
                out.append(value)
    return sorted(set(out))


def _elf_eh_frame(image: Image, bits: int, endian: str) -> List[Tuple[int, int]]:
    """Function address ranges from ELF .eh_frame FDE records.

    Stripped shared objects lose local helper symbols but normally keep
    .eh_frame so stack unwinding still works.  Its FDEs name every function
    that has unwind data, giving discovery authoritative entry points that a
    recursive call scan cannot recover through tail jumps.
    """
    sec = next((s for s in image.sections if s.name == ".eh_frame"), None)
    if sec is None or not sec.data:
        return []
    data = sec.data
    base = sec.va
    order = "little" if endian in ("<", "little") else "big"

    def read_uint(pos: int, size: int) -> Optional[int]:
        if pos < 0 or pos + size > len(data):
            return None
        return int.from_bytes(data[pos:pos + size], order, signed=False)

    def read_sint(pos: int, size: int) -> Optional[int]:
        if pos < 0 or pos + size > len(data):
            return None
        return int.from_bytes(data[pos:pos + size], order, signed=True)

    def uleb(pos: int) -> Tuple[Optional[int], int]:
        val = 0
        shift = 0
        while pos < len(data) and shift < 70:
            b = data[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                return val, pos
            shift += 7
        return None, pos

    def sleb(pos: int) -> Tuple[Optional[int], int]:
        val = 0
        shift = 0
        while pos < len(data) and shift < 70:
            b = data[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if b & 0x40:
                    val -= 1 << shift
                return val, pos
        return None, pos

    def decode_ptr(enc: int, pos: int, apply_rel: bool) -> Tuple[Optional[int], int]:
        fmt = enc & 0x0F
        app = enc & 0x70
        field_va = base + pos
        if fmt == 0x00:
            size = 8 if bits == 64 else 4
            val = read_uint(pos, size)
            if val is None:
                return None, len(data)
            return val, pos + size
        if fmt == 0x01:
            val, npos = uleb(pos)
        elif fmt == 0x02:
            val, npos = read_uint(pos, 2), pos + 2
        elif fmt == 0x03:
            val, npos = read_uint(pos, 4), pos + 4
        elif fmt == 0x04:
            val, npos = read_uint(pos, 8), pos + 8
        elif fmt == 0x09:
            val, npos = sleb(pos)
        elif fmt == 0x0A:
            val, npos = read_sint(pos, 2), pos + 2
        elif fmt == 0x0B:
            val, npos = read_sint(pos, 4), pos + 4
        elif fmt == 0x0C:
            val, npos = read_sint(pos, 8), pos + 8
        else:
            return None, pos
        if val is None:
            return None, npos
        if apply_rel:
            if app == 0x10:  # DW_EH_PE_pcrel
                val += field_va
            elif app == 0x30:  # DW_EH_PE_datarel
                val += base
        return val, npos

    ranges: List[Tuple[int, int]] = []
    cies: Dict[int, int] = {}
    pos = 0
    while pos + 4 <= len(data):
        start = pos
        length = read_uint(pos, 4)
        if length is None or length == 0:
            break
        pos += 4
        if length == 0xFFFFFFFF:
            length = read_uint(pos, 8)
            if length is None:
                break
            pos += 8
        if length < 4 or pos + length > len(data):
            break
        end = pos + length
        cie_id = read_uint(pos, 4)
        if cie_id is None:
            break
        if cie_id == 0:
            p = pos + 4
            if p >= end:
                pos = end
                continue
            ver = data[p]
            p += 1
            z = data.find(b"\x00", p, end)
            aug = data[p:z].decode("latin1", "replace") if z != -1 else ""
            p = z + 1 if z != -1 else end
            _, p = uleb(p)
            _, p = sleb(p)
            if ver == 1:
                p += 1
            else:
                _, p = uleb(p)
            fde_enc = 0
            if "z" in aug and p <= end:
                aug_len, p = uleb(p)
                aug_end = min(p + (aug_len or 0), end)
                ai = aug.index("z") + 1
                while p < aug_end and ai < len(aug):
                    ch = aug[ai]
                    ai += 1
                    if ch == "L":
                        p += 1
                    elif ch == "P":
                        if p >= aug_end:
                            break
                        enc = data[p]
                        p += 1
                        _, np = decode_ptr(enc, p, False)
                        if np <= p or np > aug_end:
                            p = aug_end
                            break
                        p = np
                    elif ch == "R":
                        if p < aug_end:
                            fde_enc = data[p]
                            p += 1
                    elif ch == "S":
                        pass
                    else:
                        break
                p = aug_end
            cies[start] = fde_enc
        else:
            cie_off = (pos - cie_id) & 0xFFFFFFFF
            if cie_off in cies:
                p = pos + 4
                fde_enc = cies[cie_off]
                initial, p = decode_ptr(fde_enc, p, True)
                rng, _ = decode_ptr(fde_enc & 0x0F, p, False)
                if initial is not None and rng and rng > 0 \
                        and image.is_executable(initial):
                    ranges.append((initial, rng & 0xFFFFFFFFFFFFFFFF))
        pos = end
    # Drop duplicates while preserving address order.
    out: List[Tuple[int, int]] = []
    seen = set()
    for item in sorted(ranges):
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _load_raw(path: str, base: int = 0x1000, bits: int = 64, arch: str = "x64") -> Image:
    """Wrap a headerless blob as a single executable section."""
    with open(path, "rb") as f:
        blob = f.read()
    sec = Section(name=".raw", va=base, vsize=len(blob), raw_off=0,
                  raw_size=len(blob), data=blob, executable=True)
    return Image(path=path, fmt="RAW", bits=bits, arch=arch,
                 image_base=base, entry=base, sections=[sec], loader="raw")


def _require_x64(image: Image) -> Image:
    """Reject 32-bit and non-x86 containers before the x86-64 decompiler runs."""
    if image.bits != 64 or image.arch != "x64":
        raise UnsupportedFormat(
            f"only x86-64 binaries are supported (got {image.bits}-bit {image.arch} {image.fmt})")
    return image


def load(path: str, mode: str = "auto", base: int = 0x1000,
         bits: int = 64, arch: str = "x64", strict_pe: bool = False) -> Image:
    """mode: auto / pe / elf / raw"""
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    if mode in ("auto", "pe", "elf"):
        with open(path, "rb") as f:
            head = f.read(4)
        if mode in ("auto", "pe") and head[:2] == b"MZ":
            return _require_x64(_load_pe(path, strict=strict_pe))
        if mode in ("auto", "elf") and head == b"\x7fELF":
            return _require_x64(_load_elf(path))
        raise UnsupportedFormat(UNSUPPORTED_FORMAT)
    return _load_raw(path, base=base, bits=bits, arch=arch)
