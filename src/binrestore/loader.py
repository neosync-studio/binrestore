"""
binrestore.loader
=================
Normalise PE / ELF / raw binaries into a single `Image` object.

Key points:
    * Everything is addressed by virtual address (VA); a VA -> bytes map is
      maintained internally.
    * Symbol, import and export tables are preserved -- they are the cheapest
      source of readability later on.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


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
    imports: Dict[int, Import] = field(default_factory=dict)
    exports: Dict[int, str] = field(default_factory=dict)
    is_dll: bool = False
    subsystem: str = ""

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

    def name_at(self, va: int) -> Optional[str]:
        """Best known name for a VA: symbol, export or import."""
        if va in self.symbols:
            return self.symbols[va]
        if va in self.exports:
            return self.exports[va]
        if va in self.imports:
            return self.imports[va].name
        return None

    def va_to_offset(self, va: int) -> Optional[int]:
        """File offset backing a VA, or None when the VA has no file data."""
        s = self.section_of(va)
        if s is None:
            return None
        return s.raw_off + (va - s.va)

    def summary(self) -> str:
        """Multi-line description of the image, printed by `binrestore info`."""
        entry_name = self.name_at(self.entry)
        lines = [
            f"file       : {os.path.basename(self.path)}",
            f"format     : {self.fmt}  ({self.bits}-bit, {self.arch})",
            f"image base : 0x{self.image_base:x}",
            f"entry point: 0x{self.entry:x}" + (f"  ({entry_name})" if entry_name else ""),
            f"sections   : {len(self.sections)}",
            f"symbols    : {len(self.symbols)}",
            f"imports    : {len(self.imports)}",
            f"exports    : {len(self.exports)}",
        ]
        if self.subsystem:
            lines.append(f"subsystem  : {self.subsystem}")
        if self.is_dll:
            lines.append("type       : DLL")
        lines.append("")
        lines.append(f"{'name':<12}{'virtual addr':>18}{'virtual size':>14}{'raw offset':>14}  flags")
        for s in self.sections:
            perm = ("R" if not s.writable else "W") + ("X" if s.executable else " ")
            lines.append(
                f"{s.name:<12}{f'0x{s.va:x}':>18}{f'0x{s.vsize:x}':>14}"
                f"{f'0x{s.raw_off:x}':>14}  {perm}"
            )
        return "\n".join(lines)


def _load_pe(path: str) -> Image:
    """Parse a PE image: sections, imports, exports and symbols."""
    import pefile

    pe = pefile.PE(path, fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    magic = pe.OPTIONAL_HEADER.Magic
    bits = 64 if magic == 0x20B else 32
    arch = "x64" if bits == 64 else "x86"

    entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    entry = base + entry_rva

    sections: List[Section] = []
    for s in pe.sections:
        name = s.Name.decode("utf-8", "replace").rstrip("\x00")
        va = base + s.VirtualAddress
        exec_flag = bool(s.Characteristics & 0x20000000)
        sections.append(
            Section(
                name=name,
                va=va,
                vsize=s.Misc_VirtualSize,
                raw_off=s.PointerToRawData,
                raw_size=s.SizeOfRawData,
                data=bytes(s.get_data()),
                executable=exec_flag,
                writable=bool(s.Characteristics & 0x80000000),
            )
        )

    symbols: Dict[int, str] = {}
    imports: Dict[int, Import] = {}
    exports: Dict[int, str] = {}

    dll_name = ""
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry_desc in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry_desc.dll.decode("utf-8", "replace")
            for imp in entry_desc.imports:
                iname = (imp.name or b"").decode("utf-8", "replace")
                if not iname:
                    iname = f"ord_{imp.ordinal}"
                slot = imp.address
                if slot < base and slot >= 0x1000:
                    slot += base
                imports[slot] = Import(addr=slot, name=iname, dll=dll_name)

    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if sym.address:
                va = base + sym.address
                name = (sym.name or b"").decode("utf-8", "replace") or f"ord_{sym.ordinal}"
                exports[va] = name
                symbols.setdefault(va, name)

    subsystem = ""
    try:
        subsys_map = {2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 1: "NATIVE"}
        subsystem = subsys_map.get(pe.OPTIONAL_HEADER.Subsystem, "")
    except Exception:
        pass

    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    pe.close()

    return Image(
        path=path, fmt="PE", bits=bits, arch=arch,
        image_base=base, entry=entry, sections=sections,
        symbols=symbols, imports=imports, exports=exports,
        is_dll=is_dll, subsystem=subsystem,
    )


SHT_SYMTAB, SHT_DYNSYM = 2, 11
STT_FUNC = 2
SHF_EXECINSTR = 0x4


def _load_elf(path: str) -> Image:
    """Parse an ELF image by hand, so this path needs no dependency."""
    with open(path, "rb") as f:
        blob = f.read()

    if blob[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    ei_class = blob[4]
    ei_data = blob[5]
    bits = 64 if ei_class == 2 else 32
    endian = "<" if ei_data == 1 else ">"

    if bits == 64:
        e_entry, e_phoff, e_shoff = struct.unpack_from(endian + "QQQ", blob, 0x18)
        (e_machine,) = struct.unpack_from(endian + "H", blob, 0x12)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", blob, 0x3A)
    else:
        (e_entry,) = struct.unpack_from(endian + "I", blob, 0x18)
        e_phoff, e_shoff = struct.unpack_from(endian + "II", blob, 0x1C)
        (e_machine,) = struct.unpack_from(endian + "H", blob, 0x12)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", blob, 0x2E)

    arch = {0x3E: "x64", 0x03: "x86", 0xB7: "arm64", 0x28: "arm"}.get(e_machine, f"m{e_machine}")

    raw_sections: List[Tuple[int, int, int, int, int, int, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if bits == 64:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                endian + "IIQQQQ", blob, off
            )
            sh_link, sh_info = struct.unpack_from(endian + "II", blob, off + 0x28)
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                endian + "IIIIII", blob, off
            )
            sh_link, sh_info = struct.unpack_from(endian + "II", blob, off + 0x18)
        raw_sections.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link))

    shstr = b""
    if 0 <= e_shstrndx < len(raw_sections):
        off, size = raw_sections[e_shstrndx][4], raw_sections[e_shstrndx][5]
        shstr = blob[off:off + size]

    def sh_name_str(offset: int) -> str:
        """Resolve a section-name offset through the string table."""
        if not shstr or offset >= len(shstr):
            return ""
        end = shstr.find(b"\x00", offset)
        return shstr[offset:end if end != -1 else len(shstr)].decode("utf-8", "replace")

    sections: List[Section] = []
    for i, (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link) in \
            enumerate(raw_sections):
        if sh_type == 8:
            data = b""
        else:
            data = blob[sh_offset:sh_offset + sh_size]
        sections.append(
            Section(
                name=sh_name_str(sh_name) or f"sec_{i}",
                va=sh_addr, vsize=sh_size,
                raw_off=sh_offset, raw_size=sh_size,
                data=data,
                executable=bool(sh_flags & SHF_EXECINSTR),
                writable=bool(sh_flags & 0x1),
            )
        )

    symbols: Dict[int, str] = {}
    for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link in raw_sections:
        if sh_type not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        if not (0 <= sh_link < len(raw_sections)):
            continue
        strtab_off, strtab_size = raw_sections[sh_link][4], raw_sections[sh_link][5]
        strtab = blob[strtab_off:strtab_off + strtab_size]
        ent = 24 if bits == 64 else 16
        for j in range(0, sh_size - ent + 1, ent):
            if bits == 64:
                st_name, st_info, _st_other, _shndx, st_value, st_size = struct.unpack_from(
                    endian + "IBBHQQ", blob, sh_offset + j
                )
            else:
                st_name, st_value, st_size, st_info = struct.unpack_from(
                    endian + "IIIB", blob, sh_offset + j
                )
            stype = st_info & 0xF
            if stype != STT_FUNC or st_value == 0:
                continue
            if st_name < len(strtab):
                nm = strtab[st_name:strtab.find(b"\x00", st_name)].decode("utf-8", "replace")
                if nm:
                    symbols[st_value] = nm

    is_pie = abs(e_entry) < 0x10000
    return Image(
        path=path, fmt="ELF", bits=bits, arch=arch,
        image_base=0, entry=e_entry, sections=sections,
        symbols=symbols, imports={}, exports={},
        is_dll=(e_entry == 0), subsystem="PIE" if is_pie else "",
    )


def _load_raw(path: str, base: int = 0x1000, bits: int = 64, arch: str = "x64") -> Image:
    """Wrap a headerless blob as a single executable section."""
    with open(path, "rb") as f:
        blob = f.read()
    sec = Section(name=".raw", va=base, vsize=len(blob), raw_off=0,
                  raw_size=len(blob), data=blob, executable=True)
    return Image(path=path, fmt="RAW", bits=bits, arch=arch,
                 image_base=base, entry=base, sections=[sec])


UNSUPPORTED_FORMAT = ("Error: Unsupported file format. binrestore only supports "
                      "PE, ELF, and Raw binaries.")


class UnsupportedFormat(ValueError):
    """Raised when the header matches neither PE nor ELF in auto mode."""


def load(path: str, mode: str = "auto", base: int = 0x1000,
         bits: int = 64, arch: str = "x64") -> Image:
    """mode: auto / pe / elf / raw"""
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    if mode in ("auto", "pe", "elf"):
        with open(path, "rb") as f:
            head = f.read(4)
        if mode in ("auto", "pe") and head[:2] == b"MZ":
            return _load_pe(path)
        if mode in ("auto", "elf") and head == b"\x7fELF":
            return _load_elf(path)
        raise UnsupportedFormat(UNSUPPORTED_FORMAT)
    return _load_raw(path, base=base, bits=bits, arch=arch)
