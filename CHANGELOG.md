# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2026-12-11

### Added
- `src/binrestore/abi.py`: register tables for Win64 (`rcx, rdx, r8, r9`,
  `xmm0-3`) and SysV (`rdi, rsi, rdx, rcx, r8, r9`, `xmm0-7`), plus
  `--abi {auto,win64,sysv}` on `dec` for blobs the container cannot classify.
- ELF float arguments: an `xmm` register read before any write becomes a typed
  parameter, so `double half(double x)` recovers as `double half(double a1)`
  instead of an uninitialised `xmm0` local. Mixed `f(int, double)` recovers both
  slots; a float that precedes an integer argument stays the documented limit.
- Raw blobs vote per function: `rdi`/`rsi` read before a write means SysV,
  everything else keeps the Windows default, and `--abi` overrides the vote.
- `scripts/verify_abi.py` plus `samples/verify/abi_probe.c`: build the same
  source for `x86_64-linux-gnu` and `x86_64-windows-gnu`, then check all eight
  recovered signatures.

### Fixed
- `xor r, r` and `movq rsi, xmm0` no longer count as reads of their
  destination. The old check advertised a cleared register as argument (a
  three-instruction raw loop claimed four parameters) and missed real
  writes spelled with a mnemonic outside `WRITES_FIRST`.

### Known limitations
- Only register arguments are recovered; the fifth Win64 argument and the
  seventh SysV argument, which travel on the stack, still read as a stack slot.

## [0.3.1] - 2026-12-11

### Added
- Dead-store pruning: a backward liveness walk over the structured tree drops
  assignments no later statement can read, so `x = a1; x = 0;` keeps one line
  and locals that are never consumed disappear from the output.
- Cast collapsing for casts nested inside casts of the same width.
- PE import thunks are recognised even with an `endbr64` prefix or a
  rip-relative `jmp [rip + iat]`, and the stub takes the import's name, so a
  caller prints `imp_puts(...)` instead of `sub_1800289e0(...)`.
- `scripts/verify_recovery.py` plus `samples/verify/*.c`: compile each sample
  to a PE DLL, decompile it, and compare export count, libc calls, loop
  recovery and dead-local ratio.
- Loop conditions that read a variable the function never assigns now carry a
  `// [WARN] ... never assigned in this function` comment, so an unresolved
  register read is visible instead of silently defaulting to zero.

### Changed
- The selftest gained a dead-store regression sample and a defined-bound loop
  counter-example (33 checks total).

## [0.3.0] - 2026-12-11

### Added
- PE loader hardening: hand-written 40-byte section table parsing when `pefile`
  gives up, `SizeOfRawData` clamped to the file, missing section data zero-filled
  up to a cap, `.headers`/`.flat` synthesis, and a flat-image fallback when the
  NT header itself is unusable.
- ELF symbol support: every `SHT_SYMTAB`/`SHT_DYNSYM` parsed into names and
  sizes, `SHT_RELA`/`SHT_REL` relocations read, type 6/7 entries turned into
  GOT-slot imports, `.plt` stubs named after the slot they jump through.
- `PT_LOAD` fallback for ELF images whose section headers were stripped.
- Loader diagnostics: `Image.loader` (`pefile`, `pe-manual`, `pe-flat`,
  `elf-shdr`, `elf-phdr`, `raw`), `Image.relocs`, `Image.warnings`, and a
  `[Warning] loader: ...` line on stderr for each degradation.
- Regression cases for damaged PE headers and a synthetic ELF with `.dynsym`,
  `.rela.plt`, `.got.plt` and a PLT stub (31 selftest checks total).

### Changed
- A damaged header now reports `Error: damaged image header: ...` with exit
  code 3 instead of a traceback.

### Known Limitations
- Only x86-64 C-style binaries are supported.
- AVX, x87, MMX, SEH/C++ EH, and TLS are not modeled.
- No structural type recovery (structs, arrays, pointers are `uint64_t`).
- SysV floating-point arguments (ELF) are not recognized.
- ELF images without section headers keep their code but lose symbol names.
- Generated code requires GCC/Clang (no MSVC support due to `__int128`).

## [0.2.0-preview.1] - 2026-12-10

### Added
- First public preview release of `binrestore`.
- Full decompilation pipeline: `loader -> disasm -> lift -> cfg -> structurize -> emit`.
- Differential execution engine (`binrestore differ`) for bit-exact semantic verification at 64/32/16/8-bit widths.
- Support for dense `switch` jump tables (MSVC and Clang forms).
- Strict mode (`--strict`) and interactive mode for unmodeled instructions.
- Double-gated optional LLM pass (requires `BINRESTORE_ALLOW_REMOTE=1`).
- Packed SSE and scalar floating-point instruction lifting.
- Full CI pipeline (GitHub Actions) with Python 3.10 and 3.12.

### Known Limitations
- Only x86-64 C-style binaries are supported.
- AVX, x87, MMX, SEH/C++ EH, and TLS are not modeled.
- No structural type recovery (structs, arrays, pointers are `uint64_t`).
- SysV floating-point arguments (ELF) are not recognized (fixed in 0.3.2).
- Generated code requires GCC/Clang (no MSVC support due to `__int128`).

[0.3.2]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.3.2
[0.3.1]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.3.1
[0.3.0]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.3.0
[0.2.0-preview.1]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.2.0-preview.1
