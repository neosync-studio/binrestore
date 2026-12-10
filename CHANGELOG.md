# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
- SysV floating-point arguments (ELF) are not recognized.
- Generated code requires GCC/Clang (no MSVC support due to `__int128`).

[0.2.0-preview.1]: https://github.com/Neosync-Studio/binrestore/releases/tag/v0.2.0-preview.1
