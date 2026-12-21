# binrestore

> Status: Pro preview build v0.5.3.4. Research code, not a product.

Five disclaimers, ordered by how badly they can hurt you:

1. The scope is x86-64 C. Rust, C++ and Go binaries lose their runtime semantics
   (Result discriminants, panic paths, vtables, RTTI) before this tool sees them,
   so do not expect a working program back.
2. Anything outside the instruction model — AVX, AVX-512, MMX, exception
   handling, TLS — becomes a comment plus an unknown value. The output still
   compiles, and it is still wrong.
3. Optimised builds recover better than debug ones. The `-O0` short-circuit guard
   that jumps to the next instruction is currently lost, so a recovered condition
   can look clean and still be wrong.
4. ELF is second class: SysV floating point is only partially recovered;
   mixed signatures still rely on first-read ordering, and aggregate/vector
   parameters are not typed.
5. Readability is unfinished: heavy `goto`, duplicated expressions, no struct,
   array or pointer types. Bit-exactness is the promise. Beauty is not.

No warranty of any kind. Anything you intend to rely on has to be rebuilt and
compared against the original; `binrestore differ` exists for exactly that.

A from-scratch binary → pseudo-C decompiler in pure Python.

Point it at a PE, ELF or raw binary and it gives you compilable C-like code,
function boundaries, control flow graphs, call cross-references and strings —
using only
[capstone](https://github.com/capstone-engine/capstone) for instruction decoding.
No IDA, no Ghidra, no proprietary SDK.

> The point is not to replace IDA. The point is that you can read the whole
> pipeline in under 8k lines and change it.

This function was written as `int64_t d = a - b; return (uint64_t)(d < 0 ? -d : d);`.
The compiler emits two subtractions and picks between them with the flags of the
first one:

```
sub  rax, rdx        ; a - b, and the flags a naive model throws away
sub  rdx, rcx        ; b - a
cmovge rax, rdx      ; a >= b ? b - a : a - b
```

```
$ binrestore dec diff_corpus.dll --func c_absdiff
uint64_t c_absdiff(uint64_t a1, uint64_t a2) {
    return (int64_t)a2 >= (int64_t)a1 ? a2 - a1 : a1 - a2;
}
```

Reading it as "the result of `a - b` is negative" is wrong whenever the
subtraction overflows, and reading the flags off the second subtraction inverts
the branch. `binrestore differ` calls both versions on the same inputs and catches
both mistakes.

---

## Install

Requires Python 3.10+.

```powershell
git clone https://github.com/Neosync-Studio/binrestore.git
cd binrestore
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

`install.ps1` creates a local venv, installs `capstone` / `pefile` / `networkx`,
registers the `binrestore` command and runs the selftest.

On Linux/macOS:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
binrestore selftest
```

---

## Commands

| command | what it does |
|---------|--------------|
| `info` | sections, entry point, imports, exports |
| `funcs` | list discovered functions (address / size / instruction count) |
| `dis` | disassemble a range |
| `dec` | recover pseudo C for one function or a batch |
| `strings` | extract ASCII and UTF-16LE strings from data sections |
| `xref` | who references this address |
| `graph` | export the CFG as Graphviz dot |
| `differ` | call the decompiled functions and the original side by side, compare results |
| `selftest` | run the built-in regression samples |

An instruction the model cannot express never disappears silently. It stays in the
output as a comment, and the run reports the total on stderr:

```
$ binrestore dec avx.dll --func avx_add
void avx_add() {
    // [WARN] Unmodeled instruction: vmovups ymm0, ymmword ptr [rcx]
    // [WARN] Unmodeled instruction: vaddps ymm0, ymm0, ymmword ptr [rdx]
    // [WARN] Unmodeled instruction: vmovups ymmword ptr [r8], ymm0
    return;
}

[Warning] 3 unmodeled instructions found (e.g., at 0x180001004). Semantic accuracy may be degraded. Use --strict to abort on unknown instructions.
```

`--strict` turns the first hit into a hard stop, which is what a pipeline wants:

```
Error: Strict mode enabled. Unmodeled instruction 'vmovups' encountered at 0x180001004. Aborting.
```

`--interactive` is off by default and never prompts in a script: only when the flag
is given and one function carries ten or more unmodeled instructions does it ask
`[y/N]` before printing that function.

Argument registers follow the container: PE is Win64 (`rcx, rdx, r8, r9`), ELF
is SysV (`rdi, rsi, rdx, rcx, r8, r9`). A raw blob has no container, so each
function votes from the first argument register it reads, and `--abi` settles
the question outright:

```bash
binrestore dec dump.bin --mode raw --abi sysv --func entry
binrestore dec dump.bin --mode raw --abi-debug --func entry
```

The second form prints the vote totals and the stack evidence behind them, so a
misclassified function can be diagnosed without editing the detector. PE and
ELF signatures do not vote: their convention comes from the container.

A header that is neither `MZ` nor ELF is refused in auto mode:

```
Error: Unsupported file format. binrestore only supports PE, ELF, and Raw binaries.
```

Raw binaries still work, but only when you say so: `--mode raw`.

### Damaged images

A broken header does not end the run. The loader degrades in steps and reports
what it lost, so a salvaged image never passes for a clean one:

```
[Warning] loader: .text: raw size 0x99999 clamped to 0x200
[Warning] loader: header fallback: pefile found no sections
```

`info` prints which loader handled the file (`pefile`, `pe-manual`, `pe-flat`,
`elf-shdr`, `elf-phdr`, `raw`) next to the usual summary:

- `pe-manual` — the section table was unreadable or empty; the 40-byte entries
  were parsed by hand, missing files were zero-filled up to the limit.
- `pe-flat` — the NT header itself is unusable; the whole file is mapped as one
  executable blob at its base address.
- `elf-phdr` — section headers were stripped, so `PT_LOAD` segments become the
  sections and the symbol tables are gone.

There is one degradation the tool refuses to work around. When a section's file
data runs past the end of the file, the image is truncated: the missing code
bytes are zero, and decompiling them produces confident C for a function that
never existed. Every command stops instead:

```
error: damaged.exe is truncated: section data runs past the end of the file
       re-copy the file, or pass --ignore-truncated to decompile the salvaged image anyway
```

`--ignore-truncated` is the explicit way to say you know the image is short and
want the salvage output anyway. The mirror case is a PE whose own headers are
unusable: by default the whole file is mapped as one flat blob at `0x400000`
with a `headers unusable (...), mapped as flat image` warning, and `--strict-pe`
turns that salvage into a refusal with exit code 1.

### Typical session

```bash
# what is this file
binrestore info notepad.exe

# what functions are inside
binrestore funcs notepad.exe -n 30 --min-size 32

# decompile one function, keeping the raw instructions as comments
binrestore dec notepad.exe --func sub_140001cb4 --asm

# batch decompile into a folder
binrestore dec notepad.exe --all -n 20 --out out/notepad

# same function, Rust or Python syntax (C remains the default)
binrestore dec notepad.exe --func sub_140001cb4 --lang rust
binrestore dec notepad.exe --func sub_140001cb4 --lang py

# a single-function result ends with the direct globals it touches;
# read-only strings include their text, --no-refs hides the footer
binrestore dec notepad.exe --func sub_140001cb4

# opt-in: put the string text on the lines that use it
binrestore dec notepad.exe --func sub_140001cb4 --string-comments

# opt-in: fold single-write locals and constants into their uses
binrestore dec notepad.exe --func sub_140001cb4 --opt-copy-prop

# cap the decompilation time per function (seconds, 0 = unlimited);
# the same budget also bounds function discovery
binrestore dec notepad.exe --all --timeout 2

# a file that was cut short is refused; override to salvage it
binrestore dec damaged.exe --ignore-truncated

# refuse a PE whose headers cannot be parsed instead of mapping it flat
binrestore dec suspicious.dll --strict-pe

# strings, including the wide ones Windows actually uses
binrestore strings notepad.exe --min 6

# who calls this?
binrestore xref notepad.exe --addr 0x1400270f0

# direct global reads/writes (a data address scans automatically;
# --data forces the scan for a code address)
binrestore xref notepad.exe --addr 0x140027600

# control flow graph
binrestore graph notepad.exe --func sub_140001cb4
```

Raw binaries (shellcode, firmware slices, hand made samples) need a load base:

```bash
binrestore dec samples/loop.bin --mode raw --base 0x1000 --bits 64
```

---

## What it does well

- Function discovery with three fallbacks: symbol/export tables, recursive
  descent over call targets, prologue pattern scan. A stripped release build still
  yields most real function boundaries. `--timeout` arms a deadline inside the
  scan as well, so a huge text section cannot spend minutes there before the
  budget is first consulted.
- Condition recovery across block splits. Compilers routinely put the `cmp`
  in one block and the `jcc` in the next, and reuse one `cmp` for two branches
  (`cmp; ja L1; je L2`). Both shapes now produce real `if`s instead of comments.
  A merge point inherits the flags too, but only when every predecessor ends with
  the same `(cmp, carry, overflow)` state.
- Control flow recovery: basic blocks, dominators, natural loops (including
  one-block self loops), and `if / if-else / while / do-while` reconstruction.
- Expression folding: register shuffling disappears; `a * 2 + b` survives as
  an expression instead of five `mov`s.
- Loop variables: registers that are both written and read inside a loop are
  materialised as real variables, so the loop body is not empty.
- Tail calls and import thunks: `jmp [iat]` renders as
  `return __imp_name(...)` instead of an empty body.
- Virtual dispatch keeps its slot: `call qword ptr [rcx+0x10]` becomes
  `(*(a1 + 0x10))(a1)` with `// indirect call through a1 + 0x10`, so the call
  graph shows which slot was used instead of a bare `(*fn_ptr)`.
- Flags from memory-destination arithmetic: `add dword ptr [rbp-0x20], imm`
  followed by `js` reads the slot back, instead of dropping the condition.
- Comparisons keep their operand width and signedness: `cmp ecx, edx; jl`
  renders as `(int32_t)a1 < (int32_t)a2`, `ja` as `(uint32_t)a1 > (uint32_t)a2`
  — 64-bit parameters compared at 32 bits is the single most common silent lie.
- Division results: both halves land in the model, `div ecx` sets the
  quotient and the remainder, so `mov eax, edx` afterwards prints `a1 % 3`.
  `movsxd rax, ecx` sign-extends from 32 bits: `(int64_t)(int32_t)a1`.
- Scalar floating point: `cvtsi2sd / addsd / mulsd / sqrtsd / cvttsd2si` lift
  through a typed view of the XMM register:
  `*(double*)(&xmm0) = sqrt((double)(int32_t)a1);`. `ucomisd` compares doubles,
  `jp`/`jnp` become `__builtin_parity((uint8_t)(a - b))`, `bswap` and
  `movd`/`movq` GPR<->XMM lane moves are modelled too.
- Packed SSE: every lane-wise instruction lifts to a call named after
  itself — `cvtdq2pd` becomes `xmm0 = __v_cvtdq2pd(xmm1)`, `psrlq` becomes
  `xmm0 = __v_psrlq(xmm0, 8)`, `paddd` becomes `__v_paddd(xmm0, xmm1)`. The
  helper keeps the instruction's own operand order and exact lane semantics,
  so the data flow stays visible; see the helper table below.
- `mul`/`imul` write both halves: `mul ecx` leaves
  `rax = eax * ecx`, `rdx = __mulhi_u32(eax, ecx)`, which is what makes a
  following `mov eax, edx` readable instead of stale.
- Shift carry becomes a mask: `shr eax, 5; sbb eax, eax` is the compiler
  idiom for `-(bit)`, so CF is modelled as the bit that fell off the end and
  the pair prints as `-(a1 >> 4 & 1)`.
- Control words survive: `stmxcsr`/`ldmxcsr` and `fnstcw`/`fldcw` touch a
  `mxcsr` / `fpucw` pseudo register, so a save/restore round trip stays visible
  instead of being dropped.
- No lost initialisers: a store is only folded into the next store to the
  same slot when the second one does not read it, so `x = a; x = x + 5` keeps
  both lines.
- Inlining budget: values are inlined by substitution, so a chain such as
  `x = (x * 0x820) + (x >> 2)` doubles in size every iteration. Past 96 nodes
  the value is parked in a `t1`, `t2`, ... temporary. Without this one 477
  instruction hash loop in `shell32.dll` grew past 2^36 nodes and never finished.
- Stack slots, parameters, globals and import names are all recovered.
- Float arguments and returns: an `xmm` register read before it is written becomes
  a `float`/`double` parameter (Windows position rule: `xmmK` is argument `K + 1`),
  including in debug builds where the argument is spilled to the stack in the
  prologue, and a function whose last scalar write went to `xmm0` rather than `rax`
  returns `float`/`double` instead of an integer.
- Dense `switch`: an indirect jump through a jump table is followed to its targets
  (clang offsets from the table base, MSVC offsets from the module base with the
  table at a displacement) and printed as a `switch` over the case index, with the
  case bodies recovered instead of dropped.
- Instruction coverage: `lock`-prefixed atomics (`xadd`/`cmpxchg`/`and`/`dec`),
  `sbb`/`adc` borrow chains, overflow-flag branches (`jo`/`cmovo`), `bt`/`bts`,
  `cdq`/`cqo` sign extension, `movntps`-style non-temporal stores,
  `cpuid`/`rdtsc`/`xgetbv`, `int 0x29` and `rep movs`/`stos`/`lods` all become
  expressions or statements.
- Nothing is silently stale: an instruction that cannot be lifted still
  becomes a comment, and its destination is marked unknown (`unk_4011a3`), so
  later code cannot read the previous contents by accident.
- Direction flag: `rep movs`/`stos` honour `std`/`cld`, so a descending copy
  is rendered with the adjusted start pointer instead of a silent forward `memcpy`.
- Dead stores stay dead: a backward liveness walk drops an assignment no later
  statement can read, so `rcx = a1; rcx = 0;` prints as one line instead of two,
  and a local written once and never consumed never reaches the output.
- Undefined loop bounds are called out: when a `while`/`for` condition reads a
  variable that has no assignment before the loop, the line above the loop reads
  `// [WARN] r_rdi ... never assigned before the loop`, so a broken reaching
  definition is visible instead of being masked by the zero initialiser. A
  `do`/`while` is tested after its body, so assignments in that body do count.
- Arguments follow the ABI, not a guess: SysV `rdi`/`rsi` and Win64
  `rcx`/`rdx`/`r8`/`r9` become `a1..aN` when read before written, ELF float
  arguments arrive as typed parameters (`double half(double a1)`), and a raw
  blob is classified per function from weighted evidence -- argument reads plus
  Win64 home space, shadow space and stack-argument offsets -- with `--abi` as
  the manual override. For mixed SysV signatures the callee's first read order
  decides whether `xmm0` is `a1` or `a2`, so both `f(int, double)` and
  `f(double, int)` keep their parameter order; `--abi-debug` prints the vote
  breakdown when a raw function is classified wrongly.
- Stack arguments are recovered for frame-pointer functions and for leaf
  functions without a frame pointer: Win64 reads `[rbp+0x30]` and later slots
  as `a5`, `a6`, ...; SysV reads `[rbp+0x10]` after the register arguments.
  An `rsp`-only leaf is accepted only in its first 16 instructions and only
  while the entry/fallthrough instruction stream is linear; a slot reached
  across a branch is left as a local rather than guessed. A slot is promoted
  only when its first access is a read, so locals stay locals, and the type
  follows the access width (`uint8_t`/`uint16_t`/`uint32_t`/`uint64_t`,
  `float`/`double` for scalar SSE loads). SysV numbering is marked with a
  one-line heuristic note.
- Only x86-64 containers are accepted: a 32-bit PE/ELF, or an ARM ELF, is
  rejected at load time with `only x86-64 binaries are supported` instead of
  failing later inside the x86-64 lifter.
- Import thunks carry the import's name: a stub whose body is
  `jmp qword ptr [rip + iat]` (with or without `endbr64`) is named after the
  import, so callers print `imp_puts(...)` instead of `sub_1800289e0(...)`.
- Mangling is a display concern: `Image.symbols` keeps the raw name and stays
  the internal key, while `Image.display_symbols` decodes common Itanium,
  MSVC and Rust prefixes for presentation. A failed decode returns the raw
  name, so an unknown ABI never invents a symbol.
- Always valid C: when a construct cannot be structured it degrades to
  `label` + `goto` rather than inventing a branch that is not there.
- Damaged PE headers: section entries are parsed by hand when `pefile` gives up,
  oversized `SizeOfRawData` is clamped to the file, an empty section table still
  yields a usable image, and a header that cannot be parsed at all falls back to
  a flat mapping instead of an exception. Every degradation is a warning — except
  a section whose data lies past the end of the file, which is refused outright
  unless you pass `--ignore-truncated`, and a PE header that cannot be parsed at
  all, which is refused when `--strict-pe` is set.
- ELF tables: every `SHT_SYMTAB`/`SHT_DYNSYM` is parsed, functions get their
  real names and sizes, `SHT_RELA`/`SHT_REL` entries with type 6/7 turn GOT slots
  into imports, and each `.plt` stub is named after the slot it jumps through.
  A stripped `.so` decompiles with `imp_puts(...)` instead of `sub_1360`.

### Packed SSE helper names

The emitted code is pseudo-C, not something you compile with `<emmintrin.h>`, so
the helpers are named after the instruction they replace: `__v_<insn>` keeps the
instruction's own operand order and lane layout.

| helper | instruction | shape |
|---|---|---|
| `__v_cvtdq2pd(v)` | `cvtdq2pd` | 2 × int32 lanes → 2 × double |
| `__v_cvtdq2ps(v)` | `cvtdq2ps` | 4 × int32 → 4 × float |
| `__v_cvtpd2dq(v)` / `__v_cvttpd2dq(v)` | `cvtpd2dq` / `cvttpd2dq` | 2 × double → 2 × int32 |
| `__v_cvtpd2ps(v)` / `__v_cvtps2pd(v)` | `cvtpd2ps` / `cvtps2pd` | double ↔ float lanes |
| `__v_psrlq(v, n)` / `__v_psllq(v, n)` | `psrlq` / `psllq` | per-64-bit-lane shift |
| `__v_psrldq(v, n)` / `__v_pslldq(v, n)` | `psrldq` / `pslldq` | shift the whole register by n bytes |
| `__v_addps(v, w)` … `__v_divpd(v, w)` | `addps`…`divpd` | packed float arithmetic |
| `__v_paddd(v, w)` … `__v_psubq(v, w)` | `paddd`…`psubq` | packed integer arithmetic |
| `__v_movlhps(v, w)` / `__v_movhps(v, w)` | lane moves | low/high 64-bit lane moves |
| `__v_pextrb(v, n)` … `__v_pextrq(v, n)` | `pextrb`…`pextrq` | pull one lane out to a GPR, zero extended |

The XMM register itself is one `unsigned __int128` variable, so
`*(double*)(&xmm0)` is the scalar view of its low lane.

### Compiling the output

`dec --all --out DIR` writes one `.c` per function plus `binrestore_prelude.h`
(the helpers above) and `binrestore_globals.c` (storage for every global the
module touches). The files need C11 and the compiler's `__int128`, nothing else:

```
binrestore dec module.dll --all --out out
gcc -std=gnu11 -I out -c out/fn_0001.c            # add -lm when linking
```

`binrestore_globals.c` gives every referenced data global its own aligned byte
array (`extern unsigned char name[];` in the function files) and fills it from
the image: strings use their exact decoded bytes including the terminator;
other globals copy bytes from their section up to the next symbol in that
section (capped at 4096 bytes, or 256 bytes for the last symbol in a section),
with BSS tails zero-filled. A global's address is emitted as `&name`, and
loads/stores go through width-specific pointer views, so strings, constant
arrays, writable scalars and floating-point globals can round-trip instead of
being `uint64_t` zero placeholders. Imports and unmapped addresses keep an
8-byte zero placeholder. Relocated pointers stored inside data are not
relocated, each global is a separate copy rather than one shared section
image, and slices are capped; supply those bytes or pointer tables yourself
when they matter. A fixed-address load the lifter can resolve inside
`.rdata` / `.rodata` without crossing a relocation — an 8/16/32/64-bit scalar,
a 32/64-bit float constant (through `br_f32_bits` / `br_f64_bits`), an 80-bit
x87 constant (through `br_f80_bits`), or a 128-bit bitwise mask — is still
folded into the emitted expression. Rebuilt functions are code-equivalent, not
a full data reconstruction. Single-function output still shows the text of
read-only strings, either in the `referenced globals` footer or inline with
`--string-comments`.

With `--lang rust` or `--lang py`, `--out` writes `.rs`/`.py` files instead.
Those are structured pseudo-code: pointer arithmetic and casts keep the C
expressions, and no prelude/globals file is emitted. x87 is modelled for the C
backend only: neither language has an 80-bit float, so the other two keep the
`// [WARN] Unmodeled instruction:` comment rather than emit something that
compiles and computes a rounded-down answer.

A compile gate decompiles a binary and compiles every emitted file with
`-Wall -Wextra -Werror`; a warning counts as a failure on purpose. Four Windows
modules and two ELF shared objects, 4141 files, 0 failures:

| target | functions | files | failed | time |
|---|---|---|---|---|
| `msvcrt.dll` | 1520 | 1521 | 0 | 367 s |
| `ucrtbase.dll` | 1200 | 1201 | 0 | 290 s |
| `kernel32.dll` | 800 | 801 | 0 | 198 s |
| `advapi32.dll` | 600 | 601 | 0 | 149 s |
| ELF64 `.so` (zig, musl) | 6 | 7 | 0 | 2 s |
| ELF32 `.so` (zig, musl) | 9 | 10 | 0 | 3 s |

Two glibc binaries clear the same bar by hand: `dec /bin/ls --all` writes 177
files and `dec /bin/cat --all` writes 60, and every one of them compiles with
`-Wall -Wextra -Werror`. Before the reserved-name pass, five of the first and
two of the second did not.

The ELF pair is produced by the same compiler that runs the gate, so both
container formats the loader supports are covered by a real end-to-end build:

```
zig cc -target x86_64-linux-musl -O1 -shared -fPIC t.c -o t64.so
zig cc -target x86-linux-musl   -O1 -shared -fPIC t.c -o t32.so
python scripts/compile_gate.py t64.so t32.so -n 500
```

Reaching zero found fifteen real defects. They fall into six groups:

- names the C library owns. A definition or import called `sqrt`, `strspn`
  or `isalnum` clashes with the compiler's builtin, and `strspn(a, b, c)` — which
  the lifter produces whenever a third argument register is still live — is
  rejected outright ("too many arguments to function call"). Reserved names are
  emitted as `imp_strspn`; the original name stays in the file header. An ELF
  binary that really defines `vsprintf` hits the same wall, which is why the
  table now also covers the varargs half of `<stdio.h>` and `<wchar.h>`. That
  shortlist was still incomplete: `mempcpy`, `stpcpy` and `stpncpy` are builtins
  too, and a glibc binary that defines them failed with
  `-Wbuiltin-declaration-mismatch`. The names are no longer guessed — every
  symbol of glibc's `libc`, `libm` and `pthread` was declared as
  `unsigned long long NAME()` and the ones gcc answers that way were kept (512
  after normalisation) — and the same pass made a function that calls `setjmp`
  declare its locals `volatile`, which is the storage class `-Wclobbered` is
  asking for. `scripts/verify_compile_names.py` pins both.
- uninitialised locals. `uint64_t v5;` read on a path the analysis could not
  prove dead was a warning and undefined behaviour at once; locals start at zero.
  A function that calls `setjmp` needed the other half of the same story: a local
  written after the call and read after the `longjmp` back into it is what
  `-Wclobbered` reports, and `volatile` is the storage class that makes the
  reload real. `sub_de60` in `/bin/ls` was the only file failing on it.
- pending flags and layout. `sub rcx, rdx; jle L; add eax, 10; jmp M; L: jns M`
  is ordinary output for a two-way comparison. The `jns` reads the flags the
  `sub` set, but the arm above `L` ends in `jmp`, so `L` is not its fallthrough
  — and layout adjacency used to be enough to skip restoring the comparison,
  which left the `jns` as a dropped branch. For `a == b` the lifted code
  returned 101 where the binary returns 1. Fallthrough is decided by the
  terminator now, and the carried comparison keeps its width instead of
  inheriting the previous block's. This was the last three unmodeled
  instructions in `msvcrt.dll --all`.
- one width per slot. The analysis reads a register at whatever width the
  instruction asked for, so the same slot shows up as `uint32_t` and `uint64_t`
  in one function. A local is now declared at its widest use, not its first:
  a 64-bit comparison against a 32-bit declaration was "always false", and
  `uint32_t v; v << 32` is undefined in C and not the value the machine
  computed — the operand is widened instead. The same model fixed the
  `-Wint-to-pointer-cast` cases.
- literals. `0x8000000000000000` has no signed 64-bit type (`ull` suffix now
  says it on purpose), a constant above 2^64 is assembled from two halves, and
  a negative hand constant below `INT64_MIN` — the very common
  `0x7fffffffffffffff` mask, sign-extended — is printed as its two's-complement
  hex form instead of a decimal the compiler reads as unsigned.
- calls and spelling. `pshufd`/`pshuflw`/`pshufhw` take the immediate as
  part of the instruction, not as a third argument; a self-call has to match the
  prototype the file defines (short argument lists are padded, surplus dropped);
  a jump back to the function's own entry becomes infinite recursion, silenced in
  the prelude; an indirect call whose slot could not be named printed `fn_ptr`,
  an identifier nothing declares. And `a == b | c` is legal for `(a == b) | c` but
  every compiler flags the spelling, so comparisons nested under `&`/`|`/`^` are
  parenthesised — as is the cast the mixed-signedness rule inserts, because a
  cast binds to the first operand only.
- `palignr` at 16 bytes and above returned zero instead of the shifted
  destination bytes (`scripts/prelude_check.c` caught it).

The prelude also switches off a handful of mechanical diagnostics — unused label,
unused parameter, unused-but-set local, clang's `()` deprecation, infinite
recursion from a stub that jumps to itself, a store through a null pointer the
binary really performs. They are consequences of the register model, not
defects; nothing that points at a wrong value is silenced.

`scripts/prelude_check.c` is the other half of the gate: it compiles the real
prelude next to `<immintrin.h>` and compares the helpers with the instructions
they replace — packed integer arithmetic, lane shifts, shuffles, `palignr`,
every conversion, the high half of every multiply — 64 random rounds plus the
out-of-range and NaN cases. It prints `3013 checks, 0 mismatch(es)`.

## Measured output

Three Windows binaries, every function decompiled. The counts below include
thunks and bodies under 16 bytes, so they are larger than what `dec --all`
writes by default (289 / 233 / 1520 for these three):

| metric | notepad.exe (298) | winmm.dll (380) | msvcrt.dll (1652) |
|---|---|---|---|
| functions with statements | 100% | 100% | 100% |
| `if`/`while` recovered (no leftover blocks) | 82.2% | 83.2% | 75.0% |
| instructions kept only as `// asm:` comments | 0 lines | 0 lines | 3 lines |
| alias/noise conditions (`x != x`) | 0 | 0 | 0 |
| `goto` lines | 686 | 1 724 | 11 830 |
| C lines | 15 553 | 19 519 | 138 633 |
| decompile time | 1.2 s | 1.6 s | 12.6 s |

The msvcrt run is the interesting one: 1652 functions, 138 360 lines of output and
three comments left, all of them conditional jumps whose flags are set in a
different block (`jns`, `jle`) or a `sbb` without a known borrow. One round ago
the same run produced 280 comments, almost all of them SSE.

That whole table is PE. The same command on a glibc ELF binary is not enforced
the same way, and the `// asm:` column does not show it: an instruction the
lifter has no model for prints as `// [WARN] Unmodeled instruction:` and is
tallied on stderr instead. `binrestore dec /bin/ls --all` and
`/bin/cat --all` currently report no unmodeled instructions across their 176 and
59 functions; that is a result for those two binaries, not a coverage claim.
Read the zero column as "the integer, SSE and x87 subset of the binaries that
were measured".

The `goto` column is the honest cost of that last point. Every edge the
structurer cannot express as an `if` or a loop is written out, because silently
dropping an edge produced code that was shorter, prettier and wrong. What the
pass does control is the noise around it: `goto L` on the line before `L:` is
folded away, consecutive jumps to the same label become one `||` chain, and a
`return;` at the end of a body no longer repeats the epilogue's own.

The same input produces the same output, byte for byte. That is not free: the
register set, the merge points and the declaration list are all naturally
unordered, and iterating any of them straight printed the prologue assignments
in a different order on every run. Every such loop now sorts on something total
(argument index, stack offset, name), and the 298 functions of notepad.exe hash
identically under four different `PYTHONHASHSEED` values.

A stress run over the first 600 functions of `kernel32.dll` now produces a
single comment, and 1200 of `shell32.dll` five. The `shell32` number is only
reachable because of the inlining budget: before it, one unrolled hash loop
made the whole run exceed ten minutes.

## Differential execution

Compiling the output proves the types line up. It does not prove the arithmetic
is right, and for a long time a wrong `jl` or a mis-modelled `sub` compiled
perfectly. `binrestore differ` closes that gap: it takes the decompiled body and
the original binary, calls both on the same inputs, and compares the results.

It needs a C compiler on the machine. Any of `gcc`, `clang`, `cc` or MSVC works;
if you have none, `pip install ziglang` is enough (the wheel is about 100 MB) — the tool finds it through the
interpreter it runs under, no PATH setup. The same goes for `scripts/compile_gate.py`.

```bash
zig cc -target x86_64-windows-gnu -O1 -shared -o out/diff_corpus.dll scripts/diff_corpus.c
binrestore differ out/diff_corpus.dll -n 0 --rounds 64
```

The first line needs any x86_64 C compiler; `scripts/build_corpus.py` finds one for
you and does the same thing.

```
screen  : 11 eligible, 669 skipped
          memory 224, vector 188, call 126, string op 75, not exported 24, indirect call 23, global 8, global write 1
run     : 11 functions x 64 rounds, 6.4s
          exact 64-bit agree : 11
          disagree           : 0
          skipped            : 0
OK: 11 function(s), 11 exact, 0 mismatch(es), 0 skipped
```

A budget that both sides blow past is not a disagreement. When a random 64-bit
argument sends a loop through a range nobody can finish, the original is just as
slow as the recovered code, so running the original alone over the same inputs
decides which case it is. Only one-sided slowness counts against the lift:

```
[SKIP] function d_rec timeout on both sides (0x13a0)
[SKIP] function d_tail timeout on both sides (0x13d0)

OK: 7 function(s), 5 exact, 0 mismatch(es), 2 skipped
```

Add `--explain` to see which functions the screen dropped and why. Each row is one
function, with every reason that applied, so a single glance tells you whether the
corpus is too small or the code is simply not blind-callable:

```
screen  : 1 eligible, 617 skipped
          memory 251, call 189, vector 90, global 69, indirect call 12, not exported 6
skipped :
          0x180001000 scope_shadow_1             692 bytes  call, global
          0x1800012c0 scope_shadow_2             987 bytes  call, global
```

Unoptimised code trips this screen often: the stack-protector read of the guard and
the out-of-line probe call are both `global` and `call`, and both are legal C the
harness cannot model. Build the corpus with `-O2` (and without sanitizers) when you
want coverage rather than exactness.

What gets tested. Only functions that can be called blind: no arguments that
are pointers, no memory the harness has to model. The screen runs at the
instruction level, not on the lifted IR, because inlining hides memory accesses —
`__AdjustPointer` reads `[rdx]` in an instruction that disappears into a plain
assignment, and the IR-only screen happily called it with a fake pointer and took
the process down. Rejected: `call` / indirect call / tail call, string
instructions, any memory operand that is not stack-relative, indexed RIP tables,
`xmm`/`ymm`/`mm`/`k` registers. Stack slots are fine, `lea` is not a dereference.
A second pass over the IR drops anything that writes a global, and asks for
division to steer away from zero.

Why four widths. The prototype is a guess: `uint64_t f(uint64_t, ...)`. A
function that returns `int` leaves the high half of `rax` undefined, so a 64-bit
compare would fail on garbage. Every function is therefore compared at 64, 32,
16 and 8 bits and reported as exact only when all four agree across all rounds.

Isolation. Each function gets its own subprocess
(`python -m binrestore.diffexec --worker job.json`). A wrong prototype that
segfaults costs one function, not the run. A timeout is settled by a second
subprocess that runs the original alone: if it overruns the same budget, the
function is skipped rather than counted as a mismatch. The worker also checks a
`time.monotonic()` deadline between rounds, and a parent watchdog kills the
whole process tree (`taskkill /PID <pid> /T /F` on Windows) when a worker
overruns; a timeout comes back as a structured status rather than a hang.

Skips carry a reason. `original_unprobeable` means the original side faulted on
a probe argument (a pointer-taking function such as `atol`), so there is
nothing to compare; `known_unmodeled` means the function reads an SSE/x87 status
word the lifter keeps as a placeholder (`stmxcsr`, `fnstcw`); `undefined_return`
means no instruction writes `rax`, so a bare `ret` hands back the caller's stale
register.

Name collisions. Exports collide with the C runtime the harness links
against — `fpreset` clashes with mingw's `CRT_fp10.obj`. Such a symbol is
renamed to `br_g_<addr>` throughout the emitted definition, so the harness keeps
its own `fpreset`.

Padding. `nop` and its multi-byte forms are alignment filler, not memory reads.
The instruction screen skips them, which is what lets an alignment-padded loop
stay eligible.

The corpus is `scripts/diff_corpus.c`: eighteen hand-written integer functions
covering `switch`, nested `if`, `do/while`, rotates, mixed widths, `div`/`mul`
pairs and sign extension. It earned its place. Every defect below was found by
it and by nothing else:

| what the differential run caught | where |
|---|---|
| 64-bit `jl`/`jge` lifted as unsigned | `lift._as_width` |
| `sub` followed by a relational `cmov` modelled on the result, not the operands | `lift._track_carry` |
| values lost at merge points — `abs`, `divmod`, `gcd` returned 0 | `lift._merge_regs` |
| `div`/`mul` implicit writes dropped once the register was materialised | `lift._store_reg_value` |
| quotient and remainder overwriting each other's inputs | `lift` div pinning |
| `mov r8, rdx` then `xor edx, edx` zeroing the divisor | `lift._snapshot_dependents` |
| `rol`/`ror` lifted as plain shifts | `lift` rotate handling |
| 8/16-bit writes not truncating the rest of the register | `lift._store_partial` |
| variable shift counts not masked to the width | `lift` shift masking |

The honest limit: a function that touches memory cannot be tested this way, and
that is most of a real module. On `msvcrt.dll` eleven functions qualify, on
`ucrtbase.dll` eleven, on `kernel32.dll` three. The ones that do qualify are
checked properly, which is more than a compile gate ever says.


## Long-running commands

`scripts/watchdog.py` wraps a long verification or compile job. Every
`--interval` seconds (600 by default) it checks that the child is still alive
and that its stdout/stderr grew since the previous check. New output prints
`[WATCHDOG] still running ...` and raises an English popup, `Still running,
please do not close.` A full interval with no output is treated as stuck: the
whole process tree is killed (`taskkill /PID <pid> /T /F` on Windows,
`SIGKILL` to the process group elsewhere), a timeout line is printed, and the
exit status is 124.

```
python scripts/watchdog.py --interval 600 -- python scripts/compile_gate.py libc.so.6 -n 3000
python scripts/watchdog.py --no-popup --report out/watch.json -- python -m binrestore dec module.dll --all
```

`--no-popup` suppresses the desktop popup for CI and tests; `--report PATH`
writes `{status, returncode|reason, interval, elapsed, pid}` as JSON. On
Windows the popup is a message box; Linux uses `notify-send` or `zenity` when
installed. `scripts/verify_watchdog.py` covers chatty, silent,
output-then-silent and early-exit children.

`--stall-timeout SECONDS` adds an immediate silence limit independent of the
heartbeat interval. The watchdog polls every few hundredths of a second and,
as soon as the child has produced no output for that long, prints
`[WATCHDOG] stalled: ... stopping immediately`, kills the process tree, writes
`{"status": "timeout", "reason": "stalled_no_output", "stopped": true}` to the
report, and exits 124. Unlike `--interval`, it does not wait for the next
heartbeat tick.

`dec` also has an in-process progress watchdog. `--stall-timeout SECONDS`
(default 120, `0` disables) is fed by discovery, lifting, structuring, naming
and emit; if none of those makes progress for the whole budget, a background
monitor prints `[STALL] no progress for ... during <phase>; stopping
immediately`, optionally writes diagnostics to `--stall-report PATH`, and
exits 124. This catches a stage that spins without printing anything, even
when stdout is silent. `scripts/verify_progress_watchdog.py` checks the direct
API and a real CLI stall.

## Exit codes

`binrestore` returns `0` on success, `1` when an operation fails (truncated image
without `--ignore-truncated`, `--strict-pe` rejection, function not found, discovery
timeout, `MemoryError`, `selftest` failure, `differ` mismatch), `2` for usage,
path or format errors (bad arguments, unsupported format, missing file, `--llm`
without permission or key), `3` for a damaged image header or a failed `--llm`
pass, `4` when `--strict` meets an unmodeled instruction, `6` when
`--strict-code-map` finds anything, `124` when `dec --stall-timeout` detects a
run with no progress, and `130` on Ctrl-C. `differ` reports
per-function `ok` / `skip` / `timeout` / `error` / `crash` statuses in its table
and JSON output. `scripts/watchdog.py` passes the child's exit code through and
returns `124` when a whole interval produced no output.

The full tables, including `differ` statuses and verify script conventions, are
in [`docs/exit-codes.md`](docs/exit-codes.md) and
[`docs/exit-codes.zh-CN.md`](docs/exit-codes.zh-CN.md).

## What it cannot do

- Recover original identifier names, comments or macros — they are gone at compile time.
- Undo optimisation (inlining, loop unrolling, instruction scheduling) exactly.
- Recover flags that are set in one block and tested in a block with several
  predecessors — the merge keeps agreed flag state, but a `jcc` whose flags came
  from a distant block still prints as a comment.
- `scas`/`cmps` string compares stay as comments because their flags feed the next `jcc`.
- Model jump-table `switch` cases whose table base cannot be proven, SEH and
  C++ exception tables, and TLS callbacks.
- Recover ELF symbol names when the section headers were stripped; the
  `PT_LOAD` fallback keeps the code addressable but not the names.
- Cover a real glibc ELF binary as cleanly as a PE one. The zero-comment column
  above is a Windows result. x87 is modelled now: `/bin/ls --all` and
  `/bin/cat --all` leave no unmodeled instructions across their 176 and 59
  functions, and `scripts/verify_x87.py` pins the semantics by running the
  lifted code against the original over 348 argument sets. The status-word
  compare (`fcom` / `fcomp` + `fnstsw` + `sahf`) and `fcmov*` are modeled; what
  remains deliberate is `fistp` being assumed to run under a "round toward
  zero" control word, which is what compilers set before a C cast and not what
  a program that selects another rounding mode gets. `--strict` still turns any
  remaining gap into a refusal, which is why it is not the default.
- See through packers, OLLVM obfuscation or VMProtect virtualisation — unpack first.
- Full ARM64 semantics (ARM64 currently gets basic disassembly only).
- MSVC cannot build the output: the register bucket is `unsigned __int128`.
  Use GCC or Clang, and compile as C11/C17 — C23 reads `()` as `(void)` and
  rejects the calls whose argument count is unknown.
- Differential execution only covers pure integer functions. Anything that
  dereferences a pointer has no memory model in the harness, so most of a real
  module is screened out before it is ever compared.

One binary maps to infinitely many sources; every tool, including IDA, can only
return one plausible functionally-equivalent form.

---

## Pipeline

```
file -> loader -> funcs -> cfg -> lift -> structurize -> opt -> naming -> render -> C / Rust / Python
```

1. loader — PE via `pefile` with two hand-written fallbacks (manual section
   table, flat mapping), ELF hand-parsed (zero dependency) including symbols,
   relocations and PLT stubs; everything normalised to virtual addresses and
   every degradation recorded as a warning.
2. funcs — function discovery, strongest evidence first.
3. cfg — block splitting, edges, dominator sets, back edges.
4. lift — approximate SSA over registers; only memory writes emit statements;
   `cmp`/`test` become pending conditions consumed by the next `jcc`; argument
   registers come from the container's ABI (`.abi`) or, for raw blobs, from a
   per-function vote on which argument register is read first.
5. structurize — rebuild `if` / `else` / `while`; the join of two arms is the
   first block both can reach, tried a few candidates deep before falling back to
   an explicit jump, because a shape it cannot prove is kept as `goto` rather
   than guessed away.
6. opt — dead-store liveness over the structured tree, plus cast collapsing;
   anything whose address escaped, or whose value feeds a call, is kept.
7. naming + render — number stack slots, name functions, then print through
   `lang.BaseEmitter`. `CEmitter` keeps the frozen C output apart from read-only
   string display names; `RustEmitter` and `PythonEmitter` change only type names,
   keywords and function syntax. `--lang` selects the printer; the IR and every
   analysis pass are unchanged.

`binrestore differ` reuses that same pipeline for the export list, then compares
the result against the binary in a subprocess per function.

`docs/architecture.md` has the long version: why perfect recovery is impossible,
the exact folding and materialisation rules, and where each heuristic breaks.

---

## Optional LLM pass

Lifting gives you `v1 / v2 / r_rax`. If you want semantic names and comments:

```bash
export BINRESTORE_ALLOW_REMOTE=1
export BINRESTORE_API_KEY="sk-..."
export BINRESTORE_API_BASE="https://api.deepseek.com/v1"   # optional
export BINRESTORE_MODEL="deepseek-chat"                     # optional

binrestore dec target.exe --func sub_140001cb4 --llm
```

The model is only allowed to rename and comment. Control flow and arithmetic must
stay untouched - review its output before trusting it.

The pass is gated twice on purpose: a key alone does nothing. `--llm` without
`BINRESTORE_ALLOW_REMOTE=1` exits with an error instead of quietly uploading the
recovered code of your binary to someone else's endpoint.

---

## Layout

```
binrestore/
├── install.ps1            one-shot setup (Windows)
├── test_run.py            run one binary through the CLI, full transcript
├── src/binrestore/
│   ├── loader.py          PE / ELF / raw image loading
│   ├── disasm.py          capstone wrapper, register canonicalisation
│   ├── funcs.py           function discovery
│   ├── abi.py             Win64 / SysV argument registers
│   ├── cfg.py             basic blocks, dominators, loops
│   ├── ir.py              expression / statement IR
│   ├── storage.py         data ranges, materialized bytes and global aliases
│   ├── lift.py            instruction -> IR (the core)
│   ├── structurize.py     control flow structuring
│   ├── diffexec.py        differential execution against the original binary
│   ├── naming.py          naming + optional LLM pass
│   ├── opt.py             dead-store pruning and cast collapsing
│   ├── demangle.py        display-only Itanium / MSVC / Rust names
│   ├── emit.py            frozen IR -> C printer
│   ├── lang.py            BaseEmitter + C / Rust / Python adapters
│   ├── pipeline.py        wiring
│   ├── progress.py        cooperative progress watchdog and [STALL] stop
│   ├── cli.py             command line
│   └── selftest.py        built-in regression samples
├── docs/                  architecture, exit codes and reference notes (EN + ZH)
├── examples/              reference output, diffed before every release
├── samples/               hand assembled test binaries
├── samples/verify/        C sources rebuilt and compared by verify_recovery.py
├── scripts/audit.py       quality metrics over a whole binary
├── scripts/audit_calls.py find functions whose emitted text lost a call
├── scripts/build_corpus.py  compile scripts/diff_corpus.c for `differ`
├── scripts/compile_gate.py  decompile + compile every function, report failures
├── scripts/watchdog.py    check a long command every interval; quiet means stuck
├── scripts/verify_watchdog.py  test heartbeat, immediate stall kill and report
├── scripts/verify_progress_watchdog.py  test dec --stall-timeout and [STALL] report
├── scripts/verify_recovery.py  compile samples/verify, decompile, compare both sides
├── scripts/verify_abi.py  build one probe as ELF and PE, check both signatures
├── scripts/verify_stack.py  check Win64/SysV stack slots at -O0 and -O2,
│                            widths, locals, leaf branches and float slots
├── scripts/verify_switch.py compile dense switches at -O0 and require
│                            structured Switch nodes with cases 0 through 9;
│                            sparse cases and read-only data tables stay if/load;
│                            single-block cases are inlined with break
├── scripts/verify_display_globals.py  check read-only string names and
│                            globals-file declaration consistency
├── scripts/verify_data_xref.py  check direct global reads/writes, CLI
│                            xref data-address scan and dec ref footer
├── scripts/verify_global_pointers.py  global pointer materialization,
│                            interior pointers and alias rendering (PE)
├── scripts/verify_elf_global_pointers.py  the same pointer paths on ELF
├── scripts/verify_merge_mem.py  memory reads through merged base registers
├── scripts/verify_div_neg.py  signed/unsigned division at O0/O1, including
│                            negative constant divisors
├── scripts/diff_corpus.c  18 integer functions used by `differ`
├── scripts/regen_examples.py  rewrite examples/*.c from the system binaries
├── scripts/smoke.py       run every subcommand once
└── out/                   decompiler output (gitignored)
```

## Extending it

| goal | where to change |
|------|-----------------|
| support more x86 instructions | `lift.py` → `_handle_compute` |
| better `switch` recovery | `structurize.py` → add cmp/je chain detection |
| ARM64 semantics | `lift.py` → architecture-specific handlers |
| different output language | `lang.py`; add a `BaseEmitter` subclass and keep `emit.py` frozen |

`ir.py` is the stable seam: as long as `Insn` and `Expr`/`Stmt` keep their shape,
the stages can be replaced independently.

## Code style

Everything in `src/` and `scripts/` follows the same three rules, so a reader can
open any file and know where to look:

1. Every module starts with a banner. The first string in the file is a title,
   a `====` underline, then a paragraph saying what the module owns and what it
   deliberately does not do:

   ```python
   """
   Control flow structuring
   ========================
   Turns the flattened CFG produced by `lift` back into nested if/while/switch.
   ...
   """
   ```

2. Every function has a docstring. Most are one line. Where the code looks
   arbitrary, the docstring explains the decision instead of the mechanics — why
   the budget is not refunded, why a join candidate is tried twice, why a width is
   widened to 64 bits.

3. Inline comments are deliberately rare. Anything worth saying lives in the banner
   or in a docstring, so the code itself is uninterrupted and a diff never argues about
   comment text. Wording is English only, with no CJK anywhere in src/ or scripts/.

Output is byte-for-byte reproducible — same binary and same options give the same
file, independent of `PYTHONHASHSEED` — so `examples/` diffs stay meaningful.

---

## Legal

Use this only on binaries you own or are authorised to analyse: your own builds,
open source software, CTF challenges, malware samples under a lab policy.

Reverse engineering commercial software, bypassing licence checks or breaking
protection measures is illegal in many jurisdictions. This project does not
support those uses.

## Licence

MIT — see [LICENSE](LICENSE).

