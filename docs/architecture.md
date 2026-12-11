# How binrestore works

Written for people who want to change the code, not just run it. It explains
what the pipeline assumes, why each heuristic exists, and exactly where the
assumptions break.

---

## 1. Why "perfect" recovery is impossible

Compilation is a lossy mapping:

```
source  --(lexer/parser)-->  AST  --(optimiser)-->  IR  --(codegen)-->  machine code
```

Every stage throws information away:

| lost at | what disappears |
|---------|-----------------|
| parsing | comments, identifier names, macros, formatting |
| type checking | struct/union layout intent, `typedef` chains, const-ness |
| optimisation | inlined bodies, unrolled loops, dead branches, reordered stores |
| codegen | the distinction between `a+b` and `lea eax,[rax+rbx]` |

`lea eax, [rcx+rcx]` could be `x*2`, `x+x`, or `arr[i]` where the address
computation was folded. All three produce byte-identical code. A decompiler must
pick one; it picks the syntactically simplest and is sometimes wrong. This is
structural ambiguity, not a bug that better engineering removes.

So the goal is not the original source. It is a readable, editable, semantically close form — something you can rename, annotate and reason about.

Consequence for this project: emit output that is always valid C, and prefer
`goto` over inventing a branch that the binary does not contain.

---

## 2. Loader

Every backend normalises to virtual addresses, because that is what branch
targets and relocation entries use.

- PE: `pefile` for headers, imports, exports, sections, image base.
  Instruction bytes for a VA are located via the section table.
- ELF: parsed by hand (no `pyelftools`) — program headers, `.text` / `.rodata`
  sections, `DT_*` dynamic entries, PLT stubs so `call plt` gets a name.
- raw: caller supplies `--base` and `--bits`.

`Image.read(va, n)` returns whatever bytes actually exist, even a short tail.
Requiring the full `n` bytes would silently truncate disassembly at buffer edges.

---

## 3. Function discovery (`funcs.py`)

Ordered by evidence strength:

1. Symbols / exports — exact, when the binary is not stripped.
2. Recursive descent — follow every direct `call rel32` target, breadth first,
   skipping addresses already claimed by a function.
3. Prologue scan — `push rbp; mov rbp,rsp`, `sub rsp,N`, `endbr64`, hot/cold
   thunks. Recovers entry points that are only reachable via vtables or data
   pointers.

Two guards keep a single function from swallowing the whole image:

- a `jmp` further than a threshold is treated as a tail call, not a fall-through
  jump, so it does not extend the body;
- walking stops when it reaches another known symbol start, so a cold block
  placed after `ret` cannot decode into and hide the next function;
- a hard cap of 3000 instructions per function.

Known limit: indirect calls (`call rax`) and jump-table targets are not followed,
so C++ virtual functions and `switch` cases can appear as unreached code.

---

## 4. Control flow graph (`cfg.py`)

Leaders are: entry, every branch target, every instruction after a branch.
Edges are taken / not-taken / fall-through / call. From there:

- dominators — iterative dataflow over reverse post-order;
- back edges — `u -> v` where `v` dominates `u`; the natural loop is
  `{v} ∪ {nodes that reach u without leaving the loop}`;
- join points — the first common successor after a conditional branch.

The structured emitter works on block ids, never on raw addresses. Mixing the
two numbering schemes is the classic source of "empty function" output.

---

## 5. Lifting (`lift.py`)

Approximate SSA over registers, plus a shadow memory model for stack slots.

Rules:

- `mov dst, src` sets `dst`'s expression; no statement is emitted.
- Arithmetic (`add/sub/inc/dec/shl/sar/and/or/xor/neg/not/imul/lea`) folds into
  expressions. Register shuffling therefore disappears from the output.
- Instruction prefixes are folded into the mnemonic by capstone (`lock xadd`,
  `bnd jmp`), so the mnemonic is normalised once before dispatch.
- `lock`-prefixed instructions lift like their unprefixed form, plus the shared
  value they hand back: `lock xadd` snapshots the old memory value, and
  `lock cmpxchg` keeps the documented "rax ends up with the old value" behaviour.
- SSE/AVX scalar forms (`movsd`/`movss`/`addsd`/`ucomisd`/...) read and write the
  XMM register through a `double`/`float` view; `movaps`/`movups`/`movq` copy the
  whole 128-bit bucket. Packed (lane-wise) forms are described below.
- `mul` / `imul` (one operand) write both halves: `rax` gets the low part and
  `rdx` gets `__mulhi_u32/u64` (or the `s` variant), so a later `mov eax, edx`
  no longer reads a stale register.
- `cdq` / `cqo` / `cdqe` / `cwde` are lifted as sign extensions, and `div`/`idiv`
  consume the `rdx:rax` dividend. When `cdq` immediately precedes the `idiv`
  the pair is divided as the sign extension itself, which keeps the output to
  `(int64_t)(int32_t)a1 % 5` instead of a rebuild-and-cast mess.
- `cpuid` / `rdtsc` / `xgetbv` produce opaque values (`cpuid_eax_140024690`) so
  stale register contents are not propagated past them.
- Only a memory write (`mov [mem], v`, `push`, `stos*`) emits a statement —
  that is the only point where a value escapes the register file.
- `cmp a,b` / `test a,b` only record a pending condition; the following `jcc`
  consumes it. This keeps `if (x > 10)` instead of a boolean variable.
- `test rax,rax` becomes `rax & rax`, then folds via `x & x -> x`, so a call is
  printed once instead of twice.

### XMM registers and packed SSE

An XMM register is one storage object of type `unsigned __int128`. Scalar
instructions address its low lane through a pointer view
(`*(double*)(&xmm0)`), which is why `addsd`/`sqrtsd`/`cvtsi2sd` chains read
naturally. Packed instructions have no lane types in the IR, so each of them
lifts to a call named after the instruction, keeping its operand order:

```c
xmm0 = __v_cvtdq2pd(xmm1);     // 2 x int32 -> 2 x double
xmm0 = __v_psrlq(xmm0, 8);     // per-64-bit-lane right shift
xmm0 = __v_paddd(xmm0, xmm1);  // 4 x int32 add
```

This replaced an earlier behaviour that was worse than a comment: `addps` was
folded as `xmm0 = xmm0 + xmm1` on the raw bit bucket, i.e. an integer add of two
float pairs, with nothing in the output saying so.

Three consequences worth knowing:

- writes to an XMM register always become a statement (`xmm0 = ...`), because
  reads go through the bucket and a value that only lived in the register table
  would otherwise be replaced by the bucket on the next read;
- instructions that cannot be modelled (e.g. `movhps [mem], xmm`, storing only
  the high lane) still become `// asm:` — but the destination is marked unknown
  (`unk_4011a3`) so no later read picks up the previous contents;
- `stmxcsr`/`ldmxcsr`, `fnstcw`/`fldcw` read and write a `mxcsr` / `fpucw`
  pseudo register, so a save/restore pair stays visible.

### Loop-carried registers

Straight-line symbolic execution produces nothing for a loop body: the
registers are still in flight when the back edge is reached, so no memory write
ever happens and the body looks empty.

Fix is a two-pass lift per loop:

1. count every register read and written per block;
2. a register in `written ∩ read` inside the loop head's natural loop is a
   loop-carried variable; materialise it as `r_rcx`.

The loop sample then lifts to:

```c
r_rax = 0;
r_rcx = 0;
while (r_rcx < rdi) {
    r_rax = r_rax + r_rcx;
    r_rcx = r_rcx + 1;
}
```

### Tail calls and import thunks

A `jmp` that leaves the function body is a tail call, not a control-flow edge:

```
jmp qword ptr [rip + iat]   ->   return __imp_timeEndPeriod(a1);
```

A thunk that forwards its own namesake is printed with the `__imp_` prefix so the
name does not appear to call itself. Without this, 148 of the 380 functions in
winmm came out as `void timeEndPeriod(void) { }` — an empty body that hides the
fact that it forwards to an imported API.

When a call statement sits in one block but its result is returned from another
(a loop that returns the last call), the result is promoted into a register
variable: the call stays inside the loop, the `return` reads `r_rax`.

### Cross-block state

Inheriting register state blindly loses branches: a call inside an `if` gets
hoisted out of it. The rule is now:

- registers are inherited along any single-predecessor edge — the values really
  are still in the registers there, and dropping them was the reason
  `mov r10d, r14d` disappeared before the `jcc` that tested it;
- only a real merge point (two or more predecessors) wipes temporaries, and it
  keeps argument registers (`rcx/rdx/r8/r9`) so call arguments survive;
- a call clears the argument registers, because the callee is allowed to clobber
  them. Without that, calls printed as `f(a1, a3, a4)` with stale values.

Known limit: `xor eax,eax` before `ret` makes return type `uint32_t` where the
original was `void`. Return type now degrades to `void` when no `ret` carries a
value, but no further type recovery is attempted.

### Calling conventions

Argument registers belong to the container, not to the instruction stream: PE is
Win64 (`rcx, rdx, r8, r9` and `xmm0-3`), ELF is SysV (`rdi, rsi, rdx, rcx, r8,
r9` and `xmm0-7`). A register becomes a parameter when the function reads it
before writing it, so a scratch register that is cleared first never inflates a
signature. Raw blobs have no container, so `abi.detect` scores evidence per
function: `rdi`/`rsi` reads count toward SysV; `rcx`/`r8`/`r9` reads, Win64
home-space stores into `[rsp+8..0x20]`, one `sub rsp, 0x20..0x80` and a
`[rbp+0x30]` stack argument count toward Win64. A tie stays Win64, and `--abi`
overrides the vote. The vote only looks at the first 16 instructions, so a
register reused in the middle of a function does not masquerade as an argument.
SysV keeps integer and SSE arguments in separate sequences; parameter slots are
assigned by the order the callee first reads the incoming registers, which is
source order at `-O0`. `f(int, double)` and `f(double, int)` therefore both
recover the right type on the right slot; the heuristic can still invert a
mixed signature when an optimiser reorders the first uses. `--abi-debug` prints
the per-function vote (`--abi` is still the hard override), and `Abi.capacity`
plus bounds-checked SSE lookups keep a slot beyond the register table from
printing as `a7`/`a15`.

For a frame-pointer function, incoming stack arguments are recovered from
positive `rbp` offsets. Win64 starts at `rbp+0x30` (saved `rbp`, return address,
32-byte shadow space), so the first stack slot is always `a5`; SysV starts at
`rbp+0x10` and continues after the recovered register arguments. A slot is
promoted only when its first access reads it, which keeps locals and spills
out, and the emitted type follows the access width. A scalar `movsd`/`movss`
(or scalar FP arithmetic) that reads the slot records it as `double`/`float`,
so an SSE stack argument does not come out as an integer of the same width.

A leaf function built with `-fomit-frame-pointer` has no `rbp` base, so the
lifter uses the same entry-relative rule as the ABI vote: `rsp_rel + disp` is
the slot's offset from the stack pointer on entry. Win64 starts at `0x28`
(return address plus 32-byte shadow space), SysV at `0x08` (return address
only); the first-read promotion, `stk:N` namespace and width-based typing are
shared with the `rbp` path. The path is deliberately narrow: it only trusts the first 16
instructions and only while the instruction stream is entry/fallthrough
linear. A block reached across a branch, a missing `rsp_rel`, or a non-zero
unknown frame delta leaves the slot as a local. A wrong promotion is worse
than a missed one. `lea rax, [rdi*2+2]` also counts as a read of `rdi` for
parameter detection, so optimized leaves do not lose an argument that is only
used as a memory index.

### Flags

Conditions are not consumed by the first `jcc`. The comparison lives until
something overwrites the flags:

| event | effect on the pending comparison |
|-------|----------------------------------|
| `cmp` / `test` | replaces it |
| `jcc` | keeps it — `cmp; ja L1; je L2` is how compilers lower if/else-if |
| single-predecessor edge | keeps it, flags are still valid across a branch |
| merge point reached by fall-through | keeps it; a block that is only a `jcc` (something jumps onto the jcc) still reads the flags the previous block set |
| merge point reached only by jumps, `call` | drops it |
| `add/sub/inc/dec/and/or/xor/shl/shr/...` | replaced by `(result == 0)` |

Carry is tracked separately as a symbolic expression, because `sbb` needs it:

| instruction | CF |
|-------------|----|
| `sub a, b` | `a < b` |
| `add a, b` | `result < a` |
| `and` / `or` / `xor`, `test` | `0` |
| `neg a` | `a != 0` |
| `cmp a, b` | `a < b` |
| `shl a, imm` | `bit (w - imm)` of `a` |
| `shr` / `sar a, imm` | `bit (imm - 1)` of `a` |
| anything else | unknown |

With that, `neg rax; sbb rdi, rdi; and rdi, rcx` becomes
`rdi = -(rax != 0) & rcx`, and `jb` / `jae` can be built from CF alone even
when no `cmp` is pending. The shift rows matter because
`shr eax, 5; sbb eax, eax` is the compiler idiom for "mask out one bit" —
`and eax, r13d` afterwards turns it into `-(bit) & mask`. When CF is unknown the
instruction is still emitted as a comment rather than guessed.

Overflow uses the same trick on the sign bits, because `jo`/`cmovo`/`seto`
are how checked arithmetic survives optimisation:

| instruction | OF |
|-------------|-----|
| `add a, b` | `((a ^ res) & (b ^ res)) >> (w-1) & 1` |
| `sub a, b` / `cmp a, b` | `((a ^ b) & (a ^ res)) >> (w-1) & 1` |
| `and` / `or` / `xor`, `test` | `0` |
| anything else | unknown |

`bt r, imm` copies the selected bit into CF, which is why `bt ebx, 9; jae`
now prints a real condition instead of a comment. `bts`/`btr`/`btc` write the
bit back into the operand when it is a register, global or stack slot.

### Direction flag and string instructions

`std` / `cld` set or clear a DF bit in the lift state. `rep movs` and `rep stos`
render as `memcpy` / `memset`, and the start pointer is adjusted downwards when
DF is set (`dst - (n - 1) * size`), so a descending copy never looks like a
plain forward `memcpy`. The single (non-`rep`) forms become one load/store plus
the pointer step. `scas`/`cmps` are compare loops whose flags feed the next
`jcc`; they stay as comments.

For that last row the result has to be visible, otherwise `sub r10, 1; je` folds
the decrement into a predicate that references a value nobody updated. When
such an instruction is immediately followed by a `jcc`, the lifter writes the
result back into the variable that held it (`v3 = v3 - 1`) and tests that.

A comparison of a value against itself is a tautology and folds to a constant,
which is what removed the `if (g_18001c000 != g_18001c000)` guards. `(x < y) == 0`
folds to `x >= y` instead of piling up as `x < y == 0`.

---

## 6. Structuring (`structurize.py`)

Recursive over the block graph:

- natural loop at the current block -> `while (cond) { ... }` (or `do/while`
  when the head is the entry); a block whose `jcc` targets itself is a
  one-block loop and is structured as `do { ... } while (cond)`;
- conditional branch -> `if` / `if-else`, body extent = reachable set before the
  join point;
- otherwise straight-line chain until a terminator.

Three details make this reliable rather than approximate:

Speculative branches are reversible. Deciding whether the false branch is
the "then" body requires emitting it; if the trial is rejected, its blocks are
already marked visited and its statements thrown away — the branch would
silently vanish. Emission therefore appends every `visited` / `emitted` /
`labeled` / `labels_used` / loop expansion to a journal, and a rejected trial is
rewound by replaying the journal backwards. Copying whole sets instead would make
structuring quadratic.

Labels are decided before emission. A `goto` may be generated after the block
it targets has already been emitted, and a label cannot be inserted
retroactively. So the structurer runs twice: pass one collects the set of blocks
that any `goto` will name, pass two emits them with those labels in place.

Block-id sets and label names must never be subtracted from each other
directly — that bug produced a dangling `loc_xxx:;` for every already-emitted
label.

Tail calls terminate the chain. A block that ends in `return f(...)` (from a
thunk or a tail call) must not be followed by the code at its jump target.

Blocks not covered by the main structure are appended at the end in address
order and labelled, instead of being silently dropped. Those labelled regions
are visible evidence of a failed structuring attempt, not hidden data loss.

The join is searched, not assumed. `_join_candidates(F, T)` returns the
blocks both arms can reach, cheapest first (sum of distances, cached per pair).
The first candidate is usually where the compiler merged the two arms, but not
always: a shared tail can be entered from one arm only, and then the real join is
further away. The matcher therefore tries a small number of candidates, and for
each one requires the two emitted arms to stop at the same block (or both to
`return`). A candidate that does not verify is rewound through the journal and the
next one is tried. Two candidates is where the returns stop — three made the run
3% slower and 1.5% worse, because a rejected attempt still spends budget.

The verification is a comparison of `last_stop`, not of predicted identity. Two
arms that stop at the same block form a valid `if/else` there whatever block the
predictor named, and demanding the exact predicted join rejected most real
shapes. Note the polarity this implies: if the candidate is the branch target,
the emitted body is the fall-through arm and the condition must be negated — a
swapped `negate` here is invisible in the block counts and wrong in the output,
which is exactly the class of bug `differ` exists to catch.

Rotation loops. `while (cond) { body }` where the `jcc` header jumps into
the loop and falls out of it (the layout a compiler emits for a loop whose
condition is tested at the bottom) is a separate shape: the body is laid out
before the header and structured with `latch = head`, so the back edge becomes
implicit instead of a `goto`.

Budget. `_chain` carries `budget = 40 + 8 * len(blocks)` and every step
decrements it; an exhausted budget emits a `goto` and returns `"dead"`, and the
leftover pass picks the blocks up. Without it, a 300-instruction function sent
nested speculation exponential (3000+ `_chain` calls, minutes per function).
Measured: multipliers 8/40/120 change the flat ratio by less than 2%, so the
remaining `goto`s come from shapes the matcher cannot express, not from a budget
that is too tight.

Noise passes run over the finished statement tree: consecutive
`if (c1) goto L;` / `if (c2) goto L;` fold into one `||` chain; a `goto L` whose
next statement is `L:` is removed (including the trailing jump of an `if` body);
a `return;` is not emitted when the body already ends in one. These are the only
transformations in the file that run after structuring, and each is locally
provable — they cannot move a block, only delete a statement that the next line
already performs.

---

## 7. Emit (`emit.py` + `lang.py`)

`emit.py` remains the frozen C printer. `lang.py` adds the language-neutral
`BaseEmitter` and three syntax adapters: `CEmitter` delegates to the frozen
printer, while `RustEmitter` and `PythonEmitter` change types, keywords and
function syntax only. The IR, lifting, structuring and optimisation are not
language-aware. See `docs/lang-emitters.md` for the integration points and the
three compatibility checks.

The C printer is still precedence-aware, so `a + b * c` never becomes
`(a + b) * c`. Comparison chains are folded with their semantic inverse
(`jg` `x>y` becomes `!(x <= y)` at the false branch), and calls are
de-duplicated by their call-site address so the same `Call` object printed
twice does not produce two lines.

---

## 8. Where it breaks

| situation | result |
|-----------|--------|
| jump-table `switch` | cases become unreachable; output has labelled leftovers |
| packed / virtualised binary | garbage instructions, no CFG at all |
| C++ exceptions / SEH | unwind metadata ignored, catch blocks unreachable |
| heavy inlining | one giant function with repeated prologue-shaped blocks |
| ARM64 | disassembly only, no semantics |
| `-O2` on small helpers | tail calls and shared epilogues confuse nesting |
| `scas` / `cmps` string compares | flags feed the next `jcc`, so they stay as comments |
| `jp` / `jnp` | `__builtin_parity` of the low byte; not a NaN-exact predicate |
| packed SSE lanes | named helpers (`__v_cvtdq2pd`), exact semantics but not a lane-typed IR |
| `jcc` whose flags were set in another block | comment when the merge point cannot agree on them |
| virtual dispatch | the slot is shown (`(*(a1 + 0x10))(a1)`), the target is not resolved |
| SSE arithmetic with NaN semantics | lifted as plain `+ - * / & | ^`; the predicate side (`ucomiss` masks) is approximated |
| 750+ instruction functions | correct but slow: each speculative branch re-emits its subtree |

### Inlining budget

Values are substituted into their uses, never copied, so the IR is a DAG — but
the printed form is a tree, and a chain like

```
x = (x * 0x820) + (x >> 2)
```

costs twice as much text every time it runs. `shell32.dll` contains a hash loop
unrolled 36 times exactly in that shape; the DAG stayed small while the written
form grew past 2^36 nodes, and `_simplify` — which walks every path of the tree
when it folds — never returned. One 477-instruction function exceeded ten
minutes, which is also why earlier stress runs stopped at 400 functions.

The fix is a budget, not a rewrite: `_node_size` computes the printed size
iteratively with per-node memoisation and an early exit at the cap, and any value
over `MAX_EXPR_NODES` (96) is parked in a `t1`, `t2`, … temporary by `_spill`
(before a store) or `_spill_registers` (for values that only live in the
register model). The same function now decompiles in 0.16 s and the whole
1200-function run in 4.3 s. Cost: about a third more time on binaries that never
needed it (msvcrt 1520 functions: 7.3 s → 9.8 s).

For a jump-table case the honest answer is "not recovered". A wrong branch would
be worse than a missing one.

---

## 9. Quality gates

`binrestore selftest` is the regression baseline: twenty-one hand-assembled x86-64
samples covering loop / if / stack locals / call / doubled condition / `rep stos`
/ overflow / virtual call / 32-bit signed compare / division remainder /
sign extension / float chain / kept initialiser / parity / `bswap` / packed SSE /
multiply high half / `cdq`-set dividend / `mxcsr` round trip / shift carry /
self loop, plus
a `prelude coverage` case (every helper the lifter names exists in the generated
header) and a real PE smoke test — `22 passed / 0 failed`.

When changing `lift.py` or `structurize.py`, keep these exact outputs:

```
loop     -> while ((int32_t)r_rcx < (int32_t)rdi) { r_rax = r_rax + r_rcx; ... }
if       -> if ((int32_t)a1 <= 0xa) return a1 + 3; return a1 + a1 * 2;
stack    -> v1 = a1; v2 = v1 + 5; return v2;
call     -> return sub_1009();
memset   -> memset(rdi, 8, 3 * 8);
overflow -> t1 = a1 + 1; if (of == 0) return 0; return 1;
vcall    -> // indirect call through a1 + 0x10
            return (*(a1 + 0x10))(a1);
cmp_width-> if ((int32_t)a1 >= (int32_t)a2) return 1; return 2;
div_rem  -> return a1 % 3;
movsxd   -> return (int64_t)(int32_t)a1;
fp_chain -> *(double*)(&xmm0) = (double)(int32_t)a1;
            *(double*)(&xmm0) = sqrt(*(double*)(&xmm0));
            return (int32_t)*(double*)(&xmm0);
keep_init-> *(uint32_t*)(rbp - 4) = a1;
            *(uint32_t*)(rbp - 4) = *(uint32_t*)(rbp - 4) + 5;
parity   -> if (__builtin_parity((uint8_t)a1) != 0) return 1; return 2;
bswap    -> return __builtin_bswap32(rax);
packed   -> xmm0 = __v_cvtdq2pd(xmm1); xmm0 = __v_psrlq(xmm0, 8);
mulhi    -> return __mulhi_u32(a1, a1);
cdq_div  -> return (int32_t)((int64_t)(int32_t)a1 % 5);
mxcsr    -> *(uint32_t*)(rbp - 0x10) = mxcsr; mxcsr = *(uint32_t*)(rbp - 0x10);
shift_carry -> return -(a1 >> 4 & 1);
```

---

## 10. Directions worth taking

1. Type inference — propagate widths and signedness through expressions to
   replace `uint64_t` with real types.
2. Jump-table recovery — detect the `cmp/jmp [table+r*8]` idiom and rebuild
   `switch`.
3. Better SSA — phi placement at join points instead of wiping state, which
   would fix most `if`-branch argument loss.
4. ARM64 semantics — mirror `lift.py` for AArch64.
5. Deobfuscation passes — constant folding, opaque predicate removal, MBA
   simplification.
6. P-code backend — swap the hand-written lifter for Ghidra's p-code and keep
   the structurer and emitter unchanged.

`ir.py` is the seam that makes these independent: as long as `Insn`,
`Expr` and `Stmt` keep their shape, each stage can be replaced alone.

---

## 11. Structuring fixes and the compile gate (2026-12)

### 11.1 Duplicate loop-header labels

`_emit_loop` used to print the header block twice: once as the loop it
recognised, once again from `_append_leftovers` ("blocks reachable only through
cross jumps"). In 11 of 1520 msvcrt functions that produced two `loc_xxx:` lines
with the same name, which is not legal C.

The real cause was not the emitter bookkeeping but shape A of `_emit_loop`, which
printed `while (negate(cond)) { body }` and dropped the header's own statements —
they compute the condition. Adding the header to `self.emitted` without also
fixing that simply deleted the code. The fix prints, when the header has
statements of its own:

```
while (1) { <header statements>; if (cond) break; <body> }
```

with `cond` and not its negation: the jump that leaves the loop is the `jcc`
that was pulled out of the exit successor, so `if (cond) break` is the branch that
was taken. Getting that backwards is invisible in the output and wrong.

### 11.2 `do { … } while (1);` with no exit

Shape B built a `do/while` from the loop's latch and, when no back edge was found,
fell back to `may` with `Const(1)`. The result swallowed the rest of the function:
143 occurrences in msvcrt. `_emit_loop` now returns `None` unless

- some block inside the loop is a `jcc` whose target is the loop head
  (`_has_latch_edge`), and
- the latch condition is not the constant 1 (a genuine unconditional back edge
  whose only exit is a `jcc` in the middle of the body is printed as a normal
  block plus a `goto` back).

A failed attempt also rolls back `visited/emitted/labeled/labels_used`
(`mark`/`rollback`); without that, the blocks it had marked were no longer
printed anywhere and the function lost them.

### 11.3 Helpers, not intrinsics

Every lane-wise instruction is printed as a call named after it, so a `.c` file
had 96 call sites per msvcrt module that named functions nobody defined. C99 made
implicit declarations an error, so the output did not compile at all; the
`dec --out` path now writes `binrestore_prelude.h` and each file includes it.
`selftest` gained a `prelude coverage` case that takes the lifter's
`PACKED_*` tables plus the eight `__mulhi_*` widths and asserts each name exists
in the header — the first run of it immediately found a missing `__v_movhpd`.

The helpers are plain C (`unsigned __int128` as a register, a union for the lane
views) because the output has to build with a compiler, not just look right.

### 11.4 The compile gate

The claim "the output is valid C" is now checked instead of asserted: 1520 files
from `msvcrt.dll`, compiled one by one with `-Wall -Wextra`. Round 9 opened with
1 hard error, 1736 non-prototype warnings, 1842 uninitialised reads, 835
unused-but-set locals, 753 unused labels, 522 unused parameters, 64 library-name
clashes and 53 bitwise-parenthesis remarks. Closing them needed four changes in
`emit.py`:

| problem | what the gate showed | fix |
|---|---|---|
| reserved names | `strspn(a, b, c)` — "too many arguments to function call" | `imp_` prefix for every identifier the C library owns (`LIB_COLLISIONS`), applied at the definition, the call site and the `extern` block alike |
| uninitialised locals | 1842 `-Wuninitialized`, real UB | `uint64_t v5 = 0;` |
| widths | `uint32_t v; v << 32`, `*(uint32_t*)(v)` | `_static_width` now knows `Var`/`Load`/compare/logical widths; a shift count at or above the operand width widens to `uint64_t`; a relational comparison with one cast side casts the other to the same type, otherwise C compares unsigned |
| cosmetic | unused function/label/parameter, C23 `()` deprecation | one `#pragma` block at the top of the prelude, deliberately without a `pop`: it silences diagnostics the generated code triggers, not the header |

`scripts/prelude_check.c` closes the other half: the real header plus
`<immintrin.h>`, comparing each helper against the instruction it stands for (64
random rounds plus out-of-range and NaN cases) — `3013 checks, 0 mismatch(es)`.
It found two real defects on the way: `__v_haddps` ordered its lanes as
`[x0+x1, y0+y1, x2+x3, y2+y3]`, and `palignr` with an immediate of 16 or more
returned zero instead of the already-shifted destination bytes.

Remaining, and deliberate: nothing. The corpus builds with `-Wall -Wextra -Werror`
and exits 0, which is what `scripts/compile_gate.py` now asserts (it used to pass
`-fno-builtin`, which hid exactly the library-name class). The one thing the gate
cannot express is the C23 rule that `()` means `(void)`: compile as C11/C17
(`-std=gnu11`), and MSVC cannot build the output at all because it has no
`unsigned __int128`.

## 12. Tenth round: ELF coverage, call arity, one width per slot (2026-12)

The gate only knew PE, and `ucrtbase.dll` still failed 31 of 1200 files when it
was first pointed at it, so round 9 started a second corpus. Round 10 finished
that one and added a third: two Linux executables built by the gate's own
compiler (`zig cc -target x86_64-linux-musl` and `-target x86-linux-musl`), 43
and 48 emitted files. The loader already parsed ELF32 and ELF64, but nothing had
ever compiled what came out of them.

Failure counts, before the fixes:

| corpus | files | failed | class |
|---|---|---|---|
| `ucrtbase.dll` | 1201 | 31 | `-Wimplicitly-unsigned-literal` (58), `-Wincompatible-library-redeclaration` (18), `-Wsign-compare` (7), one hard error |
| `kernel32.dll` | 801 | 24 | "too few arguments to function call", `-Winfinite-recursion`, `-Wtautological-constant-out-of-range-compare` |
| ELF64 | 43 | 3 | undeclared `fn_ptr`, `vsprintf` clash |
| ELF32 | 48 | 4 | `vsprintf` clash, same family |

What each of them turned out to be:

| symptom | cause | fix |
|---|---|---|
| `__v_pshufd(xmm2, xmm0, 0xee)` — three arguments | `pshufd`/`pshuflw`/`pshufhw` were in the "packed immediate binary" table, but the immediate is part of the instruction | `PACKED_UNARY_IMM`; the emitter takes `ops[1]` as the source and prints two arguments |
| integer literal too large for a signed type | `0x8000000000000000` and up | `ull` suffix above `2^63-1`, two halves above `2^64` |
| the same warning on `-9223372036854775809` | a negative constant below `INT64_MIN` — the `0x7fffffffffffffff` mask after sign extension | printed as its two's-complement hex form |
| `(int64_t)a - b` compared as unsigned | the cast applied to the first operand only | `(t)(expr)`, parentheses included |
| `vsprintf` redefined | the collision table had the `printf` family but not its varargs half | `<stdio.h>`/`<wchar.h>` varargs names added; an ELF binary really defines them |
| `Beep(a, b)` against `uint64_t Beep(a1, a2, a3)` | a call site and the definition disagree on the argument count | self-calls are padded to, or truncated at, the emitted prototype |
| infinite recursion | a stub that jumps back to its own entry | clang-only pragma, listed with the other mechanical diagnostics |
| `fn_ptr` used but never declared | the lifter's placeholder for an indirect slot it could not describe reached the emitter as an identifier | the placeholder is `(*?)`, which the emitter turns into `(uintptr_t)(0)` behind a comment, with `indirect="slot"` |
| `-Wtautological-constant-out-of-range-compare` | `rax` declared `uint32_t` because that was its first use, then compared against a 64-bit constant | `var_width` keeps the widest use of every slot; declarations and `_static_width` read it |
| `-Wparentheses` on a bitwise compare | `a == b \| c` is legal for `(a == b) \| c`, but reads as a mistake | comparisons and logical operators nested under `&`/\|/`^` are parenthesised |
| `X == (int64_t)y` still mixed | the sign rule only covered `<`, `>`, `<=`, `>=` | `==` and `!=` added |

One more fix has no gate behind it: `is_library()` used to treat any export
whose name starts with `br_`, `__v_` or `__mulhi_` as one of the prelude's own
helpers, which would silently drop such a function from the output. It now
checks membership in `HELPER_NAMES`, the set of names the header really defines.

Final state, across four Windows modules and two ELF shared objects, all built
with `-Wall -Wextra -Werror`: 4141 files, 0 failures (1521 + 1201 + 801 + 601
+ 7 + 10). `binrestore selftest` stays at 22 passed, and `scripts/prelude_check.c`
at 3013 checks with no mismatch. The gate is the
reason this list is short: every entry above was a compiler error, not a guess
about what "reads wrong".



---

## 13. Differential execution (`diffexec.py`)

The compile gate proves the output is legal C. It says nothing about whether the
C computes what the binary computes, and for a long time a wrong `jl` or a
mis-modelled `sub` passed it. `binrestore differ` runs both sides on the same
inputs and compares returns.

```
screen -> harness .c -> zig -O1 -shared -> subprocess per function
       -> ctypes: original export vs wrapper -> compare at 64/32/16/8 bits
```

Screening is done on instructions, not on the lifted IR. Inlining erases
memory operands: `__AdjustPointer` reads `[rdx]` in an instruction that folds into
a plain assignment, so its lifted body looks pure. An IR-only screen handed it a
fake pointer and the worker died. `_screen_insns` therefore rejects, at the
instruction level: any `call` / indirect call / tail call, string instructions
(`movs`/`stos`/`lods`/`cmps`/`scas`), memory operands that are not stack-relative,
indexed RIP tables, and `xmm`/`ymm`/`mm`/`k`. `lea` is not a dereference. A second
pass over the IR rejects globals that are writable, globals written anywhere in
the body, and asks for `avoid_zero` when the body divides.

Four widths. The prototype is guessed as `uint64_t f(uint64_t, ...)`. A
function returning `int` leaves the high half of `rax` undefined, so a 64-bit
comparison would be comparing garbage. Each function is compared at 64, 32, 16
and 8 bits; it is reported exact only when all four agree on all rounds.

One subprocess per function. `python -m binrestore.diffexec --worker job.json`
takes a JSON job (function address, argument list, harness path) and prints the
original and decompiled results. A crash or a timeout costs one function.

Symbol collisions. Exports collide with the runtime the harness links: mingw's
`CRT_fp10.obj` defines `fpreset`, so an export of the same name would be a
duplicate definition. Every export whose name collides is textually renamed to
`br_g_<addr>` in the emitted definition only, and the harness calls the real
export through `ctypes`, so both sides keep their own symbol.

The corpus (`scripts/diff_corpus.c`, 18 functions, 11 eligible) found nine
defects that no compile gate could see — signed 64-bit branches lifted as
unsigned, `sub`-based comparisons modelled on the result instead of the operands,
values lost at merge points, `div`/`mul` implicit writes dropped after
materialisation, quotient and remainder clobbering each other's inputs, register
aliasing through a materialised temporary, `rol`/`ror` lifted as shifts, 8/16-bit
writes not truncating the register, and unmasked variable shift counts.

What it cannot reach. Anything that dereferences a pointer. That is most of a
real module: 11 of 1652 functions in `msvcrt.dll`. Modelling memory (an arena of
valid pages behind the fake pointers) would raise that number, and is the obvious
next step — the risk is that the arena has to mimic the binary's own invariants,
or the differential run tests the arena rather than the decompiler.

## 14. Reference outputs as a regression test (2026-12)

`examples/` holds six functions decompiled from `notepad.exe` and `winmm.dll`, each
with the address, instruction count and line count in its header. They are
regenerated for every release, and the diff is read before committing: a function
whose line count drops by five is either a real simplification or five statements
that stopped being printed.

That check earned its keep during a README pass. `sub_180005ec4` in `winmm.dll`
had been a clean `do { ... } while (i < 0x10)`, and the current build emitted

```c
r_rbx = 0;
while ((uint32_t)r_rbx < 0x10) {
}
return r_rax;
```

The body was gone: the call, the increment, everything. The compile gate passed,
because empty loops are valid C; `differ` passed, because that function takes no
pointers but is not in the corpus. The cause was shape A2 of `_emit_loop`: it
handles a rotated loop by recursing into the branch target, and for a self loop
the target is the header, so the recursion returned an empty body and the
header was already marked emitted. One condition fixes it (`T != head`), and
`selftest` now carries the shape as `self_loop`:

```
r_rax = 0;
do {
    r_rax = (uint32_t)(r_rax + 3);
} while ((int32_t)r_rax < (int32_t)r_rdi);
```

Corpus-wide the fix added 465 lines back to `msvcrt.dll` (137 895 -> 138 360) and
removed 34 `goto` lines: the loops that lost their bodies had also been falling
into the flat fallback.

## 15. A real function as acceptance test: `pextrw` and `lea` frame setup (2026-12)

A 24-line clear-and-count function, built three ways (`-O0`, `-O1`, `-O2`) and
decompiled. At `-O1` and `-O2` the compiler vectorises the loop: `pcmpeqd` was
already modelled, but the `pextrw r11d, xmm3, 2` that follows had no rule, so
every extracted lane produced an `// asm` comment plus an `unk_r11_<addr>`. Those
unknowns start at zero, so `test r11b, 1` always took the not-equal branch --
lanes 2, 3 and 4 were never cleared. Valid C, plausible output, wrong result.
`pextrb`/`pextrw`/`pextrd`/`pextrq` now lift to `__v_pextr*(v, n)` with the lane
zero-extended.

Correctness is checked by executing, not by reading: the decompiled text is
compiled into a DLL, then compared against the original through ctypes on 468
inputs (`len <= 0`, no hits, all hits, duplicates, random lengths 1..129) --
return value and the mutated array, zero mismatches. A 6-byte `pextrw` sample
stays in `selftest`.

`-O0` exposed something worse. zig's debug build does not write `mov rbp, rsp`:

```
push rbp
sub  rsp, 0x80
lea  rbp, [rsp + 0x80]
```

That `lea` was not part of frame-pointer recognition, so `rbp` degraded to an
ordinary value, and the same stack slots ended up spelled two ways: the incoming
arguments as `(uint64_t)(uintptr_t)&v4 - 0x10`, other slots as `rbp - 0x1c` --
where `rbp` was declared and then never assigned, i.e. zero, so the store went to
`0xffffffffffffffe4`. `lea rbp, [rsp + N]` now counts as frame setup as well:
`fp_off = rsp_rel + N`, and slot numbering is `disp + fp_off` everywhere.
`selftest` pins it with `fp_lea` (19 bytes), which prints `v1 = a1; return v1;`.

The cost is more slot declarations across the corpus: notepad 15 550 -> 15 553
lines, winmm 19 457 -> 19 519, msvcrt 138 360 -> 138 633. No `goto` changed and
the structural percentage did not move; the extra lines are declarations.

The rest of the `-O0` noise is deliberate: that build emits a `cmp`/`setcc`
truth-value chain and a `sub_180047340(g_1800bd000, ...)` debug-runtime check
before every subscript, and the output reproduces them as they are.

One cosmetic change came out of the same test: names are numbered by first use
(`v1`, `v2`, ...) while declarations were sorted by frame offset, so an
unoptimised build opened with `v21, v22, v19, v20, v16...`. Declarations now
follow the number in the name and read `v4, v5, v6...`; the six files in
`examples/` did not change by a single line.

## 16. A struct-and-float sample: xmm arguments, xmm0 returns, byte registers (2026-12)

A function that walks an array of `{uint32 id; float weight; int64 score;}`, adding
`weight * multiplier + (float)score` when `score > 100` and subtracting `weight`
otherwise, returning a float. It exposed three float-related defects.

One: float arguments never reached the signature. `multiplier` arrives in xmm2, but
only rcx/rdx/r8/r9 were treated as arguments, so xmm2 became a local initialised to
zero -- the multiply used zero and the signature had two parameters. `_fp_operand`
now turns an xmm0..xmm3 read-before-write into a parameter using the Windows
position rule (`xmmK` is argument `K + 1`), giving
`float calc_score(uint64_t a1, uint64_t a2, float a3)`.

Two: the return value was only looked for in rax. The function leaves it in xmm0 and
the output said `return r_rax`. A single `ret` cannot see the rest of the function,
so the decision moved to a post-pass: whichever of xmm0 and rax was written last
wins, and the width of the xmm0 write decides `float` versus `double`. All three
exits now read `return *(float*)&xmm0;`.

Three: `test dl, 1` reads dl. rdx has no value in that block -- the merge point
dropped it -- so a phantom `uint8_t rdx = 0` made the test always true and the odd
tail element was never processed. A byte/word read now falls back to the argument
itself when the register's first write in the function lies after the current
instruction, printing `(uint8_t)a2 & 1`. The fallback only covers the Windows
integer argument registers at the time; 0.3.2 added SysV float argument slots,
and 0.3.3 assigns mixed slots by the callee's first-read order.

Verification compares bit patterns, not approximations: the decompiled text is
compiled into a DLL and run against the original on 344 inputs -- count <= 0, one
element, odd and even lengths, scores exactly 100 and 101, all-hit, none-hit, random
weights -- with zero mismatches.

The corpus moved with it: seventy-odd maths functions in msvcrt (chgsign, copysign,
j0, pow, ...) now return `float`/`double` and show their xmm parameters. Output went
from 138 633 to 138 626 lines; `goto` and the structural percentage did not change.

## 17. The same float argument in a debug build (2026-12)

The -O0 build of the same function disagreed with the -O2 one: its signature lost
the third argument again, even though the fix above was in place. The difference is
where the argument lives. At -O2 `multiplier` stays in xmm2 for the whole function
and every use reads the register. At -O0 the prologue spills it once
(`movss [rbp+0x40], xmm2`) and the loop reloads it from the stack.

That spill is the failure. The lifter runs twice: once to find merge registers, once
to lift with those registers materialised. The parameter is recognised in the first
pass, but the second pass starts from an empty register state and pre-seeds every
materialised register with a bucket variable -- xmm2 included. From then on the read
finds a variable, not an argument, so the parameter disappears from the signature
and the multiply reads an uninitialised local.

The fix keeps what the first pass learned. `_fp_known` remembers which xmm register
carried which argument and how wide it was, survives both passes, and the second
pass seeds those registers with the argument instead of a bucket. `_write_fp`
already redirected stores to a parameter back into the bucket, so the loop scratch
use of the same register still works.

Seeding needed one more guard. A register is an argument only when the first
instruction that touches it reads it; scratch registers are written first
(`xorps xmm0, xmm0`). `_first_xmm_is_read` answers that from the instruction list,
treating compare mnemonics (comiss, comisd, ucomiss, ucomisd, ptest) as reads and
every other SSE instruction as a write of its destination. Without the guard xmm0
and xmm1 became arguments and the signature read
`float calc_score(float a1, float a2, float a3)`.

Both builds now print the same signature, and both agree with the original:

| build | signature | differential result |
|---|---|---|
| -O2 | `float calc_score(uint64_t a1, uint64_t a2, float a3)` | 344 cases, 0 mismatches |
| -O0 | `float calc_score(uint64_t a1, uint64_t a2, float a3)` | 344 cases, 0 mismatches |

The -O0 text calls debug helpers (`sub_1800450c0`) and reads globals we cannot
resolve, so the harness stubs them at zero before compiling. The arithmetic does not
go through those helpers, which the zero-mismatch run confirms.

## 18. Dense `switch`: following the jump table (2026-12)

A `switch` over nine characters came out as `return ((br_fn)(uintptr_t)(r11))(a1, rdx, r8, g_180029000);`
and the rest of the function was missing. The dispatch is an indirect jump
through a table, function discovery stopped there because there was no static
target, and the lifter rendered the jump as a tail call -- which is wrong twice:
it is not a call, and every case body was left undiscovered.

The shape clang emits for the sample:

```
cmp   r11d, 0x4a          ; top case
ja    default
movsxd r11, [r9 + r11*4]  ; 32-bit offset from the table base
add   r11, r9             ; base + offset
jmp   r11
```

and the shape MSVC emits in `kernelbase!GetLocaleInfoHelper`:

```
lea   r11, [rip - 0x17e44]        ; image base
mov   eax, [r11 + rax*4 + 0x1aec0] ; table sits at base + displacement
add   rax, r11
jmp   rax
```

Two things differ and both matter: the base can be a module base with the table
at a displacement, and the load can be 32-bit (`mov eax`) where the jump uses the
64-bit name, so registers are compared by their 64-bit parent (`eax` -> `RAX`).
`switches.resolve` walks back from the jump: last write of the jump register is an
`add` of two registers, one of them was written by a `mov`/`movsxd` out of
`[base + idx*scale]`, and the base comes from a `lea`/`mov` further back. The
entry count is the `cmp reg, imm` that guards the dispatch; when the index has
been copied through stack slots first, the count is found by reading until two
entries in a row stop pointing at code.

Discovery now queues every table target, the graph marks the block `switch`, and
the lifter emits a `switch` over the index, swallowing the load and the add --
they only build the target address, and letting them through would overwrite the
index before the switch reads it. Case values are the table indices, which is
what the machine compares: in the sample they are `c - '0'`, so `case 0x0` is
`'0'` and `case 0x31` is `'a'`.

The sample decompiles to 49 instructions and 157 lines with the table in place,
and 826 differential cases (every single character, strings built from the case
letters, random bytes) return identical hashes. On real binaries the resolver
recovers 6 of the 45 indirect jumps in `kernelbase` -- the rest are tail calls
through registers -- including the four switches in `GetLocaleInfoHelper`, whose
3001 instructions and 4567 lines compile cleanly. `notepad`, `winmm` and `msvcrt`
are unchanged: they contain almost no dense switches, and their `goto` counts and
structural percentages are identical.

## 19. A Rust sample: state travels along edges, not along addresses (2026-12)

The sample is a `#[no_mangle] extern "C"` function taking two `i32` and returning
one, with the `Result`/`match` pair the language makes people write:

    let result = if a == 0 { Err("Zero not allowed") } else { Ok(a * b) };
    match result {
        Ok(val) => if val > 100 { val - 100 } else { val + 100 },
        Err(_) => -1,
    }

`rustc -O` erases the enum, the match and the string literal, leaving twelve
instructions: `test ecx, ecx` / `je` to `mov eax, -1`, otherwise `mov eax, edx` /
`imul eax, ecx` / `cmp eax, 0x64` / `jle` to `add eax, 0x64`, and the fall-through
arm `add eax, -0x64`.

The first pass still got it wrong: the plus-branch came out as `return rax + 0x64`
with `rax` declared `uint32_t rax = 0`, and twenty thousand differential calls
disagreed on half of them.

The fault is in the block walk, not in the arithmetic. Blocks are lifted in
address order and the register state is carried linearly -- a block inherits the
running state when it is the fall-through of its predecessor, and otherwise keeps
only argument and materialised registers. `jle` targets `0x1368`, which sits after
the fall-through block `0x135e`, so by the time `0x1368` was lifted the running
state belonged to the other arm and `rax` had been filtered out. Reading `eax`
there fell through to a fresh uninitialised variable, which is exactly where
`rax + 0x64` came from.

The fix snapshots the exit state of every block and, when a block has a single
predecessor, adopts that predecessor's state instead of whatever the linear walk
happens to hold. The expression is then duplicated into both arms -- `a * b` is
computed twice -- but the result is correct: nine lines, 20191 differential calls
over the whole input domain, no mismatch.

Debug builds of the same function are still rough. Overflow checks add `jo` and a
panic path, the `Result` discriminant survives as a byte flag, and 64 instructions
come out as 72 lines with several blocks that are only reachable through jumps.

## 20. Refusing to guess: format errors, unmodeled instructions, strict mode (2026-12)

Three different failures used to look the same: a file that is not a binary at all,
a binary full of instructions the model does not know, and a decompiler that is
simply wrong. They are now three different outcomes.

The loader refuses anything whose header is neither `MZ` nor `\x7fELF` in auto
mode. Raw input has to be requested with `--mode raw`, which is the one case where
the caller knows more than the file does.

Inside the lifter, `_asm` is the single place every unsupported instruction goes
through. It records `(addr, text, mnemonic)`, so a run can report
`n unmodeled instructions found (e.g., at 0x...)` once on stderr instead of
scattering warnings through the output, and each one still lands in the C as
`// [WARN] Unmodeled instruction: ...`.

`--strict` raises on the first record and the CLI turns it into
`Error: Strict mode enabled. ... Aborting.` with exit code 4, which is the only
useful behaviour in a build pipeline. `--interactive` is the opposite: off unless
asked for, and it only prompts when one function carries at least ten unmodeled
instructions, so `--all` and scripted runs never block on a question.

The AVX sample decompiles to a function with three marked holes and no arguments
at all -- the parameters were only ever read by the unmodeled `vmovups`, so the
model never saw them. That is what the warning is for.
