# Design: the IR optimizer in SIC (module `opt`)

Status: accepted 2026-12-11, with the recommendations on the open
questions.

Step 4 of sic/PLAN.md: the optimizer passes in SIC, one at a time, IR in and
IR out, diffed against siccomp's sic-opt. This step covers the passes on the
typed IR. The AST passes (`const-fold`, `dead-branch`, `licm`) work on the
AST, so they come with the parser in step 5.

## What it must do

- **The same IR:** for every pass, the module after the SIC pass must equal
  the module after sic-opt's, byte for byte as `.sir`. This must hold on every
  compile test, at every `-O`, on SQLite and on the module tests. The same IR
  then gives the same object through either back end.
- **The same fixpoint:** a pass returns "changed" exactly when sic-opt's
  does, because that decides how often the pipeline repeats.
- **Fit franken:** `SIC_PARTS=+opt` runs the whole IR stage in SIC. `+opt.<pass>`
  runs only that pass in SIC, with the rest still in Rust, so a difference can
  be narrowed down to one pass.

sic-opt's IR stage is about 4,300 lines:

| File | Lines | Pass (`-f` name) | Runs at |
|---|---|---|---|
| inline.rs | 567 | `inline` | every `-O` (threshold 0 below `-O2`: `always_inline` only) |
| vec_split.rs | 255 | `vec-split` | `-O2`+, with SSE2 |
| devirtual.rs | 538 | `devirtual` | `-O2`+ |
| fold.rs | 338 | `ir-fold` | every `-O` |
| algebraic.rs | 349 | `algebraic` | `-O2`+ |
| dce.rs | 78 | `dce` | `-O2`+ |
| tree_rec.rs | 584 | `tree-rec` | `-O2`+ |
| slots.rs | 743 | after the loop, with `dce` | `-O2`+ |
| asm_imm.rs | 551 | `prune_dead_blocks` (with `slots`); `specialize_asm` (the driver, always) | |
| mod.rs, pass.rs | 150 | the pipeline, `apply_replacements`, `prune_defs` | |

if_conv.rs (277 lines) is not built: mod.rs doesn't declare it. It is not
ported.

Since `inline` and `ir-fold` run at every `-O`, the SIC optimizer is in every
compile once it is the default. That is good for coverage.

## The proposal in one paragraph

A folder module `sic/opt/`, one file per Rust pass, over sic/ir's types. Each
pass is a function `bool Name(ir::Module *m, Config *c)` that rewrites the
module in place and returns whether it changed anything. A pass manager in SIC
runs the pipeline to a fixpoint, the same way sic-opt's does. The module
crosses from Rust as `.sir` bytes, as for the back end. Franken drives a mix
of Rust and SIC passes, and serializes only where the language changes.

## The boundary

```
Rust IR ─ sic_sir::write ─► .sir ─┐
PassConfig ─ flattened ─► Config ─┼─► opt::Run(sir, mask, c) ─► Output { sir, changed, error }
                                  ┘   (SIC: ReadSir, the passes in mask, WriteSir)
```

- **`Config`:** scalars only, as `llvm::Options`.
  - The enabled passes are a bitmask over `enum Pass`, in pipeline order:
    `Inline, VecSplit, Devirtual, IrFold, Algebraic, Dce, TreeRec, Slots`.
  - It also holds `sic`, `debug`, `max_iters`, `inline_threshold` and
    `inline_aggressive`.
- **Entry points:**
  - `Output Run(string sir, u32 mask, string self_done, bool fixpoint, Config *c)`:
    - With `fixpoint`, it runs the whole IR stage in SIC: the loop, then
      `prune_dead_blocks` and `slots` when `dce` is on.
    - Without it, it makes one round of the passes in `mask`, for franken's
      mixed pipeline. The inliner keeps state across rounds (the functions
      already spliced into themselves): `Output.self_done` gives it back,
      and franken passes it to the next round as `self_done`.
  - `Output SpecializeAsm(string sir)`: `asm_imm::specialize_asm`, which can
    fail ("impossible constraint").
- **franken** (`sic/franken/src/opt.rs`): it has its own copy of
  `run_ir_passes`, which builds sic-opt's pass objects. It splits the
  pipeline into runs of passes in the same language:
  - **All of `opt` in SIC:** one `Run(…, fixpoint)` call, so one round trip
    per compile.
  - **Mixed:** franken runs the fixpoint loop itself. A Rust run uses sic-opt
    in place. A SIC run is one `.sir` round trip per round, and its `changed`
    feeds the loop. This costs time, but it is only for narrowing down.
- **siccomp change:** `specialize_asm` is called directly by the driver, not
  through `Stages`. `Stages` gets a `specialize_asm` field, filled with the
  Rust function by default. The change has no effect on behaviour, so it is
  cherry-picked to release/0.3.x, as `sir_roundtrip` was.

## Inside the module

- **Ids index arrays, not hash maps.** Rust keys `HashMap<ValId, Val>` and
  `HashMap<BlockId, usize>`. In SIC these are `new T(f.next_val)` arrays and
  block-index arrays: value ids are dense, and SIC's `dict` holds only
  int or string keys with word values.
  - `apply_replacements` becomes a `Val repl[]` plus a "has" bit per id.
  - The few string-keyed maps (asm_imm's helpers) are `dict<string, u32>`
    into lists.
  - slots' `BTreeSet<i64>` value sets are sorted `list<i64>`s: they are small.
- **Walkers in sic/ir.** sic-opt uses sic-ir's `for_each_val(_mut)`, `dest`,
  `is_pure`, `successors` and `Type::size_of`. analysis.sic already has an
  `Operands`; these go to a new `sic/ir/walk.sic`. They are back-end agnostic,
  so they belong in sic/ir, and the lowering will use them too.
- **Rewriting in place:**
  - An instruction is changed through `f.blocks[b].instrs[i].a = v`.
  - Removal builds the kept list and assigns it, which is Rust's `retain`.
  - Call arguments live in append-only ranges (ir.md). A pass that changes them
    appends a new range, and `WriteSir` compacts.
- **Block copies:** the inliner duplicates the callee's blocks. A `Block` copy
  shares its `instrs` list (ir.md), so it uses `clone()`.
- **Hash-order:** Rust iterates a `HashMap` in a few places. Where that order
  reaches the output (a new value's id, an instruction's position), the diff
  will show it. Each case is settled when found (open question 3).
- **Identifier:** the version string's `o` stays lowercase through this step,
  because the AST passes are still Rust (doc/version.md: uppercase only when
  every pass is SIC).

## Testing

1. **`sic/tests/diff-opt.sh`, like diff-llvm.sh:**
   - It runs franken twice per file with `--emit-sir`: once with
     `SIC_PARTS=-opt` and once with `+opt` (or `+opt.<pass>`), then compares
     the bytes.
   - On a difference it diffs the two `--dump-sir` texts, so it names the
     function and instruction, and stops there.
   - **Corpus:** the 923 files of diff-llvm.sh.
   - **Flag sets:** `-O0`, `-O2`, `-O3`, `-Os`, `-O2 -finline=200`,
     `-O2 -march=haswell` (vec-split), and the kernel's flags.
   - **SQLite:** `SQLITE=…`.
2. **The suites with `SIC_PARTS=+opt`:** sic/check.sh (the compile tests at
   every `-O`, the module tests, re, ABI) and c-testsuite. sic/check.sh gets
   the diff as a step once the part is built.
3. **Speed:** the SIC passes against sic-opt's on SQLite at `-O2`. The
   round trip is not counted, since the SIC driver won't have one.
4. **Your QEMU and kernel builds,** before `opt` becomes the default. They
   are where `slots` and `specialize_asm` matter most (static branches,
   canaries).

## Plan

Each step gets its own commit, with the diff clean on what it covers.

1. **Plumbing.**
   - `sic/ir/walk.sic`.
   - `sic/opt` with `Config`, `Run`, the manager, and no passes yet.
   - franken's `opt.rs`, the names `opt` and `opt.<pass>` in parts.rs, and
     the siccomp `Stages::specialize_asm` (cherry-picked).
   - `diff-opt.sh`.
   **Done (2026-12-11),** with `dce` (78 lines in Rust) as the first pass,
   so the plumbing has something to diff:
   - **sic/ir:** `walk.sic`: `Operands` and `FunctionOperands` (from
     analysis.sic), `MarkUsed`, `HasDest`, `IsPure`, `ValIndex`. The
     operator tags (`BIN_*`, `UN_*`, `CMP_*`, `CAST_*`) moved from
     sic/llvm to `ir.sic`.
   - **Value ids as indexes:** `ValIndex` maps a local to its id and
     parameter `i` (`PARAM_VAL_BASE + i`) to `next_val + i`.
   - **franken:** `opt.<pass>` is built when sic/opt's `Built()` has it, so
     `-print-parts` lists each pass. `SIC_PARTS=+opt` takes the built
     ones; an unbuilt pass is an error.
   - **`diff-opt.sh`:** all files the same with `+opt.dce` at `-O2`, `-Os`
     and `-O3` (SQLite left out there), and `diff-llvm.sh` still finds the
     SIC back end's modules and objects the same at `-O2`. On
     SQLite the mixed loop (Rust passes, SIC dce, a round trip per round)
     takes 11.6 s against 7.4 s, and the IR is the same.
   - **SIC gaps:** `any` is a type name, so a local can't be called so. A
     SIC struct named `Result` breaks the crate `--emit-crate` writes (its
     helpers use Rust's `Result`), so `Run` returns an `Output`.
2. **`ir-fold`, `algebraic`, `dce`,** with `apply_replacements` and
   `prune_defs`. `algebraic` uses fold's constant helpers. `-O0` then needs
   only `inline` from Rust.
   **Done (2026-12-11):** `fold.sic`, `algebraic.sic`, and `replace.sic`
   (`apply_replacements`, `prune_defs`, the constant helpers, and Rust's
   `==` on a `Val`: floats as floats, byte constants by content).
   `diff-opt.sh` finds all 923 files the same at `-O0`, `-O2` and `-O2
   -march=haswell`, and `sic/build.sh --test` passes; folding
   changes the IR of 18 of the first 100 compile tests, so the diff sees
   it.
   - **Exact arithmetic:** fold.rs computes in `i128`, where a `UInt` above
     `i64::MAX` stays positive. SIC's `i128` gives the same divisions,
     remainders and comparisons; the other operations keep only the low 64
     bits, so they are done in `u64`.
   - **Memory:** two inputs need far more than the rest: SQLite at `-O3`
     (15.6 GB in Rust alone) and test_0662 (about 15 GB at `-O2
     -march=haswell`). Run diff-opt.sh with few jobs, and `-O3` without
     SQLite (`SQLITE_DIR=/nonexistent`).
3. **`inline`.** With it, `-O0` and `-O1` are all SIC.
   **Done (2026-12-11):** `inline.sic`, values and blocks numbered in
   inline.rs's order, so the module is the same: `diff-opt.sh` finds all
   923 files the same at `-O0`, `-O2`, `-Os`, `-O2 -march=haswell`, and
   `-O3` without SQLite. At `-O0` the enabled passes (`inline`,
   `ir-fold`) are all SIC, so the whole stage is one `Run`. SQLite at
   `-O2` takes 14.7 s against 7.3 s in Rust, mostly the round trips of the
   mixed loop, and its IR is the same.
   - **State across rounds:** `Run` takes and returns the functions spliced
     into themselves (`self_done`), as sic-opt's `Inline` keeps them; there
     are no container globals in SIC code.
   - **SIC gap:** `s.split(sep)` gives a `tuple(before, after)`, yet
     `list<string> l = s.split(" ")` compiles and crashes on use (PLAN.md).
   - **diff-opt.sh** now fails when fewer files were compared than the
     corpus has (a run stopped for memory).
4. **`slots` and `prune_dead_blocks`.**
   **Done (2026-12-11):** `slots.sic` (slots.rs: stored-once slots, the
   value-set analysis, constant parameters) and `resolve.sic` (asm_imm.rs's
   `Resolver`, constant branches, `prune_dead_blocks`; step 5 reuses the
   `Resolver`). `diff-opt.sh` finds all files the same at `-O0`, `-O2`,
   `-Os`, `-O2 -march=haswell` and `-O3` (without SQLite). At `-O2` the
   whole stage is now SIC except `vec-split`, `devirtual` and `tree-rec`.
   - **test_0662** (an `always_inline` stress test) gives the same IR with
     all passes in SIC in 2.5 s and 190 MB; Rust's passes take 9.8 s and
     15.9 GB, its inliner copying the callee at every call. `diff-opt.sh`
     has `SKIP=regex` to leave such a file out when memory is short.
   - **A value set** is a struct with an inline `i64 v[16]`, copied by
     value; a block's entry states are one flat list.
   - **`ir::AsmNames`** now reads the `InlineAsm` instructions there are,
     as Rust's `asm_names` does: a removed one's entry stays in
     `Function.asms` until the module is written.
   - **SIC gap:** `*p = l` with `p` a `list<T> *` does nothing (PLAN.md).
5. **`specialize_asm`:** `opt.asm`.
   **Done (2026-12-11):** `asm.sic`, asm_imm.rs's `specialize_asm` and
   `resolve_inline_asm` over resolve.sic's `Resolver`; franken's
   `Stages::specialize_asm` is it with `SIC_PARTS=+opt.asm`, which `+opt`
   includes.
   - **Helper names** carry Rust's `DefaultHasher` (SipHash-1-3, keys 0)
     of the helper text: `StrHash` gives Rust's value on the strings
     checked against it.
   - **Errors:** GCC's "impossible constraint in asm" comes out word for
     word; `diff-opt.sh` now compares the messages when both compilers
     fail (`DIFF-ERR`). test_0650 expects it.
6. **`vec-split`, `devirtual`, `tree-rec`.**
   **Done (2026-12-12):** `vec_split.sic`, `devirtual.sic` and
   `tree_rec.sic`; every IR pass is now SIC with `+opt`. `diff-opt.sh`
   finds all files the same at `-O0`, `-O2`, `-Os`, `-O2 -march=haswell`
   and `-O3` (without SQLite).
   - **vec_split.rs** numbered the parts of the split slots in hash-set
     order; it now goes by slot id (on main and release/0.3.x), which SIC
     follows.
   - **New ids** in `vec_split.sic` come from a counter stored into
     `next_val` at the end: `ir::ValIndex` puts the parameters after
     `next_val`, so moving it early sends their lookups past the facts.
   - **SIC gap, again:** devirtual's tables came back empty through
     `*out = table` (a `list<T> *`); they are appended instead.
   - **Size:** the SIC part is about 5,400 lines, against the 3,500
     estimated below.
7. **Everything:** the suites with `+opt`, SQLite and speed. Then your QEMU
   and kernel builds, and after those `opt` becomes franken's default.

The SIC part should be about 3,500 lines, plus 300 in sic/ir.

## Alternatives

- **The pass manager only in Rust,** one round trip per SIC pass per round.
  It is simpler, but with eight passes and up to eight rounds it adds seconds
  on SQLite. That cost would stay in the default build until the SIC driver.
- **The whole stage as one part, with no `opt.<pass>`:** less plumbing, but a
  difference could then only be traced by reading the dump. Per-pass
  switching is what PLAN.md asks of franken.
- **Port if_conv.rs too:** it is dead code in siccomp, so there is nothing to
  diff it against.

## Open questions

1. **Part names:** Rust's `-f` names, `opt.inline`, `opt.vec-split`,
   `opt.devirtual`, `opt.ir-fold`, `opt.algebraic`, `opt.dce`,
   `opt.tree-rec`, plus `opt.slots` (`prune_dead_blocks` and `slots`) and
   `opt.asm` (`specialize_asm`). `opt` is every built one. Recommended.
2. **`Stages::specialize_asm`** in siccomp, cherry-picked to release/0.3.x.
   The alternative would be for the SIC stage to run it and for Rust's to
   skip an already specialized module, but that changes siccomp's logic.
   Recommended: the field.
3. **When Rust's output depends on hash order:** SIC uses a defined order
   (blocks, then instructions). If Rust differs only by hash order, siccomp
   is changed to the same defined order (a fix, cherry-picked), rather than
   SIC imitating FxHash. This is decided only if the diff hits such a case.
   The fallback is a DIFFERENCES.md entry with an order-insensitive compare
   for that pass.
4. **The bar:** identical `.sir` on all of diff-opt.sh's runs before `opt`
   becomes the default, as for `llvm`. Recommended.
