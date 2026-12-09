# Design: the LLVM back end in SIC (module `llvm`)

Status: accepted 2026-12-07. LLVM-C is declared by hand, with no
`#include`, and checked against the headers. The helpers go to sic/ir: both
back ends use each of them, and the front end most. The bar and
`SIC_DUMP_LLVM` are as recommended (open questions 3 and 4).

Step 3 of sic/PLAN.md: the back end in SIC. It reads the SIC IR (sic/ir) and
builds the same LLVM module siccomp's sic-llvm builds through inkwell, but
calls LLVM-C directly. Then LLVM optimizes it and writes the object or `-S`
text, as today.

## What it must do

- **The same LLVM module:** the text `SIC_DUMP_LLVM` prints before the LLVM
  passes must equal sic-llvm's, line for line. This holds on every compile
  test, every `-O`, with and without `-g`, at `-m32`, and on SQLite. The
  same module through the same LLVM gives the same object, so the objects
  are compared too.
- **Everything sic-llvm does,** including:
  - mitigations and their module flags, `target("…")`;
  - sections, visibility, `dso_local` via `assume_local`, aliases;
  - constructors, `llvm.used`;
  - the inline-asm helpers, `long double` as x87 at memory and calls;
  - SysV and ms_abi argument passing, varargs, atomics, SIMD and DWARF.
- **Fit franken:** `SIC_PARTS=llvm` swaps it in for the Rust back end, and
  the identifier's `b` becomes `B`. siccomp's compiler stays as it is.

sic-llvm is about 2,400 lines:

| File | Lines | What it does |
|---|---|---|
| lib.rs | 517 | module, globals, attributes, the target machine |
| func.rs | 1,205 | instructions, calls, ABI |
| simd.rs | 338 | `Instr::Simd` as LLVM vector ops and intrinsics |
| debug.rs | 175 | DWARF |
| types.rs | 165 | types and signatures |

It also uses about 1,000 lines of sic-ir helpers that sic/ir doesn't have
yet; see "What sic/ir needs first".

## The proposal in one paragraph

A folder module `sic/llvm/`, one file per Rust file, built by
`sic/build.sh` with `--emit-crate` like the other parts.

- **LLVM-C:** declared by hand in `llvmc.sic`, with only the functions used
  (about 180) and no `#include`. A test checks each declaration against
  LLVM's own headers.
- **Data in:** the `.sir` bytes plus a flat options struct cross from Rust;
  the object bytes come back.
- **Order of work:** sic/ir gets the layout, ABI and analysis helpers
  sic-llvm takes from sic-ir. Then the back end is ported file by file, and
  a script diffs its LLVM text against sic-llvm's on the compile tests, the
  first difference first.

## The boundary

The back end works on an `ir::Module`, and structs with lists don't cross
`--emit-crate`, so the module crosses as `.sir`, as for `SIC_SIR_ROUNDTRIP`.

```
Rust driver ── sic_sir::write ──► .sir bytes ─┐
BackendOptions ── flattened ───► Options ─────┼─► llvm::Compile ─► Object { bytes, error }
                                              ┘   (SIC: ReadSir, build, LLVM passes, emit)
```

- **franken** (`sic/franken/src/llvm.rs`):
  - a `SicLlvm` that implements `sic_ir::Backend`;
  - `name()` is `"llvm"`, `sic()` is true, `mitigations()` and
    `writes_assembly()` are true;
  - `parts.rs` puts it in place of `LlvmBackend` in `Stages::backends`
    when `llvm` is active;
  - it is built only when franken has the `llvm` feature, since the SIC
    part links libLLVM.
- **`Options`:** a SIC struct of scalars and strings. That is what
  `--emit-crate` passes as a `S *` parameter.
  - It covers `BackendOptions` and its `Mitigations`.
  - `features` is a comma-joined string.
  - The `Option<…>` fields are a value plus a `has_` flag, as sic/ir does.
- **`Object`:** like irtrip's `Bytes`: a size, the bytes and an error.
  `Free` releases it.
- **Cost:** `.sir` writing and reading is under 0.4 s on SQLite, against
  about 20 s for `-O2` there. It is also the shape the 0.4 driver will
  have, with the module already in SIC.

The target triple comes from `sir.target` and the pointer size from the
options, exactly as now. `-m32` gives `i386-pc-linux-gnu`; otherwise
LLVM's default triple, as lib.rs does.

## LLVM-C from SIC

`llvmc.sic`, inside the module:

- **Handles are opaque structs,** not `void *`, so mixing up a type and a
  value is a compile error: `struct LLVMOpaqueValue; typedef LLVMOpaqueValue
  *LLVMValueRef;`. The same goes for types, the context, the module, the
  builder, the target machine, the DIBuilder and metadata. The names are
  LLVM's, so the C documentation applies.
- **The enums used get explicit values:**
  - `LLVMLinkage`, `LLVMVisibility`, `LLVMIntPredicate` and
    `LLVMRealPredicate`;
  - `LLVMAtomicOrdering`, `LLVMAtomicRMWBinOp`;
  - `LLVMCodeGenOptLevel`, `LLVMRelocMode`, `LLVMCodeModel`,
    `LLVMCodeGenFileType`;
  - `LLVMModuleFlagBehavior`, `LLVMDWARFTypeEncoding` and the `LLVMDIFlags`
    used.
- **Strings:**
  - Where LLVM-C has a length form, use it: `LLVMSetValueName2`,
    `LLVMConstStringInContext2`, `LLVMMDStringInContext2`,
    `LLVMCreateStringAttribute`.
  - Elsewhere, a NUL-terminated copy from a small helper, `CStr(s)`,
    because a SIC `string` view need not end in NUL.
  - LLVM's returned strings are freed with `LLVMDisposeMessage`.
- **Checked against the headers:** `sic/tests/llvm/headers.sh` checks every
  declaration and enum value against LLVM 21's headers, so a wrong
  signature fails the test rather than the ABI.
  - It writes a C file that `#include`s the LLVM-C headers, then repeats
    each declaration from `llvmc.sic`. Conflicting types are an error.
  - It adds a `_Static_assert` per enum value.
  - It compiles that file with `gcc -fsyntax-only`.
  - `llvmc.sic` keeps its declarations in the C-compatible subset for this.
- **Linking:** `sic/build.sh` finds libLLVM with the `llvm-config` it
  already uses for franken. The part records `-lLLVM-21`. In franken,
  libLLVM is already linked through inkwell (llvm-sys, dynamic), so this
  adds no second copy.
- **Same calls as inkwell:** for identical output, each inkwell call is
  ported to the C function inkwell itself makes, read from inkwell 0.11's
  source:
  - `add_global` → `LLVMAddGlobal`;
  - `build_gep` → `LLVMBuildGEP2`;
  - `create_enum_attribute` → `LLVMCreateEnumAttribute` with
    `LLVMGetEnumAttributeKindForName`;
  - `run_passes` → `LLVMRunPasses` with `LLVMCreatePassBuilderOptions`;
  - and so on.

  Where inkwell adds a step (asserting a type, or building a NUL-terminated
  copy), the port does what it does, so the module is the same.

## What sic/ir needs first

The Rust back end uses these from sic-ir. They go into the `ir` module as
new files, since the optimizer (step 4) and the lowering (step 5) need them
too. The 0.3.3 folder-module fix lets them be separate files.

| New file | From | What |
|---|---|---|
| `layout.sic` | types.rs (~300 lines) | sizes, alignments, field offsets, bit offsets of structs (order, packed, aligned, bitfields), unions, arrays; `member_align` |
| `abi.sic` | abi.rs (414) | SysV/ms_abi classification: `classify_params`, `classify_ret_cc`, `ret_in_memory_cc`, `ret_in_x87_pair`, `ArgRegs`, chunks |
| `analysis.sic` | analysis.rs, module.rs | `value_types`, `store_type`, `reachable_functions`, `used_externs`, `used_globals`, `asm_names` |
| `f80.sic` | f80.rs (78) | `f64` to x87 80-bit bytes |
| `asm_helpers.sic` | asm_helpers.rs (52) | the helpers' machine code by name |

- **Shape:**
  - The results are flat lists indexed by type, value or function number:
    no maps, since the IDs are dense.
  - Per type, the layout is computed once into a `list<Layout>` beside
    `Module.types`, with offsets in a shared range like the IR's others.
- **Tests:** ir_test gets cases for the ABI corners that `tests/abi`
  already pins against GCC. The rest is checked through the LLVM diff,
  where a wrong offset or class shows up as a different GEP, `alloca` or
  signature.

## Inside the module

| File | Port of | Notes |
|---|---|---|
| `llvmc.sic` | (llvm-sys) | declarations above |
| `llvm.sic` | lib.rs | `Compile`, `Options`, `Object`, `Free`; the target machine, attributes, globals, aliases, ctors, `llvm.used`, `assume_local`, the pass pipeline |
| `types.sic` | types.rs | value, memory and ABI types; signatures, `declare` |
| `func.sic` | func.rs | blocks, values, instructions, terminators, calls, va_arg, asm, atomics |
| `simd.sic` | simd.rs | `Op::Simd` |
| `debug.sic` | debug.rs | the DIBuilder, subprograms, variables, types |

- **The state is a `private struct` with methods,** per the convention since
  the lexer:
  - `Cx`: context, module, builder, the IR module, options, debug;
  - `Fx`: per function.
- **Lookup tables are lists indexed by number, not hash maps:**
  - function and extern values by the `FuncRef` encoding;
  - globals by index;
  - a function's values by `ValId`, sized from its value count;
  - blocks by `BlockId`.
- **Errors:** on failure a function sets `cx.error` and returns false, and
  `Compile` returns the message. The text is sic-llvm's, so the driver's
  output is the same.
- **LLVM objects** are disposed with `defer` in `Compile`: the module, the
  builder, the context, the target machine, the DIBuilder.
- **`SIC_DUMP_LLVM`:** read in SIC, it prints the module before the passes
  to stderr, as lib.rs does. That is what the diff uses, so siccomp needs no
  change.

## Testing

1. **headers.sh:** the declarations against LLVM-C, described above.
2. **`sic/tests/diff-llvm.sh`, like `diff-lexer.sh`:** for each compile test,
   it runs franken twice with `SIC_DUMP_LLVM=1 -c`. The first run uses
   `SIC_PARTS=+llvm`, the second `SIC_PARTS=-llvm`. It compares the stderr
   text and stops at the first difference with a few lines of context.
   - **Runs:** at `-O0 -g` and `-O2`, plus a `-m32` run of the tests that
     run there, and the module tests.
   - **SQLite:** `SQLITE=…`.
   - **Bring-up:** this is the bring-up tool. Work proceeds test by test
     in order, because early tests are simple: globals and `main` first.
3. **Objects:** the same runs compare `.o` bytes, and `-S` output for a
   sample.
4. **The suites with `SIC_PARTS=+llvm`:** `sic/check.sh` (compile tests at
   every `-O`, the module tests, re, ABI vs GCC) and c-testsuite. As with
   the lexer, `sic/check.sh` gets a step that runs this diff when the part
   is built.
5. **Your QEMU and Linux builds,** before it becomes franken's default, as
   for the lexer: they cover mitigations, sections, asm and `-mcmodel=kernel`.

## Plan

Each step gets its own commit, and the diff must be clean on what it
covers before the next.

1. **sic/ir helpers:** layout, ABI, analysis, f80, asm helpers, plus their
   tests.
   **Done (2026-12-07):** `layout.sic`, `abi.sic`, `analysis.sic`,
   `f80.sic`, `asm_helpers.sic`. `SIC_SIR_ROUNDTRIP=sic` also compares
   each type's size, alignment, offsets and ABI classes, the live sets,
   value types and store widths with sic-ir's; they are equal on every
   suite and SQLite.
2. **`llvmc.sic` and `headers.sh`.**
   **Done (2026-12-08):** `sic/llvm/llvmc.sic` declares 213 functions (the
   LLVM-C ones sic-llvm's binary imports, less inkwell's own `LLVMIsA*`
   checks) and 19 enums. `sic/tests/llvm/headers.sh` finds them all equal
   to LLVM 21's headers (340 enum values and sizes), and catches a wrong
   parameter type, a wrong enum value, and an extra or missing parameter.
   `selftest.sh` builds, verifies and emits a small module through them
   (`llvm::SelfTest`). Both run in `sic/build.sh --test`. The first version
   was generated from the headers once; the file is kept by hand.
   - **SIC fixed on the way (0.3.4):** `struct X;` makes `X` a type.
3. **The plumbing:**
   - franken's `SicLlvm`, `Options` and `Object`;
   - sic/build.sh building `sic/llvm`;
   - a `Compile` that handles the module level: the target machine,
     declarations, globals, ctors, flags, asm, `.ident`;
   - `diff-llvm.sh`.
   At this point, tests made only of globals and declarations already match.
   **Done (2026-12-09):** `sic/llvm/llvm.sic` (lib.rs and types.rs);
   franken's `SicLlvm` (src/llvm.rs), with `SIC_PARTS=+llvm`; the part is
   built with the LLVM back end only. The module level is the same as
   sic-llvm's on all 923 files of `sic/tests/diff-llvm.sh` (`DECLS=1`:
   bodies left out) at `-O0` and `-O2`, non-PIC, and with the kernel's
   code model and mitigations. A function's body is `unreachable` until
   step 4. Notes:
   - **`Options` holds scalars only:** `--emit-crate` can't set a struct's
     string fields from Rust, so `Compile` takes the five strings as
     parameters, and franken builds `Options` zeroed.
   - **No list data pointer:** a SIC list gives no pointer to its elements,
     so arrays for LLVM-C are copied out (`TypeArray`, `ValueArray`). A
     language gap for PLAN.md.
4. **func.sic and types.sic:** instructions, terminators, calls and ABI
   signatures, va_arg, atomics, inline asm, `long double`. The compile tests
   match at `-O0` and `-O2`.
   **Done (2026-12-09):** `sic/llvm/func.sic`. `diff-llvm.sh` (whole
   modules, and `OBJ=1`: the objects too) finds every file the same but the
   ones with SIMD (step 6): 912 of 923 at `-O0` and `-O1`, 903 at `-O2`, and
   likewise non-PIC, at `-Os` without function sections, and with the
   kernel's code model and mitigations. With `SIC_PARTS=+llvm` the compile
   tests pass at `-O0` and `-O2` but the SIMD ones, as do the ABI tests
   against GCC and the module tests but the two of `-g` (step 5).
   - **Found on the way:** `-g0` didn't turn debug information off in
     siccomp (fixed for 0.3.4).
5. **debug.sic:** `-g` matches.
   **Done (2026-12-09):** with `-g` at `-O0`, `-O1` and `-O2`, every
   module and object but the SIMD ones is the same as sic-llvm's, and the
   module tests pass through the SIC back end (154/154). The type cache is
   keyed as sic-llvm's, by sic-ir's text of a type (`TypeText`), so types
   sharing a text share an entry there too.
6. **simd.sic:** tests/intrin and the SIMD compile tests match.
   **Done (2026-12-09):** `sic/llvm/simd.sic`. `diff-llvm.sh` finds all
   923 files the same as sic-llvm's, modules and objects, at `-O0`, `-O2`,
   `-O2 -g -march=haswell` and `-O1 -mavx2`; the SSE intrinsics against
   GCC give a binary identical to sic-llvm's (its two old `-O2` differences
   from GCC, `_mm_div_ss`/`_mm_div_ps`, included).
7. **Everything:** `-m32`, the module tests, SQLite, objects, check.sh with
   `+llvm`. Then your QEMU and kernel builds, and after those, `llvm`
   becomes franken's default (`CLpiOBd` until the others come).
   **Status (2026-12-09):** with `SIC_PARTS=+llvm` the compile tests pass
   at every `-O` (807/807), c-testsuite 220/220, the module tests 154/154,
   the ABI tests against GCC. SQLite's module and object are sic-llvm's.
   `sic/check.sh` compares whole modules and objects, and runs the compile
   tests through it. Left: your QEMU and kernel builds with
   `SIC_PARTS=+llvm`, then the default.

The SIC part should be about 3,000 lines plus 1,000 in sic/ir. LLVM-C is
wordier than inkwell, and SIC has no `?`.

## Alternatives

- **`#include` the LLVM-C headers through sicpp.** This means no hand-kept
  declarations, but it puts the C preprocessor in new SIC code, against the
  project's rule. It also pulls in all of LLVM-C, and its enums become C
  enums with no checking. The header test gives the same safety for the
  ~180 functions used.
- **Generate `llvmc.sic` from the headers** with a script. That's possible
  later, but for 180 functions a hand-kept file plus the check is simpler
  and reads better.
- **Pass the module as structs instead of `.sir`.** `--emit-crate` can't
  pass list fields. Even if it could, the 0.4 driver will hold the module in
  SIC anyway, so the bytes boundary is only franken's.
- **Diff objects only, not LLVM text.** That's a weaker bring-up tool: a
  different object says nothing about where. The text diff names the line.
- **Allow deliberate differences right away** (sic/DIFFERENCES.md). Later,
  yes. During the port, identical text is what makes the diff a test.

## Decisions on the open questions

1. **Bindings:** hand-written `llvmc.sic`, no `#include`, checked by
   headers.sh (user, 2026-12-07).
2. **Helpers in sic/ir:** yes, as they are back-end agnostic (user). Both
   sic-llvm and sic-cranelift use the layout, ABI, analysis, f80 and
   asm-helper code, and sic-frontend all but the analysis.
3. **The bar:** identical LLVM text and objects before `llvm` becomes
   franken's default (the recommendation).
4. **`SIC_DUMP_LLVM`:** stays on stderr; no siccomp change (the
   recommendation).
