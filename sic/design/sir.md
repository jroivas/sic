# Design: `.sir`, the serialized IR

Status: approved 2026-12-05. CBOR as the encoding, a map at the top level only,
extended by new top-level keys. The Rust side ships in 0.3.2 (siccomp/); the
SIC side is 0.4.0 work.

Step 2 of sic/PLAN.md: the IR in SIC, and a serialization that both
compilers read and write. This document fixes the format and how it is
tested. The SIC in-memory IR gets its own short document once the format is
agreed; this one fixes only what the format needs from it (types by id, below).

## Why a file format

The IR is the boundary every later part uses:

- the SIC LLVM back end (step 3) reads IR that Rust lowering produced;
- each SIC optimizer pass (step 4) reads IR and writes IR, diffed against Rust's;
- the SIC front end (step 5) writes IR that the Rust passes and back ends read;
- Cranelift in 0.4.x: a Rust crate module reads the IR and calls sic-cranelift
  unchanged.

The PLAN's rule is that a big tree crosses the Rust/SIC line serialized, not as
lists of structs. So `.sir` is the in-process boundary (a byte buffer handed
across) and also a file: `--emit-sir`, and a `.sir` file given as input.

## What it holds

Exactly one `sic_ir::Module`, everything in it, so the round trip is lossless:
globals, externs, functions and their blocks, the type definitions, and every
metadata field (sections, visibility, the module exports the driver writes the
`.smod` manifest from, the asm helpers, and so on).

Not in it: the compile flags (`BackendOptions`: `-O`, `-g`, PIC, mitigations).
They come from the command line that compiles the `.sir`, as they do today.
The target is recorded only to refuse a mismatch.

## Decisions

1. **CBOR is the encoding** (RFC 8949); the content is ours, defined here. Any
   CBOR tool can dump a `.sir` file (`python3 -m cbor2.tool`, cbor.me).
2. **A map at the top level, arrays below it.** The top level is a map with
   string keys, and it is the only place the format is extended (below).
   Everything inside a key's value is arrays: positional, compact, and fixed in
   shape for as long as that key exists. Instructions alone are hundreds of
   thousands for SQLite, so the arrays are what keeps the file small.
3. **Strings and types are interned in tables** under the top-level keys
   `strings` and `types`, and referred to by index everywhere else. Names
   repeat constantly (`GetFieldPtr` carries the struct's name; a big C struct
   type appears in hundreds of instructions), so this keeps the file small and
   makes type equality an index compare. Map keys are the only literal text.
4. **The output is deterministic:** the same `Module` gives the same bytes,
   from either writer. That is RFC 8949's core deterministic encoding (§4.2.1:
   shortest integer forms, definite lengths, map keys sorted by their encoded
   bytes), plus: sets written sorted, and tables numbered in a defined order.
   It lets the tests compare bytes, and the self-host check (step 7, stage 2
   and 3 byte-identical) needs it anyway.
5. **Floats are written as their 64-bit pattern**, an unsigned integer, not as
   CBOR floats. CBOR's deterministic rules shorten a float to the smallest
   exact width and normalize NaNs; the IR needs every bit (NaN payloads, -0.0).
6. **Tags are fixed numbers, listed in this document** (appendix), not "whatever
   the Rust declaration order is today". A new variant takes the next number;
   numbers are never reused.
7. **A subset of CBOR:** unsigned and negative integers, byte strings, text
   strings (valid UTF-8), arrays, `false`, `true`, `null`, one map (the top
   level, string keys), and the self-describe tag 55799 once, at the start.
   No other tags, no floats, no indefinite lengths. A reader refuses other
   item types where it expects these; it does not check that the encoding is
   the shortest (the writers' tests do).

## Extensibility

The top-level map is the only extension point. A key's content, once defined,
never changes meaning; when it is no longer suitable, a new top-level key with
a new format takes its place.

| change | how | an older reader |
|---|---|---|
| new information, safe to ignore (a hint, debug data) | a new top-level key | skips it |
| new information it must not ignore (it changes the code) | a new top-level key, named in `requires` | refuses the file, naming it |
| a key's content is unsuitable or needs extending | a new key with the new format (`functions2`); the old key is deprecated | refuses the file: a required key is missing |
| a new instruction, terminator, type or constant | the next tag in the existing key | refuses the file if it meets the tag |
| a change to the top level itself | `version` + 1 | refuses the file |

- **Replacing a key.** Say the encoding of blocks turns out wrong. Blocks live
  inside `functions`, so the new encoding is a new top-level key
  `functions2`, specified in its own section of this document, and
  `functions` is marked deprecated here:
  - a writer writes only the newest key;
  - a reader reads the newest key it knows, and the old one too for as long as
    it is kept, so files written before stay readable;
  - inside the new key everything is defined afresh: its arrays, and its tags,
    which may start over;
  - a deprecated key is dropped from readers with a `version` bump, never
    silently.
- **Required keys are what makes a replacement safe.** The keys a module
  cannot be read without (`strings`, `types`, `globals`, `functions`,
  `externs` and the header keys) are always written, even when empty. An older
  reader given a file with `functions2` and no `functions` refuses it ("missing
  key `functions`") instead of reading a module with no code.
- **`requires`** covers the other case: a new key that adds something the code
  depends on, with nothing replaced. It lists such keys by name, and a reader
  refuses a file that requires a key it does not know.
- **Optional keys** (the module metadata: sections, visibility, exports...) are
  left out when empty, and a reader takes them as empty. Most of them are
  empty in a typical file.
- **Unknown keys are skipped** unless `requires` names them.
- **Tags are only appended.** A new instruction, terminator, type or constant
  takes the next free tag in the key it belongs to. An older reader meeting it
  refuses the file with the tag's number; an older reader given IR that does
  not use it reads the file fine. Changing the fields of an existing tag is a
  change of the key's content: that is a new key.

Version 1 has no `requires`.

## Layout

A `.sir` file is the self-describe tag (bytes `d9 d9 f7`) followed by one map,
the **module map**.

Notation: `uint`, `int` (either sign), `bool`, `bytes`, `null`; `str` a string
index (uint); `ty` a type index (uint); `[x]` an array of `x`; `x?` either `x`
or `null`.

### The module map

Required keys are always written, even when empty; an optional one is left
out when empty (or absent, for a single value).

| key | value | |
|---|---|---|
| `format` | text `"sir"` | required |
| `version` | uint, 1 | required |
| `requires` | [text] | optional |
| `producer` | text: `sic 0.4.0-dev`, informative | optional |
| `target` | text: the triple, `x86_64-unknown-linux-gnu` | required |
| `ptr_size` | uint: 8, or 4 for `-m32` | required |
| `strings` | [text], the string table | required |
| `types` | [type entry], the type table | required |
| `name` | str | required |
| `globals` | [global] | required |
| `functions` | [function] | required |
| `externs` | [extern] | required |
| `type_defs` | [[str, ty]] | optional |
| `sic_type_aliases` | [[str, str]] | optional |
| `source_file` | str | optional |
| `module_producer` | str: `Module::producer`, what goes into `.comment` | optional |
| `sic_module` | str | optional |
| `imported_links` | [str] | optional |
| `float_vararg_externs` | [str] | optional |
| `file_asm` | [str] | optional |
| `weak_externs` | [str] | optional |
| `hidden_symbols` | [str], sorted by the strings' bytes | optional |
| `visible_symbols` | [str], sorted by the strings' bytes | optional |
| `asm_text_helpers` | [[str, str]] | optional |
| `asm_deferred` | [[helper str, first_imm uint, int_only [bool], file str?, line uint, col uint]] | optional |
| `data_sections` | [[str, str]] | optional |
| `fn_sections` | [[str, str]] | optional |
| `noreturn` | [str] | optional |
| `debug_types` | [[str, ty]] | optional |
| `no_stack_protector` | [str] | optional |
| `patchable_entry` | [[str, uint, uint]] | optional |
| `fn_targets` | [[str, str]] | optional |
| `used_functions` | [str] | optional |
| `sic_enum_exports` | [[name str, [[variant str, value int]]]] | optional |
| `sic_tagenum_exports` | [[name str, [[variant str, tag int, payload ty?]]]] | optional |
| `sic_generic_fn_exports` | [str] | optional |
| `sic_struct_ctors` | [[str, str]] | optional |
| `sic_struct_dtors` | [[str, str]] | optional |
| `sic_struct_owned` | [[str, [str]]] | optional |
| `sic_struct_methods` | [[str, str, str]] | optional |
| `sic_module_deps` | [str] | optional |
| `sic_fn_defaults` | [[name str, params [str], defaults [int?]]] | optional |

`Module::producer` is keyed `module_producer`, since `producer` names the
compiler that wrote the file. Every other key is the Rust field's name.

The target is recorded because the IR is target-shaped: byte offsets, element
sizes and `sizeof` are already computed. A reader compiling for another triple
or pointer size refuses the file instead of miscompiling it.

### Numbering the tables

A writer encodes the module first, giving each string and type an index when it
first meets it, then writes the map with the tables in it. "First meets" is in
this order: the module's fields in the order of the table above (from `name`
on), each function's fields left to right, blocks and instructions in order,
an instruction's fields left to right. A type's components are
numbered before the type itself, so a type entry refers only to earlier
entries, and a reader builds the table in one pass.

The order of the keys in the encoded map is the deterministic one (sorted);
the numbering order above is separate and does not depend on it.

### The string table

Text strings, valid UTF-8 (Rust's `String` is; the Rust reader checks). Equal
strings get one entry.

`Constant::Bytes` and aggregate initializer bytes are not strings: they are
CBOR byte strings, written in place.

### The type table

Each entry is an array, tag first. Equal types (`Type`'s `PartialEq`) get one
entry.

| tag | type | then |
|---|---|---|
| 0 | `Void` | |
| 1 | `Bool` | |
| 2 | `Int` | bits uint, signed bool |
| 3 | `Float32` | |
| 4 | `Float64` | |
| 5 | `Float80` | |
| 6 | `Pointer` | pointee ty |
| 7 | `Array` | elem ty, len uint |
| 8 | `Struct` | name str?, pack_limit uint?, fields [[str, ty]], packed bool, bitfields [uint?], field_aligns [uint?], field_packed [bool], min_align uint?, layout_order [uint]? |
| 9 | `Union` | name str?, pack_limit uint?, fields [[str, ty]], field_aligns [uint?], field_packed [bool], packed bool, min_align uint? |
| 10 | `Function` | ret ty, params [ty], variadic bool, cc uint (0 SysV, 1 Win64) |

Fields are in the order Rust declares them. The parallel lists (`bitfields`,
`field_aligns`, `field_packed`) are empty when no member has one, as in Rust.

A pointer to a named struct keeps whatever the lowering put there (the opaque
pointee by name, as today): the table stores types as they are, it does not
resolve or merge them.

### Globals, externs, functions

Each is an array of its fields, in the order Rust declares them.

A **global**: [name str, ty, init constant?, linkage uint, constant bool,
align uint?, thread_local bool]. Linkage: 0 External, 1 Internal, 2 Private,
3 Import, 4 Weak.

An **extern**: [name str, sig ty (a `Function` type)].

A **function**: [name str, sig ty (a `Function` type), params [[name str, ty]],
[block], linkage uint, constructor?, noinline bool, always_inline bool,
volatile_slots [uint], next_val_id uint, next_block_id uint]. A constructor
is [kind uint (0 Startup, 1 Exit), priority int].

The two counters are private in `Function`, and later passes allocate ids from
them, so they must survive: sic-ir gets a getter and a setter for them.

A **block** is an array: [id uint, label str?, [instr], terminator].

### Values and constants

A `Val`: a local, by far the most common operand, is a bare uint (its id).
Anything else is an array:

| form | val |
|---|---|
| uint | `Local(id)` |
| [1, index uint] | `Global` |
| [2, funcref uint] | `Func` |
| [3, constant] | `Const` |

A reader tells them apart by the CBOR type (integer or array). A function
reference is `index * 2 + 1` for an extern and `index * 2` for a defined
function (Rust's `FuncRef` sets bit 31 for an extern; that stays Rust's).

A `Constant` is an array:

| tag | constant | then |
|---|---|---|
| 0 | `Int` | int |
| 1 | `UInt` | uint |
| 2 | `Float` | uint, the f64's bit pattern |
| 3 | `Bool` | bool |
| 4 | `Null` | |
| 5 | `Undef` | |
| 6 | `Bytes` | bytes |
| 7 | `Zeroinit` | |
| 8 | `GlobalAddr` | global index uint |
| 9 | `Aggregate` | bytes, relocs [[offset uint, target]] |
| 10 | `F80` | bytes: a `long double`'s 10-byte x87 image (0.3.4) |

A relocation target is [0, global index uint, addend int] or [1, funcref uint].

`F80` came in 0.3.4, with `long double` computed in x87 precision on LLVM
(sic/design/f80.md). An older reader refuses a file with one ("unknown
constant tag 10"), as for any unknown tag; the version stays 1.

### Instructions

An instruction is an array: its tag, then its fields in the order Rust declares
them. By field type: a `ValId` uint, a `Val` as above, a `Type` ty, a `String`
str, `u32`/`u64`/`usize` uint, `bool` bool, an `Option` the value or `null`, a
`Vec` an array. The small operator enums (`BinOp`, `UnOp`, `CmpOp`, `CastOp`,
`AtomicOp`, `FCmp`) are a uint each, numbered in the appendix.

| tag | instruction | fields |
|---|---|---|
| 0 | `Alloca` | dest, ty, align uint? |
| 1 | `Load` | dest, ptr val, ty |
| 2 | `LoadReadonly` | dest, ptr val, ty |
| 3 | `Store` | val, ptr val |
| 4 | `VolatileLoad` | dest, ptr val, ty |
| 5 | `VolatileStore` | val, ptr val |
| 6 | `BinOp` | dest, op, lhs val, rhs val, ty |
| 7 | `UnaryOp` | dest, op, val, ty |
| 8 | `Cast` | dest, op, val, to_ty |
| 9 | `Cmp` | dest, op, lhs val, rhs val, ty |
| 10 | `Call` | dest uint?, func funcref, args [val], ret_ty |
| 11 | `CallIndirect` | dest uint?, fptr val, args [val], ret_ty, func_ty ty |
| 12 | `GetFieldPtr` | dest, base val, field_idx uint, struct_name str?, byte_offset uint, result_ty |
| 13 | `GetElemPtr` | dest, base val, index val, elem_size uint, result_ty |
| 14 | `PtrOffset` | dest, base val, offset val |
| 15 | `Select` | dest, cond val, on_true val, on_false val, ty |
| 16 | `VecMoveMask` | dest, val, ty |
| 17 | `Simd` | dest, op (simd op), args [val], arg_ty, ty |
| 18 | `MemCopy` | dst val, src val, size uint, align uint |
| 19 | `MemSet` | dst val, val, size uint, align uint |
| 20 | `VlaAlloc` | dest, size val, calloc funcref |
| 21 | `VlaFree` | alloc uint, ptr val, free funcref |
| 22 | `DynAlloca` | dest, size val, malloc funcref |
| 23 | `InlineAsm` | template str, constraints str, outputs [[val, ty]], args [[val, ty, elem ty?]], at str |
| 24 | `BSwap` | dest, val, ty |
| 25 | `AtomicLoad` | dest, ptr val, ty |
| 26 | `AtomicStore` | ptr val, val, ty |
| 27 | `Fence` | |
| 28 | `AtomicRmw` | dest, op, ptr val, val, ty |
| 29 | `AtomicCas` | dest, ptr val, expected val, desired val, ty |
| 30 | `VaStart` | list_ptr val |
| 31 | `VaArg` | dest, list_ptr val, ty |
| 32 | `VaEnd` | list_ptr val |
| 33 | `ReturnAddress` | dest |
| 34 | `FrameAddress` | dest |
| 35 | `SrcLine` | line uint |
| 36 | `DbgVar` | name str, ty, slot uint, is_param bool |

A **SIMD op** is a bare uint (its tag, appendix), or an array for the six with
data: [tag, `CmpOp` uint] for `ICmp`, [tag, `FCmp` uint] for `FCmp`, [tag,
bytes (16)] for `Shuffle` and `Const`, [tag, lane uint] for `Extract` and
`Insert`.

A **terminator** is an array:

| tag | terminator | then |
|---|---|---|
| 0 | `Ret` | val? |
| 1 | `Jump` | block id uint |
| 2 | `CondJump` | cond val, then_bb uint, else_bb uint |
| 3 | `Switch` | val, default uint, arms [[int, block id uint]] |
| 4 | `Unreachable` | |

Debug markers (`SrcLine`, `DbgVar`) are always written: dropping them would
make `-g` output differ.

### Size

`Load { dest: 17, ptr: %12, ty: 3 }` is `[1, 17, 12, 3]`: 5 bytes. The same
instruction as a map with string keys would be about 22 bytes; that is why
everything below the top level is arrays. The real size and speed are measured on SQLite (Tests, 5).

## Where the code goes

- **Rust, in 0.3.2: crate `siccomp/crates/sic-sir`**, the writer and reader
  over `sic_ir::Module`, on the `cbor2` crate (MIT). It is in siccomp/ so the
  0.3 compiler reads and writes `.sir` itself: it is the reference the SIC side
  is compared with, the bootstrap can hand IR to a SIC part, and the Cranelift
  crate module of 0.4.x reads with it. Made on main and cherry-picked to
  release/0.3.x, like a fix.
- **How it uses `cbor2`:** the writer builds a `cbor2::Value`, interning strings
  and types in the walk order, puts the top-level keys in bytewise order and
  encodes with `to_vec`. A test checks that this equals `cbor2`'s
  `to_canonical_vec` (RFC 8949 §4.2.1), so the output is the deterministic
  encoding without a second canonicalizing pass over a big module. The reader
  decodes a `Value` and walks it.
- **SIC, in 0.4.0: hand-written**, module `cbor` in `sic/cbor/` (the subset
  above only, general, no IR in it), and module `ir` in `sic/ir/`: the IR's
  data types and `sir.sic`, the writer and reader. With the Rust side on a
  third-party CBOR implementation, the two are independent, so the
  byte-for-byte test (3) also checks the SIC encoder against a standard one.
- **The SIC IR types:** one SIC type per Rust type, field for field, with one
  difference the format suggests: a type is a `u32` index into the module's
  type table, not a recursive tree. The table is interned as in the file, so
  type equality is `a == b`, and SIC needs no recursive boxed type. The Rust
  side keeps its trees; the readers and writers translate.
- **Reminder for the SIC side:** copying a SIC struct shares its list fields
  (lists are counted handles). Code that duplicates a block or an instruction
  list has to `clone()` it, or both copies change together.

## Driver switches

In siccomp's driver (0.3.2), so franken has them too:

- **`--emit-sir`:** writes the module after the IR passes of the given `-O`, to
  `<input>.sir` (or `-o`). The text form stays `--emit-ir` (display.rs).
- **A `.sir` input:** goes straight to the back end with the command line's
  flags; no IR passes run on it, since it was written after them. So
  `sic -O2 --emit-sir a.c` then `sic -O2 -c a.sir` gives the same object as
  `sic -O2 -c a.c`.
- **`--emit-ir` on a `.sir` input** prints it as text: the way to look at what
  a SIC part wrote.
- **`--dump-sir`** prints the CBOR itself in diagnostic notation, with the
  indexes and tags resolved in `#` comments: the way to look at the encoding.
- **`SIC_SIR_ROUNDTRIP`** (environment, like `SIC_PARTS`, to reach every
  compile in a build), at the two boundaries later steps use, after lowering
  and after the IR passes:
  - `rust`: the module is written and read back, and written again: the two
    byte buffers must be equal (a difference fails the compile);
  - `sic` (franken only, 0.4.0): written by Rust, read by SIC, written by SIC,
    the two byte buffers compared, then read back by Rust;
  - unset: nothing, as today.

## Tests

1. **Every variant, both directions:** a Rust unit test builds each `Instr`,
   `Terminator`, `Type`, `Constant`, `SimdOp` and operator variant and checks
   `write(read(bytes)) == bytes`. The writer's matches are exhaustive, so a new
   variant in sic-ir is a compile error in the writer until it gets a tag.
2. **Standard CBOR:** the unit test also checks each file with `cbor2`'s
   well-formedness check, and that decoding it to a `cbor2::Value` and
   encoding that canonically gives the same bytes (it is deterministic).
3. **SIC equals Rust, byte for byte:** with `SIC_SIR_ROUNDTRIP=sic`, the
   compile tests, c-testsuite, the module tests, std, art, re and sicpp. Any
   byte that differs fails the compile, with the offset and both bytes.
4. **Lossless end to end:** check.sh under `SIC_SIR_ROUNDTRIP=sic` produces
   the same objects as without it (the compile tests compare outputs; for the
   objects, a hash of each `.o` in both runs). The SQLite amalgamation too, and
   your QEMU and kernel builds when you run them: they carry the inline asm,
   sections, visibility and other corners the tests are thin on.
5. **Extensibility:** a reader given a file with an unknown top-level key skips
   it; with an unknown key in `requires`, a missing required key, an unknown
   tag or a higher `version`, it refuses with a message naming it. A hand-made
   file with `functions2` in place of `functions` is refused, not read as a
   module with no code.
6. **Cost:** the time and size of `.sir` for SQLite, below.

### Measured (2026-12-05, SQLite amalgamation, 9.5 MB of C)

| | `-O0` | `-O2` |
|---|---|---|
| compile | 4.39 s, 651 MB | 9.39 s, 792 MB |
| with `SIC_SIR_ROUNDTRIP=rust` (6 encodes/decodes) | 5.51 s, 1005 MB | 10.19 s, 1196 MB |
| `.sir` size (gzip) | 4.3 MB (1.9 MB) | 5.2 MB (2.3 MB) |
| compiling the `.sir` | 2.33 s | 2.06 s |

A write and a read take about 0.37 s: 8% of an `-O0` compile, 4% of `-O2`,
more than the 5% hoped for at `-O0`. Most of it, and the memory, is the
`cbor2::Value` tree; the open question on speed below has the fix if it
matters. Objects are the same with and without the round trip, and from the
`.sir`.

## Plan

1. **0.3.2, siccomp/:** the getter and setter in sic-ir, the crate `sic-sir`,
   its unit tests, and the driver's `--emit-sir`, `.sir` input and
   `SIC_SIR_ROUNDTRIP=rust`. Tests 1, 2, 4 (with `rust`), 5 and 6. Doc in
   doc/, CHANGELOG. Cherry-picked to release/0.3.x.
2. **0.4.0, sic/:** the SIC modules `cbor` and `ir`. `SIC_SIR_ROUNDTRIP=sic` in
   franken, tests 3 and 4.
3. sic/PLAN.md updated: step 2 done; the IR is ready for step 3, the LLVM back
   end in SIC.

## Open questions

- **Types by index in the SIC IR:** proposed above. The alternative is a
  recursive type, as Rust has, which SIC would need a boxed recursive struct
  for. The index keeps the SIC side simple and fast, at the price of the SIC
  IR not mirroring Rust's exactly in that one place.
- **Where the round trip runs:** after lowering and after the IR passes, as
  proposed, or also between each pass (slower; it would catch a pass that
  leaves the IR in a state only the in-memory form can hold).
- **`cbor` in std later?** It is general, so other SIC programs could use it.
  Proposed: keep it in `sic/cbor/` until its API has settled, then decide.
- **The speed:** the `Value` tree costs memory and time for a big module; if
  test 6 shows too much, `cbor2`'s lower-level API is the fallback, with the
  same bytes.

## Appendix: operator and SIMD tags

Each is a uint, numbered from 0 in this order.

- `BinOp`: Add, Sub, Mul, SDiv, UDiv, SRem, URem, FAdd, FSub, FMul, FDiv, FRem,
  And, Or, Xor, Shl, AShr, LShr, Rotl, Rotr.
- `UnOp`: Neg, FNeg, Not, BoolNot, Clz, Ctz, Popcnt.
- `CmpOp`: IEq, INe, ISLt, ISLe, ISGt, ISGe, IULt, IULe, IUGt, IUGe, FOEq,
  FONe, FOLt, FOLe, FOGt, FOGe.
- `FCmp`: Eq, Ne, Lt, Le, Gt, Ge, Ord, UEq, UNe, ULt, ULe, UGt, UGe, Uno.
- `CastOp`: SExt, ZExt, Trunc, IntToPtr, PtrToInt, BitCast, SIToFP, UIToFP,
  FPToSI, FPToUI, FPExt, FPTrunc, BoolToInt, Typed.
- `AtomicOp`: Add, Sub, And, Or, Xor, Xchg.
- `SimdOp`: Add, Sub, Mul, And, Or, Xor, AndNot, SAddSat, UAddSat, SSubSat,
  USubSat, SMin, SMax, UMin, UMax, AvgRound, SMulHi, UMulHi, MulHrs, FAdd,
  FSub, FMul, FDiv, FMin, FMax, AddPairwise, Abs, Neg, Not, Popcnt, FSqrt,
  FAbs, FNeg, FNearest, FFloor, FCeil, FTrunc, Shl, LShr, AShr, ICmp, FCmp,
  SWidenLow, SWidenHigh, UWidenLow, UWidenHigh, SNarrow, UNarrow, SIToFP,
  FPToSI, FPromoteLow, FDemote, Shuffle, Swizzle, Splat, Extract, Insert,
  Select, Bitcast, Fma, MoveMask, Const.
