# Design: the IR in SIC (module `ir`)

Status: accepted 2026-12-06, with the proposals below: a flat `Instr`, a
16-byte `Val`, sir.md's names.

Step 2 of sic/PLAN.md: the IR's data types in SIC, and `.sir`'s reader and
writer over them (sic/design/sir.md). Every later part works on these types:
the LLVM back end reads them, the optimizer rewrites them, the lowering
builds them. So their shape matters more than the reader and writer.

## What it must do

- Hold everything `sic_ir::Module` holds, so Rust → `.sir` → SIC → `.sir` →
  Rust gives the same bytes (sir.md, test 3), and the SIC parts after it can
  do all that the Rust ones do.
- Be cheap to walk and to change: passes insert, remove and rewrite
  instructions, and SQLite has about a million of them.
- Use what SIC does well today: structs, `list<T>` of structs (unboxed since
  0.3.2), `string`, `dict<string, u32>`. Avoid what it does badly or not at
  all: recursive types, `dict` with struct values, and lists inside list
  elements copied by accident (a struct copy shares its list fields).

## The proposal in one paragraph

Flat structs and indexes. A type is a `u32` index into the module's type table,
as sir.md already proposes. An operand (`Val`) is a 16-byte struct with no heap
part: a kind, an id, and 64 bits for a constant's value. An instruction is one
struct for all 37 instructions, an opcode and fixed operand fields, like
LLVM's or Cranelift's instruction data: no tagged enum with 37 payload
structs. Variable-length parts (call arguments, switch arms, inline asm) live
in per-function lists, and an instruction holds a range of them. Strings in
instructions are indexes into the module's string table.

## Types

```c
enum TypeKind { Void, Bool, Int, Float32, Float64, Float80, Pointer, Array,
                Struct, Union, Function };

struct Type {           // an entry of Module.types; equal types: one entry
    TypeKind kind;
    u32 bits;           // Int
    bool signed;        // Int
    bool packed;        // Struct, Union
    bool variadic;      // Function
    u8 cc;              // Function: 0 SysV, 1 Win64
    u32 elem;           // Pointer: pointee; Array: element; Function: return
    u64 len;            // Array
    string name;        // Struct, Union ("" and has_name false: anonymous)
    bool has_name;
    i64 pack_limit;     // Struct, Union; -1: none (likewise below)
    i64 min_align;
    u32 first, count;   // Struct, Union: Module.fields; Function: Module.params
    u32 flags;          // which per-field lists the Rust type has (they're
                        // empty when no field has one); has layout_order
    u32 order_first;    // layout_order, in Module.orders
};

struct Field { string name; u32 ty; i64 bitfield; i64 align; bool packed; };
```

- **Interning:** a type's key is its encoding as a `.sir` type entry (a few
  bytes of CBOR, as a `string`), in a `dict<string, u32>`. Type equality is
  `a == b`, as in sir.md. `ir` has a `TypeOf(kind, ...)` per kind that interns.
- **Rust's per-field lists** (`bitfields`, `field_aligns`, `field_packed`) are
  per-field values here, with a flag for each saying whether Rust's list is
  empty, so the round trip keeps `[]` apart from `[null, null]`.

## Operands and constants

```c
enum ValKind { None, Local, Global, Func, Extern,
               Int, UInt, Float, Bool, Null, Undef, Zeroinit, GlobalAddr,
               Bytes, Aggregate };

struct Val { ValKind kind; u32 id; u64 bits; };   // 16 bytes
```

- `Local`: `id` is the value id; `Global`: the global's index; `Func` and
  `Extern`: the index in `functions` or `externs` (sir.md's funcref `idx*2+1`
  becomes two kinds).
- The scalar constants carry their value in `bits`: `Int` an `i64`, `Float`
  the `f64`'s bits, `Bool` 0 or 1; `GlobalAddr` the global in `id`.
- `Bytes` and `Aggregate` are rare and big: `id` indexes `Module.consts`, which
  holds their bytes and relocations.
- `None` is an absent operand (`Ret` with no value).
- The same struct is a `Constant` where Rust has one (a global's initializer):
  only the constant kinds appear there.

## Instructions

```c
enum Op { Alloca, Load, ... DbgVar };   // sir.md's instruction tags, in order

struct Instr {          // about 100 bytes
    Op op;
    u8 sub;             // the operator: BinOp, UnOp, CastOp, CmpOp, AtomicOp
                        // or SIMD tag (sir.md's appendix tables)
    u16 flags;          // HAS_DEST (Call, CallIndirect), HAS_STR, HAS_IMM, IS_PARAM
    u32 dest;
    u32 ty, ty2;
    Val a, b, c;
    u64 imm, imm2;
    u32 str;            // a Module.strings index
    u32 first, count;   // operands in Function.operands: arguments
};
```

Each instruction uses the fields in sir.md's field order:

| instructions | fields |
|---|---|
| `Load`, `LoadReadonly`, `VolatileLoad`, `AtomicLoad`, `VaArg`, `BSwap`, `VecMoveMask` | dest, a, ty |
| `Store`, `VolatileStore` | a = val, b = ptr |
| `AtomicStore` | a = ptr, b = val, ty |
| `BinOp`, `Cmp`, `AtomicRmw` | dest, sub, a, b, ty |
| `UnaryOp`, `Cast` | dest, sub, a, ty |
| `Alloca` | dest, ty, imm = align if HAS_IMM |
| `Call` | dest if HAS_DEST, a = the callee (`Func`/`Extern`), args, ty = ret |
| `CallIndirect` | dest if HAS_DEST, a = fptr, args, ty = ret, ty2 = func_ty |
| `GetFieldPtr` | dest, a = base, imm = field_idx, str = struct_name if HAS_STR, imm2 = byte_offset, ty |
| `GetElemPtr` | dest, a = base, b = index, imm = elem_size, ty |
| `PtrOffset` | dest, a = base, b = offset |
| `Select`, `AtomicCas` | dest, a, b, c, ty |
| `Simd` | dest, sub = op, imm = its argument (a lane, a comparison; a 16-byte mask's `consts` index), args, ty = arg_ty, ty2 = ty |
| `MemCopy`, `MemSet` | a = dst, b = src / val, imm = size, imm2 = align |
| `VlaAlloc`, `DynAlloca` | dest, a = size, b = calloc / malloc |
| `VlaFree` | imm = alloc, a = ptr, b = free |
| `InlineAsm` | imm = its index in Function.asms |
| `VaStart`, `VaEnd` | a |
| `ReturnAddress`, `FrameAddress` | dest |
| `SrcLine` | imm = line |
| `DbgVar` | str = name, ty, imm = slot, IS_PARAM |
| `Fence` | |

Accessors with the Rust names (`i.ptr()`, `i.lhs()`, `i.elem_size()`) can come
later, if passes read better with them.

## Functions and the module

```c
struct Terminator { TermKind kind; Val v; u32 a, b; u32 first, count; };
                    // Ret: v (None: no value); Jump: a; CondJump: v, a, b;
                    // Switch: v, a = default, arms in Function.arms

struct Block { u32 id; string label; bool has_label;
               list<Instr> instrs; Terminator term; };

struct Function {
    string name; u32 sig; list<Param> params; list<Block> blocks;
    Linkage linkage; i32 ctor_kind; i32 ctor_priority;   // ctor_kind -1: none
    bool noinline, always_inline; list<u32> volatile_slots;
    u32 next_val, next_block;
    list<Val> operands;         // call and SIMD arguments, by range
    list<Arm> arms;             // switch arms {i64 value; u32 block}
    list<Asm> asms;             // inline asm: template, constraints and `at`
                                // (string indexes), outputs and args by range
    list<AsmOperand> asm_operands;
};

struct Module {
    string name;
    list<string> strings; dict<string, u32> string_ix;
    list<Type> types; dict<string, u32> type_ix;
    list<Field> fields; list<u32> params; list<u32> orders;
    list<Const> consts;          // Bytes and Aggregate: bytes, relocations
    list<Global> globals; list<Function> functions; list<Extern> externs;
    // the metadata of sir.md's module map, field for field:
    // lists of strings, of string pairs, and so on.
};
```

- **A block's instructions are its own `list<Instr>`:** passes insert and
  remove within a block, and a block moves as a whole. Copying a `Block` shares
  that list: code that duplicates a block (the inliner) has to `clone()` it.
- **Ranges are append-only:** a pass that changes an instruction's arguments
  appends a new range and leaves the old one unused. A function's lists are
  compacted when it is written, so nothing unused reaches a file.
- **Strings in instructions** (`struct_name`, `DbgVar`'s name, asm text) are
  `strings` indexes. Names of functions, globals and externs are `string`s:
  they are few, and the back end uses them as they are.

## Reader and writer

- **`ReadSir(data, size, Module *m) -> string`:** walks the file with
  `cbor::Reader`: finds the top-level keys (skipping unknown ones), checks
  `format`, `version`, `requires` and the target, reads `strings` and `types`
  into the tables, then the rest. The error is `""` on success, else the
  same message the Rust reader gives.
- **`WriteSir(Module *m, target, producer, std::buffer::Buffer *out)`:**
  numbers strings and types by first use in sir.md's walk order, which is not
  the in-memory order, encodes each top-level value with a `cbor::Writer`, and
  writes the keys in bytewise order.
- **For franken, across `--emit-crate`:** the part `sic/irtrip` has
  `RoundTrip(string sir)`, which reads and writes again, returning the bytes
  or an error in a `Bytes`, as the lexer returns `Tokens`. Structs with list
  fields don't cross `--emit-crate` (PLAN.md), and bytes do.
  `SIC_SIR_ROUNDTRIP=sic` calls it at the two boundaries, through the
  driver's `Stages::sir_roundtrip`.

## Alternatives

- **A tagged enum per instruction** (`enum Instr { Alloca<AllocaI>, ... }`,
  37 payload structs): mirrors Rust most closely and reads well in a `match`.
  But every pass matches over 37 shapes to get at an operand, variable-length
  payloads would put lists inside list elements, and the element is as big as
  the biggest payload anyway. Rejected.
- **Recursive types,** as Rust has: needs boxed recursive structs, and type
  equality becomes a deep comparison. sir.md already chose indexes.
- **Instructions in one array per function**, blocks as ranges: compact, but
  an insertion moves every later block. Rejected for now; a pass that wants
  it can build it.

## As implemented (2026-12-06)

`sic/ir/ir.sic` (the types) and `sic/ir/sir.sic` (`ReadSir`, `WriteSir`). Where
it differs from the sketches above:

- **Optional integers** are `OptInt {has, v}`; a struct's and union's
  per-field lists and a function type's parameters are `Range`s in
  `Module.opts` (the optional ones) and `Module.nums` (the rest), one range per
  Rust list, so `[]` stays apart from `[null, null]`.
- **Names that are C keywords** got a prefix: `Type.is_signed`,
  `Global.is_thread_local`.
- **The target** is in the module: `ReadSir` puts the file's triple, pointer
  size and producer in `m->target`, `m->ptr_size`, `m->producer` for the
  caller to check, and `WriteSir(m, producer, out)` writes them. A module
  read and written again gives the same bytes.
- **The module metadata** is lists of small structs (`Pair`, `NamedType`,
  `EnumExport` with its variants in a separate list, ...), no list inside a
  list element.
- **Strings:** `ReadSir` keeps the file's string table as `Module.strings`, so
  an instruction's `str` is the file's index; the writer renumbers by first
  use.
- **Tests:** `sic/tests/ir/ir_test.sic` (built-in cases and refusals, then
  `.sir` files given as arguments) and `roundtrip.sh`, which round-trips the
  compile tests and SQLite. `every_variant.sir` is sic-sir's test module, with
  every instruction, type, constant and top-level key, written by
  `SIC_SIR_EVERY_VARIANT=<path> cargo test -p sic-sir`.

## Decisions on the open questions

- **`Val` is 16 bytes,** with `bits`: an `Int` operand needs no lookup. If
  memory matters later, `a`/`b`/`c` can become 8-byte `Val`s with all
  constants in a pool.
- **Instructions at about 100 bytes:** SQLite's million is 100 MB, about what
  Rust's `Instr` takes.
- **sir.md's names stay:** `Op::BinOp`, `Op::Cast`, and so on, so the file,
  the dump and the code use one vocabulary. Types follow SIC's std rule
  (`Module`, `Instr`, `Val`), functions too (`ReadSir`), methods are lowercase.
