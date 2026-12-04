# Design: `list<T>` stored unboxed

Status: implemented 2026-12-04 (0.3.2), with changes 1-3 as proposed. A plain
`list` is `list<any>`: the same dynamic array, of 32-byte `any` elements.

A change to the 0.3 compiler (siccomp/), released as 0.3.2 and used by the
compiler in SIC (sic/PLAN.md, "Expected language gaps"): the IR, the AST and
every table of the compiler are lists of structs.

## Today

A list is a handle to `__sic_list` (list_runtime.c): three parallel arrays,
one entry per element, whatever `T` is:

| array | per element | holds |
|---|---|---|
| `vty` | 8 bytes | the element's type info (`list<any>`), else 0 |
| `vslot` | 8 bytes | the value, or a pointer to it in a block of its own |
| `vowned` | 4 bytes | how to free it: 0 borrowed, 1 struct block, 2 string, 3-7 handles, 8 managed struct, 9-10 bignums, 12 an `any`'s |

Every `add`, read, write and `.size` is a call into the runtime. A struct
element lives in a `malloc`ed block of its own, and a read copies it out.

What that costs, measured:

- `list<u8>`: 20 bytes a byte. 50 M `add`s take 0.51 s, and reading them
  0.056 s; `std::buffer::Buffer` takes 0.07 s and 0.005 s, 7x and 11x faster.
- `list<Struct>`: the re module's VM, written with lists of structs, took 5.8 s
  on a test that takes 0.11 s with plain arrays. Each read allocated, copied and
  freed the struct.
- The compiler in SIC would need a `list<Instr>` per block, a `list<Block>` per
  function, and so on.

Two more findings while looking:

- **Out of range is silent:** `l[5]` on a 1-element list reads 0, and `l[9] = 3`
  does nothing. An array index out of range is a bounds exception.
- **`&l[0]` crashes:** it compiles, and writing through it segfaults (the
  address is of a temporary copy of the box). A bug today.

## Proposal

**One layout for every element type: the elements themselves, back to back.**

```c
typedef struct __sic_list2 {
    unsigned char *data;      /* len elements of esize bytes, then capacity */
    unsigned long len, cap;
    unsigned long esize;      /* sizeof(T), aligned: 1 for u8, 24 for string */
    const __sic_elem_tinfo *ti;   /* how to retain / release / clone a T; null: nothing to own */
    unsigned long rc, wrc;    /* strong and weak counts, as today */
    unsigned long flags;      /* BORROWED: a .values snapshot that owns nothing */
} __sic_list2;
```

An element is stored as a local of type `T` is:

| T | element | owns |
|---|---|---|
| integers, floats, `bool`, enums, pointers | the value | nothing (`ti` null) |
| `string` | its descriptor, 24 bytes | the block's count |
| a struct | the struct | its fields, as a struct local does; a managed one its count |
| a tagged enum | its `{tag, payload}` | its payload |
| `list`, `dict`, `set`, a tuple | the handle | one reference |
| `weak<…>` | the handle | one weak reference |
| `any` | the 32-byte `any` | its value, as an `any` does |

The element type's info record (`__sic_elem_tinfo`, already made for `clone`
and `any`) is the one thing the runtime needs to know of `T`. It's passed once,
when the list is made.

### What the compiler emits

`T` is known at every list operation (`list<any>` too: `T` is `any`), so the
hot ones become inline code, with no call:

| operation | code |
|---|---|
| `l.size` | load `len` |
| `l[i]` (read) | check `i < len`; copy the element at `data + i * esize` out, as a local of `T` is copied |
| `l[i].f`, `l[i][j]` | address the element in place: no copy, no allocation |
| `l[i] = x` | check; release the old element, store `x` as an assignment to a `T` local does |
| `l.add(x)` | if `len < cap`, store at `len` and increment; else call `__sic_list2_grow` first |
| `for (auto x : l.values)` | a loop over `data`, no snapshot list (see `.values` below) |

The runtime keeps what's rare or loops over elements: making a list, growing
it, freeing it (releasing each element through `ti`), `clone`, `.keys`, and the
weak-reference calls. For element types that own nothing, `ti` is null and
freeing a list is one `free`, without a loop.

Expected: `list<u8>` within about 1.2x of `std::buffer::Buffer`, and a
`list<Struct>` read of a field as fast as an array's.

### What changes for programs

1. **Out-of-range access traps**, as an array's does: the same bounds
   exception. Today's zero / ignored write hides bugs. `pop()` of an empty list
   traps too.
2. **`&l[i]` is a compile error.** An element moves when the list grows, so its
   address can't be kept. In-place use stays: `l[i].f = 3`, `l[i].f++`,
   `l[i].method()`. This turns today's crash into a compile error.
3. **`.values` of a list is the list.** Today it makes a borrowed snapshot list.
   A range-for over `l.values` becomes a plain loop over the elements, and
   changing the list inside that loop is a runtime error (the loop checks that
   `data` and `len` are unchanged), as in Rust and Python. `.values` of a
   `dict`/`set` keeps making a list.
4. **Modules must be rebuilt.** A list in a module's interface changes layout.
   The runtime's functions are renamed (`__sic_list2_*`), so an object built by
   0.3.1 can't silently mix with one built by 0.3.2: it fails to link. The
   manifest goes to version 4, so an old `.smod` is refused with a clear message.
   libstd, art, re and sicpp are rebuilt by `./build.sh` as always.

### Outside the compiler

- **dict_runtime.c:** `.keys` / `.values` of a dict build a list of the new
  layout (`__sic_list2_new(esize, ti)` and an append).
- **`--emit-crate`'s `SicList<T>`:** `push` / `get` / `len` work on the
  elements directly, as a `&[T]` for scalars, and through the string descriptor
  for `SicList<SicString>`. The string type info is exported by the runtime
  (`__sic_string_tinfo`).
- **The Rust-crate glue (rust_module.rs):** unchanged. It writes SIC code that
  uses list operations.

## Plan

1. The runtime (list_runtime.c rewritten, dict's three functions) and the
   compiler's list operations, every element type at once: one layout means one
   path, and the boxed one goes.
2. `--emit-crate`'s `SicList`, the manifest version, the rename.
3. Tests: the compile tests, module tests and check.sh as they are; new tests
   per element kind (add, read, write, overwrite, pop, clone, free) under
   valgrind; the four changes above; and a benchmark of `list<u8>` and
   `list<Struct>` against arrays.
4. Then the re module can use `list<Struct>` again, and sicsic's IR is lists.

## Open questions

- 1-3 above change behaviour. All three follow SIC's safety rule (trap, don't
  guess), but each could instead keep today's behaviour.
- Should `list<T>` and `T[]` arrays share the bounds-check code path (and so
  the loop versioning that removes checks from counted loops)? It would make
  `for (i < l.size) l[i]` as fast as an array's. Proposed: yes, as part of 1.
