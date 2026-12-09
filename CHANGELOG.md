# Changelog

## 0.4.0 (unreleased)

0.4.0 is the compiler written in SIC, in `sic/` (see
[sic/PLAN.md](sic/PLAN.md)). `siccomp/`, the 0.3 compiler, builds it.
Until it is whole, `sic/build.sh` builds franken-SIC: siccomp's driver with
the parts written so far in SIC (`SIC_PARTS`, `sic -print-parts`).

### The compiler in SIC

- The lexer (`sic/lexer`) is in SIC and is franken's by default (`--version`:
  `CLpiobd`). Its tokens are the Rust lexer's on every test, c-testsuite and
  the SQLite amalgamation (`sic/tests/diff-lexer.sh`), and QEMU and Linux
  build with it; it is as fast. Identifiers outside ASCII follow C11's
  Annex D, as GCC and Clang do ([sic/DIFFERENCES.md](sic/DIFFERENCES.md)).
- The IR in SIC (`sic/ir`, [sic/design/ir.md](sic/design/ir.md)) and CBOR
  (`sic/cbor`): `.sir` read and written by SIC gives the same bytes as Rust's
  sic-sir on every compile test and the SQLite amalgamation, in less than
  half the time. franken's `SIC_SIR_ROUNDTRIP=sic` passes every compile's IR
  through them, and the objects are the same as without it.
- The LLVM back end in SIC (`sic/llvm`, [sic/design/llvm.md](sic/design/llvm.md)):
  LLVM-C declared by hand and checked against LLVM's headers. With
  `SIC_PARTS=+llvm` it builds the same LLVM module and object as the Rust back
  end on every compile test, c-testsuite and SQLite (`sic/tests/diff-llvm.sh`),
  in about the same time.

## 0.3.4 (unreleased)

### Changes

- `long double` computes in x87 80-bit precision on the LLVM back end, as GCC
  does: the same results (`1.0L / 3` prints `0.33333333333333333334`, not
  `…31483`). Its constants are exact on both back ends: literals (`0.1L`), and
  constant arithmetic in initializers, computed as x87 arithmetic. The Cranelift
  back end still computes it as a `double` (doc/backends.md). `.sir` has a new
  constant, `F80`, which an older sic refuses.

### Fixes

- `-g0` didn't turn debug information off (nor did `-g -g0`): the objects got
  DWARF. Now the last `-g` flag wins, as with GCC.
- SIC: a forward declaration `struct X;` didn't make `X` a type, as a
  definition does: `X *p` and `typedef X *R` were parse errors. Now `X` is an
  opaque type until defined (in the file, or a file of the same folder module).
- SIC folder modules: a function couldn't use a global or `const` of a file
  after its own ("undefined name"); only types and functions were known
  across files in any order. Now globals and constants are too.

## 0.3.3 (2026-12-07)

Fixes the compiler written in SIC (0.4, `sic/`) ran into: folder modules whose
files share their types and keep their statics, as C files do, and calls that
ran twice or reached the wrong name.

### Fixes

- SIC: `.dup` of a call's result (`f().dup`, `r.text().dup`) ran the call
  twice.
- SIC folder modules: a file couldn't use the types, typedefs or macros of
  another file of the module (a parse error), and two files' `static`
  functions or globals of one name became one, silently. Now a file sees all
  the module declares, and a `static` is its file's own, as in C.
- A function defined twice, or a global initialized twice, in one unit (C or
  SIC) is an error, "redefinition of", as with GCC. The later function, or
  the first initializer, was silently used.
- SIC: a call `f(…)` reached no function `f` when an enum variant had the
  same name, such as one of an imported module's enums ("unknown function").
  A call now goes to the function; as a value the name is still the variant.

### SIC

- `private` on a function or global: not exported, like `static`, but shared
  by the files of a folder module, as `private struct` already was.

## 0.3.2 (2026-12-05)

Lists without boxes, strings that own what they keep, and the IR as a file:
what the compiler written in SIC (0.4, `sic/`) builds on.

### Compatibility

- Modules built with 0.3.1 or earlier must be rebuilt: a `list` is laid out
  differently. The manifest is version 4, so an older one is refused ("rebuild
  the module with this sic"), and the list runtime's functions are new
  (`__sic_vec_*`), so old and new objects can't link together silently.

### SIC

- **A list holds its elements themselves**, back to back, as a dynamic array
  (sic/design/list.md); a plain `list` is the same array of `any`. It held each
  element in a box (a type word, a slot, an owner kind) behind a runtime call
  per access. `l.size`, `l[i]` and the room-left case of `add` are inline code:
  a `list<u8>` takes a byte an element (it took 20), 50 M `add`s take 0.064 s
  (were 0.52 s; a hand-written byte buffer 0.059 s) and reading them 0.005 s
  (0.058 s). A struct element is used in place, `l[i].x = 3`, `l[i].f()`,
  without a copy: 20 M field reads 0.010 s (0.043 s).
- An index out of range is a bounds error, as an array's (it read a zero value,
  and a write was dropped); `pop()` of an empty list too.
- `&l[i]` is a compile error: the element moves when the list grows (it
  compiled, and writing through it crashed).
- A list's `.values` is the list itself (it made a borrowed copy): a range-`for`
  over it is a loop over the elements, and a list that changes length inside it
  stops the program ("list changed during iteration").

### Tools

- **`.sir`, the IR as a file** (doc/backends.md, sic/design/sir.md): `sic
  --emit-sir` writes the IR after the optimizer as CBOR, and a `.sir` input is
  compiled from there (`sic -O2 -c prog.sir` gives the object of `sic -O2 -c
  prog.c`); `--emit-ir` on one prints it as text, and `--dump-sir` its CBOR,
  with the indexes and tags explained in comments. The format is the boundary
  between the compiler's parts that 0.4.0's compiler in SIC will use.
  `SIC_SIR_ROUNDTRIP=rust` passes every compile through it, to check it loses
  nothing.

### Fixes

- A string stored into a struct field (also `p->s = …` and a brace
  initializer), a global or a kept `any` was a view of its source, and dangled
  when that was a local buffer that went away: `holder h; h.s = buf; return h;`.
  It now owns a copy, as a returned string did. A view of any `char*` but a
  literal or a parameter is copied that way, as its buffer's lifetime is
  unknown (`string s = p; return s;` with a local `char *p` copies too).
- `--emit-ir -o -` wrote a file named `-`; it now prints to stdout, as `-S
  -o -` does.

## 0.3.1 (2026-12-02)

Fixes, and what the compiler written in SIC (0.4, `sic/`) needs from the 0.3
compiler that builds it.

### SIC

- A module's function named like a C library function (`void free(buf *b)`,
  `write`, `abort`) took over the C library's calls in its unit: releasing a
  string called it, and the program crashed. The C library's calls reach the C
  library now.
- `noinline`, `always_inline`, `weak`, `section`, `visibility`, `used`,
  `noreturn`, `no_stack_protector`, `target`, `patchable_function_entry` and
  `ms_abi` were lost on struct methods, namespace members and a module's
  exported functions, and a folder module (`--emit-module`) dropped its files'
  `noinline` and global register variables.
- A `private` struct's methods are internal to the module, so they can be
  inlined (they were exported, and kept out of line).
- `.str` names the variant of any expression of an enum: casts
  (`((Kind)k).str`), function results, qualified constants (`Kind::A.str`),
  struct fields and ternaries, not only variables and bare constants.
- `std::buffer::Buffer` grows by its methods: `push`, `append`,
  `append_string`, `reserve`, `view`, `clear`, `take`, and `set_capacity` /
  `set_size` (`SetCapacity` & co stay, as wrappers). A local `Buffer` works
  without `Create`.
- `std`: C's character classes (`IsBlank`, `IsHexDigit`, `IsUpper`, `IsLower`,
  `IsPunct`, `IsPrint`, `IsGraph`, `IsCntrl`), `ToUpper`, `ToLower`,
  `HexDigitValue`, and Unicode's `IsWhiteSpace` and `IsScalarValue`.

### Tools

- `sic --version` ends with the compiler's identifier, `Clpiobd`: a letter per
  part, uppercase where it is written in SIC ([doc/version.md](doc/version.md)).
- `--emit-crate`: a struct field pointing to integers or floats comes across as
  a raw pointer; a SIC function `Free` (Rust `free`) no longer clashes with the
  crate's own.
- The driver is a library (`sic::main_with`, with replaceable stages), and
  `-dump-tokens` writes a unit's tokens: what the 0.4 compiler is built on.
- The SIC modules' sources are in `lib/` (they were in `siccomp/lib/`).

## 0.3.0 (2026-11-27)

### Compatibility

- Modules (`.smod`, `lib*.a`/`.so`) built with 0.2.x must be rebuilt: an `any`
  is 32 bytes (it was 16), the RTTI type-info record 56 (was 32), and a
  `Task<T>` a counted struct handle. `std`'s `Print`/`Fmt` take their
  arguments as `any`, so code calling them is affected too. The manifest is
  version 3: a function record carries its calling convention (`@cc:win64`
  for `ms_abi`), which the generated C header spells too.

### Back ends

- An optional **LLVM back end** (`crates/sic-llvm`, through inkwell, in process):
  `./build.sh --backend llvm`, `cranelift,llvm` or `all`. The back end is picked at
  run time with `-fbackend=` or `$SIC_BACKEND`; `-print-backends` lists them. The
  first one given to `--backend` is the default. See [doc/backends.md](doc/backends.md).
- `--version`, `.comment` and `DW_AT_producer` name the back end that compiled.
- `-falign-functions=N` (and `-fno-align-functions`) on both back ends.
  Cranelift starts every function on a 64-byte boundary at `-O2`/`-O3`, so a
  hot loop's speed no longer depends on how much code precedes its function
  (`lz` 1.40 → 1.07 s, `fib` 0.45 → 0.39 s; about 4% more code).
- LLVM: `-g` (DWARF lines, functions, parameters, locals and their types).
- LLVM: inline assembly is LLVM's own on x86-64 too (not sic's out-of-line
  helpers, whose plain `ret`s objtool reported under return thunks);
  `noreturn` is passed on; definitions in a PIE are reached directly.
- LLVM: `-S` is LLVM's own assembly, inline asm as written (Linux's
  `asm-offsets.h` and `devicetable-offsets.h` come from it).
- LLVM: memory at address 0 is valid on every function (as
  `-fno-delete-null-pointer-checks`, which Linux passes, always is).
- LLVM: `__attribute__((target("avx2")))` gives the function its own CPU
  features (`arch=` its CPU), and sic does not inline it into a caller of
  another target; a read-write `"+x"` operand on a `vector_size` value, of
  any width (QEMU's `util/bufferiszero.c`).
- LLVM: a `static` that only inline asm names is kept, as on Cranelift;
  `-g` no longer panics in a debug build of sic (on a local variable).
- `-m32`: `.S` files are assembled as i386; `sizeof(long)` and pointer
  sizes in attribute arguments (`aligned(2 * sizeof(long))`) are i386's.
- Fixed: a `switch`'s `default:` ending in `__builtin_unreachable()` ran on
  into the code after the switch.
- The inliner leaves calls of `noreturn` functions alone, and judges a
  function by its size after its own inlining.
- LLVM: an asm input tied to a narrower output (`"=c"(int)`, `"0"(ptr)`)
  widens the output, as clang does; the input was cut to the output's width
  (Linux's `put_user` lost the user address's upper half: exec failed with
  EFAULT).
- LLVM: `asm goto` with outputs (Linux's `unsafe_get_user`): which label was
  taken is an output of the asm, not a store through a pointer that an
  output's register could overwrite.
- LLVM: Linux's mitigations, as clang: return thunks, retpolines through the
  external thunks with the `cs` prefix, the stack protector with Linux's guard and
  `no_stack_protector`, call padding (`-fpatchable-function-entry`, `notrace`),
  `-mharden-sls`, `-fcf-protection`, `-fzero-call-used-regs`, `-mstack-alignment`.
- An unknown `-O` level is an error (it was `-O0`); `-Ofast` optimizes as `-O3`,
  `-Og` and a bare `-O` as `-O1`.
- LLVM: non-PIC code reaches symbols without the GOT, `-mno-red-zone` is honoured,
  imports are declared at their size, `-O1` is LLVM's O1, and at `-O0`
  `always_inline` functions are inlined and constant branches folded, as clang does.
- **`-m32`**: i386 with the LLVM back end whenever sic has it, whatever the default
  (the System V i386 ABI and data model, i386 macros, inline assembly as LLVM's own,
  `asm goto` included). Without LLVM it is handed to clang or gcc, as before.

### C

- **`ms_abi`** (the Microsoft x64 convention; EFI's `__efiapi`) on both back
  ends: definitions, prototypes, function pointers and typedef'd function
  types; scalars, floats, structs by value (1, 2, 4 or 8 bytes in a register,
  others by reference to a copy) and returned; variadic calls, and variadic
  definitions with `__builtin_ms_va_list` / `__builtin_ms_va_start`. It was a
  warning on a definition and silently System V on a function pointer.
  `long double` parameters and results are an error with `ms_abi`. Tested
  against GCC in both directions by `tests/abi/abi.sh`.
- sic does not optimize on undefined behavior, in C either: what the
  program does is what the operations do at run time. So:
  - an integer division by zero, and `INT_MIN / -1`, traps on both back ends
    (`INT_MIN % -1` is 0), also when its result is unused (it was dropped, as
    GCC and Clang drop it), and LLVM is not let to assume the divisor
    non-zero;
  - an `int` constant expression that overflows wraps as the operation at run
    time does (it became a `long`: `2147483647 * 2` was 4294967294);
  - LLVM: a local or `alloca` never written reads as 0, not as `undef` LLVM may
    take for any value, and a dereference does not prove a pointer non-null;
  - a call through a one-entry table of functions with another index traps
    (it called the entry).
- A floating value converts to `unsigned` and `unsigned long` in all of their
  range: they were clamped to the signed one's (`(unsigned)3e9` was
  2147483647).
- A `new[]` array read in a loop is hoisted out of it only when every
  iteration makes it: one under an `if` was made — and bounds-checked —
  before the loop. A hoisted read is also one nothing the program can see
  precedes, so a failing bounds check stops the program where the loop would
  have (it stopped before the calls ahead of it), and the loop's condition
  runs as often as before (a call in it ran once more).
- System V calls of structs and unions now match GCC: one passed through `...`
  goes by value (in registers or on the stack, and `va_arg` reads it from
  there), where sic passed and read its address; and one whose eightbytes no
  longer all fit in the argument registers left goes whole on the stack, where
  sic split it between them. Both were silent, on both back ends, in calls
  between sic and other compilers' code.
- A block-scope `static __thread` / `_Thread_local` variable is one per thread
  (every thread shared one).
- **`_Complex`** types: imaginary constants, arithmetic (libgcc's `__mulXc3` and
  `__divXc3`, as GCC), conversions, `__real__`/`__imag__`, `__builtin_complex`,
  constant initializers, and the System V calling convention, including
  `_Complex long double` returns in x87 registers. They were compiled as a plain
  `double`.
- **Variable-length arrays** on the stack (LLVM; Cranelift: up to 512 bytes, `calloc`
  beyond), and `alloca` on LLVM. They were `calloc`ed.
- **Symbol visibility**: the attribute, `#pragma GCC visibility` and
  `-fvisibility=`, on both back ends.
- `volatile` accesses happen as written, through pointers, members, typedefs,
  `typeof` and bit-fields.
- Static initializers: floating constant expressions, `sizeof`/`_Alignof` of a
  local, a `const` object's value, `__builtin_types_compatible_p`.
- Fixes:
  - an array parameter in a function type is a pointer;
  - `typeof` of a function name is its function type;
  - a static assertion in a function sees the function's names;
  - unary `+` keeps a negative zero;
  - every object of an array or struct is constructed;
  - `bigint` literals past `long`;
  - `sizeof` of a string literal is its array's (it was a pointer's 8);
  - `\u` and `\U` escapes name a character: UTF-8 in a narrow literal, a
    surrogate pair in `u""` (they were read as the letter);
  - `u'x'` is a `char16_t`, `U'x'` a `char32_t` and `L'x'` a `wchar_t` (they
    were all `int`);
  - `_Generic` and `__builtin_types_compatible_p` tell `long` from `long long`
    (and `int` from `long` on i386), pointers to them too: they were one
    type, and `long long` took the `long` association.
- `-fshort-wchar` (Linux): `wchar_t` and `L""` are 16-bit `unsigned short`,
  with GCC's macros. A wide literal initializing an array of narrower
  units no longer writes past it: Linux's EFI code overwrote its saved
  registers, and the Cranelift kernel failed in `do_one_initcall`.
- Preprocessor: `L'x'`, `u'x'`, `U'x'` (and C23 `u8'x'`) with every escape in
  `#if`; `-ffreestanding` makes `__STDC_HOSTED__` 0.
- Driver: an input without a source suffix is a linker input, as with gcc (libtool's
  `.lo`); `-x <language>` is honoured.
- What sic accepts but does not do is a warning, which plain `-Werror` leaves a
  warning (`-Werror=<name>` makes it an error):
  - `-Wignored-option`: the mitigation and hardening options (`-fstack-protector*`,
    `-mfunction-return=`, `-mindirect-branch=`, `-fcf-protection`,
    `-fpatchable-function-entry=`, `-fsanitize=`, …), and `-g` with LLVM;
  - `-Wunsupported-attribute`: on i386 `regparm`, `stdcall`, `fastcall`;
  - `-Wunsupported-alloca`: `alloca` on Cranelift (LLVM's is on the stack).

### SIC

- **Regular expressions**: the `re` module (`import re;`, doc/regex.md), after
  Rust's `regex` and Python's `re`. `re::Compile` gives a `re::Regex` with
  `is_match`, `find`, `find_at`, `fullmatch`, `captures`, `find_iter`,
  `captures_iter`, `find_all`, `replace`/`replace_all`/`replacen` (`$1`,
  `${name}`) and `split`/`splitn`; `re::Escape`. Matching is linear in the
  text (a Pike VM), leftmost-first, over UTF-8 code points with byte offsets.
  Classes, `\d \w \s \b`, anchors, named groups, greedy and lazy counted
  repetition and the `i m s x` flags; backreferences and lookaround are
  compile errors. Tested against Python's `re` on 9 000 cases
  (tests/re/re.sh, in check.sh).
- **Bounds** (sic.md §"Bounds"): an access stays in the object its pointer was
  formed from, or the program stops ("sic: out-of-bounds access"). Only
  `name[i]` on a `new` variable was checked. Now these are checked too:
  - indexing a local, global or member array;
  - a pointer formed from a `new` allocation, an array or `&x` (`a + k`,
    `&a[k]`, casts), through `*p`, `p[i]` and `p->field`;
  - a pointer local assigned any of those.

  Raw pointers (from C, `malloc`, a non-`static` function's parameters) are
  not checked. Fixed along the way:
  - a `new` array moved inside `unsafe { }`, a `for (x : xs)`, a `guard` or
    `asm` was still checked against a size read from the wrong place;
  - an inner variable with the name of a `new` array was checked as that
    array;
  - a method's pointer parameters, `self` among them, were taken for `new`
    allocations when a stack object was passed.
- Closures: a plain function is wrapped where a closure is wanted; a lambda's
  result type comes from its `Fn`.
- Constants fold at every level, strings and ternaries too.
- A second constructor, destructor or same-named method is an error.
- The last owner of a reference-counted struct clears its whole count
  pointer, not the low 4 bytes of it.
- A backward `goto` across a move of an object declared before its label
  runs the cleanups after the label: it skipped one.
- `string`, `list`, `dict`, `set`, tuple and `stringbuilder` counts are atomic, as struct,
  closure and `new` counts were: sharing one between threads freed it twice.
  A weak reference and the last strong owner no longer race to free a
  container's handle.
- **Async functions run as tasks**: `async`/`await` used to run the function
  at once and keep its result in one 64-bit slot (a string, struct or list
  result was garbage, awaiting twice freed the task twice). Now a call makes a
  task, which a cooperative scheduler runs on a stack of its own (256 KiB with
  a guard page) when the thread waits; `await` gives a copy of the result, and
  `Task<T>` handles are counted like structs with destructors. Async struct
  methods and generic functions work. `art` is the scheduler's API —
  `yield_now`, `sleep(ms)` (new), `spawn`, `run`, `pending` — and its
  coroutines and async tasks share the one scheduler, which the program holds
  (a module's async functions run on it too). Each thread has its own.
- An `Option` read out of a list or dict binds, assigns and iterates like any
  other (`Option<int> x = l[0];`, `for (Option<int> o : l.values)` were
  compile errors); a stored bare `None` no longer crashes, and a missing dict
  key reads as `None`.
- An async function takes a plain `tuple` parameter, static or dynamic as
  its calls give it (it was a compile error).
- `auto f(…)` infers the function's result type from its body (a closure as its
  `Fn<…>`), `async auto` too: it was C's `auto` storage class with an implicit
  `int`, so `auto f() { return 1.5; }` returned 1 and returning a lambda failed.
- A float or `fixed` value never converts to an integer or `bool` implicitly
  (initialization, assignment, `return`, arguments, container stores, globals):
  a cast does it. An `any` holding a float read as an integer without a cast
  stops the program. Fixed along the way: a number stored into a numeric
  container element kept its bits (`3` in a `list<double>` read 1.5e-323);
  `fixed y = -1.5;` and `fixed z = d;` truncated to an integer, and `-v` of a
  `fixed` negated its pointer — all now exact.
- An `any` holds its value: a string's descriptor or a struct of up to 24
  bytes in itself (it is 32 bytes, was 16), a bigger struct as its own copy,
  a number or handle as itself; one a variable, field or container keeps owns
  what its value owns, through the type info (which gained `share`, `retain`
  and `release`). It held an aggregate by its address, so an `any` that
  outlived its source — returned, kept in a field or container, an async
  result — pointed at a dead frame; `any f() { return 7; }` crashed, and a
  struct stored into a `list<any>` was borrowed. `bigint d = a;` from an `any`
  read its pointer as the number.
- Async functions return any type: `bigint`, `fixed`, tuples
  (`tuple<…>`, or a plain `tuple` as a dynamic one) and closures (`Fn<…>`)
  were compile errors. `await` is a call of a generated function, so its
  result is owned as any call's is; it moves the result out of a temporary
  task and copies it from a kept one, and the task's runner moves the body's
  result in.
- A `bigint` or `fixed` list or dict element is the container's own copy: it
  was the source's block and was freed under the container; a number stored
  into a `fixed` element (`d[1] = 2.5`) kept the double's bits as an address;
  and a `fixed` element type kept its digits (it came back as `any`).
- Task stacks are registered with valgrind (its client request, a no-op
  outside it), which took a switch to one for a frame of megabytes and
  reported uninitialised values.
- An enum owning its payload (`Option<string>`) is owned once wherever it
  goes: a ternary of them copied its arms without a reference (a call's
  payload leaked), a call's passed straight to a function was never released,
  and a list or dict element was a plain copy — sharing a local's payload
  without a reference (freed under the list) and never releasing a call's.
- **`?.` method calls**: `user?.name()` calls the method when `user` is a
  non-null pointer or a present `Option`, else gives the zero value of its
  result (`None` for an `Option`); the arguments are evaluated only when it
  is called.
- A generic function's call has the result type its type arguments give: it
  was taken for an `int` (`auto d = id(2.5)` was 2, and `std::Println` read a
  string result as a number).
- A bare variant constructor builds the enum its context expects: `Some(x)`
  into an `Option<string>` built whichever `Option` instance was registered
  first (`Option<i64>`) and crashed on reading it.
- A temporary made in one arm of `?:`, or on the elvis `?:`'s right side, is
  released in that arm: when the other arm ran, a string was released
  uninitialized (a crash) and a struct's destructor ran on garbage. A call's
  `Option` used by `?:` or `?.` is released (it leaked its payload).
- A reference-counted struct gets its count at its first copy: one never
  copied allocates nothing for it (binarytrees made twice the allocations
  of C).

- `list<fixed<10,2>>` and an enum payload `Full<list<int>>` parse: the
  closing `>>` needed a space.

### Tools

- `check.sh` builds both back ends and runs every suite with each, the compile
  tests in parallel, and `moduletest.sh` too.
- `setversion.sh` takes a pre-release suffix (`0.3.0-dev`).

### Known limitations

- `-g`: lines of the main source file only, without columns; no global variables;
  Cranelift's has no variables. The Cranelift back end ignores Linux's mitigation
  options (it warns).
- `_Generic` cannot tell a `long` literal (`1L`) from a `long long` one (`1LL`):
  for such an operand the first of the two matches. Variables, members,
  casts, typedefs and function results are told apart.
- `long double`, `_Complex long double` included, is computed in double precision;
  complex values cannot be passed through `...`.
- `-m16` and `-mx32` are handed to clang or gcc.
