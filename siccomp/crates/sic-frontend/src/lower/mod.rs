pub(crate) mod types;
pub(crate) mod ckind;
mod expr;
pub(crate) use expr::builtin_extra_names;
mod func;
mod unroll;
mod borrowck;
pub(crate) mod strict;
mod ns_resolve;
mod init_norm;
pub(crate) mod libc_builtins;

use sic_ir::fast_hash::{HashMap, HashSet};
use crate::ast::*;
use crate::{Result, CompileError};
use sic_ir::*;

pub use types::{lower_type, lower_param_type};
pub use ns_resolve::localize_statics;

/// State shared across the lowering of one module.
/// Arrays of managed elements up to this length are retained/released with
/// unrolled per-element code; longer ones with a loop.
pub(crate) const MANAGED_ARRAY_UNROLL: usize = 4;

pub struct Lowerer {
    pub module: Module,
    /// Maps name → (type, value pointing to storage)
    pub globals_map: HashMap<String, (Type, GlobalRef)>,
    /// Each file-scope variable's declared (AST) type, qualifiers included —
    /// `_Generic` tells `const int *` from `int *`, which IR types do not.
    pub global_qtypes: HashMap<String, QualType>,
    /// sic `atomic` globals (sic.md §"Atomics"): names of atomic-qualified globals.
    pub atomic_globals: sic_ir::fast_hash::HashSet<String>,
    /// Register variables named after a register: (variable → register).
    pub reg_vars: HashMap<String, String>,
    /// Functions declared `ms_abi` (the parser's `ms_abi_fns`): their
    /// signatures use the Microsoft x64 convention.
    pub ms_abi_fns: HashSet<String>,
    /// Global register variables (file scope): variable → (type, register).
    /// No storage; a read is the register's value (see `read_global_reg`).
    pub global_reg_vars: HashMap<String, (Type, String)>,
    /// Value of each foldable `const` integer global, by global index (see
    /// `lower_global_var`): an rvalue read becomes an immediate.
    pub const_global_vals: HashMap<u32, i64>,
    /// sic `atomic` struct fields (sic.md §"Atomics"): `(struct name, field)`.
    /// Their lvalues load/store/RMW atomically and take `.cas`/`.swap`.
    pub atomic_fields: sic_ir::fast_hash::HashSet<(String, String)>,
    /// Each member's declared type, by (struct or union name, member name).
    pub field_qtypes: HashMap<(String, String), QualType>,
    /// Known enum variant values
    pub enum_consts: HashMap<String, i64>,
    /// Named struct/union types
    pub struct_types: HashMap<String, Type>,
    /// Target pointer size in bytes
    pub ptr_size: u32,
    /// sic struct reordering (sic.md §"Struct reordering"): the global default mode
    /// from `-fstruct-order` (a per-struct `order_*` attribute overrides it).
    /// `StructOrder::Default` means "follow the language default" (Sic for `.sic`,
    /// C for C sources).
    pub struct_order_default: crate::ast::StructOrder,
    /// Process-wide seed for `order_random` layouts, shared by every TU in one
    /// build so they agree on field offsets (a `randstruct`-style build seed).
    pub struct_order_seed: u64,
    /// Auto-vectorization of unit-stride element-wise loops (see
    /// `FuncCtx::try_vectorize`). On by default; `-fno-vectorize` turns it off
    /// (e.g. to keep C-mode codegen scalar while validating SQLite/QEMU).
    pub vectorize: bool,
    /// Dead counted-loop elimination (see `FuncCtx::try_delete_loop`): a counting
    /// loop whose body is only trivial scalar-local assignments with no
    /// loop-carried dependency is collapsed to its last iteration. Off at `-O0/1`,
    /// on at `-O2+`; `-fno-loop-delete` forces it off, `-floop-delete` on.
    pub loop_delete: bool,
    /// Full unrolling of short constant-count loops (`unroll.rs`); -O2+,
    /// `-fno-unroll-loops` turns it off.
    pub unroll: bool,
    /// `memcpy`/`memmove`/`memset` keep their standard meaning, so small
    /// constant-size calls are expanded inline. `-fno-builtin` and
    /// `-ffreestanding` turn it off for the plain names.
    pub builtin_mem: bool,
    /// The back end allocates on the stack at run time (LLVM): `alloca` is a
    /// real dynamic allocation. Without (Cranelift) it is a fixed slot or `malloc`.
    pub dynamic_stack: bool,
    /// Inline assembly is the back end's own (`Instr::InlineAsm`, LLVM), not an
    /// out-of-line helper (Cranelift).
    pub native_asm: bool,
    /// `-g`: the module keeps its struct and union types (`Module::debug_types`).
    pub debug_info: bool,
    /// Names of `inline` functions that are reachable and must be emitted.
    /// Unreferenced inline definitions (e.g. the thousands of `extern __inline`
    /// SIMD intrinsics in `<immintrin.h>`) are skipped — see GNU inline rules.
    emit_inline: HashSet<String>,
    /// File-scope variable types (with inferred array lengths), registered in
    /// `collect_declarations` so `sizeof(global_array)` folds even before the
    /// global is lowered — needed for `enum { N = ARRAY_SIZE(global) }`.
    global_types: HashMap<String, Type>,
    /// Whether to synthesize a `main` from bare top-level statements (a sic-lang
    /// REPL convenience). Off for C, where a unit without `main` is a library.
    repl_main: bool,
    /// Functions declared `static` anywhere in the unit. C gives a function
    /// internal linkage if ANY declaration is `static`, even when its definition
    /// omits the keyword — the decodetree pattern `static bool decode_insn(...);`
    /// then `#include` defining `bool decode_insn(...)` (no `static`). Without
    /// this the two TUs including the same .inc collide ("multiple definition").
    static_funcs: HashSet<String>,
    /// Whether this unit is SIC-language source (`.sic`), which turns on SIC's
    /// defined-behavior semantics (guaranteed zero-init, `÷0 → 0`, defined
    /// shifts, …). Off for C, whose semantics must stay unchanged.
    pub sic: bool,
    /// sic module system (sic.md §"Imports"): `Some(name)` when this translation
    /// unit declared `module name;`. Its non-`static` top-level symbols are
    /// exported with the mangled linker name `name_sym`.
    pub current_module: Option<String>,
    /// Selectively/renamed-imported symbols (`import x.f;` / `import x.f as g;`):
    /// bare name usable here → (mangled linker symbol, IR type). A bare call `f()`
    /// or `g()` resolves through this table.
    pub imported_syms: HashMap<String, (String, Type)>,
    /// A module global imported by name (`import m::g [as h];`, `import m::*;`):
    /// the bare (or alias) name → (module, exported name).
    pub imported_globals: HashMap<String, (String, String)>,
    /// Whole imported modules (`import x;` or any `import x.*;`): module name →
    /// {export name → (mangled linker symbol, IR type)}. A namespaced use `x.f`
    /// resolves through this table.
    pub imported_modules: HashMap<String, HashMap<String, (String, Type)>>,
    /// Directories searched for `module_<name>.smod` manifests (from `-I`).
    pub include_dirs: Vec<String>,
    /// Default module search dirs (from `$SIC_MODULE_PATH` and the compiler's
    /// exe-relative sysroot `<exe>/../lib/sic`), searched BEFORE `-I` and cwd so a
    /// `import std;` resolves with no flags (sic.md §"Imports").
    pub module_dirs: Vec<String>,
    /// Target triple this unit is being compiled for; a manifest whose `triple`
    /// differs is a hard error (sic.md §"Imports").
    pub target_triple: String,
    /// Link flags gathered from imported modules' manifests, to be folded into the
    /// final link order by the driver.
    pub imported_links: Vec<String>,
    /// sic tagged enums (sic.md §"Match"): enum name → its variant table (tag,
    /// payload type, and the `{tag,union}` struct representation).
    pub enum_defs: HashMap<String, TaggedEnum>,
    /// Reverse index: variant name → owning enum name, for resolving a bare
    /// `Variant(..)` / `Variant` when the target enum type is not otherwise known.
    /// Last definition wins (a later enum may reuse a variant name).
    pub variant_enum: HashMap<String, String>,
    /// sic payload-less named enums (`enum vals { NONE, ONE, … }`): enum name →
    /// its `(variant, value)` list, for `enumvalue.str` → `"vals::ONE"`.
    pub c_enum_defs: HashMap<String, Vec<(String, i64)>>,
    /// Reverse index for a bare enum constant: variant name → owning payload-less
    /// enum name (so `ONE.str` knows it is a `vals`).
    /// Set by `build_global_init` when an aggregate initializer could not be
    /// serialized and was zero-filled ([`Lowerer::check_global_init`]).
    pub global_init_unserializable: bool,
    /// Serializing a static initializer: an object's `const` value counts as
    /// constant here, as GCC and Clang take it, but not where C wants a constant
    /// expression (`int a[k]` stays a VLA).
    in_static_init: std::cell::Cell<bool>,
    /// The `static`s of the function being lowered, which a static initializer
    /// may name: its own (a list head pointing at itself) and its neighbours'.
    pub scoped_statics: HashMap<String, (Type, GlobalRef)>,
    literal_globals: HashMap<(u32, u32), (Type, GlobalRef)>,
    /// The function whose `static` is being initialized, for `__func__` there.
    pub scoped_fn_name: Option<String>,
    /// The first element that kept a global's initializer from being a constant.
    global_init_bad_element: Option<crate::lexer::Span>,
    pub c_enum_variant: HashMap<String, String>,
    /// sic strict enum typing (sic.md §"Enums"): `(function, param index)` → the
    /// param's payload-less enum name, so a call site can reject a plain `int` or a
    /// different enum passed without an explicit cast. Populated order-independently
    /// in a pre-pass over all function declarations.
    pub c_enum_param: HashMap<(String, usize), String>,
    /// sic bitfield params (sic.md §"Bitfields"): `(function, param index)` → the
    /// param's bitfield type, so a bare flag argument resolves against it (the IR
    /// type is a plain unsigned int, losing the nominal identity).
    pub bitfield_param: HashMap<(String, usize), String>,
    /// sic strict enum typing: function name → its payload-less enum return type, so
    /// `return <wrong>;` is rejected and a call's result classifies as that enum.
    pub c_enum_ret: HashMap<String, String>,
    /// sic struct methods (sic.md §"Memory safety" / §"Iterators"): `(struct name,
    /// method name)` → the mangled free-function name the method was hoisted to.
    /// Populated before lowering; `obj.method(args)` resolves through it.
    pub struct_methods: HashMap<(String, String), String>,
    /// sic namespaces (sic.md §"Namespace"): `(namespace, member)` → the mangled
    /// top-level symbol the member was flattened to, so `N::member` resolves.
    pub namespace_members: HashMap<(String, String), String>,
    /// sic namespaced enums (sic.md §"Namespace"): `(scope, name)` → mangled
    /// registry name (`("Thread", "Status")` → `Thread__Status`).
    pub namespace_types: HashMap<(String, String), String>,
    /// Imported module types: bare type name → its qualified spelling
    /// (`SplitMix64` → `std::SplitMix64`, `Thread__Status` → `std::Thread::Status`),
    /// for the "write mod::Type" hint when a consumer names one bare.
    pub imported_type_paths: HashMap<String, Vec<String>>,
    /// `(typedef name, aliased struct)` of this unit's typedefs naming a struct:
    /// the module's type re-exports (see `sic_type_aliases`).
    pub typedef_aliases: Vec<(String, String)>,
    /// Rust generic types of imported `cargo sic` bindings: `(module, path key)`
    /// → `(canonical key, type parameters, defaulted ones)`.
    pub rust_generics: HashMap<(String, String), (String, usize, usize)>,
    /// The directory of each imported module's manifest (its binding).
    pub imported_module_dirs: HashMap<String, String>,
    /// A Rust generic instance type → `(module, canonical generic key)`, so a
    /// call `m::HashMap::default()` with that target type resolves to it.
    pub rust_instance_of: HashMap<String, (String, String)>,
    /// Instances this unit needs that its bindings lack: `(binding dir, module,
    /// Rust type)`. The driver builds them (`cargo sic`) and compiles again.
    pub rust_instance_requests: Vec<(String, String, String)>,
    /// A Rust generic instance's name as written (`demo::Stack<i64>`), for
    /// diagnostics.
    pub rust_instance_names: HashMap<String, String>,
    /// sic module type export (sic.md §"Namespace"/§"Imports"): names of aggregate
    /// types *defined in this module*, in definition order, to publish in the
    /// manifest so consumers can name `mod::Type`. Excludes `private` ones.
    pub module_defined_types: Vec<String>,
    /// Type names marked `private` (module-internal), excluded from the manifest.
    pub private_types: sic_ir::fast_hash::HashSet<String>,
    /// sic (sic.md §"Imports"): type/enum/struct names brought in from an *imported*
    /// module (via its manifest). When THIS unit is itself built as a module, these
    /// are excluded from its manifest — a module re-exports only what it defines, not
    /// its dependencies' symbols (a consumer imports those modules directly).
    pub imported_type_names: sic_ir::fast_hash::HashSet<String>,
    /// sic (sic.md §"Imports"): a plain `import module;` makes the module's symbols
    /// (enums, generics) reachable ONLY as `module::name`; using such a name bare is
    /// an error. This maps each such name → its module. `import module::name` /
    /// `import module::*` removes the entry (brings the name into the global scope).
    pub qualified_only: HashMap<String, String>,
    /// sic: per imported module, the enum + generic-template names it contributes —
    /// so `import module::*` can un-gate all of them at once.
    pub module_ns_names: HashMap<String, Vec<String>>,
    /// sic (sic.md §"Memory safety"): struct name → its constructor's mangled free
    /// function `__sic_ctor_<S>(S* self)`, called when a local of that type is
    /// declared. Present only for structs that define `S()`.
    pub struct_ctor: HashMap<String, String>,
    /// sic: struct name → its destructor's mangled free function
    /// `__sic_dtor_<S>(S* self)`, called at scope exit. Present only for `~S()`.
    pub struct_dtor: HashMap<String, String>,
    /// sic (sic.md §"Memory safety"): struct name → the field names its destructor
    /// `del`s (its OWNED, refcounted fields). A managed-struct copy (`v = other`)
    /// retains exactly these — never a borrowed pointer field the dtor leaves alone.
    pub struct_owned_fields: HashMap<String, Vec<String>>,
    /// `(struct, field)` pairs declared `const` (`struct S { const int id; }`):
    /// assigning such a member is a compile error.
    pub const_fields: HashSet<(String, String)>,
    /// A struct's fields of a payload-less enum type: (struct, field) → enum, for
    /// `s.field.str` (the IR keeps only the integer).
    pub(crate) field_enums: HashMap<(String, String), String>,
    /// Typedefs of GCC vectors and members declared with one. Vectors and C arrays
    /// share the IR type, so only the declaration tells them apart.
    pub vector_typedefs: HashSet<String>,
    pub vector_fields: HashSet<String>,
    /// A malformed struct method found while hoisting (reported after it).
    pub method_error: Option<CompileError>,
    /// sic strict mode (sic.md §"Strict mode"): files that say `using strict;`.
    pub strict_files: HashSet<String>,
    /// Strict mode: globals of a strict file not declared `mut`.
    pub immutable_globals: HashSet<String>,
    /// sic member destructors: struct name → `void(S*)` releasing the struct's
    /// managed by-value fields (see `synthesize_member_dtors`); `None` = the
    /// struct has none. A struct with no `~S()` uses it as its destructor; a
    /// user `~S()` calls it after its own body.
    pub member_dtor: HashMap<String, Option<String>>,
    /// Per function: plain `tuple` locals assigned tuples of different shapes
    /// (dynamically typed — see `FuncCtx::force_tuple_local_dynamic`).
    pub dyn_tuple_locals: HashMap<String, sic_ir::fast_hash::HashSet<String>>,
    /// Functions to lower again (a tuple local turned out dynamic).
    pub tuple_restart: sic_ir::fast_hash::HashSet<String>,
    /// Tuple shape descriptors by shape key (see `tuple_shape_global`).
    pub tuple_shape_globals: HashMap<String, GlobalRef>,
    /// The user-written destructor symbols (before implicit ones are added).
    pub user_dtor_syms: sic_ir::fast_hash::HashSet<String>,
    /// sic weak references (sic.md §"Weak"): struct name → its `weak<T>` fields as
    /// `(field name, container IR type)`. Such a field is a non-owning reference —
    /// not auto-initialized or owned; weak-retained on assignment and weak-released
    /// when the struct is destroyed.
    pub struct_weak_fields: HashMap<String, Vec<(String, Type)>>,
    /// sic strict enum typing: a typedef alias for a payload-less enum → the
    /// canonical enum name (a key in `c_enum_defs`). Lets `typedef enum {…} E;` be
    /// type-checked as strictly as `enum E`. An anonymous enum's typedef name is its
    /// own canonical key.
    pub c_enum_alias: HashMap<String, String>,
    /// sic tuple parameters (sic.md §"Tuples"): `(function, param index)` → the
    /// concrete tuple value type, inferred from call sites in a pre-pass. A tuple
    /// param is passed by pointer, so its shape must be known to unpack/index it.
    pub tuple_param_types: HashMap<(String, usize), Type>,
    /// sic bounds checking across calls (sic.md §"Scopes"): `function → set of
    /// pointer-parameter indices that are provably always a fat-pointer *base*` (a
    /// `new`/`@`/fat value, pointing at the allocation start so its size header is at
    /// `p - 2*ptr`). Computed by a whole-unit greatest-fixpoint over `static`
    /// functions (all call sites visible), so the callee can bounds-check `p[i]`.
    /// Only `static` functions qualify — an externally-visible function could be
    /// called from another unit with a raw pointer.
    pub fat_params: HashMap<String, sic_ir::fast_hash::HashSet<usize>>,
    /// sic `async` (sic.md §"Async"): handed to the spawner being lowered.
    pub pending_async: Option<func::AsyncSpawn>,
    /// sic low-severity suggestions (below a warning): collected during lowering and
    /// printed once, deduplicated. Used to hint that a raw `list`/`dict`/`set` stored
    /// in a tuple shares it by reference, so a cycle should be broken with `weak<T>`.
    pub notes: Vec<String>,
    /// Variadic extern functions called with a float argument — the backend
    /// routes these through an `AL`-setting trampoline on x86-64 (Cranelift never
    /// sets `AL` for variadic calls). Surfaced on the IR module for the backend.
    pub float_vararg_externs: HashSet<String>,
    /// File-scope variables declared `__attribute__((weak))`.
    weak_vars: Vec<String>,
    /// A module's exported symbols renamed `<module>_<name>`: old name → new.
    module_renames: HashMap<String, String>,
    /// Struct methods declared `noinline` / `always_inline`, by symbol.
    method_noinline: Vec<String>,
    method_always_inline: Vec<String>,
    /// sic RTTI (sic.md §"RTTI"): canonical type name → the emitted static
    /// `__sic_type_info` record, so repeated `typeid(x)` of the same type share
    /// one record.
    pub type_info_globals: HashMap<String, GlobalRef>,
    /// sic generic enums (sic.md §"Match"): name → the template `EnumDef` (with
    /// `type_params`), instantiated per concrete `Option<int>` monomorphization.
    pub generic_enum_defs: HashMap<String, EnumDef>,
    /// sic generic functions (sic.md §"Generics"): `name` → the un-lowered template
    /// `Decl::Func` (with its `type_params`). Kept out of ordinary lowering and
    /// monomorphized per concrete call (instantiation lands in a later step).
    pub generic_fn_defs: HashMap<String, crate::ast::Decl>,
    /// sic named parameters (sic.md §"Named parameters"): source function name →
    /// (fixed parameter names, is-variadic), so a call site can map `name = value`
    /// arguments to positions. An empty name marks a parameter whose name is unknown
    /// (e.g. an imported prototype), which only positional/variadic use can fill.
    pub fn_param_names: HashMap<String, (Vec<String>, bool)>,
    /// sic default arguments (sic.md §"Default parameters"): function name → each
    /// parameter's default expression (`None` for a required one). A call that omits
    /// a trailing argument supplies the default at the call site.
    pub fn_param_defaults: HashMap<String, Vec<Option<crate::ast::Expr>>>,
    /// sic default arguments across a module boundary (sic.md §"Default
    /// parameters"): `(module, fn)` → `(fixed param names, int-literal defaults)`,
    /// loaded from each imported manifest so a consumer's `mod::f(...)` fills
    /// omitted defaults.
    pub module_fn_defaults: HashMap<(String, String), (Vec<String>, Vec<Option<i64>>)>,
    /// sic bitfields (sic.md §"Bitfields"): bitfield name → its member list, in
    /// declaration order, including `_` placeholders (a member's value is `1 <<
    /// index_in_this_list`). The list length is the flag capacity (bit count).
    pub bitfield_defs: HashMap<String, Vec<String>>,
    /// Reverse index: a bitfield member name → its owning bitfield, so a bare
    /// `Member` (not just `Bits::Member`) resolves. `_` holes are not recorded.
    pub bitfield_variant: HashMap<String, String>,
    /// sic lambdas (sic.md §"Lambdas"): monotonic counter for the synthetic name of
    /// each lifted captureless lambda (`__sic_lambda_<n>`).
    pub lambda_counter: u32,
}

/// One variant of a sic tagged enum.
#[derive(Debug, Clone)]
pub struct TaggedVariant {
    pub name: String,
    /// C-sequential discriminant (also stored in `enum_consts`).
    pub tag: i64,
    /// Payload IR type, or `None` for a bare (payload-less) variant.
    pub payload: Option<Type>,
}

/// A sic tagged enum's lowered metadata.
#[derive(Debug, Clone)]
pub struct TaggedEnum {
    pub name: String,
    /// The `{ i32 tag; union{payloads} data }` struct representation.
    pub struct_type: Type,
    pub variants: Vec<TaggedVariant>,
}

impl TaggedEnum {
    pub fn variant(&self, name: &str) -> Option<&TaggedVariant> {
        self.variants.iter().find(|v| v.name == name)
    }
}

impl Lowerer {
    pub fn new(name: String) -> Self {
        Lowerer {
            module: Module::new(name),
            globals_map: HashMap::default(),
            global_qtypes: HashMap::default(),
            atomic_globals: sic_ir::fast_hash::HashSet::default(),
            reg_vars: HashMap::default(),
            ms_abi_fns: HashSet::default(),
            global_reg_vars: HashMap::default(),
            const_global_vals: HashMap::default(),
            atomic_fields: sic_ir::fast_hash::HashSet::default(),
            field_qtypes: HashMap::default(),
            enum_consts: HashMap::default(),
            struct_types: HashMap::default(),
            ptr_size: crate::target::ptr_size(),
            struct_order_default: crate::ast::StructOrder::Default,
            vectorize: true,
            loop_delete: false,
            unroll: false,
            builtin_mem: true,
            dynamic_stack: false,
            debug_info: false,
            native_asm: false,
            struct_order_seed: 0,
            emit_inline: HashSet::default(),
            global_types: HashMap::default(),
            repl_main: true,
            static_funcs: HashSet::default(),
            sic: false,
            current_module: None,
            imported_syms: HashMap::default(),
            imported_globals: HashMap::default(),
            imported_modules: HashMap::default(),
            include_dirs: Vec::new(),
            module_dirs: Vec::new(),
            target_triple: String::new(),
            imported_links: Vec::new(),
            enum_defs: HashMap::default(),
            variant_enum: HashMap::default(),
            c_enum_defs: HashMap::default(),
            global_init_unserializable: false,
            in_static_init: std::cell::Cell::new(false),
            global_init_bad_element: None,
            scoped_statics: HashMap::default(),
            literal_globals: HashMap::default(),
            scoped_fn_name: None,
            c_enum_variant: HashMap::default(),
            c_enum_param: HashMap::default(),
            bitfield_param: HashMap::default(),
            c_enum_ret: HashMap::default(),
            c_enum_alias: HashMap::default(),
            struct_methods: HashMap::default(),
            namespace_members: HashMap::default(),
            namespace_types: HashMap::default(),
            imported_type_paths: HashMap::default(),
            typedef_aliases: Vec::new(),
            rust_generics: HashMap::default(),
            imported_module_dirs: HashMap::default(),
            rust_instance_of: HashMap::default(),
            rust_instance_requests: Vec::new(),
            rust_instance_names: HashMap::default(),
            module_defined_types: Vec::new(),
            imported_type_names: sic_ir::fast_hash::HashSet::default(),
            qualified_only: HashMap::default(),
            module_ns_names: HashMap::default(),
            private_types: sic_ir::fast_hash::HashSet::default(),
            struct_ctor: HashMap::default(),
            struct_dtor: HashMap::default(),
            const_fields: HashSet::default(),
            field_enums: HashMap::default(),
            vector_typedefs: HashSet::default(),
            vector_fields: HashSet::default(),
            method_error: None,
            strict_files: HashSet::default(),
            immutable_globals: HashSet::default(),
            struct_owned_fields: HashMap::default(),
            member_dtor: HashMap::default(),
            tuple_shape_globals: HashMap::default(),
            dyn_tuple_locals: HashMap::default(),
            tuple_restart: sic_ir::fast_hash::HashSet::default(),
            user_dtor_syms: sic_ir::fast_hash::HashSet::default(),
            struct_weak_fields: HashMap::default(),
            notes: Vec::new(),
            tuple_param_types: HashMap::default(),
            fat_params: HashMap::default(),
            pending_async: None,
            float_vararg_externs: HashSet::default(),
            weak_vars: Vec::new(),
            method_noinline: Vec::new(),
            module_renames: HashMap::default(),
            method_always_inline: Vec::new(),
            type_info_globals: HashMap::default(),
            bitfield_defs: HashMap::default(),
            bitfield_variant: HashMap::default(),
            lambda_counter: 0,
            generic_enum_defs: HashMap::default(),
            generic_fn_defs: HashMap::default(),
            fn_param_names: HashMap::default(),
            fn_param_defaults: HashMap::default(),
            module_fn_defaults: HashMap::default(),
        }
    }

    /// Enable or disable REPL-style `main` synthesis (default on). C sources set
    /// this off — they must define `main` explicitly.
    pub fn set_repl_main(&mut self, on: bool) {
        self.repl_main = on;
    }

    /// Enable SIC-language semantics (`.sic` sources). See [`Lowerer::sic`].
    pub fn set_sic(&mut self, on: bool) {
        self.sic = on;
        types::set_sic_source(on);
        // Register the native `string` layout under its reserved name so an opaque
        // string pointee (reached through a `string*`, where pointer pointees are
        // stored field-less — see [[sic-opaque-aggregates]]) resolves to the full
        // `{data,size,rc}` struct for field access (`(*sp).data`, slicing, `.length`).
        if on {
            let sty = crate::lower::types::sic_string_type(self.ptr_size);
            self.struct_types.entry(crate::lower::types::SIC_STRING_NAME.to_string()).or_insert(sty);
        }
    }

    /// Set the global struct-ordering default (`-fstruct-order`) and the build-wide
    /// random seed (`-fstruct-order-seed`). See sic.md §"Struct reordering".
    pub fn set_struct_order(&mut self, default: crate::ast::StructOrder, seed: u64) {
        self.struct_order_default = default;
        self.struct_order_seed = seed;
    }

    /// Resolve a struct's requested order mode against the global default and the
    /// language default (never returns `Default`).
    fn resolve_struct_order(&self, attr: &crate::ast::StructOrder) -> crate::ast::StructOrder {
        use crate::ast::StructOrder;
        match attr {
            StructOrder::Default => match &self.struct_order_default {
                StructOrder::Default => if self.sic { StructOrder::Sic } else { StructOrder::C },
                global => global.clone(),
            },
            explicit => explicit.clone(),
        }
    }

    /// Directories searched for `module_<name>.smod` manifests when resolving
    /// `import` (from the driver's `-I` include dirs).
    pub fn set_include_dirs(&mut self, dirs: Vec<String>) {
        self.include_dirs = dirs;
    }

    /// Default module search dirs (env `$SIC_MODULE_PATH` + exe-relative sysroot),
    /// consulted before `-I` and cwd (sic.md §"Imports").
    pub fn set_module_dirs(&mut self, dirs: Vec<String>) {
        self.module_dirs = dirs;
    }

    /// The target triple to enforce against imported manifests.
    pub fn set_target_triple(&mut self, triple: String) {
        self.target_triple = triple;
    }

    /// Link flags gathered from imported modules' manifests (for the driver to
    /// fold into the final link order). Empty unless this unit imports modules.
    pub fn imported_link_flags(&self) -> &[String] {
        &self.imported_links
    }

    pub fn lower(mut self, tu: &TranslationUnit) -> Result<Module> {
        self.strict_files = tu.strict_files.iter().cloned().collect();
        // Before any pass declares globals: a global register variable is none.
        self.reg_vars.extend(tu.reg_vars.iter().cloned());
        self.ms_abi_fns.extend(tu.ms_abi_fns.iter().cloned());
        types::clear_typedefs();
        ckind::clear();
        for d in &tu.decls {
            if let Decl::Func { name, ret_ty, .. } = d { ckind::note_function(name, &ret_ty.ty); }
        }
        types::clear_global_vars();
        let dbg = std::env::var("SIC_TIMING").is_ok();
        let t0 = std::time::Instant::now();
        // sic struct methods (sic.md §"Memory safety" / §"Iterators"): hoist each
        // struct's member functions into ordinary free functions before lowering,
        // recording the method table. Only clones the unit when methods are present.
        let clashes = if self.sic { libc_clashes(tu) } else { HashMap::default() };
        let needs_rewrite = self.sic && (!clashes.is_empty() || tu.decls.iter().any(|d|
            decl_has_methods(d) || matches!(d, Decl::Namespace { .. })));
        let owned_tu: Option<TranslationUnit> = if needs_rewrite {
            let mut t = tu.clone();
            if !clashes.is_empty() { rename_libc_clashes(&mut t, &clashes); }
            // Flatten namespaces first (they may contain structs with methods).
            self.flatten_namespaces(&mut t);
            self.hoist_struct_methods(&mut t);
            if let Some(e) = self.method_error.take() { return Err(e); }
            Some(t)
        } else { None };
        let tu: &TranslationUnit = owned_tu.as_ref().unwrap_or(tu);
        check_redefinitions(tu, self.sic)?;

        // Decide which `inline` functions are reachable (and thus emitted).
        self.emit_inline = compute_emitted_inlines(tu);
        if dbg { eprintln!("[timing] compute_emitted_inlines: {:?} ({} inlines)", t0.elapsed(), self.emit_inline.len()); }

        // First pass: collect all function prototypes and global variable names
        // so that forward references work.
        let t1 = std::time::Instant::now();
        self.collect_declarations(tu)?;
        if dbg { eprintln!("[timing] collect_declarations: {:?}", t1.elapsed()); }
        if self.sic { self.synthesize_member_dtors(); }

        // Build sic's native-string helpers up front (outside any function's
        // lowering) so their FuncRefs are stable and callers never construct
        // them mid-body.
        if self.sic {
            self.ensure_str_length_fn();
            self.ensure_str_retain_fn();
            self.ensure_str_release_fn();
            self.ensure_bounds_fail_fn();
            // Infer the concrete shape of every `tuple` parameter from its call
            // sites, so tuple params can be unpacked/indexed (sic.md §"Tuples").
            self.infer_tuple_params(tu);
            // Propagate fat-pointer-ness to `static` functions' pointer params, so a
            // `new[]`/`@` array passed to a helper stays bounds-checked (sic.md §"Scopes").
            self.infer_fat_params(tu);
            // Record which function params/returns are payload-less enums, so call
            // sites and `return` can enforce strict enum typing (sic.md §"Enums").
            self.collect_enum_signatures(tu);
        }

        // Second pass: lower function bodies and global initializers
        let t2 = std::time::Instant::now();
        self.lower_translation_unit(tu)?;
        if dbg { eprintln!("[timing] lower_translation_unit: {:?}", t2.elapsed()); }

        // If no main was defined, wrap top-level expression statements in a fake main.
        if self.module.func_ref_by_name("main").is_none() {
            self.synthesize_fake_main(tu)?;
        }
        if self.sic { self.synthesize_global_container_init(); }

        // sic module export mangling: rename this unit's exported (external,
        // defined) top-level symbols to `<module>_<name>` (sic.md §"Imports").
        // References are by index, so only the emitted object symbol changes.
        if let Some(m) = self.current_module.clone() {
            self.mangle_module_exports(&m);
        }

        // Surface module metadata to the driver: the module name (→ manifest
        // emission) and any link flags pulled in from imported manifests.
        self.module.sic_module = self.current_module.clone();
        if self.debug_info {
            self.module.debug_types = self.struct_types.iter()
                .filter(|(_, t)| matches!(t, Type::Struct(_) | Type::Union(_)))
                .map(|(n, t)| (n.clone(), t.clone())).collect();
        }
        // sic module type export: publish this module's public aggregate types so a
        // consumer can name `mod::Type`. `private` types are withheld.
        if self.current_module.is_some() {
            let names = std::mem::take(&mut self.module_defined_types);
            for name in names {
                if self.private_types.contains(&name) { continue; }
                if let Some(ty) = self.struct_types.get(&name) {
                    if matches!(ty, Type::Struct(_) | Type::Union(_)) {
                        self.module.type_defs.push((name.clone(), ty.clone()));
                    }
                }
            }
            // Public typedefs of exported types: other names of them.
            for (alias, target) in std::mem::take(&mut self.typedef_aliases) {
                if self.module.type_defs.iter().any(|(n, _)| *n == target)
                    && !self.module.type_defs.iter().any(|(n, _)| *n == alias)
                    && !self.module.sic_type_aliases.iter().any(|(a, _)| *a == alias)
                {
                    self.module.sic_type_aliases.push((alias, target));
                }
            }
            // A module re-exports only what IT defines — not symbols pulled in from
            // its own imports (those travel via `dep` chain-loading). `imp` filters
            // an imported name out of this module's manifest.
            let imp = |name: &str| self.imported_type_names.contains(name);
            // Public payload-less enums (their variants), for `mod::Enum::Variant`.
            for (ename, variants) in &self.c_enum_defs {
                if self.private_types.contains(ename) || imp(ename) { continue; }
                self.module.sic_enum_exports.push((ename.clone(), variants.clone()));
            }
            // Public tagged enums (variant tags + payload types).
            // Generic-enum instances (`Option<s_SplitMix64>`) are exported too: a
            // consumer only sees the instance's NAME in a signature (`rng() ->
            // @Option<s_SplitMix64>`), so without its record it decoded as an
            // empty struct — wrong size for the by-value (sret) return, and no
            // `match`/`else` on it. Sorted for a deterministic manifest.
            let mut enames: Vec<&String> = self.enum_defs.keys().collect();
            enames.sort();
            for ename in enames {
                let info = &self.enum_defs[ename];
                if self.private_types.contains(ename) || imp(ename) { continue; }
                let vs: Vec<(String, i64, Option<Type>)> = info.variants.iter()
                    .map(|v| (v.name.clone(), v.tag, v.payload.clone())).collect();
                self.module.sic_tagenum_exports.push((ename.clone(), vs));
            }
            // sic generic functions (sic.md §"Generics"): export each public
            // template's source text so a consumer re-instantiates it locally.
            // `static` templates are module-private.
            for decl in self.generic_fn_defs.values() {
                if let Decl::Func { storage, template_src: Some(src), .. } = decl {
                    if matches!(storage, Some(StorageClass::Static)) { continue; }
                    self.module.sic_generic_fn_exports.push(src.clone());
                }
            }
            // sic struct constructors/destructors (sic.md §"Memory safety"): publish
            // `(struct, symbol)` so a consumer's `new S()` / `del p` / scope-exit runs
            // the module's `S()` / `~S()`. The symbols are exported (see `in_module`).
            for (sname, sym) in &self.struct_ctor {
                if self.private_types.contains(sname) || imp(sname) { continue; }
                self.module.sic_struct_ctors.push((sname.clone(), sym.clone()));
            }
            for (sname, sym) in &self.struct_dtor {
                if self.private_types.contains(sname) || imp(sname) { continue; }
                self.module.sic_struct_dtors.push((sname.clone(), sym.clone()));
                if let Some(owned) = self.struct_owned_fields.get(sname).filter(|o| !o.is_empty()) {
                    self.module.sic_struct_owned.push((sname.clone(), owned.clone()));
                }
            }
            // sic struct methods: `(struct, method, symbol)` of public structs.
            let mut methods: Vec<(String, String, String)> = self.struct_methods.iter()
                .filter(|((s, _), _)| !self.private_types.contains(s) && !imp(s))
                .map(|((s, m), sym)| (s.clone(), m.clone(), sym.clone()))
                .collect();
            methods.sort();
            self.module.sic_struct_methods = methods;
            // sic default arguments (sic.md §"Default parameters"): publish each
            // public function's fixed-parameter names + integer-literal defaults, so
            // a consumer's `mod::f(...)` can fill omitted defaults (and bind
            // keyword-only ones). Only int-literal defaults cross a module boundary.
            for (fname, defs) in &self.fn_param_defaults {
                if self.private_types.contains(fname) || imp(fname) { continue; }
                let names = self.fn_param_names.get(fname).map(|(n, _)| n.clone()).unwrap_or_default();
                let lits: Vec<Option<i64>> = defs.iter()
                    .map(|d| d.as_ref().and_then(const_int_literal)).collect();
                // Export only when every default present is an int literal we can
                // carry (a non-literal default stays a same-unit-only convenience).
                let ok = defs.iter().zip(&lits).all(|(d, l)| d.is_none() == l.is_none());
                if ok && defs.iter().any(|d| d.is_some()) {
                    self.module.sic_fn_defaults.push((fname.clone(), names[..defs.len().min(names.len())].to_vec(), lits));
                }
            }
            // Dependencies: the other modules this one imports, for chain-loading.
            let mut deps: Vec<String> = self.imported_modules.keys().cloned().collect();
            deps.sort();
            self.module.sic_module_deps = deps;
        }
        // The attributes are kept by name; a module's exported symbols are
        // `<module>_<name>` by now.
        let renames = std::mem::take(&mut self.module_renames);
        let fin = |n: &String| renames.get(n).cloned().unwrap_or_else(|| n.clone());
        self.module.used_functions.extend(tu.used_fns.iter().map(fin));
        for (f, sec) in &tu.fn_sections {
            let f = fin(f);
            if !self.module.fn_sections.iter().any(|(g, _)| *g == f) { self.module.fn_sections.push((f, sec.clone())); }
        }
        for name in tu.always_inline.iter().map(fin).chain(self.method_always_inline.iter().cloned()) {
            for f in self.module.functions.iter_mut().filter(|f| f.name == name) { f.always_inline = true; }
        }
        for name in tu.noreturn.iter().map(fin) {
            if !self.module.noreturn.contains(&name) { self.module.noreturn.push(name); }
        }
        for name in tu.no_stack_protector.iter().map(fin) {
            if !self.module.no_stack_protector.contains(&name) { self.module.no_stack_protector.push(name); }
        }
        for t in &tu.fn_targets {
            let t = (fin(&t.0), t.1.clone());
            self.module.fn_targets.retain(|q| q.0 != t.0);
            self.module.fn_targets.push(t);
        }
        for p in &tu.patchable_entry {
            let p = (fin(&p.0), p.1, p.2);
            self.module.patchable_entry.retain(|q| q.0 != p.0);
            self.module.patchable_entry.push(p);
        }
        // `noinline` (sic ignored it): the kernel keeps such a function's own
        // frame and return address (`rest_init`, stack-depth checks).
        for name in tu.noinline.iter().map(fin).chain(self.method_noinline.iter().cloned()) {
            for f in self.module.functions.iter_mut().filter(|f| f.name == name) { f.noinline = true; }
        }
        // A weak definition can be replaced at link time, so a call must reach the
        // symbol: never expanded, even in its own unit (Linux's `__weak` defaults).
        for name in tu.weak_fns.iter().map(fin) {
            for f in self.module.functions.iter_mut().filter(|f| f.name == name) {
                f.linkage = Linkage::Weak;
                f.noinline = true;
            }
        }
        self.module.weak_externs = tu.weak_fns.iter().map(fin).chain(self.weak_vars.iter().cloned()).collect();
        self.module.hidden_symbols = tu.hidden.iter().map(fin).collect();
        self.module.visible_symbols = tu.visible.iter().map(fin).collect();
        self.module.file_asm = tu.file_asm.clone();
        self.module.imported_links = std::mem::take(&mut self.imported_links);
        self.module.float_vararg_externs =
            std::mem::take(&mut self.float_vararg_externs).into_iter().collect();

        // sic low-severity suggestions (below a warning): e.g. a raw container stored
        // in a tuple, which shares it by reference and could form an ownership cycle.
        for note in &self.notes {
            eprintln!("sic: {}", note);
        }

        for g in &mut self.module.globals { g.align = types::global_align(&g.name); }
        Ok(self.module)
    }

    /// Rename external, defined top-level functions/globals to `<module>_<name>`.
    /// `static` (Internal/Private) symbols and imports/externs keep their names.
    fn mangle_module_exports(&mut self, module: &str) {
        for f in &mut self.module.functions {
            // `main` is reserved by the C runtime and never mangled. Compiler runtime
            // helpers (`__sic_*`: the bigint/dict/… weak runtime) keep their stable
            // global names so a consumer that didn't prepend the runtime itself (e.g.
            // it only calls a `va_dict`-taking `std::Print`) resolves them from this
            // module's object; the weak copies dedupe at link.
            if f.linkage == Linkage::External
                && f.name != "main"
                && !f.name.starts_with("__sic_")
                && !f.name.starts_with(&format!("{}_", module))
            {
                let new = format!("{}_{}", module, f.name);
                self.module_renames.insert(std::mem::replace(&mut f.name, new.clone()), new);
            }
        }
        for g in &mut self.module.globals {
            if g.linkage == Linkage::External {
                let new = format!("{}_{}", module, g.name);
                self.module_renames.insert(std::mem::replace(&mut g.name, new.clone()), new);
            }
        }
    }

    fn collect_declarations(&mut self, tu: &TranslationUnit) -> Result<()> {
        // A function has internal linkage if ANY of its declarations is `static`,
        // even one whose definition omits the keyword. Collect all such names up
        // front so the definition (processed later) gets the right linkage.
        for decl in &tu.decls {
            if let Decl::Func { name, storage: Some(StorageClass::Static), .. } = decl {
                self.static_funcs.insert(name.clone());
            }
            // sic generic functions (sic.md §"Generics"): stash templates so they are
            // kept out of ordinary lowering and monomorphized per concrete call.
            if let Decl::Func { name, type_params, body: Some(_), .. } = decl {
                if !type_params.is_empty() {
                    self.generic_fn_defs.insert(name.clone(), decl.clone());
                }
            }
            // sic named parameters (sic.md §"Named parameters"): record each
            // function's parameter names + variadic flag, so a call site can bind
            // `name = value`. A definition's names win over a prior prototype's.
            if let Decl::Func { name, params, variadic, body, .. } = decl {
                let names: Vec<String> = params.iter()
                    .map(|p| p.name.clone().unwrap_or_default()).collect();
                let entry = self.fn_param_names.entry(name.clone());
                match entry {
                    std::collections::hash_map::Entry::Vacant(v) => { v.insert((names, *variadic)); }
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        // Prefer the definition (or any record with more real names).
                        if body.is_some() || o.get().0.iter().all(|n| n.is_empty()) {
                            o.insert((names, *variadic));
                        }
                    }
                }
                // Record default argument expressions, if any parameter has one.
                // Truncate at the first `va_array`/`va_dict` sink: defaults sit
                // strictly before it, and a call that omits a defaulted parameter
                // supplies no va arguments either, so the fixed-parameter prefix is
                // all the call site needs.
                if params.iter().any(|p| p.default.is_some()) {
                    let fixed = params.iter()
                        .position(|p| matches!(&p.ty.ty, AstType::Named(n) if n == "va_array" || n == "va_dict"))
                        .unwrap_or(params.len());
                    let defs: Vec<Option<crate::ast::Expr>> =
                        params[..fixed].iter().map(|p| p.default.clone()).collect();
                    self.fn_param_defaults.insert(name.clone(), defs);
                }
            }
        }
        // sic generic enums (sic.md §"Match"): register the templates and
        // monomorphize every `Option<int>` use BEFORE function signatures (which may
        // mention them) are lowered below.
        if self.sic {
            // sic prelude (sic.md §"Match"): bless `Option`/`Result` as built-in
            // generic enums so users need not declare them. A user declaration of
            // the same name overrides (registered from the AST below).
            for t in blessed_enum_templates() {
                let n = t.name.clone().unwrap();
                self.generic_enum_defs.entry(n).or_insert(t);
            }
            // Pre-register the named types (structs/unions/enums/typedefs) a generic
            // argument might use (`Option<Point>`), plus generic-enum templates, so
            // monomorphization below can resolve them. Idempotently re-registered in
            // the main pass; guarded so a failure here doesn't abort a valid unit.
            for decl in &tu.decls {
                let _ = self.register_type_decl_early(decl);
            }
            // Imported modules' types too: `Option<std::random::SplitMix64>` names
            // a module type, unknown until the import is resolved (it was "unknown
            // type"). Only the manifest is loaded here (idempotent); selective
            // `import m.sym` bindings are made by the main pass, as before.
            for decl in &tu.decls {
                if let Decl::Import { module, span, .. } = decl {
                    self.resolve_import(module, None, None, span)?;
                }
            }
            self.monomorphize_generics(tu)?;
        }
        for decl in &tu.decls {
            let (file, line, col) = decl_loc(decl);
            self.collect_declaration(decl).map_err(|e| locate_error(e, file, line, col))?;
        }
        Ok(())
    }

    /// One top-level declaration of `collect_declarations`.
    fn collect_declaration(&mut self, decl: &Decl) -> Result<()> {
        // Record file-scope variable types (with array lengths inferred from
        // their initializers) so `sizeof(global_array)` in a later enum value
        // resolves. Processed in source order, matching C's scope rules.
        if let Decl::Var { base_ty: _, declarators, .. } = decl {
            for d in declarators {
                if let Ok(mut ty) = lower_type(&d.ty, &self.struct_types, self.ptr_size) {
                    if let Type::Array { len, .. } = &mut ty {
                        if *len == 0 {
                            if let Some(Initializer::List(items)) = &d.init {
                                *len = self.infer_array_len(items);
                            }
                        }
                    }
                    // Prefer a complete array type over an incomplete one: a
                    // header's `extern T a[];` (len 0) may precede the sized
                    // definition `T a[N] = {...}`, and `sizeof(a)` must fold to
                    // the real length (QEMU's keymap
                    // `qemu_input_map_*_len = sizeof(map)/sizeof(map[0])`).
                    let new_complete = matches!(&ty, Type::Array { len, .. } if *len > 0);
                    if new_complete || !self.global_types.contains_key(&d.name) {
                        types::note_global_var(&d.name, &ty);
                        self.global_types.insert(d.name.clone(), ty);
                    }
                }
            }
        }
        match decl {
            Decl::Func { name, ret_ty, params, variadic, body: None, is_async, .. } => {
                // Forward declaration / extern. A struct/union/enum *defined*
                // in the return type or a parameter (`struct S {..} *f(void)`)
                // must be registered so its fields resolve later.
                self.register_nested_struct_defs(&ret_ty.ty)?;
                for p in params { self.register_nested_struct_defs(&p.ty.ty)?; }
                let mut ir_ret = lower_type(ret_ty, &self.struct_types, self.ptr_size)?;
                if *is_async {
                    ir_ret = self.task_of(&ir_ret);
                }
                let ir_params: Result<Vec<_>> = params.iter().map(|p| {
                    lower_param_type(&p.ty, &self.struct_types, self.ptr_size)
                }).collect();
                let sig = build_fn_sig_cc(ir_ret, ir_params?, *variadic, self.fn_cc(name), self.ptr_size);
                check_cc(&sig, &format!("`{name}`"))?;
                types::note_global_var(name, &Type::Function(Box::new(sig.clone())));
                if self.module.func_ref_by_name(name).is_none() {
                    self.module.add_extern(ExternFunc { name: name.clone(), sig });
                }
            }
            Decl::Func { name, ret_ty, params, variadic, body: Some(fbody), storage, inline, type_params, is_async, .. } => {
                // sic generic template: not emitted directly; instantiated per call.
                if !type_params.is_empty() { return Ok(()); }
                // Register any struct/union/enum defined in the return type or
                // parameters before lowering them. They outlive the function, so
                // this holds for a skipped inline definition too.
                self.register_nested_struct_defs(&ret_ty.ty)?;
                for p in params { self.register_nested_struct_defs(&p.ty.ty)?; }
                // Skip unreferenced inline definitions (see `emit_inline`), but
                // `typeof(name)` still has its type (Linux's DECLARE_STATIC_CALL).
                if *inline && !self.emit_inline.contains(name) {
                    let ret = lower_type(ret_ty, &self.struct_types, self.ptr_size);
                    let ps: Result<Vec<_>> = params.iter().map(|p| {
                        lower_param_type(&p.ty, &self.struct_types, self.ptr_size)
                    }).collect();
                    if let (Ok(ret), Ok(ps)) = (ret, ps) {
                        let sig = build_fn_sig_cc(ret, ps, *variadic, self.fn_cc(name), self.ptr_size);
                        types::note_global_var(name, &Type::Function(Box::new(sig)));
                    }
                    return Ok(());
                }
                // Function definition — pre-register with empty body for stable FuncRef
                let ir_params: Vec<Type> = params.iter().map(|p| {
                    lower_param_type(&p.ty, &self.struct_types, self.ptr_size)
                }).collect::<Result<Vec<_>>>()?;
                let mut ir_ret = if auto_result(self.sic, storage, ret_ty) {
                    // sic `auto f(…)`: the body's result type, known to every
                    // caller lowered before the body is.
                    self.infer_auto_result(fbody, params, &ir_params)
                } else {
                    lower_type(ret_ty, &self.struct_types, self.ptr_size)?
                };
                // sic async: the signature returns `Task<ret>` (sic.md §"Async").
                if *is_async {
                    ir_ret = self.task_of(&ir_ret);
                }
                let sig = build_fn_sig_cc(ir_ret, ir_params, *variadic, self.fn_cc(name), self.ptr_size);
                check_cc(&sig, &format!("`{name}`"))?;
                types::note_global_var(name, &Type::Function(Box::new(sig.clone())));
                // Register the DEFINED function even when a prior forward
                // declaration only produced an extern (e.g. `static void f();`
                // then `static void f() {...}` in QEMU's qht.c). Otherwise a
                // caller lowered before the definition resolves to the extern,
                // and the real (uncalled) definition is dropped as dead → the
                // extern reference is left undefined.
                let already_defined = self.module.functions.iter().any(|f| f.name == *name);
                if !already_defined {
                    let linkage = fn_linkage(storage, *inline, self.static_funcs.contains(name));
                    self.module.add_function(Function::new(name.clone(), sig, vec![], linkage));
                }
            }
            Decl::TypeDef { names, .. } => {
                for (name, ty) in names {
                    if self.declares_vector(&ty.ty) { self.vector_typedefs.insert(name.clone()); }
                    // Register any enums/tagged structs nested in the type body
                    // (e.g. `typedef struct { enum { A, B } k; } T;`) so their
                    // constants and tags resolve.
                    self.register_nested_struct_defs(&ty.ty)?;
                    if let Ok(ir_ty) = lower_type(ty, &self.struct_types, self.ptr_size) {
                        // Also register named struct/union by their own name
                        match &ty.ty {
                            AstType::Struct(s) if s.name.is_some() && s.fields.is_some() => {
                                self.struct_types.insert(s.name.clone().unwrap(), ir_ty.clone());
                            }
                            AstType::Union(u) if u.name.is_some() && u.fields.is_some() => {
                                self.struct_types.insert(u.name.clone().unwrap(), ir_ty.clone());
                            }
                            AstType::Enum(e) => {
                                self.register_enum(e)?;
                                // sic strict enum typing (sic.md §"Enums"): link
                                // this typedef alias to the payload-less enum so
                                // `typedef enum {…} E;` is checked like `enum E`.
                                self.register_c_enum_typedef(name, e);
                            }
                            _ => {}
                        }
                        // A typedef naming another struct (`typedef geo::Point
                        // Point;`): a candidate re-export of the module.
                        if let Type::Struct(StructType { name: Some(target), .. }) | Type::Union(sic_ir::UnionType { pack_limit: None, name: Some(target), .. }) = &ir_ty {
                            if target != name { self.typedef_aliases.push((name.clone(), target.clone())); }
                        }
                        ckind::note_typedef(name, &ty.ty);
                        self.register_type_name(name.clone(), ir_ty);
                    }
                }
            }
            Decl::StructDecl(s) | Decl::Var { base_ty: QualType { ty: AstType::Struct(s), .. }, .. } => {
                self.register_struct_type_from_def(s)?;
            }
            Decl::UnionDecl(u) | Decl::Var { base_ty: QualType { ty: AstType::Union(u), .. }, .. } => {
                self.register_union_type_from_def(u)?;
            }
            Decl::EnumDecl(e)
            | Decl::Var { base_ty: QualType { ty: AstType::Enum(e), .. }, .. } => {
                self.register_enum(e)?;
            }
            // sic bitfield (sic.md §"Bitfields"): `bitfield B {…};`.
            Decl::Var { base_ty: QualType { ty: AstType::Bitfield(b), .. }, .. } => {
                self.register_bitfield(b)?;
            }
            // sic `module x;` — this unit's exports get mangled `x_sym`.
            Decl::Module(name, _) => { self.current_module = Some(name.clone()); }
            // sic `import x;` / `import x.sym [as alias];` — resolve the
            // module's manifest and register its exports.
            Decl::Import { module, sym, alias, span } => {
                self.resolve_import(module, sym.as_deref(), alias.as_deref(), span)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// `__builtin_<name>` of a libc function `name` that was not declared: GCC
    /// and Clang declare it themselves, so declare it from its prototype
    /// ([`libc_builtins::LIBC_PROTOTYPES`]). `None` when `name` is not one.
    pub(crate) fn implicit_libc_decl(&mut self, name: &str) -> Option<FuncRef> {
        if !libc_builtins::LIBC_PROTOTYPES.iter().any(|(n, _)| *n == name) { return None; }
        if let Some(f) = self.module.func_ref_by_name(name) { return Some(f); }
        let sig = self.libc_proto_sig(name)?;
        Some(self.module.add_extern(ExternFunc { name: name.to_string(), sig }))
    }

    /// The signature of the libc function `name` from its builtin prototype.
    pub(crate) fn libc_proto_sig(&self, name: &str) -> Option<FunctionType> {
        use crate::{lexer::Lexer, parser::Parser};
        let (_, proto) = libc_builtins::LIBC_PROTOTYPES.iter().find(|(n, _)| *n == name)?;
        let tokens = Lexer::new_lang(proto, sic_ir::fast_hash::HashSet::default(), crate::Lang::C).tokenize().ok()?;
        let tu = Parser::new_lang(tokens, String::new(), crate::Lang::C).parse().ok()?;
        let Some(Decl::Func { ret_ty, params, variadic, .. }) = tu.decls.first() else { return None };
        let ret = lower_type(ret_ty, &self.struct_types, self.ptr_size).ok()?;
        let ps: Vec<Type> = params.iter()
            .map(|p| lower_param_type(&p.ty, &self.struct_types, self.ptr_size))
            .collect::<Result<_>>().ok()?;
        Some(build_fn_sig(ret, ps, *variadic, self.ptr_size))
    }

    /// sic generic functions (sic.md §"Generics"): re-parse a generic-function
    /// template's source text (from a module manifest) back into declarations. A
    /// parse error yields nothing (the import simply won't offer that template).
    fn parse_generic_template(src: &str) -> Vec<Decl> {
        use crate::{lexer::Lexer, parser::Parser};
        let mut lexer = Lexer::new_lang(src, sic_ir::fast_hash::HashSet::default(), crate::Lang::Sic);
        let tokens = match lexer.tokenize() { Ok(t) => t, Err(_) => return Vec::new() };
        let mut parser = Parser::new_lang(tokens, String::new(), crate::Lang::Sic);
        match parser.parse() {
            Ok(tu) => tu.decls,
            Err(_) => Vec::new(),
        }
    }

    /// Resolve one `import` declaration: load the module's `module_<name>.smod`
    /// manifest (once per module), hard-error on a triple/version mismatch, make
    /// every export available namespaced as `module.sym`, and — for a selective
    /// or renamed import — bind the bare name too. Manifest link flags are folded
    /// into `imported_links` for the driver to pass to the linker.
    fn resolve_import(
        &mut self,
        module: &str,
        sym: Option<&str>,
        alias: Option<&str>,
        span: &crate::lexer::Span,
    ) -> Result<()> {
        use crate::module_manifest::ModuleManifest;

        // `std` is now an ordinary module (`module std;`), built with the compiler
        // and resolved through its manifest like any other — no blessed special
        // case. Load the manifest once; later imports of the same module reuse it.
        if !self.imported_modules.contains_key(module) {
            let file = format!("module_{}.smod", module);
            let mut found: Option<String> = None;
            // Search: default module dirs ($SIC_MODULE_PATH + exe-relative sysroot)
            // first, then `-I` dirs, then the current directory.
            let mut dirs: Vec<String> = self.module_dirs.clone();
            dirs.extend(self.include_dirs.iter().cloned());
            dirs.push(".".to_string());
            for dir in &dirs {
                let path = std::path::Path::new(dir).join(&file);
                if path.exists() {
                    found = Some(path.to_string_lossy().into_owned());
                    break;
                }
            }
            let path = found.ok_or_else(|| CompileError::at(
                format!("cannot find module '{}' (looked for '{}' in include dirs)", module, file),
                span.file.clone(), span.line, span.col,
            ))?;
            let text = std::fs::read_to_string(&path).map_err(|e| CompileError::at(
                format!("reading module manifest '{}': {}", path, e),
                span.file.clone(), span.line, span.col,
            ))?;
            let manifest = ModuleManifest::parse(&text, self.ptr_size).map_err(|e| CompileError::at(
                format!("malformed module manifest '{}': {}", path, e),
                span.file.clone(), span.line, span.col,
            ))?;
            // Hard error on version / triple mismatch (no source fallback).
            if manifest.version != crate::module_manifest::MANIFEST_VERSION {
                return Err(CompileError::at(
                    format!("module '{}' manifest version {} != supported {}: rebuild the module with this sic",
                        module, manifest.version, crate::module_manifest::MANIFEST_VERSION),
                    span.file.clone(), span.line, span.col,
                ));
            }
            if !self.target_triple.is_empty() && manifest.triple != self.target_triple {
                return Err(CompileError::at(
                    format!("module '{}' was built for target '{}', but this compilation targets '{}'",
                        module, manifest.triple, self.target_triple),
                    span.file.clone(), span.line, span.col,
                ));
            }
            let mut exports = HashMap::default();
            for e in &manifest.exports {
                exports.insert(e.name.clone(), (e.symbol.clone(), e.ty.clone()));
            }
            self.imported_modules.insert(module.to_string(), exports);
            // sic default arguments (sic.md §"Default parameters"): record each
            // exported function's param names + int-literal defaults for `mod::f(...)`.
            for (fname, pnames, lits) in &manifest.fn_defaults {
                self.module_fn_defaults.insert(
                    (module.to_string(), fname.clone()), (pnames.clone(), lits.clone()));
            }
            // sic module type export (sic.md §"Namespace"): register the module's
            // public aggregate types so the consumer can name `mod::Type` (which
            // resolves to the last segment) and bare `Type`.
            for (name, ty) in &manifest.types {
                self.struct_types.entry(name.clone()).or_insert_with(|| ty.clone());
                self.imported_type_names.insert(name.clone());
                let path = format!("{}::{}", module, name.replace("__", "::"));
                let bare = name.rsplit("__").next().unwrap_or(name).to_string();
                let e = self.imported_type_paths.entry(bare).or_default();
                if !e.contains(&path) { e.push(path); }
            }
            // Rust generic types (`cargo sic` bindings): made concrete on use.
            for (key, canon, n, d) in &manifest.rust_generics {
                self.rust_generics.insert((module.to_string(), key.clone()), (canon.clone(), *n, *d));
            }
            if let Some(dir) = std::path::Path::new(&path).parent() {
                self.imported_module_dirs.insert(module.to_string(), dir.to_string_lossy().into_owned());
            }
            // Type aliases (re-exports): another name of an exported type.
            for (alias, target) in &manifest.type_aliases {
                if let Some(ty) = self.struct_types.get(target).cloned() {
                    self.struct_types.entry(alias.clone()).or_insert(ty);
                    self.imported_type_names.insert(alias.clone());
                    let path = format!("{}::{}", module, alias.replace("__", "::"));
                    let bare = alias.rsplit("__").next().unwrap_or(alias).to_string();
                    let e = self.imported_type_paths.entry(bare).or_default();
                    if !e.contains(&path) { e.push(path); }
                }
            }
            for (ename, _) in manifest.enums.iter().map(|(n, v)| (n, v.len())).chain(manifest.tagenums.iter().map(|(n, v)| (n, v.len()))) {
                let bare = ename.rsplit("__").next().unwrap_or(ename).to_string();
                let path = format!("{}::{}", module, ename.replace("__", "::"));
                let e = self.imported_type_paths.entry(bare).or_default();
                if !e.contains(&path) { e.push(path); }
            }
            // Register imported payload-less enums so `mod::Enum::Variant` (and the
            // bare variant/`Enum::Variant` forms) resolve to their discriminants.
            for (ename, variants) in &manifest.enums {
                for (v, val) in variants {
                    self.enum_consts.entry(v.clone()).or_insert(*val);
                    self.c_enum_variant.entry(v.clone()).or_insert_with(|| ename.clone());
                }
                self.c_enum_defs.entry(ename.clone()).or_insert_with(|| variants.clone());
                self.imported_type_names.insert(ename.clone());
                // Usable as a type (`mod::Enum m`), as a local enum is: its
                // underlying integer, which is how the manifest passes it (u32).
                self.struct_types.entry(ename.clone())
                    .or_insert(Type::Int { bits: 32, signed: false });
            }
            // Register imported tagged enums (rebuild their `{tag,union}` type +
            // variant table) so `mod::Enum::Variant(x)` and `match` work.
            for (ename, variants) in &manifest.tagenums {
                let payload_fields: Vec<(String, Type)> = variants.iter()
                    .filter_map(|(v, _, p)| p.clone().map(|t| (v.clone(), t))).collect();
                let data = Type::Union(sic_ir::UnionType { pack_limit: None,
                    packed: false, field_packed: Vec::new(),
                    name: None, fields: payload_fields, field_aligns: vec![], min_align: None });
                let struct_type = Type::Struct(sic_ir::StructType::plain(Some(ename.clone()), vec![
                    ("tag".to_string(), Type::Int { bits: 32, signed: true }),
                    ("data".to_string(), data),
                ], false));
                let tvars: Vec<TaggedVariant> = variants.iter()
                    .map(|(v, tag, p)| TaggedVariant { name: v.clone(), tag: *tag, payload: p.clone() })
                    .collect();
                for (v, tag, _) in variants {
                    self.variant_enum.entry(v.clone()).or_insert_with(|| ename.clone());
                    self.enum_consts.entry(v.clone()).or_insert(*tag);
                }
                self.struct_types.entry(ename.clone()).or_insert_with(|| struct_type.clone());
                self.enum_defs.entry(ename.clone()).or_insert(TaggedEnum {
                    name: ename.clone(), struct_type, variants: tvars });
                self.imported_type_names.insert(ename.clone());
            }
            // sic module struct ctor/dtor (sic.md §"Memory safety"): register the
            // module's `S()`/`~S()` symbols so the consumer's `new S()` / `del p` /
            // scope-exit cleanup calls them (the symbol is exported by the module;
            // `emit_cleanup_call` declares the extern on first use).
            for (sname, sym) in &manifest.struct_ctors {
                self.struct_ctor.entry(sname.clone()).or_insert_with(|| sym.clone());
                self.imported_type_names.insert(sname.clone());
            }
            for (sname, sym) in &manifest.struct_dtors {
                self.struct_dtor.entry(sname.clone()).or_insert_with(|| sym.clone());
                self.imported_type_names.insert(sname.clone());
            }
            // The fields each destructor owns, so a consumer's copy retains them.
            for (sname, owned) in &manifest.struct_owned {
                self.struct_owned_fields.entry(sname.clone()).or_insert_with(|| owned.clone());
            }
            // sic module struct methods: declare each as an extern with its exported
            // signature and route `obj.method()` to it.
            for (sname, mname, sym) in &manifest.struct_methods {
                let Some(e) = manifest.exports.iter().find(|e| &e.symbol == sym) else { continue };
                let Type::Function(ft) = &e.ty else { continue };
                if self.module.func_ref_by_name(sym).is_none() {
                    let mut ft = (**ft).clone();
                    // An aggregate return takes the hidden sret pointer first, as
                    // the definition does (see `module_extern`).
                    if sig_is_sret(&ft, self.ptr_size) {
                        ft.params.insert(0, Type::Pointer(Box::new(ft.ret.clone())));
                    }
                    self.module.add_extern(ExternFunc { name: sym.clone(), sig: ft });
                }
                self.struct_methods.entry((sname.clone(), mname.clone())).or_insert_with(|| sym.clone());
            }
            for l in &manifest.links {
                if !self.imported_links.contains(l) {
                    self.imported_links.push(l.clone());
                }
            }
            // sic chain-loading (sic.md §"Imports"): a module names the other modules
            // it imports; pull each in so its types/enums/dtors + link flags come
            // along (`import extra` transitively loads `std`). Recurse before this
            // import returns; the `imported_modules` guard above breaks any cycle.
            let deps: Vec<String> = manifest.deps.clone();
            for dep in deps {
                if !self.imported_modules.contains_key(&dep) {
                    self.resolve_import(&dep, None, None, span)?;
                }
            }
            // sic generic functions (sic.md §"Generics"): re-parse each exported
            // template's source into a `Decl::Func` and register it, so the consumer
            // monomorphizes it locally (like a C++ template in a header). There is no
            // symbol to import — each instance is internal to whoever instantiates.
            let mut ns_names: Vec<String> = Vec::new();
            for src in &manifest.generic_fns {
                for decl in Self::parse_generic_template(src) {
                    if let Decl::Func { name, type_params, .. } = &decl {
                        if !type_params.is_empty() {
                            ns_names.push(name.clone());
                            self.generic_fn_defs.entry(name.clone()).or_insert(decl);
                        }
                    }
                }
            }
            // sic (sic.md §"Imports"): the module's enum and generic-template names
            // are, by a plain `import module;`, reachable ONLY as `module::name`.
            // Record them as qualified-only; a later `import module::name` / `::*`
            // un-gates them. (Functions/globals are already namespaced via
            // `imported_modules`, and locally-defined names are never gated.)
            for (e, _) in &manifest.enums { ns_names.push(e.clone()); }
            for (e, _) in &manifest.tagenums { ns_names.push(e.clone()); }
            for n in &ns_names {
                if !self.module_defined_types.contains(n) {
                    self.qualified_only.entry(n.clone()).or_insert_with(|| module.to_string());
                }
            }
            self.module_ns_names.insert(module.to_string(), ns_names);
        }

        // `import module::*;` — bring every symbol into the global namespace: bind
        // each exported function/global bare, and un-gate every namespaced enum /
        // generic (sic.md §"Imports").
        if sym == Some("*") {
            if let Some(exports) = self.imported_modules.get(module).cloned() {
                for (name, export) in exports {
                    if !matches!(export.1, Type::Function(_)) {
                        self.imported_globals.entry(name.clone()).or_insert((module.to_string(), name.clone()));
                    }
                    self.imported_syms.entry(name).or_insert(export);
                }
            }
            if let Some(names) = self.module_ns_names.get(module).cloned() {
                for n in names { self.qualified_only.remove(&n); }
            }
            return Ok(());
        }
        // Selective / renamed import `import module::sym [as alias];` — bring one
        // symbol into the global namespace. A function/global binds its bare (or
        // aliased) name; a namespaced enum / generic is simply un-gated.
        if let Some(s) = sym {
            if let Some(export) = self.imported_modules.get(module).and_then(|m| m.get(s)).cloned() {
                let bind = alias.unwrap_or(s);
                if !matches!(export.1, Type::Function(_)) {
                    self.imported_globals.insert(bind.to_string(), (module.to_string(), s.to_string()));
                }
                self.imported_syms.insert(bind.to_string(), export);
            } else if self.qualified_only.get(s).map(|m| m == module).unwrap_or(false) {
                // An enum/generic export: un-gate it (an alias for these is not
                // supported — they keep their own name).
                self.qualified_only.remove(s);
            } else {
                return Err(CompileError::at(
                    self.module_missing_symbol(module, s),
                    span.file.clone(), span.line, span.col,
                ));
            }
        }
        Ok(())
    }

    /// Register a typedef name → type binding without clobbering a completed
    /// struct/union of the same name with an incomplete alias. C tags and typedef
    /// names live in one map here, so `typedef Fwd Tag;` (where `struct Tag {..}`
    /// is already complete) must not overwrite the real definition with `Fwd`'s
    /// stale empty snapshot (QEMU's `typedef HexagonCPU ArchCPU;` after
    /// `struct ArchCPU {..}`).
    fn register_type_name(&mut self, name: String, ty: Type) {
        let incoming_empty = matches!(&ty, Type::Struct(s) if s.fields.is_empty())
            || matches!(&ty, Type::Union(u) if u.fields.is_empty());
        if incoming_empty {
            if let Some(existing) = self.struct_types.get(&name) {
                let existing_complete = matches!(existing, Type::Struct(s) if !s.fields.is_empty())
                    || matches!(existing, Type::Union(u) if !u.fields.is_empty());
                if existing_complete { return; }
            }
        }
        types::note_typedef(&name, &ty);
        self.struct_types.insert(name, ty);
    }

    /// Register any tagged struct/union definitions nested inside a type so they
    /// resolve when later referenced standalone by tag — e.g. a `struct _ht {...}
    /// *ht;` member whose `struct _ht` is used elsewhere as a parameter type.
    fn register_nested_struct_defs(&mut self, ty: &AstType) -> Result<()> {
        match ty {
            AstType::Struct(s) => {
                if s.name.is_some() && s.fields.is_some() {
                    self.register_struct_type_from_def(s)?;
                }
                // Recurse into the body so deeper tagged definitions (even inside
                // anonymous structs/unions) are registered too.
                if let Some(fields) = &s.fields {
                    for f in fields { self.register_nested_struct_defs(&f.ty.ty)?; }
                }
            }
            AstType::Union(u) => {
                if u.name.is_some() && u.fields.is_some() {
                    self.register_union_type_from_def(u)?;
                }
                if let Some(fields) = &u.fields {
                    for f in fields { self.register_nested_struct_defs(&f.ty.ty)?; }
                }
            }
            AstType::Pointer { base, .. } | AstType::Array { base, .. } => {
                self.register_nested_struct_defs(&base.ty)?;
            }
            // An enum defined inline (e.g. `enum { LOC_NONE, ... } kind;` as a
            // struct field) contributes its constants to the enclosing scope.
            AstType::Enum(e) if e.variants.is_some() => {
                self.register_enum(e)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// `ty` as written is a GCC vector.
    pub(crate) fn declares_vector(&self, ty: &AstType) -> bool {
        match ty {
            AstType::Array { vector, .. } => *vector,
            AstType::Named(n) => self.vector_typedefs.contains(n),
            _ => false,
        }
    }

    fn note_vector_fields(&mut self, fields: &[crate::ast::FieldDecl]) {
        for f in fields {
            // An array of vectors counts too: its elements are vectors.
            let mut t = &f.ty.ty;
            while let AstType::Array { base, vector: false, .. } = t { t = &base.ty; }
            if let (Some(n), true) = (&f.name, self.declares_vector(t)) { self.vector_fields.insert(n.clone()); }
        }
    }

    fn register_struct_type_from_def(&mut self, s: &StructDef) -> Result<()> {
        if let Some(fields) = &s.fields { self.note_vector_fields(fields); }
        // An anonymous struct is not registered itself, but what its members
        // define is (`struct { enum { X } x; } s;` makes `X` a constant).
        if s.name.is_none() {
            if let Some(fields) = &s.fields {
                for f in fields { self.register_nested_struct_defs(&f.ty.ty)?; }
            }
            return Ok(());
        }
        if let (Some(name), Some(fields)) = (&s.name, &s.fields) {
            for f in fields {
                if let (Some(fname), true) = (&f.name, qt_top_const(&f.ty)) {
                    self.const_fields.insert((name.clone(), fname.clone()));
                }
                if let (Some(fname), Some(en)) = (&f.name, self.c_enum_name_of_ast(&f.ty.ty)) {
                    self.field_enums.insert((name.clone(), fname.clone()), en);
                }
            }
            // A member naming the struct itself (`Node *next;`, sic's bare tag)
            // resolves to the struct: give the name an opaque entry while the
            // fields are lowered (a pointer pointee is opaque anyway).
            if self.sic && !self.struct_types.contains_key(name) {
                self.struct_types.insert(name.clone(),
                    Type::Struct(StructType::plain(Some(name.clone()), vec![], false)));
            }
            let mut ir_fields = Vec::new();
            let mut bitfields = Vec::new();
            let mut field_aligns = Vec::new();
            let mut field_packed = Vec::new();
            let mut any_bitfield = false;
            let mut any_align = false;
            let mut weak_fields: Vec<(String, Type)> = Vec::new();
            for f in fields {
                self.register_nested_struct_defs(&f.ty.ty)?;
                let fname = f.name.clone().unwrap_or_default();
                types::check_member_dims(&f.ty.ty, &self.struct_types, self.ptr_size)?;
                let fty = lower_type(&f.ty, &self.struct_types, self.ptr_size)?;
                // sic `weak<T>` field (sic.md §"Weak"): record it so it is treated as
                // a non-owning reference (not auto-initialized/owned).
                if let AstType::Weak(_) = &f.ty.ty {
                    weak_fields.push((fname.clone(), fty.clone()));
                }
                let bw = f.bit_width.as_ref().map(|e| types::eval_bit_width(e, &self.struct_types, self.ptr_size)).transpose()?;
                let fty = types::c_bitfield_field_type(fty, bw);
                self.field_qtypes.insert((name.clone(), fname.clone()), f.ty.clone());
                // sic `atomic int state;` field: lock-free sizes only, like locals.
                if self.sic && f.ty.qualifiers.contains(&crate::ast::TypeQual::Atomic) && !fname.is_empty() {
                    func::FuncCtx::check_atomic_type(&fty, &f.span)?;
                    self.atomic_fields.insert((name.clone(), fname.clone()));
                }
                if bw.is_some() { any_bitfield = true; }
                let (falign, fpacked) = types::member_align(f, s.packed, &self.struct_types, self.ptr_size)?;
                if falign.is_some() { any_align = true; }
                ir_fields.push((fname, fty));
                bitfields.push(bw);
                field_aligns.push(falign);
                field_packed.push(fpacked);
            }
            if !weak_fields.is_empty() {
                self.struct_weak_fields.insert(name.clone(), weak_fields);
            }
            // sic struct reordering (sic.md §"Struct reordering"): choose the
            // physical field order per the struct's mode (its `order_*` attribute,
            // or the global `-fstruct-order` default). The concrete permutations
            // live on `StructType`; the override layout forms (packed / bit-field /
            // `aligned`) are declined there and stay in declaration order.
            let mut st = StructType { pack_limit: s.pack,
                name: Some(name.clone()),
                fields: ir_fields,
                packed: s.packed,
                bitfields: if any_bitfield { bitfields } else { Vec::new() },
                field_aligns: if any_align { field_aligns } else { Vec::new() },
                field_packed: if field_packed.iter().any(|p| *p) { field_packed } else { Vec::new() },
                min_align: types::attr_align(s.align, &s.align_expr, &self.struct_types, self.ptr_size)?,
                layout_order: None,
            };
            use crate::ast::StructOrder;
            // A struct from a C header `#include`d by SIC source is still a C struct:
            // libc fills / reads it at C offsets (`sockaddr_in`, `stat`), so the SIC
            // reordering default must not apply to it — only an explicit attribute.
            let from_c_header = s.span.file.as_deref().map_or(false, |f| !f.ends_with(".sic"));
            let order = if from_c_header && matches!(s.order, StructOrder::Default) {
                StructOrder::C
            } else {
                s.order.clone()
            };
            st.layout_order = match self.resolve_struct_order(&order) {
                StructOrder::C => None,
                StructOrder::Sic => st.compute_size_order(self.ptr_size),
                StructOrder::Random(seed) =>
                    st.compute_random_order(seed.unwrap_or(self.struct_order_seed)),
                StructOrder::Custom(names) => st.compute_custom_order(&names)
                    .map_err(|m| crate::CompileError::at(
                        &format!("struct `{}`: {}", name, m),
                        s.span.file.clone(), s.span.line, s.span.col,
                    ))?,
                StructOrder::Default => unreachable!("resolve_struct_order never returns Default"),
            };
            let ir_ty = Type::Struct(st);
            self.register_type_name(name.clone(), ir_ty);
            if self.sic && !name.starts_with("__") && !self.module_defined_types.contains(name) {
                self.module_defined_types.push(name.clone());
            }
            if s.private { self.private_types.insert(name.clone()); }
        }
        Ok(())
    }

    fn register_union_type_from_def(&mut self, u: &UnionDef) -> Result<()> {
        if let Some(fields) = &u.fields { self.note_vector_fields(fields); }
        if u.name.is_none() {
            if let Some(fields) = &u.fields {
                for f in fields { self.register_nested_struct_defs(&f.ty.ty)?; }
            }
            return Ok(());
        }
        if let (Some(name), Some(fields)) = (&u.name, &u.fields) {
            // A member naming the union itself resolves to it (see structs).
            if self.sic && !self.struct_types.contains_key(name) {
                self.struct_types.insert(name.clone(), Type::Union(sic_ir::UnionType { pack_limit: None,
                    packed: false, field_packed: Vec::new(),
                    name: Some(name.clone()), fields: vec![], field_aligns: vec![], min_align: None }));
            }
            let mut ir_fields = Vec::new();
            let mut field_aligns = Vec::new();
            let mut field_packed: Vec<bool> = Vec::new();
            let mut any_align = false;
            for f in fields {
                self.register_nested_struct_defs(&f.ty.ty)?;
                let fname = f.name.clone().unwrap_or_default();
                self.field_qtypes.insert((name.clone(), fname.clone()), f.ty.clone());
                let fty = types::union_member_type(f, lower_type(&f.ty, &self.struct_types, self.ptr_size)?, &self.struct_types, self.ptr_size)?;
                let (falign, fpacked) = types::member_align(f, u.packed, &self.struct_types, self.ptr_size)?;
                if falign.is_some() { any_align = true; }
                ir_fields.push((fname, fty));
                field_aligns.push(falign);
                field_packed.push(fpacked);
            }
            let ir_ty = Type::Union(UnionType { pack_limit: u.pack,
                packed: u.packed, field_packed: if field_packed.iter().any(|p| *p) { field_packed } else { Vec::new() },
                name: Some(name.clone()),
                fields: ir_fields,
                field_aligns: if any_align { field_aligns } else { Vec::new() },
                min_align: types::attr_align(u.align, &u.align_expr, &self.struct_types, self.ptr_size)?,
            });
            self.register_type_name(name.clone(), ir_ty);
        }
        Ok(())
    }

    /// Emit `bytes` (already NUL-terminated) as a private, constant global and
    /// return a reference to it. Used for string-literal pointer initializers.
    /// A private constant global holding a wide string literal's units plus
    /// the terminator (`L"…"` → `int[]`, `u"…"` → `u16[]`, `U"…"` → `u32[]`).
    pub(crate) fn add_wide_string_global(&mut self, units: &[u32], prefix: char) -> GlobalRef {
        let elem = types::wide_char_type(prefix);
        let name = format!(".wstr.{}", self.module.globals.len());
        let g = Global {
            name,
            ty: Type::Array { elem: Box::new(elem.clone()), len: units.len() + 1 },
            init: Some(Constant::Bytes(types::wide_string_bytes(units, prefix, units.len() + 1))),
            linkage: Linkage::Private,
            constant: true,
            thread_local: false, align: None,
        };
        self.module.add_global(g)
    }

    fn add_cstring_global(&mut self, bytes: Vec<u8>) -> GlobalRef {
        let name = format!(".str.{}", self.module.globals.len());
        let len = bytes.len();
        let g = Global {
            name,
            ty: Type::Array { elem: Box::new(Type::i8()), len },
            init: Some(Constant::Bytes(bytes)),
            linkage: Linkage::Private,
            constant: true,
            thread_local: false, align: None,
        };
        self.module.add_global(g)
    }

    /// Synthesize (once per module) the native-string length helper
    /// `usize __sic_str_length(char* data, usize size)` — counts UTF-8 code
    /// points in `data[0..size]` (bytes where `(b & 0xC0) != 0x80`), sic.md
    /// §"Built-in string". Kept as its own function so a caller with several
    /// `.length` uses doesn't get multiple loops inlined (miscompiled at -O0).
    pub(crate) fn ensure_str_length_fn(&mut self) -> FuncRef {
        if let Some(f) = self.module.func_ref_by_name("__sic_str_length") {
            return f;
        }
        let usize_ty = Type::Int { bits: self.ptr_size * 8, signed: false };
        let i8p = Type::char_ptr();
        let sig = FunctionType { cc: Default::default(), ret: usize_ty.clone(), params: vec![i8p.clone(), usize_ty.clone()], variadic: false };
        let params = vec![
            sic_ir::Param { name: "data".to_string(), ty: i8p.clone() },
            sic_ir::Param { name: "size".to_string(), ty: usize_ty.clone() },
        ];
        let mut func = Function::new("__sic_str_length".to_string(), sig, params, Linkage::Internal);
        let entry_id = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry_id));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            // Spill the incoming params into stack slots and read them from memory
            // inside the loop — mirroring normal function lowering. Using the raw
            // entry-block param values across the loop back-edge miscompiles.
            let data_slot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: data_slot, ty: i8p.clone(), align: None });
            fc.push_instr(Instr::Store { val: Val::Local(ValId(0x10000)), ptr: Val::Local(data_slot) });
            let size_slot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: size_slot, ty: usize_ty.clone(), align: None });
            fc.push_instr(Instr::Store { val: Val::Local(ValId(0x10001)), ptr: Val::Local(size_slot) });
            // Zero-init i64 slots with a properly-widened zero: a bare
            // `Constant::int(0)` stores only 32 bits (leaving the high half of an
            // i64 slot as stack garbage), so coerce it to i64 first.
            let zero64 = fc.coerce(Constant::int(0), &Type::i64()).unwrap();
            let count = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: count, ty: Type::i64(), align: None });
            fc.push_instr(Instr::Store { val: zero64.clone(), ptr: Val::Local(count) });
            let i = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: i, ty: Type::i64(), align: None });
            fc.push_instr(Instr::Store { val: zero64, ptr: Val::Local(i) });

            let cond_bb = fc.new_block_after_current();
            let body_bb = fc.new_block_after_current();
            let end_bb = fc.new_block_after_current();
            fc.set_terminator(Terminator::Jump(cond_bb));

            // cond: i < size
            fc.switch_to_block(cond_bb);
            let iv = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: iv, ptr: Val::Local(i), ty: Type::i64() });
            let sz = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: sz, ptr: Val::Local(size_slot), ty: usize_ty.clone() });
            let sz = fc.coerce(Val::Local(sz), &Type::i64()).unwrap();
            let lt = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: lt, op: CmpOp::ISLt, lhs: Val::Local(iv), rhs: sz, ty: Type::i64() });
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(lt), then_bb: body_bb, else_bb: end_bb });

            let incr_bb = fc.new_block_after_current();
            let next_bb = fc.new_block_after_current();

            // body: if (data[i] & 0xC0) != 0x80 → count++ ; then i++
            fc.switch_to_block(body_bb);
            let iv2 = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: iv2, ptr: Val::Local(i), ty: Type::i64() });
            let dp = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: dp, ptr: Val::Local(data_slot), ty: i8p.clone() });
            let bptr = fc.alloc_val();
            fc.push_instr(Instr::GetElemPtr { dest: bptr, base: Val::Local(dp), index: Val::Local(iv2), elem_size: 1, result_ty: i8p.clone() });
            let byte = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: byte, ptr: Val::Local(bptr), ty: Type::u8() });
            let byte_w = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: byte_w, op: CastOp::ZExt, val: Val::Local(byte), to_ty: Type::i32() });
            let masked = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: masked, op: BinOp::And, lhs: Val::Local(byte_w), rhs: Constant::int(0xC0), ty: Type::i32() });
            let is_cp = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_cp, op: CmpOp::INe, lhs: Val::Local(masked), rhs: Constant::int(0x80), ty: Type::i32() });
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_cp), then_bb: incr_bb, else_bb: next_bb });

            // incr: count += 1
            fc.switch_to_block(incr_bb);
            let cv = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: cv, ptr: Val::Local(count), ty: Type::i64() });
            let nc = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: nc, op: BinOp::Add, lhs: Val::Local(cv), rhs: Constant::int(1), ty: Type::i64() });
            fc.push_instr(Instr::Store { val: Val::Local(nc), ptr: Val::Local(count) });
            fc.set_terminator(Terminator::Jump(next_bb));

            // next: i += 1; loop
            fc.switch_to_block(next_bb);
            let iv3 = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: iv3, ptr: Val::Local(i), ty: Type::i64() });
            let ni = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: ni, op: BinOp::Add, lhs: Val::Local(iv3), rhs: Constant::int(1), ty: Type::i64() });
            fc.push_instr(Instr::Store { val: Val::Local(ni), ptr: Val::Local(i) });
            fc.set_terminator(Terminator::Jump(cond_bb));

            // end: return count as usize
            fc.switch_to_block(end_bb);
            let r = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: r, ptr: Val::Local(count), ty: Type::i64() });
            let r = fc.coerce(Val::Local(r), &usize_ty).unwrap();
            fc.set_terminator(Terminator::Ret(Some(r)));
        }
        self.module.add_function(func)
    }

    /// Synthesize `i64 __sic_str_find / __sic_str_rfind(char* h, i64 hlen, char* n,
    /// i64 nlen)` (sic.md §"Built-in string"): the byte index of the first (or, for
    /// `reverse`, last) occurrence of needle `n` in haystack `h`, or `-1`. Both are
    /// length-counted (no NUL); the match test is `memcmp(h+i, n, nlen) == 0` over a
    /// window `0 ..= hlen-nlen`. Powers `.contains` / `.split` / `.rsplit`.
    pub(crate) fn ensure_str_find_fn(&mut self, reverse: bool) -> FuncRef {
        let fname = if reverse { "__sic_str_rfind" } else { "__sic_str_find" };
        if let Some(f) = self.module.func_ref_by_name(fname) { return f; }
        let i8p = Type::char_ptr();
        let i64t = Type::i64();
        let memcmp = self.module.func_ref_by_name("memcmp").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "memcmp".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::i32(),
                    params: vec![Type::void_ptr(), Type::void_ptr(), Type::Int { bits: self.ptr_size * 8, signed: false }],
                    variadic: false },
            })
        });
        let sig = FunctionType { cc: Default::default(), ret: i64t.clone(),
            params: vec![i8p.clone(), i64t.clone(), i8p.clone(), i64t.clone()], variadic: false };
        let params = vec![
            sic_ir::Param { name: "h".into(), ty: i8p.clone() },
            sic_ir::Param { name: "hlen".into(), ty: i64t.clone() },
            sic_ir::Param { name: "n".into(), ty: i8p.clone() },
            sic_ir::Param { name: "nlen".into(), ty: i64t.clone() },
        ];
        let usize_bits = self.ptr_size * 8;
        let mut func = Function::new(fname.to_string(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            // Spill params to slots (raw entry values across a back-edge miscompile).
            let hslot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: hslot, ty: i8p.clone(), align: None });
            fc.push_instr(Instr::Store { val: Val::Local(ValId(0x10000)), ptr: Val::Local(hslot) });
            let nslot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: nslot, ty: i8p.clone(), align: None });
            fc.push_instr(Instr::Store { val: Val::Local(ValId(0x10002)), ptr: Val::Local(nslot) });
            let nlen_slot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: nlen_slot, ty: i64t.clone(), align: None });
            fc.push_instr(Instr::Store { val: Val::Local(ValId(0x10003)), ptr: Val::Local(nlen_slot) });
            // last = hlen - nlen
            let last = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: last, op: BinOp::Sub, lhs: Val::Local(ValId(0x10001)), rhs: Val::Local(ValId(0x10003)), ty: i64t.clone() });
            let last_slot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: last_slot, ty: i64t.clone(), align: None });
            fc.push_instr(Instr::Store { val: Val::Local(last), ptr: Val::Local(last_slot) });
            // i = reverse ? last : 0
            let i_slot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: i_slot, ty: i64t.clone(), align: None });
            let init = if reverse { Val::Local(last) } else { fc.coerce(Constant::int(0), &i64t).unwrap() };
            fc.push_instr(Instr::Store { val: init, ptr: Val::Local(i_slot) });

            let cond_bb = fc.new_block_after_current();
            let body_bb = fc.new_block_after_current();
            let found_bb = fc.new_block_after_current();
            let next_bb = fc.new_block_after_current();
            let notfound_bb = fc.new_block_after_current();
            fc.set_terminator(Terminator::Jump(cond_bb));

            // cond: reverse ? i >= 0 : i <= last
            fc.switch_to_block(cond_bb);
            let iv = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: iv, ptr: Val::Local(i_slot), ty: i64t.clone() });
            let go = fc.alloc_val();
            if reverse {
                fc.push_instr(Instr::Cmp { dest: go, op: CmpOp::ISGe, lhs: Val::Local(iv), rhs: Constant::int(0), ty: i64t.clone() });
            } else {
                let lastv = fc.alloc_val();
                fc.push_instr(Instr::Load { dest: lastv, ptr: Val::Local(last_slot), ty: i64t.clone() });
                fc.push_instr(Instr::Cmp { dest: go, op: CmpOp::ISLe, lhs: Val::Local(iv), rhs: Val::Local(lastv), ty: i64t.clone() });
            }
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(go), then_bb: body_bb, else_bb: notfound_bb });

            // body: if memcmp(h+i, n, nlen) == 0 -> found
            fc.switch_to_block(body_bb);
            let iv2 = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: iv2, ptr: Val::Local(i_slot), ty: i64t.clone() });
            let hp = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: hp, ptr: Val::Local(hslot), ty: i8p.clone() });
            let hip = fc.alloc_val();
            fc.push_instr(Instr::GetElemPtr { dest: hip, base: Val::Local(hp), index: Val::Local(iv2), elem_size: 1, result_ty: i8p.clone() });
            let np = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: np, ptr: Val::Local(nslot), ty: i8p.clone() });
            let nl = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: nl, ptr: Val::Local(nlen_slot), ty: i64t.clone() });
            let nlu = fc.coerce(Val::Local(nl), &Type::Int { bits: usize_bits, signed: false }).unwrap();
            let hipv = fc.coerce(Val::Local(hip), &Type::void_ptr()).unwrap();
            let npv = fc.coerce(Val::Local(np), &Type::void_ptr()).unwrap();
            let cmp = fc.alloc_val();
            fc.push_instr(Instr::Call { dest: Some(cmp), func: memcmp, args: vec![hipv, npv, nlu], ret_ty: Type::i32() });
            let eq = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: eq, op: CmpOp::IEq, lhs: Val::Local(cmp), rhs: Constant::int(0), ty: Type::i32() });
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(eq), then_bb: found_bb, else_bb: next_bb });

            // found: return i
            fc.switch_to_block(found_bb);
            let ir = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: ir, ptr: Val::Local(i_slot), ty: i64t.clone() });
            fc.set_terminator(Terminator::Ret(Some(Val::Local(ir))));

            // next: i += reverse ? -1 : 1
            fc.switch_to_block(next_bb);
            let iv3 = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: iv3, ptr: Val::Local(i_slot), ty: i64t.clone() });
            let step = if reverse { -1 } else { 1 };
            let ni = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: ni, op: BinOp::Add, lhs: Val::Local(iv3), rhs: Constant::int(step), ty: i64t.clone() });
            fc.push_instr(Instr::Store { val: Val::Local(ni), ptr: Val::Local(i_slot) });
            fc.set_terminator(Terminator::Jump(cond_bb));

            // notfound: return -1
            fc.switch_to_block(notfound_bb);
            let neg1 = fc.coerce(Constant::int(-1), &i64t).unwrap();
            fc.set_terminator(Terminator::Ret(Some(neg1)));
        }
        self.module.add_function(func)
    }

    /// The flag bit of a string block's count word that marks a foreign block
    /// (`[count | FLAG][finalizer][…]`, made by the Rust glue): the top bit of a
    /// `usize`. A count can never reach it — every reference is a live
    /// descriptor of three words.
    pub(crate) fn str_foreign_flag(&self) -> u64 {
        1u64 << (self.ptr_size * 8 - 1)
    }

    /// All bits of a `usize`.
    fn usize_mask(&self) -> u64 {
        if self.ptr_size >= 8 { u64::MAX } else { (1u64 << (self.ptr_size * 8)) - 1 }
    }

    /// Synthesize `void __sic_str_retain(usize* rc)` — `if (rc) (*rc)++;`
    /// (sic.md §"Built-in string" refcounting). NULL rc is a no-op.
    pub(crate) fn ensure_str_retain_fn(&mut self) -> FuncRef {
        if let Some(f) = self.module.func_ref_by_name("__sic_str_retain") {
            return f;
        }
        let usize_ty = Type::Int { bits: self.ptr_size * 8, signed: false };
        let rcp = Type::Pointer(Box::new(usize_ty.clone()));
        let (flag, umask) = (self.str_foreign_flag(), self.usize_mask());
        let abort_fref = self.module.func_ref_by_name("abort").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "abort".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::Void, params: vec![], variadic: false },
            })
        });
        let sig = FunctionType { cc: Default::default(), ret: Type::Void, params: vec![rcp.clone()], variadic: false };
        let params = vec![sic_ir::Param { name: "rc".to_string(), ty: rcp.clone() }];
        let mut func = Function::new("__sic_str_retain".to_string(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let slot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: slot, ty: rcp.clone(), align: None });
            fc.push_instr(Instr::Store { val: Val::Local(ValId(0x10000)), ptr: Val::Local(slot) });
            let r = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: r, ptr: Val::Local(slot), ty: rcp.clone() });
            // Skip a non-owning rc: NULL (0) is a static/borrowed view, and the
            // sentinel 1 marks a view of a LOCAL stack buffer (copy-on-escape,
            // never freed/refcounted). Only a real heap rc (>1) is refcounted.
            let is_null = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IULe, lhs: Val::Local(r), rhs: Constant::int(1), ty: rcp.clone() });
            let body = fc.new_block_after_current();
            let done = fc.new_block_after_current();
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: done, else_bb: body });
            fc.switch_to_block(body);
            let r2 = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: r2, ptr: Val::Local(slot), ty: rcp.clone() });
            // Atomic: a string may be shared with another thread.
            let one = fc.coerce(Constant::int(1), &usize_ty).unwrap();
            let v = fc.alloc_val();
            fc.push_instr(Instr::AtomicRmw { dest: v, op: sic_ir::AtomicOp::Add, ptr: Val::Local(r2), val: one, ty: usize_ty.clone() });
            // A count at its maximum carried into the foreign flag: abort
            // (unreachable in a correct program — see `str_foreign_flag`).
            let mask = fc.coerce(Constant::uint(!flag & umask), &usize_ty).unwrap();
            let low = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: low, op: BinOp::And, lhs: Val::Local(v), rhs: mask.clone(), ty: usize_ty.clone() });
            let full = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: full, op: CmpOp::IEq, lhs: Val::Local(low), rhs: mask, ty: usize_ty.clone() });
            let over_bb = fc.new_block_after_current();
            let inc_bb = fc.new_block_after_current();
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(full), then_bb: over_bb, else_bb: inc_bb });
            fc.switch_to_block(over_bb);
            fc.push_instr(Instr::Call { dest: None, func: abort_fref, args: vec![], ret_ty: Type::Void });
            fc.set_terminator(Terminator::Jump(inc_bb));
            fc.switch_to_block(inc_bb);
            fc.set_terminator(Terminator::Jump(done));
            fc.switch_to_block(done);
            fc.set_terminator(Terminator::Ret(None));
        }
        self.module.add_function(func)
    }

    /// Synthesize `void __sic_str_release(usize* rc)` —
    /// `if (rc && --(*rc)==0) free(rc);`, the decrement atomic. NULL rc is a no-op.
    pub(crate) fn ensure_str_release_fn(&mut self) -> FuncRef {
        if let Some(f) = self.module.func_ref_by_name("__sic_str_release") {
            return f;
        }
        let usize_ty = Type::Int { bits: self.ptr_size * 8, signed: false };
        let rcp = Type::Pointer(Box::new(usize_ty.clone()));
        let (flag, umask, ps) = (self.str_foreign_flag(), self.usize_mask(), self.ptr_size as u64);
        let voidp = Type::void_ptr();
        let free_fref = self.module.func_ref_by_name("free").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "free".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::Void, params: vec![voidp.clone()], variadic: false },
            })
        });
        let sig = FunctionType { cc: Default::default(), ret: Type::Void, params: vec![rcp.clone()], variadic: false };
        let params = vec![sic_ir::Param { name: "rc".to_string(), ty: rcp.clone() }];
        let mut func = Function::new("__sic_str_release".to_string(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let slot = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: slot, ty: rcp.clone(), align: None });
            fc.push_instr(Instr::Store { val: Val::Local(ValId(0x10000)), ptr: Val::Local(slot) });
            let r = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: r, ptr: Val::Local(slot), ty: rcp.clone() });
            // rc <= 1 is non-owning: 0 = static/borrowed view, 1 = local-stack view
            // (copy-on-escape sentinel). Neither is freed/refcounted.
            let is_null = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IULe, lhs: Val::Local(r), rhs: Constant::int(1), ty: rcp.clone() });
            let body = fc.new_block_after_current();
            let free_bb = fc.new_block_after_current();
            let done = fc.new_block_after_current();
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: done, else_bb: body });
            // body: n = *rc - 1; *rc = n; if (n==0) free(rc)
            fc.switch_to_block(body);
            let r2 = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: r2, ptr: Val::Local(slot), ty: rcp.clone() });
            // Atomic, as the retain: the count before, less one.
            let one = fc.coerce(Constant::int(1), &usize_ty).unwrap();
            let v = fc.alloc_val();
            fc.push_instr(Instr::AtomicRmw { dest: v, op: sic_ir::AtomicOp::Sub, ptr: Val::Local(r2), val: one.clone(), ty: usize_ty.clone() });
            let n = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: n, op: BinOp::Sub, lhs: Val::Local(v), rhs: one, ty: usize_ty.clone() });
            // The count is the low bits; the top bit (`str_foreign_flag`) marks a
            // block made outside SIC (a Rust `String`), released by the
            // finalizer in its second word instead of `free`.
            let mask = fc.coerce(Constant::uint(!flag & umask), &usize_ty).unwrap();
            let low = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: low, op: BinOp::And, lhs: Val::Local(n), rhs: mask, ty: usize_ty.clone() });
            let zero = fc.coerce(Constant::int(0), &usize_ty).unwrap();
            let is_zero = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_zero, op: CmpOp::IEq, lhs: Val::Local(low), rhs: zero.clone(), ty: usize_ty.clone() });
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_zero), then_bb: free_bb, else_bb: done });
            // count 0: a foreign block runs its finalizer, a SIC block is freed.
            fc.switch_to_block(free_bb);
            let flag_v = fc.coerce(Constant::uint(flag), &usize_ty).unwrap();
            let fbit = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: fbit, op: BinOp::And, lhs: Val::Local(n), rhs: flag_v, ty: usize_ty.clone() });
            let is_foreign = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_foreign, op: CmpOp::INe, lhs: Val::Local(fbit), rhs: zero, ty: usize_ty.clone() });
            let fin_bb = fc.new_block_after_current();
            let plain_bb = fc.new_block_after_current();
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_foreign), then_bb: fin_bb, else_bb: plain_bb });
            fc.switch_to_block(fin_bb);
            let r4 = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: r4, ptr: Val::Local(slot), ty: rcp.clone() });
            let fin_ty = FunctionType { cc: Default::default(), ret: Type::Void, params: vec![voidp.clone()], variadic: false };
            let fin_slot = fc.alloc_val();
            fc.push_instr(Instr::GetElemPtr { dest: fin_slot, base: Val::Local(r4), index: Constant::int(1), elem_size: ps, result_ty: Type::Pointer(Box::new(voidp.clone())) });
            let fin = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: fin, ptr: Val::Local(fin_slot), ty: voidp.clone() });
            let blk = fc.coerce(Val::Local(r4), &voidp).unwrap();
            fc.push_instr(Instr::CallIndirect { dest: None, fptr: Val::Local(fin), args: vec![blk], ret_ty: Type::Void, func_ty: Box::new(fin_ty) });
            fc.set_terminator(Terminator::Jump(done));
            fc.switch_to_block(plain_bb);
            let r3 = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: r3, ptr: Val::Local(slot), ty: rcp.clone() });
            let p = fc.coerce(Val::Local(r3), &voidp).unwrap();
            fc.push_instr(Instr::Call { dest: None, func: free_fref, args: vec![p], ret_ty: Type::Void });
            fc.set_terminator(Terminator::Jump(done));
            fc.switch_to_block(done);
            fc.set_terminator(Terminator::Ret(None));
        }
        self.module.add_function(func)
    }

    /// `void __sic_any_{retain,release}(any *a)`: own, or stop owning, the value
    /// an `any` holds (sic.md std), by its type info. A value held in the
    /// `any`'s words (a scalar, a handle, an aggregate of up to `ANY_INLINE`
    /// bytes) is retained / released in place by the type's functions; a bigger
    /// aggregate is the `any`'s own heap copy, made from the one `slot` points
    /// at when retained, freed when released. A null `ty` holds nothing.
    pub(crate) fn ensure_any_release_fn(&mut self) -> FuncRef {
        self.ensure_any_op_fn("__sic_any_release", AnyOp::Release)
    }
    pub(crate) fn ensure_any_retain_fn(&mut self) -> FuncRef {
        self.ensure_any_op_fn("__sic_any_retain", AnyOp::Retain)
    }
    /// `void __sic_any_from_word(any *a)`: an `any` whose `slot` was filled as
    /// a container or tuple stores a value — an aggregate's address — made into
    /// one that holds an aggregate of up to `ANY_INLINE` bytes in its words. The
    /// aggregate's counted structs get their counts first (`share`), so a copy
    /// made from the `any` shares them.
    pub(crate) fn ensure_any_from_word_fn(&mut self) -> FuncRef {
        self.ensure_any_op_fn("__sic_any_from_word", AnyOp::FromWord)
    }

    /// `void __sic_any_clone(any *a)`: an `any` just copied from another made
    /// independent of it (sic.md §"Copying: clone"): its value cloned by its
    /// type, a bigger aggregate into a heap copy of its own.
    pub(crate) fn ensure_any_clone_at_fn(&mut self) -> FuncRef {
        self.ensure_any_op_fn("__sic_any_clone", AnyOp::Clone)
    }

    fn ensure_any_op_fn(&mut self, name: &str, op: AnyOp) -> FuncRef {
        if let Some(f) = self.module.func_ref_by_name(name) { return f; }
        let voidp = Type::void_ptr();
        let u32_ty = Type::Int { bits: 32, signed: false };
        let u64_ty = Type::u64();
        let sig = FunctionType { cc: Default::default(), ret: Type::Void, params: vec![voidp.clone()], variadic: false };
        let params = vec![sic_ir::Param { name: "a".to_string(), ty: voidp.clone() }];
        let mut func = Function::new(name.to_string(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let anyp = Val::Local(ValId(0x10000));
            let load_at = |fc: &mut func::FuncCtx, base: Val, off: i64, ty: &Type| -> Val {
                let p = fc.alloc_val();
                fc.push_instr(Instr::GetElemPtr { dest: p, base, index: Constant::int(off), elem_size: 1, result_ty: Type::Pointer(Box::new(ty.clone())) });
                let v = fc.alloc_val();
                fc.push_instr(Instr::Load { dest: v, ptr: Val::Local(p), ty: ty.clone() });
                Val::Local(v)
            };
            let is = |fc: &mut func::FuncCtx, op: CmpOp, a: Val, b: Val, ty: &Type| -> Val {
                let d = fc.alloc_val();
                fc.push_instr(Instr::Cmp { dest: d, op, lhs: a, rhs: b, ty: ty.clone() });
                Val::Local(d)
            };
            let done = fc.new_block_after_current();
            let ty = load_at(&mut fc, anyp.clone(), 0, &voidp);
            let null = is(&mut fc, CmpOp::IEq, ty.clone(), Val::Const(Constant::Null), &voidp);
            let go = fc.new_block_after_current();
            fc.set_terminator(Terminator::CondJump { cond: null, then_bb: done, else_bb: go });
            fc.switch_to_block(go);
            let size = load_at(&mut fc, ty.clone(), types::TYPEINFO_OFF_SIZE as i64, &u32_ty);
            let kind = load_at(&mut fc, ty.clone(), types::TYPEINFO_OFF_KIND as i64, &u32_ty);
            let off = match op {
                AnyOp::Retain => types::TYPEINFO_OFF_RETAIN,
                AnyOp::Release => types::TYPEINFO_OFF_RELEASE,
                AnyOp::FromWord => types::TYPEINFO_OFF_SHARE,
                AnyOp::Clone => types::TYPEINFO_OFF_CLONE,
            } as i64;
            let f = load_at(&mut fc, ty, off, &voidp);
            let slotp = fc.alloc_val();
            fc.push_instr(Instr::GetElemPtr { dest: slotp, base: anyp, index: Constant::int(8), elem_size: 1, result_ty: Type::Pointer(Box::new(u64_ty.clone())) });
            let slotp = Val::Local(slotp);
            let slotw = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: slotw, ptr: slotp.clone(), ty: u64_ty.clone() });
            let slotw_p = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: slotw_p, op: CastOp::IntToPtr, val: Val::Local(slotw), to_ty: voidp.clone() });
            let slotw_p = Val::Local(slotw_p);
            let fnty = Box::new(FunctionType { cc: Default::default(), ret: Type::Void, params: vec![voidp.clone()], variadic: false });
            // `f(p)` when the type has the function.
            let call_f = |fc: &mut func::FuncCtx, p: Val| {
                let has = is(fc, CmpOp::INe, f.clone(), Val::Const(Constant::Null), &voidp);
                let skip = fc.branch_if(has);
                fc.push_instr(Instr::CallIndirect { dest: None, fptr: f.clone(), args: vec![p], ret_ty: Type::Void, func_ty: fnty.clone() });
                fc.set_terminator(Terminator::Jump(skip));
                fc.switch_to_block(skip);
            };
            // An aggregate kind: in the words when small, else by its address.
            let mut agg = None;
            for k in [9i64, 11, 12, 13] {
                let e = is(&mut fc, CmpOp::IEq, kind.clone(), Constant::int(k), &u32_ty);
                agg = Some(match agg {
                    None => e,
                    Some(a) => {
                        let d = fc.alloc_val();
                        fc.push_instr(Instr::BinOp { dest: d, op: BinOp::Or, lhs: a, rhs: e, ty: Type::Bool });
                        Val::Local(d)
                    }
                });
            }
            let small = is(&mut fc, CmpOp::IULe, size.clone(), Constant::int(types::ANY_INLINE as i64), &u32_ty);
            let size64 = fc.coerce(size, &u64_ty).unwrap_or(Constant::uint(0));
            let scalar_bb = fc.branch_if(agg.unwrap());
            // The value is an aggregate.
            let big_bb = fc.branch_if(small);
            match op {
                AnyOp::Retain | AnyOp::Release | AnyOp::Clone => call_f(&mut fc, slotp.clone()),
                AnyOp::FromWord => {
                    call_f(&mut fc, slotw_p.clone());
                    let _ = fc.emit_memcpy(slotp.clone(), slotw_p.clone(), size64.clone());
                }
            }
            fc.set_terminator(Terminator::Jump(done));
            fc.switch_to_block(big_bb);
            match op {
                AnyOp::Retain | AnyOp::Clone => {
                    let p = fc.emit_malloc(size64.clone()).unwrap_or(Constant::null());
                    let _ = fc.emit_memcpy(p.clone(), slotw_p.clone(), size64.clone());
                    call_f(&mut fc, p.clone());
                    let w = fc.alloc_val();
                    fc.push_instr(Instr::Cast { dest: w, op: CastOp::PtrToInt, val: p, to_ty: u64_ty.clone() });
                    fc.push_instr(Instr::Store { val: Val::Local(w), ptr: slotp.clone() });
                }
                AnyOp::Release => {
                    call_f(&mut fc, slotw_p.clone());
                    let _ = fc.emit_free(slotw_p.clone());
                }
                AnyOp::FromWord => call_f(&mut fc, slotw_p.clone()),
            }
            fc.set_terminator(Terminator::Jump(done));
            // A scalar, pointer or handle: in `slot`.
            fc.switch_to_block(scalar_bb);
            match op {
                AnyOp::Retain | AnyOp::Release | AnyOp::Clone => call_f(&mut fc, slotp.clone()),
                AnyOp::FromWord => {}
            }
            fc.set_terminator(Terminator::Jump(done));
            fc.switch_to_block(done);
            fc.set_terminator(Terminator::Ret(None));
        }
        self.module.add_function(func)
    }

    /// sic closure destructor (sic.md §"Lambdas"): synthesize (once per env type)
    /// `void __sic_closure_dtor_<env>(void* self)` that releases the closure's
    /// retained (refcounted) captures. Its address is stored in the env's `__dtor`
    /// field and run when the environment is freed. `None` if nothing is retained.
    pub(crate) fn ensure_closure_dtor(&mut self, env_ty: &Type, retained: &[(String, Type)],
        weak: &[(String, Type)]) -> Option<FuncRef> {
        if retained.is_empty() && weak.is_empty() { return None; }
        let env_name = match env_ty { Type::Struct(st) => st.name.clone()?, _ => return None };
        let dname = format!("__sic_closure_dtor_{}", env_name);
        if let Some(f) = self.module.func_ref_by_name(&dname) { return Some(f); }
        let voidp = Type::void_ptr();
        let sig = build_fn_sig(Type::Void, vec![voidp.clone()], false, self.ptr_size);
        let params = vec![sic_ir::Param { name: "self".to_string(), ty: voidp.clone() }];
        let mut func = Function::new(dname.clone(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        let sp = crate::lexer::Span::default();
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let self_arg = Val::Local(ValId(0x10000));
            let env_ptr_ty = Type::Pointer(Box::new(env_ty.clone()));
            let envp = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: envp, op: CastOp::BitCast, val: self_arg, to_ty: env_ptr_ty.clone() });
            fc.val_types.insert(envp.0, env_ptr_ty);
            for (fname, fty) in retained {
                if let Ok(flv) = fc.field_ptr_from(crate::lower::expr::LValue::plain(Val::Local(envp), env_ty.clone()), fname, false, &sp) {
                    if types::is_sic_string(fty) {
                        fc.emit_string_release_at(flv.ptr);
                    } else if types::is_closure(fty) {
                        if let Ok(h) = fc.load_lvalue(&flv) { let _ = fc.emit_closure_release(h); }
                    } else if types::is_tuple(fty) {
                        if let Ok(h) = fc.load_lvalue(&flv) { let _ = fc.emit_tuple_release(h); }
                    } else if types::is_list(fty) || types::is_dict(fty) || types::is_set(fty) {
                        if let Ok(h) = fc.load_lvalue(&flv) { let _ = fc.container_release(h, fty); }
                    } else if let Ok(h) = fc.load_lvalue(&flv) {
                        let _ = fc.emit_rc_release(h);
                    }
                }
            }
            // Weak captures: drop the weak count (never touches the strong count).
            for (fname, fty) in weak {
                if let Ok(flv) = fc.field_ptr_from(crate::lower::expr::LValue::plain(Val::Local(envp), env_ty.clone()), fname, false, &sp) {
                    if let Ok(h) = fc.load_lvalue(&flv) { let _ = fc.container_weak_op(h, fty, false); }
                }
            }
            fc.set_terminator(Terminator::Ret(None));
        }
        Some(self.module.add_function(func))
    }

    /// The RTTI record for a type (sic.md §"RTTI"), emitted once per name:
    /// `{ name*, id (hash of the name), size, kind }`.
    pub(crate) fn type_info_global(&mut self, name: &str, kind: u32, size: u32, fns: func::TypeFns) -> GlobalRef {
        use types as t;
        let ix = |f: Option<FuncRef>| f.map_or(String::new(), |f| f.index().to_string());
        let key = format!("{}#{}#{}#{}#{}", name, ix(fns.clone), ix(fns.share), ix(fns.retain), ix(fns.release));
        if let Some(&g) = self.type_info_globals.get(&key) { return g; }
        let mut nb = name.as_bytes().to_vec();
        nb.push(0);
        let name_g = {
            let gn = format!(".str.{}", self.module.globals.len());
            let len = nb.len();
            self.module.add_global(Global {
                name: gn,
                ty: Type::Array { elem: Box::new(Type::i8()), len },
                init: Some(Constant::Bytes(nb)),
                linkage: Linkage::Private, constant: true, thread_local: false, align: None,
            })
        };
        let id = t::type_id_hash(name);
        let mut b = vec![0u8; t::TYPEINFO_REC_SIZE];
        b[t::TYPEINFO_OFF_ID..t::TYPEINFO_OFF_ID + 8].copy_from_slice(&id.to_le_bytes());
        b[t::TYPEINFO_OFF_SIZE..t::TYPEINFO_OFF_SIZE + 4].copy_from_slice(&size.to_le_bytes());
        b[t::TYPEINFO_OFF_KIND..t::TYPEINFO_OFF_KIND + 4].copy_from_slice(&kind.to_le_bytes());
        let g = self.module.add_global(Global {
            name: format!(".typeinfo.{}", self.module.globals.len()),
            ty: Type::Array { elem: Box::new(Type::i8()), len: t::TYPEINFO_REC_SIZE },
            init: Some(Constant::Aggregate {
                bytes: b,
                relocs: std::iter::once((t::TYPEINFO_OFF_NAME, RelocTarget::Global(name_g, 0)))
                    .chain([(t::TYPEINFO_OFF_CLONE, fns.clone), (t::TYPEINFO_OFF_SHARE, fns.share),
                            (t::TYPEINFO_OFF_RETAIN, fns.retain), (t::TYPEINFO_OFF_RELEASE, fns.release)]
                        .into_iter().filter_map(|(off, f)| f.map(|f| (off, RelocTarget::Func(f)))))
                    .collect(),
            }),
            linkage: Linkage::Private, constant: true, thread_local: false, align: None,
        });
        self.type_info_globals.insert(key, g);
        g
    }

    /// A tuple layout's shape descriptor (one per distinct shape):
    /// `{ u64 count; { typeinfo *ti; u64 offset; } elem[count] }`, read by the
    /// tuple runtime to check a dynamically typed tuple's elements, and by
    /// `__sic_tuple_clone` to copy each element by its type.
    pub(crate) fn tuple_shape_global(&mut self, elems: &[(String, u32, u32, u64, func::TypeFns)]) -> GlobalRef {
        let key = elems.iter().map(|(n, _, _, o, _)| format!("{}@{}", n, o)).collect::<Vec<_>>().join(",");
        if let Some(&g) = self.tuple_shape_globals.get(&key) { return g; }
        let ps = self.ptr_size as usize;
        let mut bytes = vec![0u8; 8 + elems.len() * (ps + 8)];
        bytes[0..8].copy_from_slice(&(elems.len() as u64).to_le_bytes());
        let mut relocs = Vec::new();
        for (i, (name, kind, size, off, fns)) in elems.iter().enumerate() {
            let ti = self.type_info_global(name, *kind, *size, *fns);
            let at = 8 + i * (ps + 8);
            relocs.push((at, RelocTarget::Global(ti, 0)));
            bytes[at + ps..at + ps + 8].copy_from_slice(&off.to_le_bytes());
        }
        let g = self.module.add_global(Global {
            name: format!(".tshape.{}", self.module.globals.len()),
            ty: Type::Array { elem: Box::new(Type::i8()), len: bytes.len().max(8) },
            init: Some(Constant::Aggregate { bytes, relocs }),
            linkage: Linkage::Private, constant: true, thread_local: false, align: None,
        });
        self.tuple_shape_globals.insert(key, g);
        g
    }

    /// A by-value field type that owns a resource: a `string`, closure,
    /// `list`/`dict`/`set` handle, a struct with a destructor, or an array of
    /// those. Such a field is released when its struct is destroyed and
    /// retained when the struct is copied.
    pub(crate) fn managed_value_type(&self, t: &Type) -> bool {
        let rt = types::resolve_aggregate(t, &self.struct_types);
        if types::is_sic_string(&rt) || types::is_closure(&rt) || types::is_tuple(&rt) || types::is_any(&rt)
            || types::is_list(&rt) || types::is_dict(&rt) || types::is_set(&rt)
            || types::is_fixed(&rt) || types::is_bigint(&rt) { return true; }
        if self.enum_has_managed_payload(&rt) { return true; }
        match &rt {
            Type::Struct(st) => st.name.as_deref().map_or(false, |n| self.struct_dtor.contains_key(n)),
            Type::Array { elem, len } => *len > 0 && self.managed_value_type(elem),
            _ => false,
        }
    }

    /// A global `list`/`dict`/`set` — or a global struct/array holding one —
    /// starts as a fresh container, as a local does: a startup constructor
    /// installs them before `main`. A zero handle crashed on first write and,
    /// once created lazily, was not shared by a copy taken before that write.
    fn synthesize_global_container_init(&mut self) {
        let globals: Vec<(usize, Type)> = self.module.globals.iter().enumerate()
            .filter(|(_, g)| g.linkage != Linkage::Import && !g.thread_local)
            .map(|(i, g)| (i, g.ty.clone())).collect();
        if globals.is_empty() { return; }
        let sig = build_fn_sig(Type::Void, vec![], false, self.ptr_size);
        let name = match &self.current_module {
            Some(md) => format!("__sic_ginit_{}", md),
            None => "__sic_ginit".to_string(),
        };
        let mut func = Function::new(name, sig, vec![], Linkage::Internal);
        func.constructor = Some(sic_ir::RunAt::Startup(65535));
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        let mut any = false;
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            for (i, ty) in globals {
                if !fc.holds_container(&ty) { continue; }
                any = true;
                let _ = fc.init_containers_at(&Val::Global(GlobalRef(i as u32)), &ty, true, true);
            }
            fc.set_terminator(Terminator::Ret(None));
        }
        if any { self.module.add_function(func); }
    }

    /// A tagged enum some variant of which owns its payload (a `string`, a
    /// container, or a managed struct) — `Option<string>`, `Result<H, E>`.
    pub(crate) fn enum_has_managed_payload(&self, t: &Type) -> bool {
        let Type::Struct(st) = t else { return false };
        let Some(info) = st.name.as_deref().and_then(|n| self.enum_defs.get(n)) else { return false };
        info.variants.iter().any(|v| match &v.payload {
            Some(p) => types::is_sic_string(p) || types::is_list(p) || types::is_dict(p) || types::is_set(p)
                || types::is_fixed(p) || types::is_bigint(p)
                || matches!(p, Type::Struct(ps) if ps.name.as_deref().map_or(false, |n| self.struct_dtor.contains_key(n))),
            None => false,
        })
    }

    /// sic member destruction: every struct with managed by-value fields
    /// (`managed_value_type`) gets `void __sic_mdtor_<S>(S*)` releasing them. It
    /// becomes the struct's destructor when it has no `~S()` (so `string`/
    /// container fields no longer leak with their struct), and runs after a user
    /// `~S()`'s body otherwise (C++ member destruction). Nested structs first, so
    /// a struct holding a managed struct by value is itself managed.
    fn synthesize_member_dtors(&mut self) {
        self.user_dtor_syms = self.struct_dtor.values().cloned().collect();
        let mut names: Vec<String> = self.struct_types.values()
            .filter_map(|t| match t { Type::Struct(st) => st.name.clone(), _ => None }).collect();
        names.sort();
        names.dedup();
        for n in names { self.ensure_member_dtor(&n, 0); }
    }

    fn ensure_member_dtor(&mut self, name: &str, depth: usize) -> Option<String> {
        if let Some(m) = self.member_dtor.get(name) { return m.clone(); }
        if depth > 64 || name.starts_with("__sic") || self.enum_defs.contains_key(name) { return None; }
        let Some(Type::Struct(st)) = self.struct_types.values()
            .find(|t| matches!(t, Type::Struct(s) if s.name.as_deref() == Some(name))).cloned() else { return None };
        if st.fields.is_empty() { return None; }
        let sty = Type::Struct(st.clone());
        if types::is_sic_string(&sty) || types::is_list(&sty) || types::is_dict(&sty) || types::is_set(&sty)
            || types::is_tuple(&sty) { return None; }
        // Nested by-value structs (and arrays of them, and the struct payloads
        // of tagged-enum fields) first.
        for (_, ft) in &st.fields {
            let mut t = types::resolve_aggregate(ft, &self.struct_types);
            while let Type::Array { elem, .. } = t { t = types::resolve_aggregate(&elem, &self.struct_types); }
            if let Type::Struct(inner) = &t {
                let Some(iname) = inner.name.clone() else { continue };
                let payloads: Vec<String> = self.enum_defs.get(&iname).map(|info| info.variants.iter()
                    .filter_map(|v| match &v.payload { Some(Type::Struct(ps)) => ps.name.clone(), _ => None })
                    .collect()).unwrap_or_default();
                for pn in payloads { if pn != name { self.ensure_member_dtor(&pn, depth + 1); } }
                if iname != name { self.ensure_member_dtor(&iname, depth + 1); }
            }
        }
        // `weak<T>` fields are non-owning: weak-released, never strong-released.
        let weak: Vec<(String, Type)> = self.struct_weak_fields.get(name).cloned().unwrap_or_default();
        let managed: Vec<(String, Type)> = st.fields.iter()
            .filter(|(n, t)| !n.is_empty() && !weak.iter().any(|(w, _)| w == n) && self.managed_value_type(t))
            .cloned().collect();
        if managed.is_empty() && weak.is_empty() {
            self.member_dtor.insert(name.to_string(), None);
            return None;
        }
        // A module's member destructor is exported (a consumer's scope exit /
        // `del` calls it); a plain build keeps it unit-local.
        let (sym, linkage) = match &self.current_module {
            Some(md) => (format!("{}_{}__mdtor", md, name), Linkage::External),
            None => (format!("__sic_mdtor_{}", name), Linkage::Internal),
        };
        let voidp = Type::void_ptr();
        let sig = build_fn_sig(Type::Void, vec![voidp.clone()], false, self.ptr_size);
        let params = vec![sic_ir::Param { name: "self".to_string(), ty: voidp }];
        let mut func = Function::new(sym.clone(), sig, params, linkage);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        let sp = crate::lexer::Span::default();
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let self_arg = Val::Local(ValId(0x10000));
            let pty = Type::Pointer(Box::new(sty.clone()));
            let selfp = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: selfp, op: CastOp::BitCast, val: self_arg, to_ty: pty.clone() });
            fc.val_types.insert(selfp.0, pty);
            // Reverse declaration order, like C++ member destruction.
            for (fname, fty) in st.fields.iter().rev() {
                let is_weak = weak.iter().any(|(w, _)| w == fname);
                if !is_weak && !managed.iter().any(|(m, _)| m == fname) { continue; }
                if let Ok(flv) = fc.field_ptr_from(crate::lower::expr::LValue::plain(Val::Local(selfp), sty.clone()), fname, false, &sp) {
                    if is_weak {
                        if let Ok(h) = fc.load_lvalue(&flv) { let _ = fc.container_weak_op(h, fty, false); }
                    } else {
                        let _ = fc.release_managed_at(flv.ptr, fty);
                    }
                }
            }
            fc.set_terminator(Terminator::Ret(None));
        }
        self.module.add_function(func);
        self.struct_dtor.entry(name.to_string()).or_insert_with(|| sym.clone());
        self.member_dtor.insert(name.to_string(), Some(sym.clone()));
        Some(sym)
    }

    /// Synthesize a tuple's per-layout element destructor (sic.md §"Tuples"): a
    /// `void __sic_tuple_dtor_<layout>(void* data)` that releases each refcounted
    /// element (string/tuple/closure/container) the tuple owns. Its pointer is
    /// stored in the tuple header and run by `emit_tuple_release` at refcount zero.
    /// Returns `None` when the tuple owns no refcounted element (a null destructor).
    pub(crate) fn ensure_tuple_dtor(&mut self, layout: &Type) -> Option<FuncRef> {
        let fields = match layout { Type::Struct(st) => st.fields.clone(), _ => return None };
        let refcounted: Vec<(String, Type)> = fields.into_iter()
            .filter(|(_, t)| types::is_sic_string(t) || types::is_tuple(t) || types::is_closure(t)
                || types::is_list(t) || types::is_dict(t) || types::is_set(t))
            .collect();
        if refcounted.is_empty() { return None; }
        // Key the destructor by the layout's field types so identical tuple shapes
        // share one dtor.
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        format!("{:?}", layout).hash(&mut h);
        let dname = format!("__sic_tuple_dtor_{:016x}", h.finish());
        if let Some(f) = self.module.func_ref_by_name(&dname) { return Some(f); }
        let voidp = Type::void_ptr();
        let sig = build_fn_sig(Type::Void, vec![voidp.clone()], false, self.ptr_size);
        let params = vec![sic_ir::Param { name: "self".to_string(), ty: voidp.clone() }];
        let mut func = Function::new(dname.clone(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        let sp = crate::lexer::Span::default();
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let self_arg = Val::Local(ValId(0x10000));
            let data_ty = Type::Pointer(Box::new(layout.clone()));
            let datap = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: datap, op: CastOp::BitCast, val: self_arg, to_ty: data_ty.clone() });
            fc.val_types.insert(datap.0, data_ty);
            for (fname, fty) in &refcounted {
                if let Ok(flv) = fc.field_ptr_from(crate::lower::expr::LValue::plain(Val::Local(datap), layout.clone()), fname, false, &sp) {
                    if types::is_sic_string(fty) {
                        fc.emit_string_release_at(flv.ptr);
                    } else if types::is_closure(fty) {
                        if let Ok(h) = fc.load_lvalue(&flv) { let _ = fc.emit_closure_release(h); }
                    } else if types::is_tuple(fty) {
                        if let Ok(h) = fc.load_lvalue(&flv) { let _ = fc.emit_tuple_release(h); }
                    } else if types::is_list(fty) || types::is_dict(fty) || types::is_set(fty) {
                        if let Ok(h) = fc.load_lvalue(&flv) { let _ = fc.container_release(h, fty); }
                    }
                }
            }
            fc.set_terminator(Terminator::Ret(None));
        }
        Some(self.module.add_function(func))
    }

    /// Synthesize `i64 __sic_any_to_i64(void* ty, u64 slot)` — convert the value an
    /// `any` wraps to a 64-bit integer using its RTTI kind (sic.md std): a boxed
    /// FLOAT (kind 4/5/6, whose slot is its f64 bits) is truncated toward zero; any
    /// other kind's slot already holds the integer, so it passes through. A null `ty`
    /// passes the bits through. Lets `any a = 3.5; int i = a;` yield 3 (not the bit
    /// pattern), i.e. a real numeric conversion rather than a reinterpret.
    /// `strict`: an `any` read as an integer without a cast (sic.md §"Limit
    /// undefined behavior": a float or `fixed` never converts to an integer
    /// implicitly) — one holding a float or a `fixed` stops the program
    /// (`__sic_any_int_fail`) instead of being truncated.
    pub(crate) fn ensure_any_to_i64_fn(&mut self, strict: bool) -> FuncRef {
        let name = if strict { "__sic_any_to_i64_strict" } else { "__sic_any_to_i64" };
        if let Some(f) = self.module.func_ref_by_name(name) { return f; }
        let fail = if strict { Some(self.ensure_any_int_fail_fn()) } else { None };
        let u64_ty = Type::u64();
        let i64_ty = Type::i64();
        let u32_ty = Type::Int { bits: 32, signed: false };
        let voidp = Type::void_ptr();
        let sig = FunctionType { cc: Default::default(), ret: i64_ty.clone(), params: vec![voidp.clone(), u64_ty.clone()], variadic: false };
        let params = vec![
            sic_ir::Param { name: "ty".to_string(), ty: voidp.clone() },
            sic_ir::Param { name: "slot".to_string(), ty: u64_ty.clone() },
        ];
        let mut func = Function::new(name.to_string(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let ty_arg = Val::Local(ValId(0x10000));
            let slot_arg = Val::Local(ValId(0x10001));
            let check_bb = fc.new_block_after_current();
            let fbb = fc.new_block_after_current();       // float → truncate
            let passthru_bb = fc.new_block_after_current(); // int-kinds → bits
            // if (ty == NULL) goto passthru;
            let ty_i = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: ty_i, op: CastOp::BitCast, val: ty_arg.clone(), to_ty: u64_ty.clone() });
            let is_null = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: Val::Local(ty_i), rhs: Constant::int(0), ty: u64_ty.clone() });
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: passthru_bb, else_bb: check_bb });
            // check: is the kind a float (4..=6)?  (kind-4) <=u 2
            fc.switch_to_block(check_bb);
            let kindp = fc.alloc_val();
            fc.push_instr(Instr::GetElemPtr { dest: kindp, base: ty_arg.clone(), index: Constant::int(types::TYPEINFO_OFF_KIND as i64), elem_size: 1, result_ty: Type::Pointer(Box::new(u32_ty.clone())) });
            let kind = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: kind, ptr: Val::Local(kindp), ty: u32_ty.clone() });
            let km4 = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: km4, op: BinOp::Sub, lhs: Val::Local(kind), rhs: Constant::int(4), ty: u32_ty.clone() });
            let is_f = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_f, op: CmpOp::IULe, lhs: Val::Local(km4), rhs: Constant::int(2), ty: u32_ty.clone() });
            if let Some(fail) = fail {
                // A float or a `fixed` (kind 10): no implicit integer.
                let is_fx = fc.alloc_val();
                fc.push_instr(Instr::Cmp { dest: is_fx, op: CmpOp::IEq, lhs: Val::Local(kind), rhs: Constant::int(10), ty: u32_ty.clone() });
                let bad = fc.alloc_val();
                fc.push_instr(Instr::BinOp { dest: bad, op: BinOp::Or, lhs: Val::Local(is_f), rhs: Val::Local(is_fx), ty: Type::Bool });
                let fail_bb = fc.new_block_after_current();
                fc.set_terminator(Terminator::CondJump { cond: Val::Local(bad), then_bb: fail_bb, else_bb: passthru_bb });
                fc.switch_to_block(fail_bb);
                fc.push_instr(Instr::Call { dest: None, func: fail, args: vec![ty_arg.clone()], ret_ty: Type::Void });
                fc.set_terminator(Terminator::Jump(passthru_bb));
            } else {
                fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_f), then_bb: fbb, else_bb: passthru_bb });
            }
            // float: truncate `*(double*)&slot`. Reinterpret the slot's bits as a
            // double via a memory round-trip — an int↔float `BitCast` would CONVERT
            // the value, not reinterpret the bits.
            fc.switch_to_block(fbb);
            let mem = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: mem, ty: u64_ty.clone(), align: None });
            fc.push_instr(Instr::Store { val: slot_arg.clone(), ptr: Val::Local(mem) });
            let d = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: d, ptr: Val::Local(mem), ty: Type::Float64 });
            let n = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: n, op: CastOp::FPToSI, val: Val::Local(d), to_ty: i64_ty.clone() });
            fc.set_terminator(Terminator::Ret(Some(Val::Local(n))));
            // int kinds: the slot already holds the value.
            fc.switch_to_block(passthru_bb);
            let n2 = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: n2, op: CastOp::BitCast, val: slot_arg, to_ty: i64_ty.clone() });
            fc.set_terminator(Terminator::Ret(Some(Val::Local(n2))));
        }
        self.module.add_function(func)
    }

    /// `void __sic_any_int_fail(type *ty)`: an `any` holding a float or a `fixed`
    /// was read as an integer without a cast. Says so on stderr and aborts.
    fn ensure_any_int_fail_fn(&mut self) -> FuncRef {
        let name = "__sic_any_int_fail";
        if let Some(f) = self.module.func_ref_by_name(name) { return f; }
        let voidp = Type::void_ptr();
        let u64_ty = Type::u64();
        let ext = |s: &mut Self, n: &str, params: Vec<Type>, ret: Type| s.module.func_ref_by_name(n).unwrap_or_else(||
            s.module.add_extern(ExternFunc { name: n.to_string(), sig: FunctionType { cc: Default::default(), ret, params, variadic: false } }));
        let write = ext(self, "write", vec![Type::i32(), voidp.clone(), u64_ty.clone()], Type::i64());
        let strlen = ext(self, "strlen", vec![voidp.clone()], u64_ty.clone());
        let abort = ext(self, "abort", vec![], Type::Void);
        let sig = FunctionType { cc: Default::default(), ret: Type::Void, params: vec![voidp.clone()], variadic: false };
        let params = vec![sic_ir::Param { name: "ty".to_string(), ty: voidp.clone() }];
        let mut func = Function::new(name.to_string(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let ty_arg = Val::Local(ValId(0x10000));
            let put = |fc: &mut func::FuncCtx, text: &str| {
                let p = fc.emit_cstring(text);
                let n = Constant::uint(text.len() as u64);
                fc.push_instr(Instr::Call { dest: None, func: write, args: vec![Constant::int(2), p, n], ret_ty: Type::i64() });
            };
            put(&mut fc, "sic: an `any` holding a `");
            let np = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: np, ptr: ty_arg, ty: voidp.clone() });
            let len = fc.alloc_val();
            fc.push_instr(Instr::Call { dest: Some(len), func: strlen, args: vec![Val::Local(np)], ret_ty: u64_ty.clone() });
            fc.push_instr(Instr::Call { dest: None, func: write, args: vec![Constant::int(2), Val::Local(np), Val::Local(len)], ret_ty: Type::i64() });
            put(&mut fc, "` was read as an integer: a float or fixed value converts to one only by a cast\n");
            fc.push_instr(Instr::Call { dest: None, func: abort, args: vec![], ret_ty: Type::Void });
            fc.set_terminator(Terminator::Ret(None));
        }
        self.module.add_function(func)
    }

    /// Synthesize `f64 __sic_any_to_f64(void* ty, u64 slot)` — convert the value an
    /// `any` wraps to a double using its RTTI kind (sic.md std): a boxed float's slot
    /// is its f64 bits (reinterpret); a signed int (kind 2) uses `SIToFP`; any other
    /// integer kind uses `UIToFP`. A null `ty` reinterprets the bits as a double
    /// (matching the old cast). Lets `any a = 3; double d = a;` yield 3.0.
    pub(crate) fn ensure_any_to_f64_fn(&mut self) -> FuncRef {
        if let Some(f) = self.module.func_ref_by_name("__sic_any_to_f64") { return f; }
        let u64_ty = Type::u64();
        let i64_ty = Type::i64();
        let u32_ty = Type::Int { bits: 32, signed: false };
        let voidp = Type::void_ptr();
        let sig = FunctionType { cc: Default::default(), ret: Type::Float64, params: vec![voidp.clone(), u64_ty.clone()], variadic: false };
        let params = vec![
            sic_ir::Param { name: "ty".to_string(), ty: voidp.clone() },
            sic_ir::Param { name: "slot".to_string(), ty: u64_ty.clone() },
        ];
        let mut func = Function::new("__sic_any_to_f64".to_string(), sig, params, Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let ty_arg = Val::Local(ValId(0x10000));
            let slot_arg = Val::Local(ValId(0x10001));
            let check_bb = fc.new_block_after_current();
            let floatbits_bb = fc.new_block_after_current();
            let intcvt_bb = fc.new_block_after_current();
            let sbb = fc.new_block_after_current();
            let ubb = fc.new_block_after_current();
            let read_kind = |fc: &mut func::FuncCtx| -> Val {
                let kindp = fc.alloc_val();
                fc.push_instr(Instr::GetElemPtr { dest: kindp, base: ty_arg.clone(), index: Constant::int(types::TYPEINFO_OFF_KIND as i64), elem_size: 1, result_ty: Type::Pointer(Box::new(u32_ty.clone())) });
                let kind = fc.alloc_val();
                fc.push_instr(Instr::Load { dest: kind, ptr: Val::Local(kindp), ty: u32_ty.clone() });
                Val::Local(kind)
            };
            // if (ty == NULL) goto floatbits (reinterpret, matching the old cast);
            let ty_i = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: ty_i, op: CastOp::BitCast, val: ty_arg.clone(), to_ty: u64_ty.clone() });
            let is_null = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: Val::Local(ty_i), rhs: Constant::int(0), ty: u64_ty.clone() });
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: floatbits_bb, else_bb: check_bb });
            // check: float kind (4..=6)? → reinterpret; else → integer convert.
            fc.switch_to_block(check_bb);
            let kind = read_kind(&mut fc);
            let km4 = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: km4, op: BinOp::Sub, lhs: kind, rhs: Constant::int(4), ty: u32_ty.clone() });
            let is_f = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_f, op: CmpOp::IULe, lhs: Val::Local(km4), rhs: Constant::int(2), ty: u32_ty.clone() });
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_f), then_bb: floatbits_bb, else_bb: intcvt_bb });
            // floatbits: reinterpret the slot's bits as a double via a memory
            // round-trip (an int↔float `BitCast` would convert, not reinterpret).
            fc.switch_to_block(floatbits_bb);
            let mem = fc.alloc_val();
            fc.push_instr(Instr::Alloca { dest: mem, ty: u64_ty.clone(), align: None });
            fc.push_instr(Instr::Store { val: slot_arg.clone(), ptr: Val::Local(mem) });
            let d = fc.alloc_val();
            fc.push_instr(Instr::Load { dest: d, ptr: Val::Local(mem), ty: Type::Float64 });
            fc.set_terminator(Terminator::Ret(Some(Val::Local(d))));
            // intcvt: signed (kind 2) → SIToFP, else UIToFP.
            fc.switch_to_block(intcvt_bb);
            let kind2 = read_kind(&mut fc);
            let is_signed = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: is_signed, op: CmpOp::IEq, lhs: kind2, rhs: Constant::int(2), ty: u32_ty.clone() });
            fc.set_terminator(Terminator::CondJump { cond: Val::Local(is_signed), then_bb: sbb, else_bb: ubb });
            fc.switch_to_block(sbb);
            let si = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: si, op: CastOp::BitCast, val: slot_arg.clone(), to_ty: i64_ty.clone() });
            let ds = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: ds, op: CastOp::SIToFP, val: Val::Local(si), to_ty: Type::Float64 });
            fc.set_terminator(Terminator::Ret(Some(Val::Local(ds))));
            fc.switch_to_block(ubb);
            let du = fc.alloc_val();
            fc.push_instr(Instr::Cast { dest: du, op: CastOp::UIToFP, val: slot_arg, to_ty: Type::Float64 });
            fc.set_terminator(Terminator::Ret(Some(Val::Local(du))));
        }
        self.module.add_function(func)
    }

    /// Synthesize `void __sic_bounds_fail()` — write a message to stderr (fd 2)
    /// and `abort()` on a failed bounds check (sic.md §"Bounds": "runtime
    /// exception").
    pub(crate) fn ensure_bounds_fail_fn(&mut self) -> FuncRef {
        if let Some(f) = self.module.func_ref_by_name("__sic_bounds_fail") {
            return f;
        }
        let voidp = Type::void_ptr();
        let usize_ty = Type::Int { bits: self.ptr_size * 8, signed: false };
        let write_fref = self.module.func_ref_by_name("write").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "write".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::i64(), params: vec![Type::i32(), voidp.clone(), usize_ty.clone()], variadic: false },
            })
        });
        let abort_fref = self.module.func_ref_by_name("abort").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "abort".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::Void, params: vec![], variadic: false },
            })
        });
        let sig = FunctionType { cc: Default::default(), ret: Type::Void, params: vec![], variadic: false };
        let mut func = Function::new("__sic_bounds_fail".to_string(), sig, vec![], Linkage::Internal);
        // Cold: keep the failure path one argument-less call (see `Function::noinline`).
        func.noinline = true;
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let msg = "sic: out-of-bounds access\n";
            let ptr = fc.emit_cstring(msg);
            let ptr = fc.coerce(ptr, &voidp).unwrap();
            let len = fc.coerce(Constant::uint(msg.len() as u64), &usize_ty).unwrap();
            let two = fc.coerce(Constant::int(2), &Type::i32()).unwrap();
            fc.push_instr(Instr::Call { dest: None, func: write_fref, args: vec![two, ptr, len], ret_ty: Type::i64() });
            fc.push_instr(Instr::Call { dest: None, func: abort_fref, args: vec![], ret_ty: Type::Void });
            fc.set_terminator(Terminator::Ret(None)); // unreachable after abort
        }
        self.module.add_function(func)
    }

    /// Synthesize `void __sic_match_fail()` — write a message to stderr and
    /// `abort()` when a tagged-enum unwrap hits the wrong variant, or a `match`
    /// has no arm for the runtime tag (sic.md §"Match").
    pub(crate) fn ensure_match_fail_fn(&mut self) -> FuncRef {
        if let Some(f) = self.module.func_ref_by_name("__sic_match_fail") {
            return f;
        }
        let voidp = Type::void_ptr();
        let usize_ty = Type::Int { bits: self.ptr_size * 8, signed: false };
        let write_fref = self.module.func_ref_by_name("write").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "write".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::i64(), params: vec![Type::i32(), voidp.clone(), usize_ty.clone()], variadic: false },
            })
        });
        let abort_fref = self.module.func_ref_by_name("abort").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "abort".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::Void, params: vec![], variadic: false },
            })
        });
        let sig = FunctionType { cc: Default::default(), ret: Type::Void, params: vec![], variadic: false };
        let mut func = Function::new("__sic_match_fail".to_string(), sig, vec![], Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let msg = "sic: no match / wrong enum variant\n";
            let ptr = fc.emit_cstring(msg);
            let ptr = fc.coerce(ptr, &voidp).unwrap();
            let len = fc.coerce(Constant::uint(msg.len() as u64), &usize_ty).unwrap();
            let two = fc.coerce(Constant::int(2), &Type::i32()).unwrap();
            fc.push_instr(Instr::Call { dest: None, func: write_fref, args: vec![two, ptr, len], ret_ty: Type::i64() });
            fc.push_instr(Instr::Call { dest: None, func: abort_fref, args: vec![], ret_ty: Type::Void });
            fc.set_terminator(Terminator::Ret(None)); // unreachable after abort
        }
        self.module.add_function(func)
    }

    /// Synthesize `void __sic_trap()` — an uncaught sic exception (integer
    /// overflow or `÷0` inside `unsafe`, sic.md §"Errors and exceptions"): write a
    /// message to stderr and `abort()` (SIGABRT / exit 134).
    pub(crate) fn ensure_trap_fn(&mut self) -> FuncRef {
        if let Some(f) = self.module.func_ref_by_name("__sic_trap") {
            return f;
        }
        let voidp = Type::void_ptr();
        let usize_ty = Type::Int { bits: self.ptr_size * 8, signed: false };
        let write_fref = self.module.func_ref_by_name("write").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "write".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::i64(), params: vec![Type::i32(), voidp.clone(), usize_ty.clone()], variadic: false },
            })
        });
        let abort_fref = self.module.func_ref_by_name("abort").unwrap_or_else(|| {
            self.module.add_extern(sic_ir::ExternFunc {
                name: "abort".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::Void, params: vec![], variadic: false },
            })
        });
        let sig = FunctionType { cc: Default::default(), ret: Type::Void, params: vec![], variadic: false };
        let mut func = Function::new("__sic_trap".to_string(), sig, vec![], Linkage::Internal);
        let entry = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry));
        {
            let mut fc = func::FuncCtx::new_with_func(self, &mut func);
            let msg = "sic: arithmetic exception (overflow or divide-by-zero)\n";
            let ptr = fc.emit_cstring(msg);
            let ptr = fc.coerce(ptr, &voidp).unwrap();
            let len = fc.coerce(Constant::uint(msg.len() as u64), &usize_ty).unwrap();
            let two = fc.coerce(Constant::int(2), &Type::i32()).unwrap();
            fc.push_instr(Instr::Call { dest: None, func: write_fref, args: vec![two, ptr, len], ret_ty: Type::i64() });
            fc.push_instr(Instr::Call { dest: None, func: abort_fref, args: vec![], ret_ty: Type::Void });
            fc.set_terminator(Terminator::Ret(None)); // unreachable after abort
        }
        self.module.add_function(func)
    }

    /// Register the named type a declaration introduces (struct/union/enum/typedef)
    /// — used in the early pre-pass so generic-enum monomorphization can resolve
    /// user types in its arguments (sic.md §"Match"). Mirrors the main pass.
    fn register_type_decl_early(&mut self, decl: &Decl) -> Result<()> {
        match decl {
            Decl::TypeDef { names, .. } => {
                for (name, ty) in names {
                    self.register_nested_struct_defs(&ty.ty)?;
                    if let Ok(ir_ty) = lower_type(ty, &self.struct_types, self.ptr_size) {
                        match &ty.ty {
                            AstType::Struct(s) if s.name.is_some() && s.fields.is_some() =>
                                { self.struct_types.insert(s.name.clone().unwrap(), ir_ty.clone()); }
                            AstType::Union(u) if u.name.is_some() && u.fields.is_some() =>
                                { self.struct_types.insert(u.name.clone().unwrap(), ir_ty.clone()); }
                            AstType::Enum(e) => { self.register_enum(e)?; }
                            _ => {}
                        }
                        ckind::note_typedef(name, &ty.ty);
                        self.register_type_name(name.clone(), ir_ty);
                    }
                }
            }
            Decl::StructDecl(s) | Decl::Var { base_ty: QualType { ty: AstType::Struct(s), .. }, .. } =>
                self.register_struct_type_from_def(s)?,
            Decl::UnionDecl(u) | Decl::Var { base_ty: QualType { ty: AstType::Union(u), .. }, .. } =>
                self.register_union_type_from_def(u)?,
            Decl::EnumDecl(e) | Decl::Var { base_ty: QualType { ty: AstType::Enum(e), .. }, .. } =>
                self.register_enum(e)?,
            _ => {}
        }
        Ok(())
    }

    /// If `ty` names a payload-less enum (one recorded in `c_enum_defs`), return
    /// that enum's name. `enum E`, and a bare `Named`/typedef referring to one, all
    /// resolve; a tagged (payload-carrying) enum has struct identity already and is
    /// not tracked here.
    /// The registry key of a possibly scope-qualified type or enum name (see
    /// `types::scoped_type_key`): `Thread::Status` / `std::Thread::Status` →
    /// `Thread__Status` when that namespaced type exists, else the last segment.
    pub(crate) fn type_key(&self, path: &str) -> String {
        types::scoped_type_key(path, |k| self.struct_types.contains_key(k)
            || self.enum_defs.contains_key(k) || self.c_enum_defs.contains_key(k)
            || self.bitfield_defs.contains_key(k) || self.generic_enum_defs.contains_key(k)
            || self.c_enum_alias.contains_key(k))
    }

    pub(crate) fn c_enum_name_of_ast(&self, ty: &crate::ast::AstType) -> Option<String> {
        use crate::ast::AstType;
        match ty {
            AstType::Enum(e) => e.name.as_ref()
                .filter(|n| self.c_enum_defs.contains_key(*n)).cloned(),
            AstType::Named(n) | AstType::Builtin(n) => {
                let n = &self.type_key(n);
                if let Some(canon) = self.c_enum_alias.get(n) { return Some(canon.clone()); }
                if self.c_enum_defs.contains_key(n) { return Some(n.clone()); }
                None
            }
            _ => None,
        }
    }

    /// Link a typedef alias to the payload-less enum it names (sic.md §"Enums"), so
    /// strict enum checking treats `typedef enum {…} E;` exactly like `enum E`. A
    /// tagged (payload-carrying) enum already has struct identity and is skipped.
    /// An anonymous enum is registered under the alias as its own canonical name.
    fn register_c_enum_typedef(&mut self, alias: &str, e: &EnumDef) {
        if !self.sic { return; }
        let Some(variants) = &e.variants else { return; };
        if variants.iter().any(|v| v.payload.is_some()) { return; }
        let canonical = match &e.name {
            Some(en) if self.c_enum_defs.contains_key(en) => en.clone(),
            _ => {
                // Anonymous enum: register its variant table under the alias.
                let mut vs = Vec::new();
                for v in variants {
                    if let Some(val) = self.enum_consts.get(&v.name).copied() {
                        vs.push((v.name.clone(), val));
                        self.c_enum_variant.entry(v.name.clone()).or_insert_with(|| alias.to_string());
                    }
                }
                self.c_enum_defs.entry(alias.to_string()).or_insert(vs);
                alias.to_string()
            }
        };
        self.c_enum_alias.insert(alias.to_string(), canonical);
    }

    /// sic struct methods (sic.md §"Memory safety" / §"Iterators"): rewrite each
    /// struct's `Method`-kind member functions into ordinary internal free functions
    /// (mangled `__sic_m_<Struct>_<method>`) appended to the unit, and record the
    /// `(struct, method) → mangled` table so `obj.method(args)` can resolve and pass
    /// `&obj` as the explicit `self`. Constructors/destructors are handled elsewhere.
    /// The error text for `module::sym` naming nothing `module` exports; `sym`
    /// may be a mangled namespace path (`File__Open`, shown as `File::Open`).
    /// Suggests exports with the same last segment — after std moved its file
    /// API into `namespace File`, `std::Open` must now be `std::File::Open`.
    pub(crate) fn module_missing_symbol(&self, module: &str, sym: &str) -> String {
        let shown = sym.replace("__", "::");
        let leaf = shown.rsplit("::").next().unwrap_or(&shown).to_string();
        let mut cands: Vec<String> = self.imported_modules.get(module).map(|m| m.keys()
            .map(|k| k.replace("__", "::"))
            .filter(|k| k != &shown && k.rsplit("::").next() == Some(leaf.as_str()))
            .map(|k| format!("'{}::{}'", module, k))
            .collect()).unwrap_or_default();
        cands.sort();
        let hint = if cands.is_empty() { String::new() } else {
            let more = if cands.len() > 3 { ", …" } else { "" };
            cands.truncate(3);
            format!(" (did you mean {}{}?)", cands.join(" or "), more)
        };
        format!("module '{}' has no exported symbol '{}'{}", module, shown, hint)
    }

    /// sic namespaces (sic.md §"Namespace"): replace each `namespace N { … }` with
    /// its members flattened to mangled top-level symbols (`N__member`), recording
    /// `(N, member) → mangled` so `N::member` resolves. Nested namespaces flatten
    /// with a combined prefix.
    fn flatten_namespaces(&mut self, tu: &mut TranslationUnit) {
        let decls = std::mem::take(&mut tu.decls);
        let mut out = Vec::with_capacity(decls.len());
        // (index in `out`, namespace scope) of every hoisted namespace member.
        let mut scoped: Vec<(usize, String)> = Vec::new();
        for d in decls {
            match d {
                Decl::Namespace { name, decls, .. } => self.flatten_ns_into(&name, decls, &mut out, &mut scoped),
                other => out.push(other),
            }
        }
        // Second pass, once every member of every namespace is known: a bare
        // member (or enum type) name inside a namespace's own code names the
        // mangled symbol — innermost enclosing namespace first.
        fn chain(map: &HashMap<(String, String), String>, scope: &str, name: &str) -> Option<String> {
            let mut s = scope;
            loop {
                if let Some(m) = map.get(&(s.to_string(), name.to_string())) { return Some(m.clone()); }
                match s.rfind("::") { Some(i) => s = &s[..i], None => return None }
            }
        }
        for (idx, scope) in &scoped {
            let (members, types) = (&self.namespace_members, &self.namespace_types);
            let resolve = |name: &str| chain(members, scope, name);
            let resolve_type = |name: &str| chain(types, scope, name);
            ns_resolve::NsRenamer::new(&resolve, &resolve_type).top_decl(&mut out[*idx]);
        }
        tu.decls = out;
    }

    /// `scope` is the `::`-joined path (`"A"`, `"A::B"`) used as the lookup key;
    /// symbols are mangled with `__` (`A__B__member`), a valid linker identifier.
    fn flatten_ns_into(&mut self, scope: &str, decls: Vec<Decl>, out: &mut Vec<Decl>, scoped: &mut Vec<(usize, String)>) {
        let prefix = scope.replace("::", "__");
        for d in decls {
            if !matches!(d, Decl::Namespace { .. }) { scoped.push((out.len(), scope.to_string())); }
            match d {
                Decl::Func { name, ret_ty, params, variadic, type_params, template_src, body, storage, inline, constructor, is_async, span } => {
                    let mangled = format!("{}__{}", prefix, name);
                    self.namespace_members.insert((scope.to_string(), name), mangled.clone());
                    out.push(Decl::Func { name: mangled, ret_ty, params, variadic, type_params, template_src, body, storage, inline, constructor, is_async, span });
                }
                Decl::Var { mut base_ty, mut declarators, weak, thread_local, span } => {
                    // `enum Status { … };` (and `enum E { … } v;`) define an enum.
                    if let AstType::Enum(ed) = &mut base_ty.ty { self.mangle_ns_enum(scope, &prefix, ed); }
                    // `struct S { … };` / `union U { … };` define a namespace type.
                    match &mut base_ty.ty {
                        AstType::Struct(sd) if sd.fields.is_some() => self.mangle_ns_type(scope, &prefix, &mut sd.name),
                        AstType::Union(ud) if ud.fields.is_some() => self.mangle_ns_type(scope, &prefix, &mut ud.name),
                        _ => {}
                    }
                    for de in &mut declarators {
                        let mangled = format!("{}__{}", prefix, de.name);
                        self.namespace_members.insert((scope.to_string(), de.name.clone()), mangled.clone());
                        de.name = mangled;
                    }
                    out.push(Decl::Var { base_ty, declarators, weak, thread_local, span });
                }
                Decl::Namespace { name: inner, decls, .. } => {
                    self.flatten_ns_into(&format!("{}::{}", scope, inner), decls, out, scoped);
                }
                // An enum is registered under a mangled name (`N__Status`) so two
                // namespaces may each define a `Status`; `N::Status` and a bare
                // `Status` inside `N` resolve to it. Structs/unions/typedefs are
                // still hoisted under their bare names.
                Decl::EnumDecl(mut ed) => {
                    self.mangle_ns_enum(scope, &prefix, &mut ed);
                    out.push(Decl::EnumDecl(ed));
                }
                // Structs, unions and typedefs are namespace members too
                // (`N::S`): two namespaces may each define an `S`.
                Decl::StructDecl(mut sd) => {
                    if sd.fields.is_some() { self.mangle_ns_type(scope, &prefix, &mut sd.name); }
                    out.push(Decl::StructDecl(sd));
                }
                Decl::UnionDecl(mut ud) => {
                    if ud.fields.is_some() { self.mangle_ns_type(scope, &prefix, &mut ud.name); }
                    out.push(Decl::UnionDecl(ud));
                }
                Decl::TypeDef { mut names, span } => {
                    for (n, qt) in names.iter_mut() {
                        match &mut qt.ty {
                            AstType::Struct(sd) if sd.fields.is_some() => self.mangle_ns_type(scope, &prefix, &mut sd.name),
                            AstType::Union(ud) if ud.fields.is_some() => self.mangle_ns_type(scope, &prefix, &mut ud.name),
                            _ => {}
                        }
                        let mut nm = Some(n.clone());
                        self.mangle_ns_type(scope, &prefix, &mut nm);
                        *n = nm.unwrap();
                    }
                    out.push(Decl::TypeDef { names, span });
                }
                other => out.push(other),
            }
        }
    }

    /// Give a namespace's struct/union/typedef its mangled registry name
    /// (`N::S` → `N__S`), registered so a bare `S` inside `N` resolves to it.
    fn mangle_ns_type(&mut self, scope: &str, prefix: &str, name: &mut Option<String>) {
        if let Some(n) = name.clone() {
            if n.contains("__") && self.namespace_types.values().any(|m| *m == n) { return; }
            let mangled = format!("{}__{}", prefix, n);
            self.namespace_types.insert((scope.to_string(), n), mangled.clone());
            *name = Some(mangled);
        }
    }

    /// Give a namespace's enum definition its mangled registry name (generic
    /// enums keep theirs: instantiation is keyed by the template name).
    fn mangle_ns_enum(&mut self, scope: &str, prefix: &str, ed: &mut EnumDef) {
        if ed.variants.is_none() || !ed.type_params.is_empty() { return; }
        if let Some(n) = ed.name.clone() {
            let mangled = format!("{}__{}", prefix, n);
            self.namespace_types.insert((scope.to_string(), n), mangled.clone());
            ed.name = Some(mangled);
        }
    }

    fn hoist_struct_methods(&mut self, tu: &mut TranslationUnit) {
        // In a module build the synthesized ctor/dtor must be EXTERNAL so an
        // importing unit can link them (a struct's `~S()` runs on the consumer's
        // `del p` / scope exit); in a plain build they stay `static` (unit-local).
        // The exported symbol is module-qualified (`{module}_{S}__ctor`) so two
        // modules that each export a struct of the same name don't collide.
        let module_name: Option<String> = tu.decls.iter().find_map(|d| match d {
            Decl::Module(name, _) => Some(name.clone()), _ => None,
        });
        let in_module = module_name.is_some();
        let mut synthesized: Vec<Decl> = Vec::new();
        for d in &tu.decls {
            for (sname, sdef) in struct_defs_with_methods(d) {
                // `struct S *self` — a bodiless reference to the owning struct.
                let self_param = |sp: &crate::lexer::Span| crate::ast::Param {
                    name: Some("self".to_string()),
                    ty: QualType::new(AstType::Pointer {
                        base: Box::new(QualType::new(AstType::Struct(StructDef { pack: None,
                            name: Some(sname.clone()), fields: None, align: None, align_expr: None, packed: false,
                            order: crate::ast::StructOrder::Default, methods: vec![], private: false, span: sp.clone(),
                        }))),
                        quals: vec![],
                    }),
                    default: None,
                    span: sp.clone(),
                };
                // Field names, so a constructor/destructor's bare `field` reference
                // rewrites to `self->field` (implicit `self`).
                let fields: sic_ir::fast_hash::HashSet<String> = sdef.fields.iter().flatten()
                    .filter_map(|f| f.name.clone()).collect();
                for m in &sdef.methods {
                    let (mangled, params, body) = match m.kind {
                        MethodKind::Method => {
                            // A module's methods are exported under a module-qualified
                            // symbol (`{module}_{S}__{m}`, like its ctor/dtor) so a
                            // consumer's `obj.m()` can call them; a plain build keeps
                            // the unit-local `__sic_m_{S}_{m}`.
                            let mangled = match &module_name {
                                Some(md) => format!("{}_{}__{}", md, sname, m.name),
                                None => format!("__sic_m_{}_{}", sname, m.name),
                            };
                            if m.noinline { self.method_noinline.push(mangled.clone()); }
                            if m.always_inline { self.method_always_inline.push(mangled.clone()); }
                            // `clone` (sic.md §"Copying: clone") is how a copy is
                            // made — nested clones rely on its shape.
                            if m.name == "clone" && self.sic {
                                let names_s = |t: &AstType| match t {
                                    AstType::Named(n) => n == &sname,
                                    AstType::Struct(sd) => sd.name.as_deref() == Some(sname.as_str()),
                                    _ => false,
                                };
                                let self_ok = m.params.len() == 1 && matches!(&m.params[0].ty.ty,
                                    AstType::Pointer { base, .. } if names_s(&base.ty));
                                if (!names_s(&m.ret_ty.ty) || !self_ok || m.variadic) && self.method_error.is_none() {
                                    self.method_error = Some(CompileError::at(format!(
                                        "a `clone` method is `{} clone({} *self)`: it returns the copy", sname, sname),
                                        m.span.file.clone(), m.span.line, m.span.col));
                                }
                            }
                            self.struct_methods.insert((sname.clone(), m.name.clone()), mangled.clone());
                            (mangled, m.params.clone(), m.body.clone())
                        }
                        MethodKind::Ctor | MethodKind::Dtor => {
                            // Module ctor/dtor symbols are module-qualified and
                            // exported (`{module}_{S}__ctor`), unique across modules;
                            // a plain build keeps the unit-local `__sic_ctor_{S}` form.
                            let kind = if m.kind == MethodKind::Ctor { "ctor" } else { "dtor" };
                            let n = match &module_name {
                                Some(md) => format!("{}_{}__{}", md, sname, kind),
                                None => format!("__sic_{}_{}", kind, sname),
                            };
                            let mangled = n.clone();
                            if m.kind == MethodKind::Ctor {
                                self.struct_ctor.insert(sname.clone(), n);
                            } else {
                                self.struct_dtor.insert(sname.clone(), n);
                                // Record the fields the destructor `del`s — the
                                // struct's OWNED, refcounted fields — so a copy
                                // (`v = other`) retains exactly those and never a
                                // borrowed pointer field the dtor leaves alone.
                                let mut owned = Vec::new();
                                collect_deleted_fields(&m.body, &fields, &mut owned);
                                self.struct_owned_fields.insert(sname.clone(), owned);
                            }
                            // Prepend the implicit `self`, then rewrite bare field
                            // references in the body to go through it.
                            let mut params = vec![self_param(&m.span)];
                            params.extend(m.params.clone());
                            let mut body = m.body.clone();
                            rewrite_implicit_self(&mut body, &fields);
                            (mangled, params, body)
                        }
                    };
                    synthesized.push(Decl::Func {
                        name: mangled,
                        ret_ty: m.ret_ty.clone(),
                        params,
                        variadic: m.variadic,
                        type_params: Vec::new(),
                        template_src: None,
                        is_async: m.is_async,
                        body: Some(body),
                        // A module's methods and ctor/dtor are exported so consumers
                        // can link them (see `in_module`); a plain build keeps them local,
                        // and so does a module for the methods of a `private` struct,
                        // which no consumer can name (internal, they can be inlined).
                        storage: if in_module && !(sdef.private && matches!(m.kind, MethodKind::Method)) {
                            None
                        } else {
                            Some(StorageClass::Static)
                        },
                        inline: false,
                        constructor: None,
                        span: m.span.clone(),
                    });
                }
            }
        }
        tu.decls.extend(synthesized);
    }

    /// Record each function's payload-less-enum parameters and return type
    /// (sic.md §"Enums") so call sites and `return` can enforce strict enum typing.
    /// Runs after `collect_declarations` (so `c_enum_defs` is populated) and covers
    /// prototypes and definitions alike, independent of declaration order.
    fn collect_enum_signatures(&mut self, tu: &TranslationUnit) {
        for d in &tu.decls {
            if let Decl::Func { name, ret_ty, params, .. } = d {
                if let Some(en) = self.c_enum_name_of_ast(&ret_ty.ty) {
                    self.c_enum_ret.insert(name.clone(), en);
                }
                for (i, p) in params.iter().enumerate() {
                    if let Some(en) = self.c_enum_name_of_ast(&p.ty.ty) {
                        self.c_enum_param.insert((name.clone(), i), en);
                    }
                    if let Some(bf) = self.bitfield_name_of_ast(&p.ty.ty) {
                        self.bitfield_param.insert((name.clone(), i), bf);
                    }
                }
            }
        }
    }

    /// sic bitfield (sic.md §"Bitfields"): if AST type `ty` names a bitfield, its name.
    pub(crate) fn bitfield_name_of_ast(&self, ty: &crate::ast::AstType) -> Option<String> {
        use crate::ast::AstType;
        match ty {
            AstType::Bitfield(b) => Some(b.name.clone()),
            AstType::Named(n) | AstType::Builtin(n)
                if self.bitfield_defs.contains_key(&self.type_key(n)) => Some(self.type_key(n)),
            _ => None,
        }
    }

    /// sic bitfield (sic.md §"Bitfields"): record the flag set and each member's
    /// implicit constant (`1 << index`), register the type name so `Bits b;`
    /// resolves to the unsigned storage type, and index members for bare use.
    fn register_bitfield(&mut self, b: &crate::ast::BitfieldDef) -> Result<()> {
        if !self.sic { return Ok(()); }
        // Validate capacity up front (≤64 positions) — surfaces a clear error.
        let storage = types::bitfield_storage_type(b.members.len())?;
        self.bitfield_defs.insert(b.name.clone(), b.members.clone());
        for (i, m) in b.members.iter().enumerate() {
            if m == "_" { continue; } // a hole: not a named flag
            // The member's value is `1 << i`; publish it like an enum constant so
            // it folds in constant contexts, and index it for bare resolution.
            self.enum_consts.insert(m.clone(), 1i64 << i);
            self.bitfield_variant.insert(m.clone(), b.name.clone());
        }
        types::set_enum_consts(&self.enum_consts);
        // `Bits b;` (an `AstType::Named`) resolves to the storage integer.
        self.struct_types.insert(b.name.clone(), storage);
        if b.private { self.private_types.insert(b.name.clone()); }
        Ok(())
    }

    fn register_enum(&mut self, e: &EnumDef) -> Result<()> {
        // A generic enum (`enum Option<T> {…}`) is a monomorphization template,
        // not a concrete type — store it and instantiate per `Option<int>` use.
        if self.sic && !e.type_params.is_empty() {
            if let Some(name) = &e.name {
                self.generic_enum_defs.insert(name.clone(), e.clone());
            }
            return Ok(());
        }
        // The definition's integer type (width when packed, signedness), for
        // later references by tag (`sizeof(enum E)`, `enum E x;`), which carry
        // no enumerators.
        if let (Some(name), Some(_)) = (&e.name, &e.variants) {
            if !self.sic || types::tagged_enum_type(e, &self.struct_types, self.ptr_size).is_none() {
                self.struct_types.insert(format!("enum {}", name), types::enum_int_type(e));
            }
        }
        if let Some(variants) = &e.variants {
            let mut counter = 0i64;
            for v in variants {
                let val = if let Some(init) = &v.value {
                    // Use the richer size-aware evaluator so enum values built from
                    // `sizeof(T)`, `offsetof(...)` and division (e.g. QEMU's `_IOR`
                    // / register-index enums) fold instead of erroring.
                    crate::lower::types::eval_const_size(init, &self.struct_types, self.ptr_size, &self.enum_consts)
                        // Fall back to the globals-aware evaluator so enum values
                        // built from `ARRAY_SIZE(global_array)` (= sizeof of a
                        // file-scope array) also fold — e.g. e1000e's NREADOPS.
                        .or_else(|| self.eval_const_int(init))
                        .ok_or_else(|| CompileError::new(format!("enum value for '{}' is not a constant", v.name)))?
                } else {
                    counter
                };
                self.enum_consts.insert(v.name.clone(), val);
                counter = val + 1;
            }
            // Publish the updated enum constants so subsequent array dimensions
            // (`T arr[SOME_ENUM_MAX]`) fold via the scope-less `lower_type` path.
            types::set_enum_consts(&self.enum_consts);

            // sic tagged enum (sic.md §"Match"): build its `{tag,union}` struct and
            // record each variant's tag + payload type so construction, match and
            // unwrap can find them. A payload-less enum is left as a plain C enum.
            if self.sic {
                if let Some(res) = types::tagged_enum_type(e, &self.struct_types, self.ptr_size) {
                    let struct_type = res?;
                    let ename = e.name.clone().ok_or_else(|| CompileError::new(
                        "sic tagged enum with payload variants must be named".to_string()))?;
                    let mut tvars = Vec::new();
                    for v in variants {
                        let tag = *self.enum_consts.get(&v.name).unwrap();
                        let payload = match &v.payload {
                            Some(p) => Some(types::lower_type(p, &self.struct_types, self.ptr_size)?),
                            None => None,
                        };
                        tvars.push(TaggedVariant { name: v.name.clone(), tag, payload });
                        self.variant_enum.insert(v.name.clone(), ename.clone());
                    }
                    // Register the struct under the enum name so `Option a` (an
                    // `AstType::Named`) resolves to the tagged representation.
                    self.struct_types.insert(ename.clone(), struct_type.clone());
                    self.enum_defs.insert(ename.clone(), TaggedEnum {
                        name: ename, struct_type, variants: tvars,
                    });
                } else if let Some(ename) = &e.name {
                    // Payload-less named enum (a plain C enum): record its variants
                    // for `value.str` → `"vals::ONE"` (sic.md §"Match").
                    let mut vs = Vec::new();
                    // An enum from a C header `#include`d by SIC source is still C:
                    // its members stay plain integer constants (`SOCK_STREAM` for
                    // socket()'s `int`), not strict SIC members needing
                    // `__socket_type::SOCK_STREAM`.
                    let from_c_header = e.span.file.as_deref().map_or(false, |f| !f.ends_with(".sic"));
                    for v in variants {
                        let val = *self.enum_consts.get(&v.name).unwrap();
                        vs.push((v.name.clone(), val));
                        if !from_c_header {
                            self.c_enum_variant.insert(v.name.clone(), ename.clone());
                        }
                    }
                    self.c_enum_defs.insert(ename.clone(), vs);
                    if e.private { self.private_types.insert(ename.clone()); }
                    // sic: the bare enum tag is usable as a type name (`OpenMode m`);
                    // resolve it to the enum's underlying integer type.
                    if let Ok(int_ty) = lower_type(
                        &QualType::new(AstType::Enum(e.clone())), &self.struct_types, self.ptr_size) {
                        self.struct_types.entry(ename.clone()).or_insert(int_ty);
                    }
                }
            }
        }
        Ok(())
    }

    /// Instantiate every generic-enum use in the unit (sic.md §"Match"). Collects
    /// all `AstType::Generic` spellings (inner args before outer, so nested
    /// `Option<Option<int>>` register in order), then monomorphizes each.
    fn monomorphize_generics(&mut self, tu: &TranslationUnit) -> Result<()> {
        if self.generic_enum_defs.is_empty() && self.rust_generics.is_empty() { return Ok(()); }
        let mut uses: Vec<(String, Vec<QualType>)> = Vec::new();
        for d in &tu.decls { collect_generics_decl(d, &mut uses); }
        for t in &tu.expr_types { collect_generics_type(&t.ty, &mut uses); }
        // The `Task<T>` an async function returns.
        for d in &tu.decls {
            if let Decl::Func { ret_ty, is_async: true, type_params, .. } = d {
                if !type_params.is_empty() { continue; }
                if let Ok(e) = lower_type(ret_ty, &self.struct_types, self.ptr_size) {
                    self.task_of(&e);
                }
            }
        }
        for (name, args) in uses {
            if name == "Task" {
                let e = match args.first() {
                    Some(a) => lower_type(a, &self.struct_types, self.ptr_size).unwrap_or(Type::Void),
                    None => Type::Void,
                };
                self.task_of(&e);
                continue;
            }
            if name.contains("::") && self.rust_generic_of(&name).is_some() {
                self.instantiate_rust_generic(&name, &args)?;
                continue;
            }
            if self.generic_enum_defs.is_empty() { continue; }
            self.instantiate_generic_enum(&name, &args)?;
        }
        if !self.rust_instance_requests.is_empty() {
            let mut msg = String::from(RUST_INSTANCES_MARKER);
            for (dir, module, ty) in &self.rust_instance_requests {
                msg.push_str(&format!("\n{}\t{}\t{}", dir, module, ty));
            }
            return Err(CompileError::new(msg));
        }
        Ok(())
    }

    /// The module and canonical key of the Rust generic a type path names
    /// (`hashbrown::HashMap` → (`hashbrown`, `hash_map__HashMap`)).
    pub(crate) fn rust_generic_of(&self, path: &str) -> Option<(String, String, usize, usize)> {
        let (head, rest) = path.split_once("::")?;
        let key = rest.replace("::", "__");
        let (canon, n, d) = self.rust_generics.get(&(head.to_string(), key))?;
        Some((head.to_string(), canon.clone(), *n, *d))
    }

    /// The Rust spelling of a type argument of a Rust generic (`string` →
    /// `String`, a bound type → its crate path), or None when it has none.
    fn rust_spelling(&self, module: &str, t: &Type) -> Option<String> {
        Some(match t {
            Type::Bool => "bool".into(),
            Type::Float32 => "f32".into(),
            Type::Float64 => "f64".into(),
            Type::Int { bits, signed } => format!("{}{}", if *signed { "i" } else { "u" }, bits),
            t if types::is_sic_string(t) => "String".into(),
            t if types::is_u8char(t) => "char".into(),
            Type::Struct(st) => {
                let n = st.name.as_ref()?;
                // A type of the same binding: its path in the crate.
                if self.rust_instance_of.contains_key(n) || self.imported_type_names.contains(n) {
                    let _ = module;
                    n.replace("__", "::")
                } else { return None; }
            }
            _ => return None,
        })
    }

    /// `m::Generic<args…>`: the binding's instance for these arguments,
    /// registered under the generic spelling; recorded for building if the
    /// binding does not have it yet.
    fn instantiate_rust_generic(&mut self, name: &str, args: &[QualType]) -> Result<()> {
        let (module, canon, n, d) = self.rust_generic_of(name).unwrap();
        let mut arg_tys = Vec::new();
        for a in args { arg_tys.push(types::lower_type(a, &self.struct_types, self.ptr_size)?); }
        let spelled = types::generic_enum_mangled(name, &arg_tys);
        if self.struct_types.contains_key(&spelled) { return Ok(()); }
        if args.len() + d < n || args.len() > n {
            return Err(CompileError::new(format!(
                "`{}` takes {} type argument(s){}, got {}", name, n - d,
                if d > 0 { format!(" (up to {})", n) } else { String::new() }, args.len())));
        }
        let mut rust_args = Vec::new();
        for t in &arg_tys {
            match self.rust_spelling(&module, t) {
                Some(r) => rust_args.push(r),
                None => return Err(CompileError::new(format!(
                    "`{}`: a type argument has no Rust equivalent (use a scalar, `string`, `u8char` or a type of `{}`)",
                    name, module))),
            }
        }
        let inst_key = format!("{}__{}", canon, rust_args_mangled(&rust_args));
        match self.struct_types.get(&inst_key).cloned() {
            Some(t) => {
                self.struct_types.insert(spelled, t);
                let shown: Vec<String> = arg_tys.iter().map(|t| {
                    if types::is_sic_string(t) { "string".into() }
                    else if types::is_u8char(t) { "u8char".into() }
                    else if let Type::Struct(StructType { name: Some(n), .. }) = t { n.replace("__", "::") }
                    else { func::type_desc(t) }
                }).collect();
                self.rust_instance_names.insert(inst_key.clone(), format!("{}<{}>", name, shown.join(", ")));
                self.rust_instance_of.insert(inst_key, (module, canon));
            }
            None => {
                let ty = format!("{}<{}>", canon.replace("__", "::"), rust_args.join(", "));
                let dir = self.imported_module_dirs.get(&module).cloned().unwrap_or_default();
                if !self.rust_instance_requests.iter().any(|(_, m, t)| *m == module && *t == ty) {
                    self.rust_instance_requests.push((dir, module, ty));
                }
            }
        }
        Ok(())
    }

    /// The `Task<elem>` handle type (sic.md §"Async"): a struct whose destructor
    /// is the task runtime's. Registers both, so the handle is owned and copied
    /// as any struct with a destructor is, and what an `await` needs to rebuild
    /// `elem` from the task's name: an `Fn<…>` closure's header struct.
    pub(crate) fn task_of(&mut self, elem: &Type) -> Type {
        let t = types::task_type(elem);
        if let Type::Pointer(inner) = elem {
            if let Type::Struct(st) = inner.as_ref() {
                if let Some(n) = &st.name {
                    if types::is_closure(elem) { self.struct_types.entry(n.clone()).or_insert_with(|| (**inner).clone()); }
                }
            }
        }
        if let Type::Struct(st) = &t {
            if let Some(n) = st.name.clone() {
                self.struct_types.entry(n.clone()).or_insert_with(|| t.clone());
                self.struct_dtor.entry(n).or_insert_with(|| types::TASK_DROP.to_string());
            }
        }
        t
    }

    /// Monomorphize `name<args…>` into a concrete tagged enum registered under its
    /// mangled name (`Option<i32>`), reusing the ordinary tagged-enum machinery.
    /// Idempotent; returns the concrete struct type.
    fn instantiate_generic_enum(&mut self, name: &str, args: &[QualType]) -> Result<Type> {
        let mut arg_tys = Vec::new();
        for a in args {
            arg_tys.push(types::lower_type(a, &self.struct_types, self.ptr_size)?);
        }
        let mangled = types::generic_enum_mangled(name, &arg_tys);
        if let Some(t) = self.struct_types.get(&mangled) { return Ok(t.clone()); }
        let template = self.generic_enum_defs.get(name).cloned().ok_or_else(|| {
            CompileError::new(format!("unknown generic enum '{}'", name))
        })?;
        if template.type_params.len() != args.len() {
            return Err(CompileError::new(format!(
                "generic enum '{}' expects {} type argument(s), got {}",
                name, template.type_params.len(), args.len())));
        }
        let mut subst: HashMap<String, AstType> = HashMap::default();
        for (p, a) in template.type_params.iter().zip(args) {
            subst.insert(p.clone(), a.ty.clone());
        }
        let variants = template.variants.as_ref().map(|vs| {
            vs.iter().map(|v| EnumVariant {
                name: v.name.clone(),
                value: v.value.clone(),
                payload: v.payload.as_ref().map(|p| QualType {
                    ty: subst_ast_type(&p.ty, &subst),
                    qualifiers: p.qualifiers.clone(),
                    storage: p.storage.clone(),
                }),
                span: v.span.clone(),
            }).collect()
        });
        let concrete = EnumDef {
            name: Some(mangled.clone()), variants, packed: template.packed,
            type_params: Vec::new(), private: template.private, span: template.span.clone(),
        };
        self.register_enum(&concrete)?;
        self.struct_types.get(&mangled).cloned().ok_or_else(|| {
            CompileError::new(format!("failed to instantiate generic enum '{}'", name))
        })
    }

    /// sic generic functions (sic.md §"Generics"): monomorphize `name<args…>` into a
    /// concrete function under its mangled name (`add$i32`) and lower it, reusing the
    /// ordinary function machinery. Idempotent; returns the mangled name.
    ///
    /// The type parameters are bound in the type table for the duration of lowering,
    /// so every `Named(T)` in the signature *and body* resolves to its concrete type
    /// with no AST rewriting. A defined placeholder is registered first so a
    /// recursive call inside the body resolves to the same symbol.
    pub fn instantiate_generic_fn(&mut self, base_name: &str, arg_tys: &[Type]) -> Result<String> {
        let decl = self.generic_fn_defs.get(base_name).cloned().ok_or_else(|| {
            CompileError::new(format!("unknown generic function '{}'", base_name))
        })?;
        let (type_params, ret_ty, params, variadic, body, is_async) = match decl {
            Decl::Func { type_params, ret_ty, params, variadic, body: Some(body), is_async, .. } =>
                (type_params, ret_ty, params, variadic, body, is_async),
            _ => return Err(CompileError::new(format!("'{}' is not a generic function", base_name))),
        };
        if type_params.len() != arg_tys.len() {
            return Err(CompileError::new(format!(
                "generic function '{}' expects {} type argument(s), got {}",
                base_name, type_params.len(), arg_tys.len())));
        }
        let mangled = types::generic_fn_mangled(base_name, arg_tys);
        if self.module.func_ref_by_name(&mangled).is_some() { return Ok(mangled); }

        // Bind each type parameter to its concrete type; save the previous binding.
        let saved: Vec<(String, Option<Type>)> = type_params.iter()
            .map(|p| (p.clone(), self.struct_types.get(p).cloned())).collect();
        for (p, t) in type_params.iter().zip(arg_tys) {
            self.struct_types.insert(p.clone(), t.clone());
        }

        let res = (|| -> Result<()> {
            // Pre-register a defined placeholder so recursion resolves to this symbol.
            let mut ir_ret = lower_type(&ret_ty, &self.struct_types, self.ptr_size)?;
            if is_async {
                ir_ret = self.task_of(&ir_ret);
            }
            let ir_params: Result<Vec<_>> = params.iter()
                .map(|p| lower_param_type(&p.ty, &self.struct_types, self.ptr_size)).collect();
            let sig = build_fn_sig(ir_ret, ir_params?, variadic, self.ptr_size);
            if self.module.func_ref_by_name(&mangled).is_none() {
                // Monomorphs are internal: each TU that needs one gets its own copy,
                // so two objects instantiating `add<i32>` don't clash at link time.
                let linkage = fn_linkage(&Some(StorageClass::Static), false, true);
                self.module.add_function(Function::new(mangled.clone(), sig, vec![], linkage));
            }
            self.lower_function(&mangled, &ret_ty, &params, variadic, &body,
                &Some(StorageClass::Static), false, None, is_async)
        })();

        // Restore the type-parameter bindings.
        for (p, old) in saved {
            match old {
                Some(t) => { self.struct_types.insert(p, t); }
                None => { self.struct_types.remove(&p); }
            }
        }
        res.map(|_| mangled)
    }

    fn lower_translation_unit(&mut self, tu: &TranslationUnit) -> Result<()> {
        // All enums are registered by now; make them available to array-size
        // folding in the global-lowering pass.
        types::set_enum_consts(&self.enum_consts);
        for decl in &tu.decls {
            self.lower_global_decl(decl)?;
        }
        Ok(())
    }

    fn lower_global_decl(&mut self, decl: &Decl) -> Result<()> {
        let (file, line, col) = decl_loc(decl);
        self.lower_global_decl_inner(decl).map_err(|e| locate_error(e, file, line, col))
    }

    /// A static assertion: an error when its condition evaluates to 0.
    /// A condition sic cannot evaluate is accepted (gaps in the constant
    /// evaluator must not reject valid code; GCC requires a constant).
    pub(crate) fn check_static_assert(&self, cond: &Expr, msg: &Option<String>, span: &crate::lexer::Span) -> Result<()> {
        if self.eval_const_int(cond) == Some(0) {
            let text = match msg {
                Some(m) => format!("static assertion failed: \"{}\"", m),
                None => "static assertion failed".to_string(),
            };
            return Err(CompileError::at(text, span.file.clone(), span.line, span.col));
        }
        Ok(())
    }

    fn lower_global_decl_inner(&mut self, decl: &Decl) -> Result<()> {
        match decl {
            Decl::StaticAssert { cond, msg, span } => self.check_static_assert(cond, msg, span)?,
            Decl::Func { name, ret_ty, params, variadic, body: Some(body), storage, inline, constructor, type_params, is_async, .. } => {
                // sic generic template: instantiated per concrete call, not here.
                if !type_params.is_empty() { return Ok(()); }
                if *inline && !self.emit_inline.contains(name) { return Ok(()); }
                self.lower_function(name, ret_ty, params, *variadic, body, storage, *inline, *constructor, *is_async)?;
            }
            Decl::Func { body: None, .. } => {
                // Already handled in collect_declarations
            }
            Decl::Var { base_ty, declarators, weak, thread_local, .. } => {
                // Check for struct/union/enum definitions within the base type
                match &base_ty.ty {
                    AstType::Struct(s) => { self.register_struct_type_from_def(s)?; }
                    AstType::Union(u)  => { self.register_union_type_from_def(u)?; }
                    AstType::Enum(e)   => { self.register_enum(e)?; }
                    _ => {}
                }
                for d in declarators {
                    self.lower_global_var(d, base_ty, *weak, *thread_local)?;
                }
            }
            Decl::TypeDef { names, .. } => {
                for (name, ty) in names {
                    if let Ok(ir_ty) = lower_type(ty, &self.struct_types, self.ptr_size) {
                        // Also register named struct/union by their own name
                        match &ty.ty {
                            AstType::Struct(s) if s.name.is_some() && s.fields.is_some() => {
                                self.struct_types.insert(s.name.clone().unwrap(), ir_ty.clone());
                            }
                            AstType::Union(u) if u.name.is_some() && u.fields.is_some() => {
                                self.struct_types.insert(u.name.clone().unwrap(), ir_ty.clone());
                            }
                            AstType::Enum(e) => { self.register_enum(e)?; }
                            _ => {}
                        }
                        ckind::note_typedef(name, &ty.ty);
                        self.register_type_name(name.clone(), ir_ty);
                    }
                }
            }
            Decl::StructDecl(s) => { self.register_struct_type_from_def(s)?; }
            Decl::UnionDecl(u)  => { self.register_union_type_from_def(u)?; }
            Decl::EnumDecl(e)   => { self.register_enum(e)?; }
            Decl::ExprStmt(_, _) => {
                // Top-level expression statements — deferred to fake_main synthesis
            }
            // `module x;` handled in collect_declarations; `import` in a later pass.
            Decl::Module(_, _) | Decl::Import { .. } => {}
            // Namespaces are flattened away before lowering (see flatten_namespaces).
            Decl::Namespace { .. } => {}
        }
        Ok(())
    }

    /// Record a `section("…")` placement for global symbol `sym`.
    fn note_data_section(&mut self, sym: &str, d: &Declarator) {
        if let Some(sec) = &d.section {
            if !self.module.data_sections.iter().any(|(g, _)| g == sym) {
                self.module.data_sections.push((sym.to_string(), sec.clone()));
            }
        }
    }

    /// The alignment a variable's declaration asks for: `_Alignas`, `aligned`, or
    /// its typedef's; a typedef's may be below the natural one.
    pub(crate) fn decl_align(&self, d: &Declarator, base_ty: &QualType) -> Result<Option<u32>> {
        let alignas = base_ty.qualifiers.iter().find_map(|q| match q {
            crate::ast::TypeQual::Align(n) => Some(*n),
            _ => None,
        });
        let attr = types::attr_align(d.align, &d.align_expr, &self.struct_types, self.ptr_size)?;
        Ok(attr.max(alignas).max(types::type_align_of(&d.ty, &self.struct_types, self.ptr_size)?))
    }

    fn lower_global_var(&mut self, d: &Declarator, base_ty: &QualType, weak: bool, thread_local: bool) -> Result<()> {
        if let Some(a) = self.decl_align(d, base_ty)? { types::note_global_align(&d.name, a); }
        // A weak declaration makes the symbol weak for good.
        let weak = weak || self.weak_vars.contains(&d.name);
        if weak && !self.weak_vars.contains(&d.name) { self.weak_vars.push(d.name.clone()); }
        // A global register variable (`register T x asm("rsp")`, GNU C) is the
        // register itself: no storage. sic emitted it as data, which every
        // object defined (Linux's vDSO: "multiple definition of
        // current_stack_pointer").
        // (`reg_vars` holds only `register`-class declarations.)
        if let Some(reg) = self.reg_vars.get(&d.name).cloned() {
            let ty = lower_type(&d.ty, &self.struct_types, self.ptr_size)?;
            self.global_reg_vars.insert(d.name.clone(), (ty, reg));
            return Ok(());
        }
        self.note_data_section(&d.name, d);
        self.global_qtypes.insert(d.name.clone(), d.ty.clone());
        // sic strict mode (sic.md §"Strict mode"): a strict file's globals are
        // immutable unless `mut`.
        if self.sic && d.span.file.as_deref().map_or(false, |f| self.strict_files.contains(f))
            && !strict::qt_is_mut(&d.ty) && !matches!(d.ty.ty, AstType::Function { .. })
        {
            self.immutable_globals.insert(d.name.clone());
        }
        // `typeof(name)` of a known function or global (Linux's EXPORT_SYMBOL:
        // `extern typeof(sym) sym;`) has that symbol's type.
        let known = match &d.ty.ty {
            AstType::Typeof(e) => match &e.kind {
                ExprKind::Ident(n) => match self.module.func_ref_by_name(n) {
                    Some(f) => Some(Type::Function(Box::new(self.module.func_sig(f).clone()))),
                    None => self.globals_map.get(n).map(|(t, _)| t.clone()),
                },
                _ => None,
            },
            _ => None,
        };
        let mut ir_ty = match known {
            Some(t) => t,
            None => lower_type(&d.ty, &self.struct_types, self.ptr_size)?,
        };
        // sic module-level lambda (sic.md §"Lambdas"): a captureless lambda at file
        // scope initializes a function pointer with the lifted function's address.
        // A capturing closure needs a runtime environment, so it can't const-init a
        // global — define it inside a function (or export a function) instead.
        if self.sic {
            if let Some(Initializer::Expr(e)) = &d.init {
                if let crate::ast::ExprKind::Lambda { captures, params, ret, body } = &e.kind {
                    if !captures.is_empty() {
                        return Err(CompileError::at(
                            "a capturing closure cannot initialize a module-level global — \
                             define it inside a function, or export a function instead".to_string(),
                            d.span.file.clone(), d.span.line, d.span.col));
                    }
                    // Infer the function-pointer type for an inferred (`auto`) global.
                    if matches!(d.ty.ty, AstType::Auto) || matches!(base_ty.storage, Some(StorageClass::Auto)) {
                        ir_ty = self.lambda_type_global(captures, params, ret, body, &d.span)?;
                    }
                }
            }
        }
        // sic `atomic` global (sic.md §"Atomics"): record it so accesses lower to
        // atomic ops (top-level qualifier only — see lower_local_decl).
        if self.sic && d.ty.qualifiers.contains(&crate::ast::TypeQual::Atomic) {
            func::FuncCtx::check_atomic_type(&ir_ty, &d.span)?;
            self.atomic_globals.insert(d.name.clone());
        }
        // An array dimension that `lower_type` couldn't fold (it has no global
        // symbol table) is re-evaluated with the global-aware evaluator, so
        // `T a[ARRAY_SIZE(g)]` — `sizeof(g)/sizeof(g[0])` over another global —
        // gets its real length instead of 0. QEMU's tcg.c sizes
        // `all_cts[ARRAY_SIZE(constraint_sets)][...]` this way; a 0 made the
        // array 1 byte and process_constraint_sets scribbled over neighbours.
        self.resolve_global_array_dims(&mut ir_ty, &d.ty.ty);
        // Reject a designated initializer naming a field the aggregate lacks
        // (`File g = { .id = 0 }` where `File` has no `id`). The runtime/local path
        // catches this in `resolve_init_target`; the const-serialization path used
        // for globals otherwise silently drops the element.
        if let Some(init) = &d.init { self.check_init_fields(&ir_ty, init)?; }
        // A declaration whose type is a function (e.g. `static Handler foo;` where
        // `Handler` is a function typedef) is a function prototype, not a variable.
        // Register it as an extern function so the real definition can supply it.
        if let Type::Function(ft) = &ir_ty {
            if self.module.func_ref_by_name(&d.name).is_none() {
                self.module.add_extern(ExternFunc { name: d.name.clone(), sig: (**ft).clone() });
            }
            return Ok(());
        }
        // Reserve the global's ref and register it BEFORE building the
        // initializer, so a self-referential static initializer resolves — e.g.
        // QEMU's `QTAILQ_HEAD_INITIALIZER(list)` sets `list.tqh_circ.tql_prev =
        // &list.tqh_circ`. Without this the self-pointer serializes to NULL and
        // the first list insert dereferences it (SIGSEGV).
        if !self.globals_map.contains_key(&d.name) {
            let placeholder_linkage = match base_ty.storage {
                Some(StorageClass::Static) => Linkage::Internal,
                Some(StorageClass::Extern) => Linkage::Import,
                _ if weak => Linkage::Weak,
                _ => Linkage::External,
            };
            let g = Global {
                name: d.name.clone(), ty: ir_ty.clone(), init: None,
                linkage: placeholder_linkage, constant: type_is_const(&d.ty),
                thread_local, align: None,
            };
            let gref = self.module.add_global(g);
            self.globals_map.insert(d.name.clone(), (ir_ty.clone(), gref));
        }
        self.global_init_unserializable = false;
        let declared_ty = ir_ty.clone();
        let init = self.build_global_init(d, &mut ir_ty);
        self.check_global_init(d)?;
        // A struct whose flexible array member is initialized gets larger
        // STORAGE (`ir_ty`), but the object's type — what `sizeof` and member
        // access see — stays the declared struct (C 6.7.2.1p18).
        let map_ty = if matches!(declared_ty, Type::Struct(_)) && declared_ty != ir_ty {
            declared_ty.clone()
        } else {
            ir_ty.clone()
        };
        // A `const` integer global with a folded constant value is itself a usable
        // compile-time constant: record name→value so a LATER constant initializer
        // or constant context can reference it (`const u32 SIZE = 1<<24; const u32
        // MASK = SIZE - 1;`). Without this the reference failed to fold and the
        // dependent global was silently left zero. Reuses `enum_consts`, which the
        // constant evaluators already consult for a bare identifier.
        if type_is_const(&d.ty) && matches!(&ir_ty, Type::Int { .. } | Type::Bool) {
            if let Some(Constant::Int(v)) = &init {
                self.enum_consts.entry(d.name.clone()).or_insert(*v);
                // Reads of it fold to the value (an immediate, not a load from
                // memory in every loop iteration — `const i64 N` in a loop bound).
                // Not for a volatile, weak (overridable at link time) or
                // thread-local global. Keyed by the global, not the name, so a
                // same-named static local is unaffected.
                let volatile = d.ty.qualifiers.contains(&crate::ast::TypeQual::Volatile);
                if !volatile && !weak && !thread_local {
                    if let Some((_, gref)) = self.globals_map.get(&d.name) {
                        self.const_global_vals.insert(gref.0, *v);
                    }
                }
            }
        }
        // If already declared, a definition must upgrade a prior `extern`
        // declaration — otherwise the definition is dropped and the symbol left
        // undefined at link time. This covers both a real initializer (`extern
        // const T arr[];` then `const T arr[] = {...}`) and a *tentative*
        // definition — a non-`extern` file-scope declaration with no initializer
        // (`extern int g;` from a header, then `int g;` in the .c), which C makes
        // a zero-initialized (bss) definition. QEMU's `error_abort`,
        // `trace_events_enabled_count`, etc. are declared exactly this way.
        let new_is_definition =
            init.is_some() || !matches!(base_ty.storage, Some(StorageClass::Extern));
        if let Some((_, gref)) = self.globals_map.get(&d.name).cloned() {
            let existing = &self.module.globals[gref.0 as usize];
            let existing_is_decl = existing.init.is_none() || existing.linkage == Linkage::Import;
            if new_is_definition && existing_is_decl {
                let new_linkage = match base_ty.storage {
                    Some(StorageClass::Static) => Linkage::Internal,
                    _ if weak => Linkage::Weak,
                    _ => Linkage::External,
                };
                let constant = type_is_const(&d.ty);
                // If the prior declaration carried a larger explicit array size
                // (e.g. `extern T a[N];` then a sparse `T a[] = { [i]=... }`), keep
                // the larger so every valid index stays in bounds.
                if let (Type::Array { len: nl, .. }, Type::Array { len: el, .. }) =
                    (&mut ir_ty, &existing.ty)
                {
                    if *el > *nl { *nl = *el; }
                }
                let g = &mut self.module.globals[gref.0 as usize];
                g.ty = ir_ty.clone();
                g.init = init;
                g.linkage = new_linkage;
                g.constant = constant;
                let map_ty = if matches!(ir_ty, Type::Array { .. }) { ir_ty } else { map_ty };
                self.globals_map.insert(d.name.clone(), (map_ty, gref));
            }
            return Ok(());
        }
        let linkage = match base_ty.storage {
            Some(StorageClass::Static) => Linkage::Internal,
            // `extern T x;` with no initializer is a pure declaration: the
            // object lives in another translation unit (e.g. libc's `stdout`).
            // Emit it as an import so we don't shadow it with a zero definition.
            Some(StorageClass::Extern) if init.is_none() => Linkage::Import,
            // A `__attribute__((weak))` definition merges with duplicates across
            // objects (e.g. QEMU's `global_qtest` in libqtest-single.h, included
            // by every qtest binary's translation units).
            _ if weak => Linkage::Weak,
            Some(StorageClass::Extern) => Linkage::External,
            _ => Linkage::External,
        };
        let ty_for_map = map_ty;
        let g = Global { name: d.name.clone(), ty: ir_ty, init, linkage, constant: type_is_const(&d.ty), thread_local, align: None };
        let gref = self.module.add_global(g);
        self.globals_map.insert(d.name.clone(), (ty_for_map, gref));
        Ok(())
    }

    /// Create an internal global backing a function-scope `static` local, and
    /// return its type and ref. Uses the same constant-initializer serialization
    /// as file-scope globals; the caller binds the local name to this global.
    fn add_static_local_global(&mut self, name: String, d: &Declarator, mut ir_ty: Type, thread_local: bool) -> Result<(Type, GlobalRef)> {
        self.note_data_section(&name, d);
        // Reserved first: the initializer may name the variable itself.
        let gref = self.module.add_global(Global { name: name.clone(), ty: ir_ty.clone(), init: None,
            linkage: Linkage::Internal, constant: type_is_const(&d.ty), thread_local, align: None });
        self.scoped_statics.insert(d.name.clone(), (ir_ty.clone(), gref));
        self.global_init_unserializable = false;
        let declared_ty = ir_ty.clone();
        let init = self.build_global_init(d, &mut ir_ty);
        self.check_global_init(d)?;
        // A struct whose flexible array member is initialized gets larger
        // STORAGE (`ir_ty`), but the object's type — what `sizeof` and member
        // access see — stays the declared struct (C 6.7.2.1p18).
        let map_ty = if matches!(declared_ty, Type::Struct(_)) && declared_ty != ir_ty {
            declared_ty.clone()
        } else {
            ir_ty.clone()
        };
        let ty_for_map = map_ty;
        let g = &mut self.module.globals[gref.0 as usize];
        g.ty = ir_ty;
        g.init = init;
        Ok((ty_for_map, gref))
    }

    /// Infer the length of an incomplete-size array from its brace initializer,
    /// honoring designated indices (`[i] = ...`, `[lo ... hi] = ...`) which can
    /// reach past the positional element count. Mirrors the C cursor semantics:
    /// an index designator sets the cursor, each element then advances it.
    /// If `ir_ty` is a struct whose last member is a flexible array (`T arr[]`,
    /// length 0) and the brace initializer supplies elements for it, replace
    /// `ir_ty` with an extended struct type whose final member is sized to the
    /// initializer's element count. Without this the object's size excludes the
    /// trailing elements and serialization writes out of bounds → the whole
    /// aggregate is zero-filled (QEMU's `QemuOptsList { ...; QemuOptDesc desc[]; }`).
    fn size_flexible_array_member(&self, ir_ty: &mut Type, items: &[InitItem]) {
        use crate::ast::Designator;
        let resolved = types::resolve_aggregate(ir_ty, &self.struct_types);
        let Type::Struct(st) = &resolved else { return };
        let Some(last_idx) = st.fields.len().checked_sub(1) else { return };
        let last_name = st.fields[last_idx].0.clone();
        if !matches!(&st.fields[last_idx].1, Type::Array { len: 0, .. }) { return; }
        // Find the initializer for the flexible member: a `.name = { ... }`
        // designator, or the positional element at the last field index.
        let flex = items.iter().enumerate().find_map(|(pos, it)| {
            match it.designators.first() {
                Some(Designator::Field(n)) if *n == last_name => Some(&it.init),
                None if pos == last_idx => Some(&it.init),
                _ => None,
            }
        });
        let Some(Initializer::List(sub)) = flex else { return };
        let n = self.infer_array_len(sub);
        if n == 0 { return; }
        let mut new_st = st.clone();
        if let Type::Array { len, .. } = &mut new_st.fields[last_idx].1 {
            *len = n;
        }
        *ir_ty = Type::Struct(new_st);
    }

    /// Walk an array type in parallel with its AST form and fill in any
    /// still-zero dimension by folding its size expression with the global-aware
    /// evaluator (`eval_const_int` resolves `sizeof(global)` via `const_expr_type`,
    /// which `lower_type`'s dimension pass — lacking the symbol table — cannot).
    fn resolve_global_array_dims(&self, ir_ty: &mut Type, ast_ty: &AstType) {
        if let (Type::Array { elem, len }, AstType::Array { base, size, .. }) = (&mut *ir_ty, ast_ty) {
            if *len == 0 {
                if let Some(sz) = size {
                    if let Some(n) = self.eval_const_int(sz) {
                        if n > 0 { *len = n as usize; }
                    }
                }
            }
            self.resolve_global_array_dims(elem, &base.ty);
        }
    }

    /// A compound literal's complete type: an implicit-length array `(T[]){…}`
    /// gets its length from the initializer — `(char[]){"abc"}` from the string
    /// (C11 6.7.9p14), otherwise from the element count/designators.
    pub(crate) fn compound_literal_type(&self, mut ir_ty: Type, items: &[InitItem]) -> Type {
        if let Type::Array { elem, len } = &mut ir_ty {
            if *len == 0 {
                *len = match string_brace_items(items).map(|e| &e.kind) {
                    Some(ExprKind::StringLit(s)) if matches!(elem.as_ref(), Type::Int { bits: 8, .. }) => s.len() + 1,
                    _ => self.infer_array_len(items),
                };
            }
        }
        ir_ty
    }

    fn infer_array_len(&self, items: &[InitItem]) -> usize {
        let mut cursor: usize = 0;
        let mut max_len: usize = 0;
        for item in items {
            match item.designators.first() {
                Some(Designator::Index(e)) => {
                    cursor = self.eval_const_int(e).unwrap_or(0).max(0) as usize;
                }
                Some(Designator::IndexRange(_, hi)) => {
                    cursor = self.eval_const_int(hi).unwrap_or(0).max(0) as usize;
                }
                // A field designator at array top level isn't valid C; treat the
                // element as positional.
                _ => {}
            }
            cursor += 1;
            max_len = max_len.max(cursor);
        }
        max_len
    }

    /// Serialize a variable's constant initializer to an IR `Constant`, adjusting
    /// `ir_ty` for inferred array lengths. Shared by file-scope globals and
    /// function-scope `static` locals.
    /// sic: a global/static initializer that could not be serialized as a
    /// constant is an error, not a silently zero-filled object. (C keeps the
    /// lenient zero-fill.)
    fn check_global_init(&mut self, d: &Declarator) -> Result<()> {
        // sic: a float or `fixed` initializer of an integer (or `bool`) global
        // is the implicit conversion `coerce` rejects in a function: it was
        // folded and truncated.
        if self.sic {
            if let (Some(Initializer::Expr(e)), Ok(target)) = (&d.init, lower_type(&d.ty, &self.struct_types, self.ptr_size)) {
                if matches!(target, Type::Int { .. } | Type::Bool) {
                    let mut f = Function::new(String::new(), FunctionType { cc: Default::default(), ret: Type::Void, params: vec![], variadic: false }, vec![], Linkage::Internal);
                    let src = func::FuncCtx::new_with_func(self, &mut f).infer_expr_type(e);
                    if let Ok(src) = src {
                        if src.is_float() || types::is_fixed(&src) {
                            let what = if src.is_float() { func::type_desc(&src) } else { "fixed".to_string() };
                            let to = func::type_desc(&target);
                            return Err(CompileError::at(format!(
                                "a `{}` value does not convert to `{}` implicitly — cast it (`({}) x`) to drop the fraction",
                                what, to, to), e.span.file.clone(), e.span.line, e.span.col));
                        }
                    }
                }
            }
        }
        let at = self.global_init_bad_element.take();
        if std::mem::take(&mut self.global_init_unserializable) {
            let sp = at.unwrap_or_else(|| d.span.clone());
            return Err(CompileError::at(
                format!("initializer of `{}` is not a compile-time constant (a global is \
                         initialized at load time; set non-constant parts at run time)", d.name),
                sp.file, sp.line, sp.col));
        }
        Ok(())
    }

    fn build_global_init(&mut self, d: &Declarator, ir_ty: &mut Type) -> Option<Constant> {
        self.in_static_init.set(true);
        let init = self.build_global_init_inner(d, ir_ty);
        self.in_static_init.set(false);
        init
    }

    fn build_global_init_inner(&mut self, d: &Declarator, ir_ty: &mut Type) -> Option<Constant> {
        // `char a[] = { "str" }` — a brace list wrapping a single string literal —
        // is equivalent to `char a[] = "str"` (C11 6.7.9p14). Rewrite to the bare
        // string initializer so it sizes/fills the array (QEMU's
        // `static const char eip_name[] = { "rip" };` otherwise came out empty).
        let target_is_char_array = matches!(&*ir_ty,
            Type::Array { elem, .. } if matches!(elem.as_ref(), Type::Int { bits: 8, .. }));
        if target_is_char_array {
            if let Some(inner) = unwrap_string_brace(d.init.as_ref()) {
                let d2 = Declarator { init: Some(Initializer::Expr(inner.clone())), ..d.clone() };
                return self.build_global_init(&d2, ir_ty);
            }
        }
        // `struct S g = (struct S){1, 2};` (parens or not): initialized as by the
        // literal's own brace list.
        if matches!(&*ir_ty, Type::Struct(_) | Type::Union(_)) && !types::is_sic_string(ir_ty) {
            if let Some(Initializer::Expr(Expr { kind: ExprKind::CompoundLiteral { init: items, .. }, .. })) = &d.init {
                let d2 = Declarator { init: Some(Initializer::List(items.clone())), ..d.clone() };
                return self.build_global_init(&d2, ir_ty);
            }
        }
        if types::is_complex(ir_ty) {
            let init = d.init.as_ref()?;
            let ty = ir_ty.clone();
            let mut buf = vec![0u8; ty.size_of(self.ptr_size) as usize];
            let mut relocs = Vec::new();
            return self.serialize_const(init, &ty, &mut buf, 0, &mut relocs).then_some(Constant::Bytes(buf));
        }
        match &d.init {
            // sic `string g = "..."` at file scope: a `{ data, size }` slice
            // descriptor — pointer reloc to the cstring + the byte length.
            Some(Initializer::Expr(e))
                if types::is_sic_string(ir_ty) && matches!(&e.kind, ExprKind::StringLit(_)) =>
            {
                let ExprKind::StringLit(s) = &e.kind else { unreachable!() };
                let len = s.len();
                let mut bytes = s.clone().into_bytes();
                bytes.push(0); // NUL terminator
                let gref = self.add_cstring_global(bytes);
                let ps = self.ptr_size as usize;
                // { char* data; usize size; usize* rc } — data reloc, size, rc=NULL.
                let mut b = vec![0u8; ps * 3];
                let size_le = (len as u64).to_le_bytes();
                b[ps..ps * 2].copy_from_slice(&size_le[..ps]);
                Some(Constant::Aggregate { bytes: b, relocs: vec![(0, RelocTarget::Global(gref, 0))] })
            }
            // `wchar_t arr[] = L"..."` / `wchar_t *p = L"..."`.
            Some(Initializer::Expr(Expr { kind: ExprKind::WideStringLit(units, p), .. })) => {
                match &mut *ir_ty {
                    Type::Array { len, .. } => {
                        if *len == 0 { *len = units.len() + 1; }
                        Some(Constant::Bytes(types::wide_string_bytes(units, *p, *len)))
                    }
                    _ => {
                        let gref = self.add_wide_string_global(units, *p);
                        Some(Constant::GlobalAddr(gref))
                    }
                }
            }
            // `char arr[] = "..."` / `char *p = "..."`.
            Some(Initializer::Expr(e)) if matches!(&e.kind, ExprKind::StringLit(_)) => {
                let ExprKind::StringLit(s) = &e.kind else { unreachable!() };
                let mut bytes = s.clone().into_bytes();
                bytes.push(0); // NUL terminator
                match &mut *ir_ty {
                    // Array target: store the bytes inline, sizing an
                    // unspecified length to fit the string.
                    Type::Array { len, .. } => {
                        if *len == 0 { *len = bytes.len(); }
                        Some(Constant::Bytes(bytes))
                    }
                    // Pointer target: emit the string as a private global and
                    // point at it.
                    _ => {
                        let gref = self.add_cstring_global(bytes);
                        Some(Constant::GlobalAddr(gref))
                    }
                }
            }
            // sic module-level captureless lambda (sic.md §"Lambdas"): lift it to a
            // function and initialize the (function-pointer) global with its address.
            Some(Initializer::Expr(e))
                if matches!(&e.kind, ExprKind::Lambda { captures, .. } if captures.is_empty()) =>
            {
                let ExprKind::Lambda { params, ret, body, .. } = &e.kind else { unreachable!() };
                let n = self.lambda_counter;
                self.lambda_counter += 1;
                let name = format!("__sic_lambda_{}", n);
                let ret_qt = ret.clone().unwrap_or_else(|| QualType::new(AstType::Auto));
                if self.lower_function(&name, &ret_qt, params, false, body,
                    &Some(StorageClass::Static), false, None, false).is_err() {
                    return None;
                }
                let fref = self.module.func_ref_by_name(&name)?;
                let ps = self.ptr_size as usize;
                Some(Constant::Aggregate { bytes: vec![0u8; ps], relocs: vec![(0, RelocTarget::Func(fref))] })
            }
            Some(Initializer::Expr(e)) => {
                // Use the fuller integer evaluator (it also folds `sizeof(expr)` /
                // `offsetof` / `alignof` against global types), so a scalar global
                // like `const unsigned n = sizeof(arr)/sizeof(arr[0]);` gets a real
                // value instead of being left undefined.
                // A floating global (`double x = 100;`, `float f = 1.0 / 3;`) takes
                // the expression's floating value — an integer constant converted,
                // not its bit pattern stored.
                // `long double x = 1.0L / 3;` exactly, as x87 arithmetic.
                if *ir_ty == Type::Float80 {
                    if let Some(x) = self.f80_operand(e) { return Some(Constant::F80(x)); }
                }
                if ir_ty.is_float() {
                    return self.eval_const_float(e).map(Constant::Float);
                }
                let value = match &*ir_ty {
                    t @ (Type::Int { .. } | Type::Bool) => self.eval_const_to_int(e, t),
                    _ => self.eval_const_int(e),
                };
                match value.ok_or(()) {
                    Ok(v) => Some(Constant::Int(v)),
                    Err(_) => {
                        // A pointer global initialized with a symbolic address:
                        // another array/function name, `&x`, or a string.
                        let wide = matches!(&*ir_ty, Type::Int { .. }) && ir_ty.size_of(self.ptr_size) == self.ptr_size as u64;
                        if matches!(&*ir_ty, Type::Pointer(_)) || wide {
                            if let Some(reloc) = self.eval_ptr_reloc(e) {
                                return match reloc {
                                    RelocTarget::Global(g, 0) if !wide => Some(Constant::GlobalAddr(g)),
                                    other => {
                                        let ps = self.ptr_size as usize;
                                        Some(Constant::Aggregate {
                                            bytes: vec![0u8; ps],
                                            relocs: vec![(0, other)],
                                        })
                                    }
                                };
                            }
                        }
                        // A floating global initializer. In SIC a decimal literal
                        // is `DecimalLit` (a `fixed`/`f64` literal carrying its
                        // digits), NOT `FloatLit` — so a `const f64 DT = 0.01;`
                        // global was left zero without this branch.
                        let float_of = |ex: &Expr| -> Option<f64> {
                            match &ex.kind {
                                ExprKind::FloatLit(f) => Some(*f),
                                ExprKind::F80Lit(x) => Some(sic_ir::f80::to_f64(x)),
                                ExprKind::DecimalLit(t) => t.parse().ok(),
                                _ => None,
                            }
                        };
                        match &e.kind {
                            ExprKind::FloatLit(_) | ExprKind::DecimalLit(_) | ExprKind::F80Lit(_) => float_of(e).map(Constant::Float),
                            ExprKind::Cast { expr: inner, .. } => float_of(inner).map(Constant::Float),
                            ExprKind::Unary { op: UnOpKind::Neg, expr: inner } =>
                                float_of(inner).map(|f| Constant::Float(-f)),
                            _ => {
                                if !self.sic {
                                    self.global_init_unserializable = true;
                                    self.global_init_bad_element = Some(e.span.clone());
                                }
                                None
                            }
                        }
                    }
                }
            }
            Some(Initializer::List(_)) => {
                // C brace elision: work on the fully braced form.
                let braced = self.brace_init(ir_ty, d.init.as_ref().unwrap(),
                    &|e, t| self.global_aggregate_value(e, t));
                let Initializer::List(items) = &braced else { unreachable!() };
                // Infer an unspecified top-level array length from the brace list.
                // Designated initializers (`[i] = ...`) can place elements past the
                // positional count, so the length is the highest index reached, not
                // just `items.len()`.
                if let Type::Array { len, .. } = &mut *ir_ty {
                    if *len == 0 { *len = self.infer_array_len(items); }
                }
                // A struct ending in a flexible array member (`T arr[];`) whose
                // initializer supplies elements grows past its declared size;
                // size the member so the buffer and emitted symbol cover them
                // (QEMU's `QemuOptsList` ends in `QemuOptDesc desc[]`).
                self.size_flexible_array_member(ir_ty, items);
                let total = ir_ty.size_of(self.ptr_size) as usize;
                let ty_snapshot = ir_ty.clone();
                let init = &braced;
                let mut buf = vec![0u8; total.max(1)];
                let mut relocs = Vec::new();
                if self.serialize_const(init, &ty_snapshot, &mut buf, 0, &mut relocs) {
                    buf.truncate(total);
                    if relocs.is_empty() {
                        Some(Constant::Bytes(buf))
                    } else {
                        Some(Constant::Aggregate { bytes: buf, relocs })
                    }
                } else {
                    // Couldn't fully serialize as a constant; zero-fill rather
                    // than emit garbage. SIC reports it (the caller errors): a
                    // silently zeroed global hid std::file's stdout fd.
                    self.global_init_unserializable = true;
                    Some(Constant::Zeroinit)
                }
            }
            _ => None,
        }
    }

    /// The value of a constant floating-point initializer: float/decimal
    /// literals, integer constant expressions (C's integer arithmetic first:
    /// `10 / 4` is 2), and `+ - * /` / unary minus / casts over them with at
    /// least one floating operand. None if not a compile-time constant.
    /// A constant expression of floating type: arithmetic on it is not integer
    /// arithmetic, so `(double)1 / 2` is 0.5.
    fn const_is_float(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::FloatLit(_) | ExprKind::DecimalLit(_) | ExprKind::F80Lit(_) => true,
            ExprKind::Cast { ty, .. } => matches!(lower_type(ty, &self.struct_types, self.ptr_size),
                Ok(Type::Float32 | Type::Float64 | Type::Float80)),
            ExprKind::Unary { op: UnOpKind::Neg, expr } => self.const_is_float(expr),
            ExprKind::BinOp { op: BinOpKind::Add | BinOpKind::Sub | BinOpKind::Mul | BinOpKind::Div, lhs, rhs } =>
                self.const_is_float(lhs) || self.const_is_float(rhs),
            ExprKind::Ternary { then, else_, .. } | ExprKind::Elvis { cond: then, else_ } =>
                self.const_is_float(then) || self.const_is_float(else_),
            _ => false,
        }
    }

    /// `e` has a floating operand anywhere, whatever its own type.
    fn const_has_float(&self, e: &Expr) -> bool {
        self.const_is_float(e) || match &e.kind {
            ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => self.const_has_float(expr),
            ExprKind::BinOp { lhs, rhs, .. } => self.const_has_float(lhs) || self.const_has_float(rhs),
            ExprKind::Ternary { cond, then, else_ } =>
                [cond, then, else_].iter().any(|x| self.const_has_float(x)),
            ExprKind::Elvis { cond, else_ } => self.const_has_float(cond) || self.const_has_float(else_),
            _ => false,
        }
    }

    /// The value of a constant complex (or real) expression as `(re, im)`.
    fn eval_const_complex(&self, e: &Expr) -> Option<(f64, f64)> {
        let finite = |(r, i): (f64, f64)| (r.is_finite() && i.is_finite()).then_some((r, i));
        match &e.kind {
            ExprKind::Call { func, args } if matches!(&func.kind, ExprKind::Ident(n) if n == "__sic_imaginary") =>
                Some((0.0, self.eval_const_float(args.first()?)?)),
            ExprKind::Call { func, args } if matches!(&func.kind, ExprKind::Ident(n) if n == "__builtin_complex") && args.len() == 2 =>
                Some((self.eval_const_float(&args[0])?, self.eval_const_float(&args[1])?)),
            ExprKind::Unary { op: UnOpKind::Neg, expr } => self.eval_const_complex(expr).map(|(r, i)| (-r, -i)),
            ExprKind::Unary { op: UnOpKind::BitNot, expr } => self.eval_const_complex(expr).map(|(r, i)| (r, -i)),
            ExprKind::Cast { ty, expr } => {
                let t = lower_type(ty, &self.struct_types, self.ptr_size).ok()?;
                let round = |v: f64, t: &Type| match t {
                    Type::Float32 => Some(v as f32 as f64),
                    Type::Float64 | Type::Float80 => Some(v),
                    Type::Int { .. } | Type::Bool => self.eval_const_float(&Expr::new(ExprKind::Cast {
                        ty: QualType::new(AstType::Lowered(t.clone())),
                        expr: Box::new(Expr::new(ExprKind::FloatLit(v), e.span.clone())) }, e.span.clone())),
                    _ => None,
                };
                let (r, i) = self.eval_const_complex(expr)?;
                match types::complex_elem(&t) {
                    Some(el) => Some((round(r, el)?, round(i, el)?)),
                    None => Some((round(r, &t)?, 0.0)),
                }
            }
            ExprKind::BinOp { op, lhs, rhs } if matches!(op, BinOpKind::Add | BinOpKind::Sub | BinOpKind::Mul | BinOpKind::Div) => {
                let ((a, b), (c, d)) = (self.eval_const_complex(lhs)?, self.eval_const_complex(rhs)?);
                if b == 0.0 && d == 0.0 { return self.eval_const_float(e).map(|v| (v, 0.0)); }
                finite(match op {
                    BinOpKind::Add => (a + c, b + d),
                    BinOpKind::Sub => (a - c, b - d),
                    // A real factor scales each part (no `0 * inf` from a zero part).
                    BinOpKind::Mul if d == 0.0 => (a * c, b * c),
                    BinOpKind::Mul if b == 0.0 => (a * c, a * d),
                    BinOpKind::Mul => (a * c - b * d, a * d + b * c),
                    BinOpKind::Div if d == 0.0 => (a / c, b / c),
                    _ => {
                        let den = c * c + d * d;
                        ((a * c + b * d) / den, (b * c - a * d) / den)
                    }
                })
            }
            _ => self.eval_const_float(e).map(|v| (v, 0.0)),
        }
    }

    fn eval_const_float(&self, e: &Expr) -> Option<f64> {
        match &e.kind {
            ExprKind::FloatLit(f) => return Some(*f),
            ExprKind::F80Lit(x) => return Some(sic_ir::f80::to_f64(x)),
            ExprKind::DecimalLit(t) => return t.parse().ok(),
            _ => {}
        }
        if let Some(v) = self.eval_const_int(e) {
            return Some(v as f64);
        }
        match &e.kind {
            ExprKind::Unary { op: UnOpKind::Neg, expr } => self.eval_const_float(expr).map(|f| -f),
            ExprKind::Cast { ty, expr } => {
                let f = self.eval_const_float(expr)?;
                match lower_type(ty, &self.struct_types, self.ptr_size).ok()? {
                    Type::Float32 => Some(f as f32 as f64),
                    Type::Float64 | Type::Float80 => Some(f),
                    Type::Int { bits, signed } if bits <= 64 => {
                        let t = f.trunc();
                        Some(if signed { t as i64 as f64 } else { t as u64 as f64 })
                    }
                    _ => None,
                }
            }
            ExprKind::BinOp { op, lhs, rhs } => {
                let (a, b) = (self.eval_const_float(lhs)?, self.eval_const_float(rhs)?);
                match op {
                    BinOpKind::Add => Some(a + b),
                    BinOpKind::Sub => Some(a - b),
                    BinOpKind::Mul => Some(a * b),
                    BinOpKind::Div => Some(a / b),
                    _ => None,
                }
            }
            ExprKind::Ternary { cond, then, else_ } =>
                self.eval_const_float(if self.const_truth(cond)? { then } else { else_ }),
            _ => None,
        }
    }

    /// `t` takes part in C brace elision: an array, or a C struct/union — not a
    /// sic built-in carried as a struct (`string`, `any`, a tagged enum, …).
    pub(crate) fn plain_aggregate(&self, t: &Type) -> bool {
        match t {
            Type::Array { .. } | Type::Union(_) => true,
            Type::Struct(st) => !(types::is_sic_string(t) || types::is_any(t) || types::is_va_array(t)
                || types::is_fixed(t) || types::is_type_info(t) || types::is_task(t)
                || types::is_tuple(t) || types::is_closure(t) || types::is_weak_ref(t) || types::is_complex(t)
                || st.name.as_ref().map_or(false, |n| self.enum_defs.contains_key(n))),
            _ => false,
        }
    }

    /// Fully brace an initializer for `ty` (C brace elision); `is_aggregate_value`
    /// says whether an expression is a whole aggregate value for its slot.
    pub(crate) fn brace_init(&self, ty: &Type, init: &Initializer,
                             is_aggregate_value: &dyn Fn(&Expr, &Type) -> bool) -> Initializer {
        let Initializer::List(items) = init else { return init.clone() };
        let plain = |t: &Type| self.plain_aggregate(t);
        let n = init_norm::InitNorm {
            named: &self.struct_types, enum_consts: &self.enum_consts,
            ptr_size: self.ptr_size,
            plain_aggregate: &plain, is_aggregate_value,
        };
        Initializer::List(n.braced(ty, items))
    }

    /// A global initializer's whole-aggregate values: a compound literal or a
    /// global aggregate variable.
    fn global_aggregate_value(&self, e: &Expr, _ty: &Type) -> bool {
        match &e.kind {
            ExprKind::CompoundLiteral { .. } => true,
            ExprKind::Ident(n) => self.globals_map.get(n)
                .map_or(false, |(t, _)| matches!(t, Type::Struct(_) | Type::Union(_) | Type::Array { .. })),
            _ => false,
        }
    }

    /// Recursively serialize `init` for a value of `ty` into `buf[base..]`,
    /// collecting pointer relocations for embedded symbol addresses. Returns
    /// false if some component isn't a translation-time constant.
    fn serialize_const(
        &mut self,
        init: &Initializer,
        ty: &Type,
        buf: &mut [u8],
        base: usize,
        relocs: &mut Vec<(usize, RelocTarget)>,
    ) -> bool {
        let ty = types::resolve_aggregate(ty, &self.struct_types);
        // sic `string` member from a literal (`{ .name = "stdout" }`): the same
        // `{ data, size, rc=NULL }` descriptor as a file-scope `string g = "…"`.
        // It used to fail serialization, and the WHOLE aggregate was zero-filled
        // (std::file's Stdout() came out with fd 0).
        if types::is_sic_string(&ty) {
            let lit = match init {
                Initializer::Expr(e) => Some(e),
                Initializer::List(items) => match items.first() {
                    Some(InitItem { init: Initializer::Expr(e), .. }) if items.len() == 1 => Some(e),
                    _ => None,
                },
            };
            let Some(ExprKind::StringLit(sv)) = lit.map(|e| &e.kind) else { return false };
            let ps = self.ptr_size as usize;
            if base + ps * 3 > buf.len() { return false; }
            let mut bytes = sv.clone().into_bytes();
            let len = bytes.len();
            bytes.push(0);
            let gref = self.add_cstring_global(bytes);
            buf[base..base + ps * 3].fill(0);
            let size_le = (len as u64).to_le_bytes();
            buf[base + ps..base + ps * 2].copy_from_slice(&size_le[..ps]);
            relocs.push((base, RelocTarget::Global(gref, 0)));
            return true;
        }
        // `_Complex T`: a constant complex expression, or `{ x }`.
        if let Some(elem) = types::complex_elem(&ty).cloned() {
            let e = match init {
                Initializer::Expr(e) => e,
                Initializer::List(items) => match items.as_slice() {
                    [] => return true,
                    [InitItem { designators, init: Initializer::Expr(e) }] if designators.is_empty() => e,
                    _ => return false,
                },
            };
            let Some((re, im)) = self.eval_const_complex(e) else { return false };
            let esz = elem.size_of(self.ptr_size) as usize;
            let part = |v: f64| if elem.is_float() { Expr::new(ExprKind::FloatLit(v), e.span.clone()) }
                else { Expr::new(ExprKind::IntLit(v as i64, true), e.span.clone()) };
            return self.serialize_scalar(&part(re), &elem, buf, base, relocs)
                && self.serialize_scalar(&part(im), &elem, buf, base + esz, relocs);
        }
        // An aggregate initialized by a compound literal of its type
        // (`struct S g = (struct S){1, 2};`, a `(struct S){…}` member value):
        // a constant when its own brace list is.
        if let Initializer::Expr(Expr { kind: ExprKind::CompoundLiteral { init: items, .. }, .. }) = init {
            if matches!(&ty, Type::Struct(_) | Type::Union(_) | Type::Array { .. }) {
                let braced = self.brace_init(&ty, &Initializer::List(items.clone()),
                    &|e, t| self.global_aggregate_value(e, t));
                return self.serialize_const(&braced, &ty, buf, base, relocs);
            }
        }
        match &ty {
            Type::Struct(_) | Type::Union(_) | Type::Array { .. } => {
                // `wchar_t arr[N] = L"..."` inside a larger aggregate.
                if let (Type::Array { len, .. }, Initializer::Expr(Expr { kind: ExprKind::WideStringLit(units, p), .. })) = (&ty, init) {
                    let bytes = types::wide_string_bytes(units, *p, *len);
                    let n = bytes.len().min(buf.len().saturating_sub(base));
                    buf[base..base + n].copy_from_slice(&bytes[..n]);
                    return true;
                }
                // `char arr[] = "..."` inside a larger aggregate.
                if let (Type::Array { elem, .. }, Initializer::Expr(e)) = (&ty, init) {
                    if let ExprKind::StringLit(s) = &e.kind {
                        if elem.size_of(self.ptr_size) == 1 {
                            let mut bytes = s.clone().into_bytes();
                            bytes.push(0);
                            let n = bytes.len().min(buf.len().saturating_sub(base));
                            buf[base..base + n].copy_from_slice(&bytes[..n]);
                            return true;
                        }
                    }
                    return false;
                }
                let Initializer::List(items) = init else { return false };
                let items = expand_init_ranges(items, &self.enum_consts, &self.struct_types, self.ptr_size);
                let mut cursor = 0usize;
                for item in &items {
                    let (target, next) =
                        self.designated_const_target(&ty, &item.designators, cursor, base);
                    if let Some((off, leaf, bf)) = target {
                        if let Some(bf) = bf {
                            // Bit-field member: pack (RMW) so neighbours sharing
                            // the storage unit survive.
                            let e = match &item.init {
                                Initializer::Expr(e) => e,
                                Initializer::List(its) => match its.first() {
                                    Some(InitItem { init: Initializer::Expr(e), .. }) => e,
                                    _ => return false,
                                },
                            };
                            if !self.serialize_bitfield(e, &leaf, bf, buf, off) {
                                return false;
                            }
                        } else if !self.serialize_const(&item.init, &leaf, buf, off, relocs) {
                            return false;
                        }
                    }
                    cursor = next;
                }
                true
            }
            _ => {
                // Scalar leaf. A braced scalar (`{ x }`) is also accepted.
                let e = match init {
                    Initializer::Expr(e) => e,
                    Initializer::List(items) => match items.first() {
                        Some(InitItem { init: Initializer::Expr(e), .. }) => e,
                        _ => return false,
                    },
                };
                let ok = self.serialize_scalar(e, &ty, buf, base, relocs);
                if !ok && self.global_init_bad_element.is_none() { self.global_init_bad_element = Some(e.span.clone()); }
                ok
            }
        }
    }

    /// Validate that every `.field` designator in a brace initializer names a real
    /// field of the aggregate being initialized (recursively). Positional and
    /// `[index]` elements are not name-checked here; only unknown *named* fields are
    /// rejected. Best-effort on positional descent — when the member type can't be
    /// pinned down it simply doesn't recurse (never a false error).
    fn check_init_fields(&self, ty: &Type, init: &Initializer) -> Result<()> {
        use crate::ast::Designator;
        let Initializer::List(items) = init else { return Ok(()); };
        let rty = types::resolve_aggregate(ty, &self.struct_types);
        if !matches!(&rty, Type::Struct(_) | Type::Union(_) | Type::Array { .. }) { return Ok(()); }
        let agg_name = |t: &Type| match t {
            Type::Struct(st) => st.name.clone().unwrap_or_else(|| "struct".into()),
            Type::Union(u) => u.name.clone().unwrap_or_else(|| "union".into()),
            _ => "aggregate".into(),
        };
        let mut cursor = 0usize;
        for item in items {
            let mut cur_ty = rty.clone();
            let mut known = true;
            for d in &item.designators {
                match d {
                    Designator::Field(name) => {
                        match crate::lower::expr::resolve_field_access(&cur_ty, name, self.ptr_size, &self.struct_types) {
                            Some((_, fty, _)) => cur_ty = types::resolve_aggregate(&fty, &self.struct_types),
                            None => return Err(CompileError::new(format!("'{}' has no field '{}'", agg_name(&cur_ty), name))),
                        }
                    }
                    Designator::Index(_) | Designator::IndexRange(..) => {
                        match &cur_ty { Type::Array { elem, .. } => cur_ty = types::resolve_aggregate(elem, &self.struct_types), _ => { known = false; break; } }
                    }
                }
            }
            if item.designators.is_empty() {
                cur_ty = match &rty {
                    Type::Struct(st) => match st.fields.get(cursor) { Some((_, ft)) => types::resolve_aggregate(ft, &self.struct_types), None => { known = false; rty.clone() } },
                    Type::Array { elem, .. } => types::resolve_aggregate(elem, &self.struct_types),
                    Type::Union(u) => match u.fields.first() { Some((_, ft)) => types::resolve_aggregate(ft, &self.struct_types), None => { known = false; rty.clone() } },
                    _ => { known = false; rty.clone() }
                };
            }
            cursor += 1;
            if known { self.check_init_fields(&cur_ty, &item.init)?; }
        }
        Ok(())
    }

    /// Resolve a global brace-list element's byte offset, leaf type and the next
    /// positional cursor — the constant-serialization analogue of
    /// `resolve_init_target`. Handles designators (including chained ones) and
    /// anonymous members.
    fn designated_const_target(&self, agg: &Type, designators: &[crate::ast::Designator], cursor: usize, base: usize)
        -> (Option<(usize, Type, Option<crate::lower::expr::BitField>)>, usize)
    {
        use crate::ast::Designator;
        type Tgt = (usize, Type, Option<crate::lower::expr::BitField>);
        let member_at = |me: &Self, agg: &Type, idx: usize, base: usize| -> Option<Tgt> {
            let r = types::resolve_aggregate(agg, &me.struct_types);
            match &r {
                Type::Struct(st) => {
                    let fty = st.fields.get(idx)?.1.clone();
                    if let Some(Some(width)) = st.bitfields.get(idx).copied() {
                        let (offs, bit_offs, _) = st.layout_full(me.ptr_size);
                        let bf = crate::lower::expr::BitField::new(*bit_offs.get(idx).unwrap_or(&0), width, fty.is_signed());
                        return Some((base + *offs.get(idx).unwrap_or(&0) as usize, fty, Some(bf)));
                    }
                    Some((base + st.field_offset(idx, me.ptr_size) as usize, fty, None))
                }
                Type::Union(u) => Some((base, u.fields.get(idx)?.1.clone(), None)),
                Type::Array { elem, len } => {
                    if *len > 0 && idx >= *len { return None; }
                    Some((base + idx * elem.size_of(me.ptr_size) as usize, (**elem).clone(), None))
                }
                _ => None,
            }
        };
        let (first, top_index) = match designators.first() {
            Some(Designator::Field(name)) => {
                match crate::lower::expr::resolve_field_access(agg, name, self.ptr_size, &self.struct_types) {
                    Some((foff, fty, bf)) => (Some((base + foff as usize, fty, bf)),
                                             crate::lower::func::top_field_index(agg, name, &self.struct_types)),
                    None => return (None, cursor + 1),
                }
            }
            Some(Designator::Index(e)) => {
                let i = self.eval_const_int(e).unwrap_or(0).max(0) as usize;
                (member_at(self, agg, i, base), i)
            }
            Some(Designator::IndexRange(..)) => unreachable!("ranges expanded before resolution"),
            None => (member_at(self, agg, cursor, base), cursor),
        };
        let Some((mut off, mut cur_ty, mut bf)) = first else { return (None, top_index + 1); };
        let rest = if designators.is_empty() { &designators[..] } else { &designators[1..] };
        for d in rest {
            match d {
                Designator::Field(name) => {
                    match crate::lower::expr::resolve_field_access(&cur_ty, name, self.ptr_size, &self.struct_types) {
                        Some((foff, fty, sub_bf)) => { off += foff as usize; cur_ty = fty; bf = sub_bf; }
                        None => return (None, top_index + 1),
                    }
                }
                Designator::Index(e) => {
                    let i = self.eval_const_int(e).unwrap_or(0).max(0) as usize;
                    let Some((o, t, sub_bf)) = member_at(self, &cur_ty, i, off) else { return (None, top_index + 1); };
                    off = o; cur_ty = t; bf = sub_bf;
                }
                Designator::IndexRange(..) => return (None, top_index + 1),
            }
        }
        (Some((off, cur_ty, bf)), top_index + 1)
    }

    /// Pack a bit-field's constant value into `buf` at byte offset `base` (the
    /// storage unit), read-modify-write so neighbouring bit-fields are preserved.
    fn serialize_bitfield(&mut self, e: &Expr, ty: &Type, bf: crate::lower::expr::BitField, buf: &mut [u8], base: usize) -> bool {
        let mut size = ty.size_of(self.ptr_size) as usize;
        // A straddling packed bit-field covers more bytes than its type.
        if let Some(n) = bf.straddle_bytes(size as u32 * 8) { size = n as usize; }
        // In a packed struct the storage unit may reach past the object: only the
        // bytes holding the field are written.
        let bits = bf.bit_offset as usize + bf.width as usize;
        size = size.min(bits.div_ceil(8));
        if size == 0 || size > 8 || base + size > buf.len() { return false; }
        let v = match self.eval_const_to_int(e, ty) {
            Some(v) => v as u64,
            None => {
                if self.global_init_bad_element.is_none() { self.global_init_bad_element = Some(e.span.clone()); }
                return false;
            }
        };
        let field_mask: u64 = if bf.width >= 64 { !0 } else { (1u64 << bf.width) - 1 };
        let mut cur: u64 = 0;
        for i in 0..size { cur |= (buf[base + i] as u64) << (8 * i); }
        cur &= !(field_mask << bf.bit_offset);
        cur |= (v & field_mask) << bf.bit_offset;
        for i in 0..size { buf[base + i] = (cur >> (8 * i)) as u8; }
        true
    }

    /// Serialize a scalar constant expression into `buf[base..base+size]`.
    fn serialize_scalar(
        &mut self,
        e: &Expr,
        ty: &Type,
        buf: &mut [u8],
        base: usize,
        relocs: &mut Vec<(usize, RelocTarget)>,
    ) -> bool {
        let size = ty.size_of(self.ptr_size) as usize;
        if size == 0 || base + size > buf.len() { return false; }
        match ty {
            Type::Float32 => match self.eval_const_float(e) {
                Some(f) => { buf[base..base + 4].copy_from_slice(&(f as f32).to_le_bytes()); true }
                None => false,
            },
            Type::Float64 => match self.eval_const_float(e) {
                Some(f) => { buf[base..base + 8].copy_from_slice(&f.to_le_bytes()); true }
                None => false,
            },
            // `long double`: the x87 80-bit image (sic_ir::f80).
            Type::Float80 => match self.f80_operand(e).or_else(|| self.eval_const_float(e).map(sic_ir::f80::from_f64)) {
                Some(x) => { buf[base..base + 16].copy_from_slice(&sic_ir::f80::image(&x)); true }
                None => false,
            },
            Type::Pointer(_) => {
                if let Some(reloc) = self.eval_ptr_reloc(e) {
                    relocs.push((base, reloc));
                    return true;
                }
                // NULL or an integer cast to a pointer.
                match self.eval_const_int(e) {
                    Some(v) => { buf[base..base + size].copy_from_slice(&v.to_le_bytes()[..size]); true }
                    None => false,
                }
            }
            _ => {
                // An address in an integer as wide as a pointer: `(unsigned
                // long)&x`, which the linker fills in like a pointer (Linux's
                // `INIT_THREAD`, `.sp = (unsigned long)&__top_init_kernel_stack`).
                if size == self.ptr_size as usize {
                    if let Some(reloc) = self.eval_ptr_reloc(e) {
                        relocs.push((base, reloc));
                        return true;
                    }
                }
                match self.eval_const_to_int(e, ty) {
                    Some(v) => { buf[base..base + size].copy_from_slice(&v.to_le_bytes()[..size]); true }
                    None => false,
                }
            }
        }
    }

    /// The value of a constant arithmetic expression for an object of the integer
    /// type `ty`: a floating one converts, truncating (`int t = 96.0 / 4;`).
    fn eval_const_to_int(&self, e: &Expr, ty: &Type) -> Option<i64> {
        self.eval_const_int(e).or_else(|| Some(float_to_int(self.eval_const_float(e)?, ty)))
    }

    /// Evaluate a constant integer expression, extending [`eval_const_expr`] with
    /// type-dependent operators (`sizeof`) that need the type table. Recurses so
    /// `sizeof(T)` nested in arithmetic still folds.
    /// A `long double` constant expression, exactly as x87 arithmetic computes
    /// it (sic_ir::f80): literals, negation, conversions to `long double` and
    /// `+ - * /`. None for anything else, or an infinite or NaN step; the caller
    /// then evaluates it as a double.
    fn const_f80(&self, e: &Expr) -> Option<sic_ir::f80::F80> {
        use sic_ir::f80;
        match &e.kind {
            ExprKind::F80Lit(x) => Some(*x),
            ExprKind::Unary { op: UnOpKind::Neg, expr } if is_f80_expr(expr) =>
                self.const_f80(expr).map(|mut x| { x[9] ^= 0x80; x }),
            ExprKind::Cast { ty, expr } if matches!(ty.ty, AstType::LongDouble) => self.f80_operand(expr),
            ExprKind::BinOp { op, lhs, rhs } if is_f80_expr(e) => {
                let (a, b) = (self.f80_operand(lhs)?, self.f80_operand(rhs)?);
                match op {
                    BinOpKind::Add => f80::add(&a, &b),
                    BinOpKind::Sub => f80::sub(&a, &b),
                    BinOpKind::Mul => f80::mul(&a, &b),
                    _ => f80::div(&a, &b),
                }
            }
            _ => None,
        }
    }

    /// An operand converted to `long double`: exact for an integer, a double's
    /// value for a `double` expression (evaluated as C does, in double).
    fn f80_operand(&self, e: &Expr) -> Option<sic_ir::f80::F80> {
        if is_f80_expr(e) { return self.const_f80(e); }
        if self.const_is_float(e) { return self.eval_const_float(e).map(sic_ir::f80::from_f64); }
        // An unsigned 64-bit value past `i64::MAX` comes back negative.
        let unsigned = match &e.kind {
            ExprKind::UIntLit(..) => true,
            ExprKind::Cast { ty, .. } => matches!(lower_type(ty, &self.struct_types, self.ptr_size),
                Ok(Type::Int { signed: false, .. })),
            _ => false,
        };
        self.eval_const_int(e).map(|v| sic_ir::f80::from_i128(if unsigned { v as u64 as i128 } else { v as i128 }))
    }

    fn eval_const_int(&self, e: &Expr) -> Option<i64> {
        if self.const_is_float(e) { return None; }
        // A cast to a narrower integer type truncates to that width and re-signs.
        // Handle it before the type-blind `eval_const_expr`, so `(uint32_t)-1`
        // folds to 0xFFFFFFFF instead of a 64-bit -1 — QEMU's DEFINE_PROP_UNSIGNED
        // stores `.defval.u = (uint32_t)_defval`, and a 0xFFFFFFFFFFFFFFFF default
        // (guest-phys-bits = -1) then failed QAPI's uint32 range check at boot.
        if let ExprKind::Cast { ty, expr } = &e.kind {
            let target = lower_type(ty, &self.struct_types, self.ptr_size);
            let inner = match (self.eval_const_int(expr), &target) {
                (Some(v), _) => v,
                (None, Ok(t @ (Type::Int { .. } | Type::Bool))) => float_to_int(self.eval_const_float(expr)?, t),
                (None, _) => return None,
            };
            return Some(match target {
                Ok(t) => apply_int_cast(inner, &t),
                Err(_) => inner,
            });
        }
        // The plain evaluators know no floating point: `(double)1 / 2 > 0`.
        let float = self.const_has_float(e);
        if let (false, Ok(v)) = (float, eval_const_expr(e, &self.enum_consts)) {
            return Some(v);
        }
        match &e.kind {
            // The selected association: a null handler in Linux's device attributes.
            ExprKind::Generic { controlling, assocs } => {
                let idx = self.select_generic_const(controlling, assocs)?;
                self.eval_const_int(&assocs[idx].1)
            }
            ExprKind::Ternary { cond, then, else_ } | ExprKind::ChooseExpr { cond, then, else_ } =>
                self.eval_const_int(if self.const_truth(cond)? { then } else { else_ }),
            ExprKind::TypesCompatible(..) =>
                types::eval_const_size(e, &self.struct_types, self.ptr_size, &self.enum_consts),
            // A builtin of what only this evaluator can fold (Linux's
            // `__builtin_ctzll(mask)`, the mask built with sizeof and casts).
            ExprKind::Call { func, args } => {
                let args = args.iter().map(|a| Some(Expr::new(ExprKind::IntLit(self.eval_const_int(a)?, true), a.span.clone())))
                    .collect::<Option<Vec<_>>>()?;
                let call = Expr::new(ExprKind::Call { func: func.clone(), args }, e.span.clone());
                eval_const_expr(&call, &self.enum_consts).ok()
            }
            // The address of a constant lvalue: `&((struct s *)0)->f[i]`, `&*(T *)0`.
            ExprKind::Unary { op: UnOpKind::Addr, expr } => self.const_lvalue(expr).map(|(a, _)| a),
            ExprKind::SizeofType(qt) => {
                lower_type(qt, &self.struct_types, self.ptr_size).ok()
                    .map(|t| t.size_of(self.ptr_size) as i64)
            }
            // `__alignof__(T)` / `_Alignof(T)` in a static initializer — e.g.
            // QEMU's OBJECT_DEFINE_TYPE `.instance_align = __alignof__(T)`. Without
            // this the field failed to fold and the WHOLE TypeInfo aggregate was
            // zero-filled, so `type_register_static` saw a NULL `.parent`.
            ExprKind::AlignofType(qt) => {
                lower_type(qt, &self.struct_types, self.ptr_size).ok()
                    .map(|t| t.align_of(self.ptr_size) as i64)
            }
            // `sizeof(expr)` — notably `ARRAY_SIZE(global_array)` in static
            // initializers, which needs the operand's (global) type.
            ExprKind::SizeofExpr(inner) => self.const_expr_type(inner)
                .map(|t| types::resolve_elements(&t, &self.struct_types).size_of(self.ptr_size) as i64),
            ExprKind::AlignofExpr(inner) => self.const_expr_type(inner)
                .map(|t| types::resolve_elements(&t, &self.struct_types).align_of(self.ptr_size) as i64),
            // `offsetof(...)` — so `offsetofend` (= offsetof + sizeof(member)) and
            // other offsetof-based enum values fold. Delegates to the size-aware
            // evaluator which knows the member layout.
            ExprKind::OffsetOf { .. } => {
                types::eval_const_size(e, &self.struct_types, self.ptr_size, &self.enum_consts)
            }
            ExprKind::Cast { expr, .. } => self.eval_const_int(expr),
            ExprKind::Unary { op: UnOpKind::Neg, expr } => self.eval_const_int(expr).map(|v| v.wrapping_neg()),
            ExprKind::Unary { op: UnOpKind::BitNot, expr } => self.eval_const_int(expr).map(|v| !v),
            ExprKind::Unary { op: UnOpKind::Not, expr } => self.const_truth(expr).map(|t| !t as i64),
            // `&&` / `||` short-circuit: the other side need not be constant.
            ExprKind::BinOp { op: BinOpKind::LogAnd, lhs, rhs } => {
                if !self.const_truth(lhs)? { Some(0) } else { Some(self.const_truth(rhs)? as i64) }
            }
            ExprKind::BinOp { op: BinOpKind::LogOr, lhs, rhs } => {
                if self.const_truth(lhs)? { Some(1) } else { Some(self.const_truth(rhs)? as i64) }
            }
            // Comparisons depend on C's operand types (`sizeof(int) - 5 < 0`
            // is false: the left side is unsigned), which the typed evaluator
            // applies; plain integers compare as written otherwise.
            ExprKind::BinOp { op: op @ (BinOpKind::Eq | BinOpKind::Ne | BinOpKind::Lt | BinOpKind::Le | BinOpKind::Gt | BinOpKind::Ge), lhs, rhs } => {
                if let (false, Some(v)) = (float, types::eval_const_size(e, &self.struct_types, self.ptr_size, &self.enum_consts)) {
                    return Some(v);
                }
                let Some((l, r)) = self.eval_const_int(lhs).zip(self.eval_const_int(rhs)) else {
                    let (l, r) = (self.eval_const_float(lhs)?, self.eval_const_float(rhs)?);
                    return Some(match op {
                        BinOpKind::Eq => l == r, BinOpKind::Ne => l != r, BinOpKind::Lt => l < r,
                        BinOpKind::Le => l <= r, BinOpKind::Gt => l > r, _ => l >= r,
                    } as i64);
                };
                Some(match op {
                    BinOpKind::Eq => l == r, BinOpKind::Ne => l != r, BinOpKind::Lt => l < r,
                    BinOpKind::Le => l <= r, BinOpKind::Gt => l > r, _ => l >= r,
                } as i64)
            }
            ExprKind::BinOp { op, lhs, rhs } => {
                let l = self.eval_const_int(lhs)?;
                let r = self.eval_const_int(rhs)?;
                Some(match op {
                    BinOpKind::Add => l.wrapping_add(r),
                    BinOpKind::Sub => l.wrapping_sub(r),
                    BinOpKind::Mul => l.wrapping_mul(r),
                    BinOpKind::Div => if r != 0 { l.wrapping_div(r) } else { 0 },
                    BinOpKind::Rem => if r != 0 { l.wrapping_rem(r) } else { 0 },
                    // Out-of-range counts take SIC's defined results (C: UB):
                    // a negative count shifts nothing, >= 64 shifts all out.
                    BinOpKind::Shl => if r < 0 { l } else if r >= 64 { 0 } else { l << r },
                    BinOpKind::Shr => if r < 0 { l } else if r >= 64 { if l < 0 { -1 } else { 0 } } else { l >> r },
                    BinOpKind::BitAnd => l & r,
                    BinOpKind::BitOr => l | r,
                    BinOpKind::BitXor => l ^ r,
                    _ => return None,
                })
            }
            // GNU `a ?: b`: `a` when nonzero.
            ExprKind::Elvis { cond, else_ } => {
                let c = self.eval_const_int(cond)?;
                if c != 0 { Some(c) } else { self.eval_const_int(else_) }
            }
            ExprKind::Ident(_) | ExprKind::Index { .. } | ExprKind::Field { .. } if self.in_static_init.get() =>
                self.read_const_object(e),
            _ => None,
        }
    }

    /// The integer `e` names in a `const` object's initializer (QEMU's
    /// `memmap[UART1].addr`). An address in it is the linker's, no constant.
    fn read_const_object(&self, e: &Expr) -> Option<i64> {
        // A bit-field is not its bytes.
        if let ExprKind::Field { base, name } = &e.kind {
            let st = types::resolve_aggregate(&self.base_addr(base)?.2, &self.struct_types);
            let (_, _, bits) = crate::lower::expr::resolve_field_access(&st, name, self.ptr_size, &self.struct_types)?;
            if bits.is_some() { return None; }
        }
        let (g, off, ty) = self.base_addr(e)?;
        let g = &self.module.globals[g.0 as usize];
        if !g.constant || off < 0 { return None; }
        let (bits, signed) = match ty {
            Type::Int { bits, signed } if bits <= 64 => (bits, signed),
            Type::Bool => (8, false),
            _ => return None,
        };
        let (off, size) = (off as usize, bits as usize / 8);
        let bytes = match g.init.as_ref()? {
            Constant::Int(v) if off == 0 => return Some(*v),
            Constant::Zeroinit => return Some(0),
            Constant::Bytes(b) => b,
            Constant::Aggregate { bytes, relocs } => {
                if relocs.iter().any(|(at, _)| *at < off + size && off < *at + self.ptr_size as usize) { return None; }
                bytes
            }
            _ => return None,
        };
        let mut v = [0u8; 8];
        v[..size].copy_from_slice(bytes.get(off..off + size)?);
        let v = u64::from_le_bytes(v);
        let shift = 64 - bits;
        Some(if signed { ((v << shift) as i64) >> shift } else { v as i64 })
    }

    /// Best-effort type of a constant expression at file scope, using the global
    /// symbol table. Covers what `sizeof(expr)` / `_Alignof(expr)` in static
    /// initializers need — notably `sizeof(global_array)` for `ARRAY_SIZE`.
    fn const_expr_type(&self, e: &Expr) -> Option<Type> {
        match &e.kind {
            // A header's `extern T a[];` may come first: the complete type is the
            // definition's, known even inside its own initializer (ACPI's tables
            // hold `sizeof(table) / sizeof(entry)`).
            ExprKind::Ident(name) => match self.named_object(name) {
                Some((Type::Array { len: 0, .. }, _)) | None => self.global_types.get(name).cloned()
                    .or_else(|| self.named_object(name).map(|(t, _)| t.clone())),
                Some((t, _)) => Some(t.clone()),
            },
            ExprKind::IntLit(_, wide) => Some(if *wide { Type::i64() } else { Type::i32() }),
            ExprKind::UIntLit(_, wide) => Some(if *wide { Type::Int { bits: 64, signed: false } } else { Type::u32() }),
            ExprKind::CharLit(_) => Some(Type::i32()),
            // What a call returns, for `sizeof(f()->member)`, which calls nothing.
            ExprKind::Call { func, .. } => match &func.kind {
                ExprKind::Ident(n) => types::function_return_type(n),
                _ => None,
            },
            ExprKind::Unary { op: UnOpKind::Addr, expr } => Some(Type::Pointer(Box::new(self.const_expr_type(expr)?))),
            // Of pointer arms, a null pointer constant gives way to the other one:
            // what `__is_constexpr` tests (`8 ? (void *)((long)(x) * 0l) : (int *)8`).
            ExprKind::Ternary { then, else_, .. } => {
                let null = |x: &Expr| match &x.kind {
                    ExprKind::Cast { expr, .. } => self.eval_const_int(expr) == Some(0),
                    _ => false,
                };
                if null(then) { self.const_expr_type(else_) } else { self.const_expr_type(then) }
            }
            ExprKind::Index { base, .. } => {
                match types::resolve_aggregate(&self.const_expr_type(base)?, &self.struct_types) {
                    Type::Array { elem, .. } | Type::Pointer(elem) => Some(*elem),
                    _ => None,
                }
            }
            ExprKind::Unary { op: UnOpKind::Deref, expr } => {
                // An array decays to a pointer, so `*arr` is its element type (like
                // `arr[0]`) — needed for `sizeof(*global_array)`.
                match types::resolve_aggregate(&self.const_expr_type(expr)?, &self.struct_types) {
                    Type::Pointer(t) | Type::Array { elem: t, .. } => Some(*t),
                    _ => None,
                }
            }
            ExprKind::Field { base, name } | ExprKind::Arrow { base, name } => {
                let bt = types::resolve_aggregate(&self.const_expr_type(base)?, &self.struct_types);
                let bt = if let ExprKind::Arrow { .. } = &e.kind {
                    match bt { Type::Pointer(t) => types::resolve_aggregate(&t, &self.struct_types), other => other }
                } else { bt };
                crate::lower::expr::resolve_field_access(&bt, name, self.ptr_size, &self.struct_types)
                    .map(|(_, fty, _)| fty)
            }
            ExprKind::Cast { ty, .. } => lower_type(ty, &self.struct_types, self.ptr_size).ok(),
            ExprKind::CompoundLiteral { ty, init } => lower_type(ty, &self.struct_types, self.ptr_size).ok()
                .map(|t| self.compound_literal_type(t, init)),
            ExprKind::StringLit(s) => Some(Type::Array {
                elem: Box::new(Type::Int { bits: 8, signed: true }),
                len: s.len() + 1,
            }),
            ExprKind::WideStringLit(units, p) => Some(Type::Array {
                elem: Box::new(types::wide_char_type(*p)),
                len: units.len() + 1,
            }),
            _ => None,
        }
    }

    /// Evaluate a constant expression producing a pointer to a symbol.
    fn eval_ptr_reloc(&mut self, e: &Expr) -> Option<RelocTarget> {
        match &e.kind {
            ExprKind::Cast { expr, .. } => self.eval_ptr_reloc(expr),
            // A constant-condition ternary selecting a pointer, e.g. QEMU's
            // `.out_rr = TCG_TARGET_HAS_x ? tgen_x : NULL` in the TCG outop tables.
            // Fold the condition and evaluate the taken branch (a NULL branch has
            // no reloc → the field stays 0). Without this the pointer field failed
            // to resolve and the whole static struct was zero-filled.
            ExprKind::Ternary { cond, then, else_ } => {
                let c = self.eval_const_int(cond)?;
                if c != 0 { self.eval_ptr_reloc(then) } else { self.eval_ptr_reloc(else_) }
            }
            // `p ?: q` with a constant-decidable condition: the condition itself, or q.
            ExprKind::Elvis { cond, else_ } => {
                let c = self.eval_const_int(cond)?;
                if c != 0 { self.eval_ptr_reloc(cond) } else { self.eval_ptr_reloc(else_) }
            }
            ExprKind::StringLit(s) => {
                let mut bytes = s.clone().into_bytes();
                bytes.push(0);
                let g = self.add_cstring_global(bytes);
                Some(RelocTarget::Global(g, 0))
            }
            ExprKind::WideStringLit(units, p) => {
                let g = self.add_wide_string_global(units, *p);
                Some(RelocTarget::Global(g, 0))
            }
            // `&*p` is `p`.
            ExprKind::Unary { op: UnOpKind::Addr, expr } => match &expr.kind {
                ExprKind::Unary { op: UnOpKind::Deref, expr: inner } => self.eval_ptr_reloc(inner),
                _ => self.addr_of_reloc(expr),
            },
            // `_Generic(...)` in a static initializer: select the matching
            // association at compile time and evaluate it. QEMU's TCG `all_outop[]`
            // table is `[OP] = _Generic(outop_X, T: &outop_X.base)` — without this
            // every entry was NULL, so ld/st/etc. had no constraint set and TCG
            // register allocation read `all_cts[-1]` garbage on the first TB.
            ExprKind::Generic { controlling, assocs } => {
                let idx = self.select_generic_const(controlling, assocs)?;
                self.eval_ptr_reloc(&assocs[idx].1.clone())
            }
            // A compound literal in a static initializer (e.g. QEnumLookup's
            // `.array = (const char *const[]){ [i] = "..." }`): materialize it as a
            // private global and point at it. An array literal decays to its first
            // element's address.
            ExprKind::CompoundLiteral { ty, init } => {
                let gref = self.emit_compound_literal_global(ty, init)?;
                Some(RelocTarget::Global(gref, 0))
            }
            // A bare function or array name decays to its own address.
            ExprKind::Ident(name) => {
                if matches!(name.as_str(), "__func__" | "__FUNCTION__" | "__PRETTY_FUNCTION__") {
                    let mut bytes = self.scoped_fn_name.clone()?.into_bytes();
                    bytes.push(0);
                    return Some(RelocTarget::Global(self.add_cstring_global(bytes), 0));
                }
                if let Some(fref) = self.module.func_ref_by_name(name) {
                    return Some(RelocTarget::Func(fref));
                }
                if let Some((ty, gref)) = self.named_object(name) {
                    if matches!(ty, Type::Array { .. }) {
                        return Some(RelocTarget::Global(*gref, 0));
                    }
                }
                None
            }
            // An array member or element decays to its address (Linux's
            // `.open_fds = init_files.open_fds_init`).
            ExprKind::Field { .. } | ExprKind::Arrow { .. } | ExprKind::Index { .. }
                if matches!(self.const_expr_type(e), Some(Type::Array { .. })) => self.addr_of_reloc(e),
            // An address plus or minus a constant: elements for a pointer, bytes
            // for an integer (`(unsigned long)&stack + sizeof(stack)`).
            ExprKind::BinOp { op: op @ (BinOpKind::Add | BinOpKind::Sub), lhs, rhs } => {
                let (addr, n) = match self.eval_const_int(rhs) {
                    Some(n) => (lhs, n),
                    None if *op == BinOpKind::Add => (rhs, self.eval_const_int(lhs)?),
                    None => return None,
                };
                let scale = self.reloc_scale(addr)?;
                let by = n.wrapping_mul(scale);
                match self.eval_ptr_reloc(addr)? {
                    RelocTarget::Global(g, a) =>
                        Some(RelocTarget::Global(g, if *op == BinOpKind::Add { a + by } else { a - by })),
                    r @ RelocTarget::Func(_) if by == 0 => Some(r),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// What adding 1 to the address `e` adds in bytes.
    fn reloc_scale(&self, e: &Expr) -> Option<i64> {
        let t = match &e.kind {
            // `(p + 1) + 2` steps as `p` does.
            ExprKind::BinOp { lhs, rhs, .. } =>
                return if self.eval_const_int(rhs).is_some() { self.reloc_scale(lhs) } else { self.reloc_scale(rhs) },
            ExprKind::Cast { ty, .. } => lower_type(ty, &self.struct_types, self.ptr_size).ok()?,
            ExprKind::Unary { op: UnOpKind::Addr, expr } => Type::Pointer(Box::new(self.const_expr_type(expr)?)),
            _ => self.const_expr_type(e)?,
        };
        Some(match t {
            Type::Pointer(p) | Type::Array { elem: p, .. } => match *p {
                Type::Void | Type::Function(_) => 1,
                other => types::resolve_aggregate(&other, &self.struct_types).size_of(self.ptr_size) as i64,
            },
            _ => 1,
        })
    }

    /// Materialize a static compound literal `(T){...}` as a private, constant
    /// global and return its ref. Used when a compound literal appears in another
    /// global's initializer (it needs a real address to point at).
    fn emit_compound_literal_global(&mut self, ty: &QualType, items: &[InitItem]) -> Option<GlobalRef> {
        let ir_ty = self.compound_literal_type(lower_type(ty, &self.struct_types, self.ptr_size).ok()?, items);
        let total = ir_ty.size_of(self.ptr_size) as usize;
        let init = Initializer::List(items.to_vec());
        let mut buf = vec![0u8; total.max(1)];
        let mut relocs = Vec::new();
        if !self.serialize_const(&init, &ir_ty, &mut buf, 0, &mut relocs) {
            return None;
        }
        buf.truncate(total);
        let constant = if relocs.is_empty() {
            Constant::Bytes(buf)
        } else {
            Constant::Aggregate { bytes: buf, relocs }
        };
        let name = format!(".compound.{}", self.module.globals.len());
        let g = Global { name, ty: ir_ty, init: Some(constant), linkage: Linkage::Private, constant: true, thread_local: false, align: None };
        Some(self.module.add_global(g))
    }

    /// Select the matching `_Generic` association at file scope (for static
    /// initializers): compare the controlling expression's type against each
    /// association type, falling back to the `default` association. Returns the
    /// chosen association index.
    /// The type of a `_Generic` controlling expression that names a function
    /// (`foo` or `&foo`): a pointer to its function type (C 6.3.2.1p4).
    pub(crate) fn generic_fn_ctrl_type(&self, e: &Expr) -> Option<Type> {
        let name = match &e.kind {
            ExprKind::Ident(n) => n,
            ExprKind::Unary { op: UnOpKind::Addr, expr } => match &expr.kind {
                ExprKind::Ident(n) => n,
                _ => return None,
            },
            _ => return None,
        };
        if self.globals_map.contains_key(name) { return None; }
        let f = self.module.func_ref_by_name(name)?;
        Some(Type::Pointer(Box::new(Type::Function(Box::new(self.module.func_sig(f).clone())))))
    }

    fn select_generic_const(&self, controlling: &Expr, assocs: &[(Option<QualType>, Box<Expr>)]) -> Option<usize> {
        fn decay(t: Type) -> Type {
            match t {
                Type::Array { elem, .. } => Type::Pointer(elem),
                // A function designator decays to a pointer to that function
                // type (C 6.3.2.1p4), so it matches a function-pointer type.
                f @ Type::Function(_) => Type::Pointer(Box::new(f)),
                other => other,
            }
        }
        let ctrl = match self.generic_fn_ctrl_type(controlling) {
            Some(t) => t,
            None => decay(self.const_expr_type(controlling)?),
        };
        // `long` and `long long` (one IR type): a literal's, a cast's or a
        // global's declared kind tells them apart.
        let ctrl_kind = match &controlling.kind {
            ExprKind::IntLit(_, false) | ExprKind::UIntLit(_, false) => Some((0, ckind::IntKind::Int)),
            ExprKind::Cast { ty, .. } => ckind::ast_kind(&ty.ty),
            ExprKind::Ident(n) => self.global_qtypes.get(n).and_then(|qt| ckind::ast_kind(&qt.ty)),
            _ => None,
        };
        let mut default_idx = None;
        for (i, (aty, _)) in assocs.iter().enumerate() {
            match aty {
                None => default_idx = Some(i),
                Some(qt) => {
                    if let Ok(at) = lower_type(qt, &self.struct_types, self.ptr_size) {
                        if types::type_matches_generic(&decay(at), &ctrl)
                            && !ckind::differ(ctrl_kind, ckind::ast_kind(&qt.ty))
                        {
                            return Some(i);
                        }
                    }
                }
            }
        }
        default_idx
    }

    /// Resolve `&expr` to a relocation target.
    fn addr_of_reloc(&mut self, e: &Expr) -> Option<RelocTarget> {
        if let ExprKind::Ident(name) = &e.kind {
            if let Some(fref) = self.module.func_ref_by_name(name) {
                return Some(RelocTarget::Func(fref));
            }
        }
        // `&(struct S){ … }` at file scope: the compound literal has static
        // storage — materialize it as a private global and take its address.
        if let ExprKind::CompoundLiteral { ty, init } = &e.kind {
            let gref = self.emit_compound_literal_global(ty, init)?;
            return Some(RelocTarget::Global(gref, 0));
        }
        if let ExprKind::StringLit(_) | ExprKind::WideStringLit(..) = &e.kind { return self.eval_ptr_reloc(e); }
        self.materialize_literals(e)?;
        let (gref, off, _) = self.base_addr(e)?;
        Some(RelocTarget::Global(gref, off))
    }

    /// A constant condition. A literal's or object's address is one, and not null
    /// (Linux's `(__cname) ? sizeof(__cname) - 1 : 0` with a string or NULL).
    fn const_truth(&self, e: &Expr) -> Option<bool> {
        match &e.kind {
            ExprKind::StringLit(_) | ExprKind::WideStringLit(..) => Some(true),
            ExprKind::Unary { op: UnOpKind::Addr, expr } if self.base_addr(expr).is_some() => Some(true),
            _ => self.eval_const_int(e).map(|v| v != 0)
                .or_else(|| self.eval_const_float(e).map(|f| f != 0.0)),
        }
    }

    /// A file-scope object by name, or a `static` of the current function.
    fn named_object(&self, name: &str) -> Option<&(Type, GlobalRef)> {
        self.scoped_statics.get(name).or_else(|| self.globals_map.get(name))
    }

    /// The address and type of an lvalue at a constant address, off an integer
    /// rather than a symbol: the `offsetof` idiom, `&((T *)0)->member`.
    fn const_lvalue(&self, e: &Expr) -> Option<(i64, Type)> {
        let member = |agg: &Type, name: &str| {
            let st = types::resolve_aggregate(agg, &self.struct_types);
            crate::lower::expr::resolve_field_access(&st, name, self.ptr_size, &self.struct_types)
                .map(|(off, t, _)| (off as i64, t))
        };
        match &e.kind {
            ExprKind::Unary { op: UnOpKind::Deref, expr } => match self.const_expr_type(expr)? {
                Type::Pointer(t) => Some((self.eval_const_int(expr)?, *t)),
                _ => None,
            },
            ExprKind::Arrow { base, name } => {
                let Type::Pointer(t) = self.const_expr_type(base)? else { return None };
                let (off, ft) = member(&t, name)?;
                Some((self.eval_const_int(base)?.wrapping_add(off), ft))
            }
            ExprKind::Field { base, name } => {
                let (a, t) = self.const_lvalue(base)?;
                let (off, ft) = member(&t, name)?;
                Some((a.wrapping_add(off), ft))
            }
            ExprKind::Index { base, index } => {
                let i = self.eval_const_int(index)?;
                let (a, elem) = match self.const_lvalue(base) {
                    Some((a, Type::Array { elem, .. })) => (a, *elem),
                    _ => match self.const_expr_type(base)? {
                        Type::Pointer(t) => (self.eval_const_int(base)?, *t),
                        _ => return None,
                    },
                };
                let esize = types::resolve_aggregate(&elem, &self.struct_types).size_of(self.ptr_size) as i64;
                Some((a.wrapping_add(i.wrapping_mul(esize)), elem))
            }
            _ => None,
        }
    }

    /// The symbol and offset of a constant lvalue.
    pub(crate) fn global_lvalue(&self, e: &Expr) -> Option<(String, i64)> {
        let (gref, off, _) = self.base_addr(e)?;
        Some((self.module.globals[gref.0 as usize].name.clone(), off))
    }

    /// Resolve a constant lvalue expression to (global, byte offset, type).
    fn base_addr(&self, e: &Expr) -> Option<(GlobalRef, i64, Type)> {
        match &e.kind {
            ExprKind::Ident(name) => {
                let (ty, gref) = self.named_object(name)?;
                Some((*gref, 0, ty.clone()))
            }
            ExprKind::Index { base, index } => {
                let (gref, off, bty) = self.base_addr(base)?;
                let elem = match types::resolve_aggregate(&bty, &self.struct_types) {
                    Type::Array { elem, .. } => *elem,
                    _ => return None,
                };
                let idx = self.eval_const_int(index)?;
                let esize = types::resolve_aggregate(&elem, &self.struct_types).size_of(self.ptr_size) as i64;
                Some((gref, off + idx * esize, elem))
            }
            // Through anonymous members too (Linux's `init_mm.mmlist`).
            ExprKind::Field { base, name } => {
                let (gref, off, bty) = self.base_addr(base)?;
                let st = types::resolve_aggregate(&bty, &self.struct_types);
                let (foff, fty, _) = crate::lower::expr::resolve_field_access(&st, name, self.ptr_size, &self.struct_types)?;
                Some((gref, off + foff as i64, fty))
            }
            ExprKind::CompoundLiteral { .. } => {
                let (ty, gref) = self.literal_globals.get(&(e.span.line, e.span.col))?;
                Some((*gref, 0, ty.clone()))
            }
            _ => None,
        }
    }

    /// Give each compound literal in `e`'s lvalue path its global, for `base_addr`
    /// (Linux's `&((struct a[]) { … })[0].attr.attr`).
    fn materialize_literals(&mut self, e: &Expr) -> Option<()> {
        match &e.kind {
            ExprKind::Index { base, .. } | ExprKind::Field { base, .. } => self.materialize_literals(base),
            ExprKind::CompoundLiteral { ty, init } => {
                let gref = self.emit_compound_literal_global(ty, init)?;
                let t = self.module.globals[gref.0 as usize].ty.clone();
                self.literal_globals.insert((e.span.line, e.span.col), (t, gref));
                Some(())
            }
            _ => Some(()),
        }
    }

    /// Synthesize `int main() { ...; return <last>; }` for SIC files without main.
    /// Returns the value of the last top-level item (expr or var decl).
    fn synthesize_fake_main(&mut self, tu: &TranslationUnit) -> Result<()> {
        // Synthesize a `main` only for sic REPL-style inputs: files made up of
        // bare top-level expressions and/or variable declarations, with no
        // function definitions of their own. A normal C translation unit that
        // *defines* functions but happens to lack `main` is a library unit —
        // fabricating a `main` there causes "multiple definition of main" when
        // several such objects are linked together.
        // Fabricating a `main` is a sic-lang REPL convenience. A C translation
        // unit must have an explicit `main`; inventing one for a `.c` library unit
        // that merely lacks it (e.g. testfloat's data-only functionInfos.c) causes
        // "multiple definition of main" when several such objects are linked.
        if !self.repl_main { return Ok(()); }
        let defines_functions = tu.decls.iter()
            .any(|d| matches!(d, Decl::Func { body: Some(_), .. }));
        let has_content = tu.decls.iter().any(|d| !matches!(d, Decl::Func { .. }));
        if defines_functions || !has_content { return Ok(()); }

        let sig = FunctionType { cc: Default::default(), ret: Type::i32(), params: vec![], variadic: false };
        let mut func = Function::new("main".to_string(), sig, vec![], Linkage::External);

        let entry_id = func.alloc_block();
        func.blocks.push(BasicBlock::new(entry_id));

        let mut fc = func::FuncCtx::new_with_func(self, &mut func);

        let mut last_val: Val = Constant::zero();

        for decl in &tu.decls.clone() {
            match decl {
                Decl::ExprStmt(e, _) => {
                    last_val = fc.lower_expr(e)?;
                }
                Decl::Var { declarators, .. } => {
                    // Read the last global from this var decl
                    for d in declarators {
                        if let Some((ty, gref)) = fc.lowerer.globals_map.get(&d.name) {
                            let ty = ty.clone();
                            let gref = *gref;
                            let dest = fc.alloc_val();
                            fc.push_instr(Instr::Load { dest, ptr: Val::Global(gref), ty });
                            last_val = Val::Local(dest);
                        }
                    }
                }
                _ => {}
            }
        }

        // The program's value is its exit status, an integer: a float or
        // `fixed` value becomes one only by a cast (sic.md §"Limit undefined
        // behavior").
        let ret = fc.coerce(last_val, &Type::i32()).map_err(|e| {
            let at = tu.decls.iter().rev().find_map(|d| match d { Decl::ExprStmt(e, _) => Some(e.span.clone()), _ => None });
            match at {
                Some(sp) if e.file.is_none() => CompileError::at(format!(
                    "the program's value is its exit status, an `i32`: {} (`(int)(…)`)",
                    e.message.split(" — ").next().unwrap_or(&e.message).to_string() + " — cast it"),
                    sp.file, sp.line, sp.col),
                _ => e,
            }
        })?;
        fc.set_terminator(Terminator::Ret(Some(ret)));
        drop(fc);

        self.module.add_function(func);
        Ok(())
    }
}

/// Whether an object of this declared type belongs in read-only storage.
/// A `const` qualifier makes the object read-only; for arrays the qualification
/// applies to the element type, so `const char arr[]` is read-only but
/// `const char *arr[]` (array of pointers to const char) is writable.
fn type_is_const(qt: &QualType) -> bool {
    if qt.is_const() { return true; }
    match &qt.ty {
        AstType::Array { base, .. } => type_is_const(base),
        // `T *const p`: the qualifier is on the pointer (Linux's `const char
        // *const names[] __initconst` landed writable, clashing with the
        // read-only data of its section).
        AstType::Pointer { quals, .. } => quals.contains(&TypeQual::Const),
        _ => false,
    }
}

/// Evaluate a constant expression (only literals and simple arithmetic).
/// Expand any leading GNU range designator `[lo ... hi]` in a brace-list into one
/// `Index` item per index. Ranges are (nearly) always the sole/first designator,
/// so only the first designator is expanded; the rest of the chain is preserved.
/// Non-range items are returned unchanged.
pub(crate) fn expand_init_ranges(items: &[InitItem], enum_consts: &HashMap<String, i64>, named: &HashMap<String, Type>, ptr_size: u32) -> Vec<InitItem> {
    if !items.iter().any(|it| matches!(it.designators.first(), Some(Designator::IndexRange(..)))) {
        return items.to_vec();
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if let Some(Designator::IndexRange(lo, hi)) = item.designators.first() {
            let lo = types::eval_const_size(lo, named, ptr_size, enum_consts).unwrap_or(0).max(0);
            let hi = types::eval_const_size(hi, named, ptr_size, enum_consts).unwrap_or(lo);
            let rest = &item.designators[1..];
            let mut i = lo;
            while i <= hi {
                let mut ds = Vec::with_capacity(rest.len() + 1);
                ds.push(Designator::Index(Box::new(Expr::new(
                    ExprKind::IntLit(i, false), crate::lexer::Span::default()))));
                ds.extend(rest.iter().cloned());
                out.push(InitItem { designators: ds, init: item.init.clone() });
                i += 1;
            }
        } else {
            out.push(item.clone());
        }
    }
    out
}

/// Build an IR function signature applying the aggregate-return sret ABI: a
/// Struct/Union return prepends a hidden `Pointer(ret)` first parameter (the
/// caller-provided result slot). `ret` is preserved unchanged so call sites can
/// detect the ABI from the signature.
pub(crate) fn build_fn_sig(ret: Type, params: Vec<Type>, variadic: bool, ptr_size: u32) -> FunctionType {
    build_fn_sig_cc(ret, params, variadic, CallConv::SysV, ptr_size)
}

/// `build_fn_sig` for the calling convention `cc`, which decides which
/// aggregates come back through the hidden pointer.
pub(crate) fn build_fn_sig_cc(ret: Type, params: Vec<Type>, variadic: bool, cc: CallConv, ptr_size: u32) -> FunctionType {
    if sic_ir::abi::ret_in_memory_cc(&ret, ptr_size, cc) {
        let mut ps = Vec::with_capacity(params.len() + 1);
        ps.push(Type::Pointer(Box::new(ret.clone())));
        ps.extend(params);
        FunctionType { cc, ret, params: ps, variadic }
    } else {
        FunctionType { cc, ret, params, variadic }
    }
}

/// `sig` (built by `build_fn_sig`) with the calling convention `cc`: the hidden
/// result pointer comes or goes as `cc` returns the result.
pub(crate) fn with_cc(mut sig: FunctionType, cc: CallConv, ptr_size: u32) -> FunctionType {
    if sig.cc == cc { return sig; }
    if sig_is_sret(&sig, ptr_size) && !sig.params.is_empty() { sig.params.remove(0); }
    build_fn_sig_cc(sig.ret, sig.params, sig.variadic, cc, ptr_size)
}

/// An `ms_abi` signature sic cannot pass: `long double` (x87) parameters and
/// results have no agreed Microsoft x64 form (MSVC's is a `double`).
pub(crate) fn check_cc(sig: &FunctionType, what: &str) -> Result<()> {
    if sig.cc != CallConv::Win64 { return Ok(()); }
    let x87 = |t: &Type| matches!(t, Type::Float80) || sic_ir::abi::ret_in_x87_pair(t, 8);
    if x87(&sig.ret) || sig.params.iter().any(x87) {
        return Err(CompileError::new(format!(
            "{what}: a `long double` parameter or result is not supported with `ms_abi`")));
    }
    Ok(())
}

/// Whether a function of this signature returns its result through the hidden
/// pointer (its first parameter).
pub(crate) fn sig_is_sret(sig: &FunctionType, ptr_size: u32) -> bool {
    sic_ir::abi::ret_in_memory_cc(&sig.ret, ptr_size, sig.cc)
}

/// Whether a return type uses the sret ABI (aggregate returned by value).
/// Linkage for a function definition. `static` is internal; an `inline`
/// definition is emitted internal too — sic does not truly inline, so each
/// translation unit keeps its own copy, and giving them external linkage makes
/// multiple TUs that use the same header inline (e.g. `_mm_shuffle_epi8`,
/// `_mm_aesimc_si128`) collide with "multiple definition" at link.
pub(crate) fn fn_linkage(storage: &Option<StorageClass>, inline: bool, declared_static: bool) -> Linkage {
    match storage {
        Some(StorageClass::Static) => Linkage::Internal,
        // A prior `static` declaration gives internal linkage even if this
        // definition omits the keyword (C11 6.2.2p5).
        _ if declared_static => Linkage::Internal,
        _ if inline => Linkage::Internal,
        _ => Linkage::External,
    }
}

impl Lowerer {
    /// The calling convention of the function `name`.
    pub(crate) fn fn_cc(&self, name: &str) -> CallConv {
        if self.ms_abi_fns.contains(name) { CallConv::Win64 } else { CallConv::SysV }
    }
}

pub(crate) fn ret_is_sret(ret: &Type, ptr_size: u32) -> bool {
    // Under System V, only a MEMORY-class aggregate (>16 bytes / x87 / unaligned)
    // is returned through the hidden result pointer; a small struct/union is
    // returned in registers (see sic_ir::abi). `vector_size` arrays keep the sret
    // path for now (ABI.md follow-up).
    sic_ir::abi::ret_in_memory(ret, ptr_size)
}

/// Apply an integer cast's truncation/re-signing to a folded constant: mask to
/// the target type's width, then sign- or zero-extend back to i64.
fn apply_int_cast(v: i64, ty: &Type) -> i64 {
    match ty {
        Type::Bool => (v != 0) as i64,
        Type::Int { bits, signed } if *bits < 64 => {
            let masked = (v as u64) & ((1u64 << *bits) - 1);
            if *signed {
                let sh = 64 - *bits;
                ((masked << sh) as i64) >> sh
            } else {
                masked as i64
            }
        }
        _ => v,
    }
}

/// If `init` is a brace list wrapping exactly one (undesignated) string literal
/// — `{ "str" }` — return that string-literal expression. C treats this as the
/// bare string initializer for a char array.
fn unwrap_string_brace(init: Option<&Initializer>) -> Option<&Expr> {
    if let Some(Initializer::List(items)) = init {
        return string_brace_items(items);
    }
    None
}

/// If `items` is `{ "str" }` (one undesignated string-literal element), return
/// its string-literal expression.
pub(super) fn string_brace_items(items: &[InitItem]) -> Option<&Expr> {
    if items.len() == 1 && items[0].designators.is_empty() {
        if let Initializer::Expr(e) = &items[0].init {
            if matches!(&e.kind, ExprKind::StringLit(_)) {
                return Some(e);
            }
        }
    }
    None
}

/// The array length (chars + NUL) for a `{ "str" }` char-array initializer.
pub(super) fn string_brace_len(items: &[InitItem]) -> Option<usize> {
    string_brace_items(items).and_then(|e| match &e.kind {
        ExprKind::StringLit(s) => Some(s.len() + 1),
        _ => None,
    })
}

/// A folded integer constant, tracked with its C type (width in bits + signedness)
/// so the evaluator applies correct integer-promotion / usual-arithmetic-conversion
/// semantics. `v` is the value normalized to that type: a signed type is
/// sign-extended to 64 bits, an unsigned type zero-extended, so `v` is the plain
/// mathematical value a caller wants (e.g. `~0u` → 4294967295, not -1).
#[derive(Clone, Copy)]
pub(crate) struct ConstInt { pub v: i64, pub bits: u32, pub signed: bool }

impl ConstInt {
    /// Build and normalize a value to its (bits, signed) type.
    pub(crate) fn new(v: i64, bits: u32, signed: bool) -> Self {
        let bits = if bits >= 64 { 64 } else { bits };
        if bits >= 64 { return ConstInt { v, bits: 64, signed }; }
        let m = (v as u64) & ((1u64 << bits) - 1);
        let v = if signed { let sh = 64 - bits; ((m << sh) as i64) >> sh } else { m as i64 };
        ConstInt { v, bits, signed }
    }
    /// Unsigned value within the type's width (for unsigned ops/compares).
    fn u128(self) -> u128 {
        if self.bits >= 64 { (self.v as u64) as u128 }
        else { ((self.v as u64) & ((1u64 << self.bits) - 1)) as u128 }
    }
    /// C integer promotion: a type narrower than `int` becomes `int` (32-bit signed).
    fn promote(self) -> Self {
        if self.bits < 32 { ConstInt::new(self.v, 32, true) } else { self }
    }
}

/// C usual arithmetic conversions on two operands (each already representable as a
/// 32- or 64-bit int/uint after promotion) → the common (bits, signed).
fn const_usual_arith(a: ConstInt, b: ConstInt) -> (u32, bool) {
    let (a, b) = (a.promote(), b.promote());
    if a.bits == b.bits {
        (a.bits, a.signed && b.signed)          // same rank: unsigned wins
    } else {
        let big = if a.bits > b.bits { a } else { b };
        (big.bits, big.signed)                  // wider rank wins; a 64-bit signed
    }                                           // represents all 32-bit unsigned
}

/// Type a bare integer constant (an enum constant / already-folded value) the way C
/// types an integer literal: the smallest of `int`, `unsigned int`, `long` that
/// holds it. Without this an enum constant above `INT_MAX` (`F = 0xFFFFFFFF`) would
/// be forced to 32-bit signed and truncate to -1.
pub(crate) fn const_int_for(v: i64) -> ConstInt {
    if v >= i32::MIN as i64 && v <= i32::MAX as i64 { ConstInt::new(v, 32, true) }
    else if v >= 0 && v <= u32::MAX as i64 { ConstInt::new(v, 32, false) }
    else { ConstInt::new(v, 64, true) }
}

/// C unary `-`/`~` on a folded constant: the operand is integer-promoted first and
/// the result keeps that promoted type (`~(unsigned char)0` → `int` -1, not 0xFF).
pub(crate) fn const_unary(op: UnOpKind, a: ConstInt) -> ConstInt {
    let a = a.promote();
    match op {
        UnOpKind::Neg    => ConstInt::new((a.v as i128).wrapping_neg() as i64, a.bits, a.signed),
        UnOpKind::BitNot => ConstInt::new(!a.v, a.bits, a.signed),
        UnOpKind::Not    => ConstInt::new((a.v == 0) as i64, 32, true),
        _ => a,
    }
}

/// Fold one binary op over two typed constants, applying C semantics: the usual
/// arithmetic conversions pick the common type for arithmetic/bitwise/comparison
/// (a mixed-sign compare goes unsigned), while a shift keeps the promoted LEFT
/// type and shifts a signed value arithmetically. `None` = not constant-foldable
/// (division by zero, a rotate whose width isn't known here). `LogAnd`/`LogOr`
/// here assume both operands are known — a caller that must short-circuit a
/// non-constant operand handles that before calling.
/// The value of `?:`: the chosen arm, in the type both arms make (C11 6.5.15p5).
/// An arm that does not fold says nothing.
pub(crate) fn const_conditional(taken: ConstInt, other: Option<ConstInt>) -> ConstInt {
    let Some(other) = other else { return taken };
    let (bits, signed) = const_usual_arith(taken, other);
    ConstInt::new(taken.v, bits, signed)
}

pub(crate) fn const_binop(op: BinOpKind, a: ConstInt, b: ConstInt) -> Option<ConstInt> {
    use std::cmp::Ordering;
    let int32 = |v: i64| ConstInt::new(v, 32, true);
    let (cbits, csigned) = const_usual_arith(a, b);
    let cmp = |f: fn(Ordering) -> bool| {
        let ord = if csigned {
            ConstInt::new(a.v, cbits, true).v.cmp(&ConstInt::new(b.v, cbits, true).v)
        } else {
            ConstInt::new(a.v, cbits, false).u128().cmp(&ConstInt::new(b.v, cbits, false).u128())
        };
        int32(if f(ord) { 1 } else { 0 })
    };
    Some(match op {
        // Shifts do NOT use usual arithmetic conversion: the result type is the
        // PROMOTED left operand; a signed left shifts arithmetically.
        // An out-of-range count takes SIC's defined result (sic.md §"Rotate and
        // shift"; in C it is UB, and gcc folds an oversized count to 0 too): a
        // negative count shifts nothing; a count >= the width shifts everything
        // out (a signed `>>` fills with the sign).
        BinOpKind::Shl | BinOpKind::Shr => {
            let la = a.promote();
            let negative = b.signed && b.v < 0;
            let huge = !negative && (b.u128() >= la.bits as u128);
            let r = if negative {
                la.v
            } else if huge {
                if op == BinOpKind::Shr && la.signed && la.v < 0 { -1 } else { 0 }
            } else if op == BinOpKind::Shl {
                ((la.v as i128) << b.v) as i64
            } else if la.signed {
                la.v >> b.v
            } else {
                (la.u128() as u64 >> b.v) as i64
            };
            ConstInt::new(r, la.bits, la.signed)
        }
        // Equality is signedness-independent (equal normalized values); order uses
        // the common signedness so `-1 < 1u` compares as unsigned (false).
        BinOpKind::Eq => cmp(|o| o == Ordering::Equal),
        BinOpKind::Ne => cmp(|o| o != Ordering::Equal),
        BinOpKind::Lt => cmp(|o| o == Ordering::Less),
        BinOpKind::Le => cmp(|o| o != Ordering::Greater),
        BinOpKind::Gt => cmp(|o| o == Ordering::Greater),
        BinOpKind::Ge => cmp(|o| o != Ordering::Less),
        BinOpKind::LogAnd => int32((a.v != 0 && b.v != 0) as i64),
        BinOpKind::LogOr  => int32((a.v != 0 || b.v != 0) as i64),
        BinOpKind::RotL | BinOpKind::RotR => return None,
        _ => {
            let (au, bu) = (ConstInt::new(a.v, cbits, csigned), ConstInt::new(b.v, cbits, csigned));
            let res: i128 = match op {
                BinOpKind::Add => au.v as i128 + bu.v as i128,
                BinOpKind::Sub => au.v as i128 - bu.v as i128,
                BinOpKind::Mul => au.v as i128 * bu.v as i128,
                BinOpKind::Div if bu.v != 0 =>
                    if csigned { (au.v as i128) / (bu.v as i128) } else { (au.u128() / bu.u128()) as i128 },
                BinOpKind::Rem if bu.v != 0 =>
                    if csigned { (au.v as i128) % (bu.v as i128) } else { (au.u128() % bu.u128()) as i128 },
                BinOpKind::BitAnd => (au.u128() & bu.u128()) as i128,
                BinOpKind::BitOr  => (au.u128() | bu.u128()) as i128,
                BinOpKind::BitXor => (au.u128() ^ bu.u128()) as i128,
                _ => return None,   // Div/Rem by zero, or a non-arithmetic op
            };
            ConstInt::new(res as i64, cbits, csigned)
        }
    })
}

/// C's conversion of a floating value to the integer type `ty`.
fn float_to_int(f: f64, ty: &Type) -> i64 {
    match ty {
        Type::Bool => (f != 0.0) as i64,
        Type::Int { signed: false, .. } => f as u64 as i64,
        _ => f as i64,
    }
}

pub fn eval_const_expr(e: &Expr, enum_consts: &HashMap<String, i64>) -> Result<i64> {
    eval_const_typed(e, enum_consts).map(|c| c.v)
}

/// Typed constant folding (see [`ConstInt`]). Kept private; [`eval_const_expr`]
/// exposes just the value. Applies promotion/usual-arithmetic-conversion so a
/// mixed-sign compare (`-1 < 1u` → 0) or an unsigned bit op (`~0u` → 0xFFFFFFFF)
/// folds with the same result the typed IR/runtime path would produce.
pub(crate) fn eval_const_typed(e: &Expr, enum_consts: &HashMap<String, i64>) -> Result<ConstInt> {
    let int32 = |v: i64| ConstInt::new(v, 32, true);
    match &e.kind {
        ExprKind::IntLit(v, wide) => Ok(ConstInt::new(*v, if *wide { 64 } else { 32 }, true)),
        ExprKind::LabelAddr(id) => Ok(ConstInt::new(*id, 64, false)),
        // `__builtin_constant_p(x)` folds here as everywhere ([`builtin_constant_p`]),
        // so a `__builtin_constant_p(x) ? <fold> : <runtime>` ternary keeps only
        // its taken arm (QEMU's dup_const/tcg macros, whose other arm ends in
        // `qemu_build_not_reached_always()`).
        ExprKind::Call { func, args }
            if matches!(&func.kind, ExprKind::Ident(n) if n == "__builtin_constant_p") =>
        {
            Ok(int32(args.first().map_or(false, |a| builtin_constant_p(a, enum_consts)) as i64))
        }
        // The bit builtins on a constant (Linux's `ilog2(n)` is `63 -
        // __builtin_clzll(n)` for a constant `n`): `clz`/`ctz` of 0 is undefined,
        // so not a constant, as in GCC.
        // Linux's `cpu_to_be16(1)` as an enum value. A 16-bit result promotes to
        // `int`, the wider ones are unsigned.
        ExprKind::Call { func, args } if args.len() == 1 && matches!(&func.kind, ExprKind::Ident(n) if const_bswap_bits(n).is_some()) => {
            let ExprKind::Ident(n) = &func.kind else { unreachable!() };
            let v = eval_const_typed(&args[0], enum_consts)?.v as u64;
            Ok(match const_bswap_bits(n).unwrap() {
                16 => int32((v as u16).swap_bytes() as i64),
                32 => ConstInt::new((v as u32).swap_bytes() as i64, 32, false),
                _ => ConstInt::new(v.swap_bytes() as i64, 64, false),
            })
        }
        ExprKind::Call { func, args } if args.len() == 1 && matches!(&func.kind, ExprKind::Ident(n) if const_bit_builtin(n).is_some()) => {
            let ExprKind::Ident(n) = &func.kind else { unreachable!() };
            let (op, bits) = const_bit_builtin(n).unwrap();
            let v = eval_const_typed(&args[0], enum_consts)?.v as u64;
            let v = if bits == 32 { v & 0xffff_ffff } else { v };
            let r = match op {
                "clz" | "ctz" if v == 0 => return Err(CompileError::new(format!("`{}(0)` is not a constant", n))),
                "clz" => (if bits == 32 { (v as u32).leading_zeros() } else { v.leading_zeros() }) as i64,
                "ctz" => v.trailing_zeros() as i64,
                "popcount" => v.count_ones() as i64,
                "parity" => (v.count_ones() & 1) as i64,
                _ => if v == 0 { 0 } else { v.trailing_zeros() as i64 + 1 }, // ffs
            };
            Ok(int32(r))
        }
        ExprKind::UIntLit(v, wide) => Ok(ConstInt::new(*v as i64, if *wide { 64 } else { 32 }, false)),
        ExprKind::BoolLit(b) => Ok(int32(*b as i64)),
        ExprKind::CharLit(v) => Ok(int32(*v as i64)),
        ExprKind::Ident(name) => {
            enum_consts.get(name.as_str()).map(|v| const_int_for(*v)).ok_or_else(|| {
                CompileError::at(format!("'{}' is not a constant", name), None, 0, 0)
            })
        }
        // sic (sic.md §"Match"/§"Namespace"): a possibly scope-qualified enum
        // variant `Enum::VARIANT` (`std::FileStatus::IO`) folds to its discriminant/
        // tag — e.g. as a `switch` case label. Keyed by the variant (last segment).
        ExprKind::EnumVariant { variant, .. } => {
            enum_consts.get(variant.as_str()).map(|v| const_int_for(*v)).ok_or_else(|| {
                CompileError::at(format!("'{}' is not a constant", variant), None, 0, 0)
            })
        }
        ExprKind::Unary { op: op @ (UnOpKind::Neg | UnOpKind::BitNot | UnOpKind::Not), expr } =>
            Ok(const_unary(*op, eval_const_typed(expr, enum_consts)?)),
        ExprKind::BinOp { op, lhs, rhs } => {
            // Short-circuit `&&`/`||`: a constant-false `&&` (or constant-true `||`)
            // folds even when the other operand is not constant. This is what makes
            // `if (kvm_enabled() && x)` — where `kvm_enabled()` is `(0)` in a
            // user-mode build — a dead branch, so its call to the (unstubbed)
            // `kvm_arch_get_supported_cpuid` is never emitted.
            if matches!(op, BinOpKind::LogAnd) {
                if eval_const_typed(lhs, enum_consts)?.v == 0 { return Ok(int32(0)); }
                return Ok(int32(if eval_const_typed(rhs, enum_consts)?.v != 0 { 1 } else { 0 }));
            }
            if matches!(op, BinOpKind::LogOr) {
                if eval_const_typed(lhs, enum_consts)?.v != 0 { return Ok(int32(1)); }
                return Ok(int32(if eval_const_typed(rhs, enum_consts)?.v != 0 { 1 } else { 0 }));
            }
            let a = eval_const_typed(lhs, enum_consts)?;
            let b = eval_const_typed(rhs, enum_consts)?;
            const_binop(*op, a, b).ok_or_else(|| CompileError::new("non-constant expression"))
        }
        ExprKind::Ternary { cond, then, else_ } => {
            let (taken, other) = if eval_const_typed(cond, enum_consts)?.v != 0 { (then, else_) } else { (else_, then) };
            Ok(const_conditional(eval_const_typed(taken, enum_consts)?, eval_const_typed(other, enum_consts).ok()))
        }
        // GNU `a ?: b`: `a` when nonzero.
        ExprKind::Elvis { cond, else_ } => {
            let c = eval_const_typed(cond, enum_consts)?;
            let e = eval_const_typed(else_, enum_consts);
            if c.v != 0 { Ok(const_conditional(c, e.ok())) } else { Ok(const_conditional(e?, Some(c))) }
        }
        // `__builtin_choose_expr(cond, a, b)` selects an arm at compile time from
        // the constant condition; the unchosen arm is discarded and never
        // evaluated. The condition here uses an *accurate* `__builtin_constant_p`
        // (see `choose_cond_const`), unlike the conservative always-0 above:
        // QEMU's MIN_CONST/MAX_CONST (BDRV_REQUEST_MAX_SECTORS default in
        // virtio_blk_properties) is `__builtin_choose_expr(__builtin_constant_p(a)
        // && ..., min, (void)0)` — a wrong 0 selects the un-foldable `(void)0`.
        ExprKind::ChooseExpr { cond, then, else_ } => {
            if choose_cond_const(cond, enum_consts) != 0 {
                eval_const_typed(then, enum_consts)
            } else {
                eval_const_typed(else_, enum_consts)
            }
        }
        ExprKind::Cast { ty, expr } => {
            let inner = eval_const_typed(expr, enum_consts)?;
            // A cast to a primitive integer type re-types the value to that width and
            // signedness (truncating / re-signing). A non-primitive / typedef target
            // keeps the value AND its type unchanged (no type context here to resolve
            // it — matches the old behavior).
            Ok(match ast_prim_int_type(&ty.ty) {
                Some(Type::Int { bits, signed }) => ConstInt::new(inner.v, bits, signed),
                Some(Type::Bool) => ConstInt::new((inner.v != 0) as i64, 32, true),
                _ => inner,
            })
        }
        _ => {
            let sp = &e.span;
            Err(CompileError::at("non-constant expression", sp.file.clone(), sp.line, sp.col))
        }
    }
}

/// The `sic_ir::Type` for a primitive integer/bool AST type (x86-64 LP64 widths),
/// or None for anything else (typedefs, pointers, floats, aggregates). Used to
/// apply an integer cast during type-blind constant folding.
fn ast_prim_int_type(ty: &crate::ast::AstType) -> Option<Type> {
    use crate::ast::AstType;
    Some(match ty {
        AstType::Bool => Type::Bool,
        // Plain `char` is signed on x86-64.
        AstType::Char { signed } => Type::Int { bits: 8, signed: signed.unwrap_or(true) },
        AstType::Short { signed } => Type::Int { bits: 16, signed: *signed },
        AstType::Int { signed } => Type::Int { bits: 32, signed: *signed },
        AstType::Long { signed } | AstType::LongLong { signed } => Type::Int { bits: 64, signed: *signed },
        // sic's built-in aliases, then integer typedefs (`uint8_t`, `size_t`, …).
        AstType::Named(n) => match n.as_str() {
            "i8" => Type::Int { bits: 8, signed: true },   "u8" => Type::Int { bits: 8, signed: false },
            "i16" => Type::Int { bits: 16, signed: true }, "u16" => Type::Int { bits: 16, signed: false },
            "i32" => Type::Int { bits: 32, signed: true }, "u32" => Type::Int { bits: 32, signed: false },
            "i64" | "isize" => Type::Int { bits: 64, signed: true },
            "u64" | "usize" => Type::Int { bits: 64, signed: false },
            _ => return types::int_typedef(n),
        },
        _ => return None,
    })
}

pub(crate) fn const_bswap_bits(n: &str) -> Option<u32> {
    match n {
        "__builtin_bswap16" => Some(16),
        "__builtin_bswap32" => Some(32),
        "__builtin_bswap64" => Some(64),
        _ => None,
    }
}

/// `__builtin_clzll` → ("clz", 64): the constant-foldable bit builtins.
pub(crate) fn const_bit_builtin(n: &str) -> Option<(&'static str, u32)> {
    let r = n.strip_prefix("__builtin_")?;
    for op in ["clz", "ctz", "popcount", "parity", "ffs"] {
        if let Some(sfx) = r.strip_prefix(op) {
            return match sfx { "" => Some((op, 32)), "l" | "ll" => Some((op, 64)), _ => None };
        }
    }
    None
}

/// `__builtin_constant_p(e)`: `e` is a compile-time constant — an integer
/// constant expression, or a floating or string literal (GCC and Clang answer
/// so without optimization; a variable is never one). Every place sic answers
/// it uses this, so a condition folds the same way it would run.
pub(crate) fn builtin_constant_p(e: &Expr, enum_consts: &HashMap<String, i64>) -> bool {
    match &e.kind {
        ExprKind::FloatLit(_) | ExprKind::DecimalLit(_) | ExprKind::F80Lit(_) | ExprKind::StringLit(_) => true,
        ExprKind::Unary { op: UnOpKind::Neg, expr } => builtin_constant_p(expr, enum_consts),
        _ if eval_const_expr(e, enum_consts).is_ok() => true,
        // Constant whatever its value: that evaluator knows no type sizes.
        ExprKind::SizeofType(_) | ExprKind::SizeofExpr(_) | ExprKind::AlignofType(_)
        | ExprKind::AlignofExpr(_) | ExprKind::OffsetOf { .. } => true,
        ExprKind::Unary { op: UnOpKind::BitNot | UnOpKind::Not, expr } | ExprKind::Cast { expr, .. } =>
            builtin_constant_p(expr, enum_consts),
        ExprKind::BinOp { op, lhs, rhs } => {
            let by_zero = matches!(op, BinOpKind::Div | BinOpKind::Rem)
                && matches!(eval_const_expr(rhs, enum_consts), Ok(0));
            !by_zero && builtin_constant_p(lhs, enum_consts) && builtin_constant_p(rhs, enum_consts)
        }
        ExprKind::Ternary { cond, then, else_ } => builtin_constant_p(cond, enum_consts)
            && builtin_constant_p(then, enum_consts) && builtin_constant_p(else_, enum_consts),
        _ => false,
    }
}

/// Evaluate a `__builtin_choose_expr` condition at compile time.
fn choose_cond_const(e: &Expr, enum_consts: &HashMap<String, i64>) -> i64 {
    match &e.kind {
        ExprKind::Call { func, args }
            if matches!(&func.kind, ExprKind::Ident(n) if n == "__builtin_constant_p") =>
        {
            args.first().map_or(false, |a| builtin_constant_p(a, enum_consts)) as i64
        }
        ExprKind::BinOp { op: BinOpKind::LogAnd, lhs, rhs } =>
            (choose_cond_const(lhs, enum_consts) != 0 && choose_cond_const(rhs, enum_consts) != 0) as i64,
        ExprKind::BinOp { op: BinOpKind::LogOr, lhs, rhs } =>
            (choose_cond_const(lhs, enum_consts) != 0 || choose_cond_const(rhs, enum_consts) != 0) as i64,
        ExprKind::Unary { op: UnOpKind::Not, expr } =>
            (choose_cond_const(expr, enum_consts) == 0) as i64,
        ExprKind::ChooseExpr { cond, then, else_ } =>
            if choose_cond_const(cond, enum_consts) != 0 { choose_cond_const(then, enum_consts) }
            else { choose_cond_const(else_, enum_consts) },
        _ => eval_const_expr(e, enum_consts).unwrap_or(0),
    }
}

/// Determine which `inline` functions are reachable — and therefore must be
/// emitted — starting from the always-emitted roots (non-inline function bodies
/// and global-variable initializers) and following references transitively
/// through inline function bodies. Unreachable inline definitions are dropped,
/// which is what lets sic ignore the thousands of unused `extern __inline`
/// SIMD intrinsics pulled in by `<immintrin.h>` and friends.
fn compute_emitted_inlines(tu: &TranslationUnit) -> HashSet<String> {
    let mut inline_bodies: HashMap<&str, &Vec<Stmt>> = HashMap::default();
    for d in &tu.decls {
        if let Decl::Func { name, body: Some(b), inline: true, .. } = d {
            inline_bodies.insert(name.as_str(), b);
        }
    }
    if inline_bodies.is_empty() {
        return HashSet::default();
    }

    // Seed with everything referenced from always-emitted code.
    let mut worklist: Vec<String> = Vec::new();
    for d in &tu.decls {
        match d {
            Decl::Func { body: Some(b), inline: false, .. } => {
                for s in b { collect_stmt_names(s, &mut worklist); }
            }
            Decl::Var { declarators, .. } => {
                for decl in declarators {
                    if let Some(init) = &decl.init { collect_init_names(init, &mut worklist); }
                }
            }
            _ => {}
        }
    }

    // `__attribute__((used))`: emitted whatever refers to it (asm text, say).
    worklist.extend(tu.used_fns.iter().cloned());

    // Transitively pull in referenced inline functions.
    let mut emitted: HashSet<String> = HashSet::default();
    while let Some(name) = worklist.pop() {
        if let Some(body) = inline_bodies.get(name.as_str()) {
            if emitted.insert(name) {
                for s in *body { collect_stmt_names(s, &mut worklist); }
            }
        }
    }
    emitted
}

fn collect_init_names(init: &Initializer, out: &mut Vec<String>) {
    match init {
        Initializer::Expr(e) => collect_expr_names(e, out),
        Initializer::List(items) => {
            for it in items {
                for d in &it.designators {
                    if let Designator::Index(e) | Designator::IndexRange(e, _) = d {
                        collect_expr_names(e, out);
                    }
                }
                collect_init_names(&it.init, out);
            }
        }
    }
}

/// The named struct definitions (with their canonical name) carried by a top-level
/// declaration that actually declare member functions (sic.md §"Memory safety").
/// Whether a declaration comes from a module's own SIC source, not from a C header
/// or the runtime the compiler prepends (`<sic runtime>`).
fn from_sic_source(d: &Decl) -> bool {
    let span = match d {
        Decl::Func { span, .. } | Decl::Var { span, .. } | Decl::Namespace { span, .. } => span,
        Decl::StructDecl(sd) => &sd.span,
        _ => return true,
    };
    span.file.as_deref().map_or(true, |f| f.ends_with(".sic"))
}

/// A module's functions named like a C library function (`free`, `write`, `abort`,
/// …): name → its symbol, `<module>_<name>`. The runtime the compiler prepends and
/// the calls the compiler emits (string release, `new`, bounds failures) refer to
/// the C library's by name, and found the module's instead.
fn libc_clashes(tu: &TranslationUnit) -> HashMap<String, String> {
    let mut out = HashMap::default();
    let Some(module) = tu.decls.iter().find_map(|d| match d {
        Decl::Module(n, _) => Some(n.clone()),
        _ => None,
    }) else { return out };
    // What the C library has: its known functions, what C headers and the runtime
    // declare, and what the runtime and the compiler call besides.
    let mut libc: HashSet<&str> = libc_builtins::LIBC_PROTOTYPES.iter().map(|(n, _)| *n).collect();
    libc.extend(["write", "read", "abort", "clock_gettime", "dprintf", "mmap", "mprotect", "munmap", "nanosleep", "sleep"]);
    for d in &tu.decls {
        if let Decl::Func { name, .. } = d {
            if !from_sic_source(d) { libc.insert(name.as_str()); }
        }
    }
    for d in &tu.decls {
        if let Decl::Func { name, body: Some(_), .. } = d {
            if from_sic_source(d) && libc.contains(name.as_str()) {
                out.insert(name.clone(), format!("{}_{}", module, name));
            }
        }
    }
    out
}

/// Rename the `clashes` (see `libc_clashes`) in the module's own code: the
/// functions, their prototypes and every reference.
fn rename_libc_clashes(tu: &mut TranslationUnit, clashes: &HashMap<String, String>) {
    let resolve = |name: &str| clashes.get(name).cloned();
    let resolve_type = |_: &str| None;
    for d in tu.decls.iter_mut() {
        if !from_sic_source(d) { continue; }
        if let Decl::Func { name, .. } = d {
            if let Some(m) = clashes.get(name.as_str()) { *name = m.clone(); }
        }
        ns_resolve::NsRenamer::new(&resolve, &resolve_type).top_decl(d);
    }
}

fn struct_defs_with_methods(d: &Decl) -> Vec<(String, &StructDef)> {
    let mut out = Vec::new();
    match d {
        Decl::StructDecl(s) | Decl::Var { base_ty: QualType { ty: AstType::Struct(s), .. }, .. } => {
            if !s.methods.is_empty() {
                if let Some(n) = &s.name { out.push((n.clone(), s)); }
            }
        }
        Decl::TypeDef { names, .. } => {
            for (alias, qt) in names {
                if let AstType::Struct(s) = &qt.ty {
                    if !s.methods.is_empty() {
                        out.push((s.name.clone().unwrap_or_else(|| alias.clone()), s));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// Does this declaration introduce any sic struct member functions?
fn decl_has_methods(d: &Decl) -> bool {
    !struct_defs_with_methods(d).is_empty()
}

/// Rewrite a constructor/destructor body so a bare reference to a struct field
/// `f` becomes `self->f` (sic.md §"Memory safety"). A name shadowed by a local
/// declared in the body is left alone (it refers to the local, not the field).
fn rewrite_implicit_self(body: &mut [Stmt], fields: &HashSet<String>) {
    let mut local_set: HashSet<String> = HashSet::default();
    for s in body.iter() { collect_declared_locals(s, &mut local_set); }
    let targets: HashSet<String> = fields.difference(&local_set).cloned().collect();
    if targets.is_empty() { return; }
    for s in body.iter_mut() { rw_self_stmt(s, &targets); }
}

/// Collect the struct fields a destructor `del`s (sic.md §"Memory safety"): the
/// struct's OWNED, refcounted fields. Scans for `del <field>` / `del self->field` /
/// `del self.field` (before implicit-`self` rewriting). Used so a managed-struct
/// copy retains exactly the owned fields, never a borrowed pointer.
fn collect_deleted_fields(body: &[Stmt], fields: &HashSet<String>, out: &mut Vec<String>) {
    fn field_of(e: &Expr, fields: &HashSet<String>) -> Option<String> {
        match &e.kind {
            ExprKind::Ident(n) if fields.contains(n) => Some(n.clone()),
            ExprKind::Field { base, name } | ExprKind::Arrow { base, name }
                if matches!(&base.kind, ExprKind::Ident(b) if b == "self") && fields.contains(name)
                => Some(name.clone()),
            _ => None,
        }
    }
    fn walk(s: &Stmt, fields: &HashSet<String>, out: &mut Vec<String>) {
        match s {
            Stmt::Delete(e, _) => {
                if let Some(f) = field_of(e, fields) {
                    if !out.contains(&f) { out.push(f); }
                }
            }
            Stmt::Block(ss, _) | Stmt::Unsafe(ss, _) => for s in ss { walk(s, fields, out); },
            Stmt::If { then, else_, .. } => {
                walk(then, fields, out);
                if let Some(e) = else_ { walk(e, fields, out); }
            }
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. }
            | Stmt::Default(body, _) | Stmt::Label(_, body, _) | Stmt::Defer(body, _)
            | Stmt::For { body, .. } => walk(body, fields, out),
            Stmt::ForEach { body, .. } => walk(body, fields, out),
            Stmt::Switch { body, .. } => walk(body, fields, out),
            Stmt::Match { arms, .. } => for a in arms { walk(&a.body, fields, out); },
            Stmt::Case(_, body, _) | Stmt::CaseRange(_, _, body, _) => walk(body, fields, out),
            Stmt::Guard { else_body, .. } => walk(else_body, fields, out),
            _ => {}
        }
    }
    for s in body { walk(s, fields, out); }
}

/// Names of variables *declared* (not merely used) anywhere within a statement —
/// so a field shadowed by a local is excluded from implicit-`self` rewriting.
fn collect_declared_locals(s: &Stmt, out: &mut HashSet<String>) {
    let decl_names = |d: &Decl, out: &mut HashSet<String>| {
        if let Decl::Var { declarators, .. } = d {
            for de in declarators { out.insert(de.name.clone()); }
        }
    };
    match s {
        Stmt::Decl(d) => decl_names(d, out),
        Stmt::Block(ss, _) | Stmt::Unsafe(ss, _) => for s in ss { collect_declared_locals(s, out); },
        Stmt::If { then, else_, .. } => {
            collect_declared_locals(then, out);
            if let Some(e) = else_ { collect_declared_locals(e, out); }
        }
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. }
        | Stmt::Default(body, _) | Stmt::Label(_, body, _) | Stmt::Defer(body, _) =>
            collect_declared_locals(body, out),
        Stmt::For { init, body, .. } => {
            if let Some(ForInit::Decl(d)) = init { decl_names(d, out); }
            collect_declared_locals(body, out);
        }
        Stmt::ForEach { name, body, .. } => { out.insert(name.clone()); collect_declared_locals(body, out); }
        Stmt::Switch { body, .. } => collect_declared_locals(body, out),
        Stmt::Match { arms, .. } => for a in arms {
            if let Some(b) = &a.binding { out.insert(b.clone()); }
            collect_declared_locals(&a.body, out);
        },
        Stmt::Case(_, body, _) | Stmt::CaseRange(_, _, body, _) => collect_declared_locals(body, out),
        Stmt::Guard { binding, else_body, .. } => {
            if let Some((_, n)) = binding { out.insert(n.clone()); }
            collect_declared_locals(else_body, out);
        }
        _ => {}
    }
}

fn rw_self_expr(e: &mut Expr, t: &HashSet<String>) {
    use ExprKind::*;
    match &mut e.kind {
        Ident(n) if t.contains(n) => {
            let name = n.clone();
            let sp = e.span.clone();
            e.kind = Arrow { base: Box::new(Expr { kind: Ident("self".to_string()), span: sp }), name };
        }
        BinOp { lhs, rhs, .. } | Assign { lhs, rhs, .. } | Swap { lhs, rhs }
        | Comma(lhs, rhs) => { rw_self_expr(lhs, t); rw_self_expr(rhs, t); }
        Unary { expr, .. } | PreInc { expr, .. } | Ref { expr, .. }
        | SizeofExpr(expr) | AlignofExpr(expr) | TypeId(expr) => rw_self_expr(expr, t),
        Cast { expr, .. } => rw_self_expr(expr, t),
        Call { func, args } => { rw_self_expr(func, t); for a in args { rw_self_expr(a, t); } }
        Index { base, index } => { rw_self_expr(base, t); rw_self_expr(index, t); }
        Field { base, .. } | Arrow { base, .. } | OptField { base, .. } => rw_self_expr(base, t),
        New { args, .. } => { for c in args { rw_self_expr(c, t); } }
        Slice { base, lo, hi } => {
            rw_self_expr(base, t);
            if let Some(x) = lo { rw_self_expr(x, t); }
            if let Some(x) = hi { rw_self_expr(x, t); }
        }
        Ternary { cond, then, else_ } | ChooseExpr { cond, then, else_ } => {
            rw_self_expr(cond, t); rw_self_expr(then, t); rw_self_expr(else_, t);
        }
        Elvis { cond, else_ } => { rw_self_expr(cond, t); rw_self_expr(else_, t); }
        TupleExpr(items) => { for i in items { rw_self_expr(i, t); } }
        _ => {}
    }
}

fn rw_self_stmt(s: &mut Stmt, t: &HashSet<String>) {
    match s {
        Stmt::Expr(e, _) | Stmt::GotoIndirect(e, _) | Stmt::Return(Some(e), _) | Stmt::Delete(e, _) => rw_self_expr(e, t),
        Stmt::Block(ss, _) | Stmt::Unsafe(ss, _) => { for s in ss { rw_self_stmt(s, t); } }
        Stmt::Decl(Decl::Var { declarators, .. }) => {
            for d in declarators {
                if let Some(Initializer::Expr(e)) = &mut d.init { rw_self_expr(e, t); }
            }
        }
        Stmt::If { cond, then, else_, .. } => {
            rw_self_expr(cond, t); rw_self_stmt(then, t);
            if let Some(e) = else_ { rw_self_stmt(e, t); }
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
            rw_self_expr(cond, t); rw_self_stmt(body, t);
        }
        Stmt::For { init, cond, post, body, .. } => {
            match init {
                Some(ForInit::Expr(e)) => rw_self_expr(e, t),
                Some(ForInit::Decl(Decl::Var { declarators, .. })) => {
                    for d in declarators { if let Some(Initializer::Expr(e)) = &mut d.init { rw_self_expr(e, t); } }
                }
                _ => {}
            }
            if let Some(e) = cond { rw_self_expr(e, t); }
            if let Some(e) = post { rw_self_expr(e, t); }
            rw_self_stmt(body, t);
        }
        Stmt::ForEach { iterable, body, .. } => { rw_self_expr(iterable, t); rw_self_stmt(body, t); }
        Stmt::Switch { val, body, .. } => { rw_self_expr(val, t); rw_self_stmt(body, t); }
        Stmt::Match { scrutinee, arms, .. } => {
            rw_self_expr(scrutinee, t);
            for a in arms { rw_self_stmt(&mut a.body, t); }
        }
        Stmt::Case(e, body, _) => { rw_self_expr(e, t); rw_self_stmt(body, t); }
        Stmt::CaseRange(lo, hi, body, _) => { rw_self_expr(lo, t); rw_self_expr(hi, t); rw_self_stmt(body, t); }
        Stmt::Default(body, _) | Stmt::Label(_, body, _) | Stmt::Defer(body, _) => rw_self_stmt(body, t),
        Stmt::Guard { cond, else_body, .. } => { rw_self_expr(cond, t); rw_self_stmt(else_body, t); }
        _ => {}
    }
}

/// The sic prelude's built-in generic enums (sic.md §"Match"): `Option<T>` and
/// `Result<T,E>`, so users get them without declaring `enum Option<T> {…}`.
fn blessed_enum_templates() -> Vec<EnumDef> {
    let named = |n: &str| QualType {
        ty: AstType::Named(n.to_string()), qualifiers: Vec::new(), storage: None,
    };
    let variant = |name: &str, payload: Option<QualType>| EnumVariant {
        name: name.to_string(), value: None, payload, span: crate::lexer::Span::default(),
    };
    vec![
        EnumDef {
            name: Some("Option".to_string()),
            variants: Some(vec![variant("Some", Some(named("T"))), variant("None", None)]),
            packed: false, type_params: vec!["T".to_string()], private: false, span: crate::lexer::Span::default(),
        },
        EnumDef {
            name: Some("Result".to_string()),
            variants: Some(vec![variant("Ok", Some(named("T"))), variant("Err", Some(named("E")))]),
            packed: false, type_params: vec!["T".to_string(), "E".to_string()], private: false, span: crate::lexer::Span::default(),
        },
        // sic iterators (sic.md §"Iterators"): a custom `next()` returns this so the
        // range-`for` knows whether to yield another element or stop.
        EnumDef {
            name: Some("Iterator".to_string()),
            variants: Some(vec![variant("Stop", None), variant("Next", Some(named("T")))]),
            packed: false, type_params: vec!["T".to_string()], private: false, span: crate::lexer::Span::default(),
        },
    ]
}

// ─── generic-enum monomorphization collectors (sic.md §"Match") ────────────────

/// Substitute type parameters (bound to concrete `AstType`s) throughout a type,
/// e.g. `T` → `int`, `T*` → `int*`. Used to specialize a generic enum's payloads.
/// sic named parameters (sic.md §"Named parameters"): map a call's arguments — some
/// positional, some `name = value` — onto the callee's fixed parameters, returning a
/// purely positional list (fixed slots in order, then the variadic tail in written
/// order). Rules: named arguments may only follow positional ones; each name must
/// match an as-yet-unfilled fixed parameter (or, for a variadic callee, drop to the
/// tail with its name discarded — a future `va_dict` will capture the pairs); a
/// name is given at most once; and
/// every fixed parameter must end up filled.
fn reorder_named_args(
    args: &[Expr],
    param_names: &[String],
    variadic: bool,
    sp: &crate::lexer::Span,
) -> Result<Vec<Expr>> {
    use crate::ast::ExprKind;
    let err = |m: String| CompileError::at(m, sp.file.clone(), sp.line, sp.col);
    let k = param_names.len();
    let mut slots: Vec<Option<Expr>> = (0..k).map(|_| None).collect();
    let mut tail: Vec<Expr> = Vec::new();
    let mut seen_named = false;
    let mut tail_names: Vec<&str> = Vec::new();
    let mut pos = 0usize;
    for arg in args {
        match &arg.kind {
            ExprKind::NamedArg { name, value } => {
                seen_named = true;
                if let Some(i) = param_names.iter().position(|p| !p.is_empty() && p == name) {
                    if slots[i].is_some() {
                        return Err(err(format!("parameter `{}` given more than once", name)));
                    }
                    slots[i] = Some((**value).clone());
                } else if variadic {
                    // A variadic (or unknown-name) argument: drop the name, keep order.
                    // Each name still names one argument.
                    if tail_names.contains(&name.as_str()) {
                        return Err(err(format!("argument `{}` given more than once", name)));
                    }
                    tail_names.push(name);
                    tail.push((**value).clone());
                } else {
                    return Err(err(format!("function has no parameter named `{}`", name)));
                }
            }
            _ => {
                if seen_named {
                    return Err(err("positional argument after a named argument".to_string()));
                }
                if pos < k {
                    slots[pos] = Some(arg.clone());
                } else {
                    // Beyond the fixed parameters: a variadic positional (or an
                    // arity error the normal call path will report).
                    tail.push(arg.clone());
                }
                pos += 1;
            }
        }
    }
    let mut out = Vec::with_capacity(k + tail.len());
    for (i, slot) in slots.into_iter().enumerate() {
        match slot {
            Some(e) => out.push(e),
            None => {
                let pname = &param_names[i];
                let which = if pname.is_empty() { format!("#{}", i + 1) } else { format!("`{}`", pname) };
                return Err(err(format!("missing argument for parameter {}", which)));
            }
        }
    }
    out.extend(tail);
    Ok(out)
}

/// sic generic functions (sic.md §"Generics"): infer type parameters by matching a
/// parameter's declared type `pattern` (which may mention type parameters) against
/// the concrete argument type. A bare type parameter binds to `concrete`; `T*`/`T[]`
/// recurse into the pointee/element. Re-binding a parameter to a different type is a
/// conflict (`add(1, 2.0)`). Positions that don't mention a parameter contribute
/// nothing; an ultimately-unbound parameter is reported by the caller.
fn unify_type(
    pattern: &AstType,
    concrete: &Type,
    params: &sic_ir::fast_hash::HashSet<String>,
    out: &mut HashMap<String, Type>,
    ptr_size: u32,
) -> Result<()> {
    use AstType::*;
    match pattern {
        Named(n) if params.contains(n) => {
            if let Some(prev) = out.get(n) {
                if prev != concrete {
                    return Err(CompileError::new(format!(
                        "conflicting types for type parameter `{}`: `{}` vs `{}`",
                        n, types::type_display_name(prev), types::type_display_name(concrete))));
                }
            } else {
                out.insert(n.clone(), concrete.clone());
            }
        }
        // A `T*` parameter also matches an array argument (it decays to a pointer).
        Pointer { base, .. } => match concrete {
            Type::Pointer(inner) | Type::Array { elem: inner, .. } =>
                unify_type(&base.ty, inner, params, out, ptr_size)?,
            _ => {}
        },
        Array { base, .. } => match concrete {
            Type::Pointer(inner) | Type::Array { elem: inner, .. } =>
                unify_type(&base.ty, inner, params, out, ptr_size)?,
            _ => {}
        },
        // A container parameter (`list<T>`, `set<T>`, `dict<K,V>`) binds its element
        // type parameter(s) from the concrete container argument (sic.md §"Generics").
        Generic { name, args } => match name.as_str() {
            "list" if types::is_list(concrete) => {
                if let Some(a) = args.get(0) {
                    unify_type(&a.ty, &types::list_elem(concrete, ptr_size), params, out, ptr_size)?;
                }
            }
            "set" if types::is_set(concrete) => {
                if let Some(a) = args.get(0) {
                    unify_type(&a.ty, &types::set_elem(concrete, ptr_size), params, out, ptr_size)?;
                }
            }
            "dict" if types::is_dict(concrete) => {
                if let Some((k, v)) = types::dict_kv(concrete, ptr_size) {
                    if let Some(a) = args.get(0) { unify_type(&a.ty, &k, params, out, ptr_size)?; }
                    if let Some(a) = args.get(1) { unify_type(&a.ty, &v, params, out, ptr_size)?; }
                }
            }
            _ => {}
        },
        _ => {}
    }
    Ok(())
}

fn subst_ast_type(ty: &AstType, subst: &HashMap<String, AstType>) -> AstType {
    use AstType::*;
    match ty {
        Named(n) => subst.get(n).cloned().unwrap_or_else(|| ty.clone()),
        Pointer { base, quals } => Pointer {
            base: Box::new(QualType { ty: subst_ast_type(&base.ty, subst), qualifiers: base.qualifiers.clone(), storage: base.storage.clone() }),
            quals: quals.clone(),
        },
        Array { base, size, vector } => Array {
            base: Box::new(QualType { ty: subst_ast_type(&base.ty, subst), qualifiers: base.qualifiers.clone(), storage: base.storage.clone() }),
            size: size.clone(),
            vector: *vector,
        },
        Generic { name, args } => Generic {
            name: name.clone(),
            args: args.iter().map(|a| QualType { ty: subst_ast_type(&a.ty, subst), qualifiers: a.qualifiers.clone(), storage: a.storage.clone() }).collect(),
        },
        other => other.clone(),
    }
}

/// Collect every generic-enum instantiation `Name<args…>` in a type (inner args
/// pushed before the outer type, so nested instantiations register in order).
/// The first line of the error a unit returns when it needs Rust generic
/// instances its bindings lack (one `dir\tmodule\ttype` line each follows): the
/// driver builds them and compiles the unit again.
pub const RUST_INSTANCES_MARKER: &str = "__sic_rust_instances__";

/// A Rust generic instance's name suffix (shared with `cargo sic`, which names
/// the instance wrapper the same way).
pub use sic_rust_names::args_mangled as rust_args_mangled;

fn collect_generics_type(ty: &AstType, out: &mut Vec<(String, Vec<QualType>)>) {
    use AstType::*;
    match ty {
        Generic { name, args } => {
            for a in args { collect_generics_type(&a.ty, out); }
            // `dict<K,V>` and the containers are built-ins, not user generic enums —
            // don't try to monomorphize them as one (sic.md §"Dict"). A `Task<T>`
            // is collected to register its handle type (sic.md §"Async").
            if name != "dict" && name != "set" && name != "list" && name != "tuple" {
                out.push((name.clone(), args.clone()));
            }
        }
        Pointer { base, .. } | Array { base, .. } => collect_generics_type(&base.ty, out),
        Function { ret, params, .. } => {
            collect_generics_type(&ret.ty, out);
            for p in params { collect_generics_type(&p.ty.ty, out); }
        }
        // A struct/union definition's member types (`struct T { Option<i32> o; }`):
        // they were never scanned, so a generic used only as a field was "used
        // before instantiation".
        Struct(sd) => for f in sd.fields.iter().flatten() { collect_generics_type(&f.ty.ty, out); },
        Union(ud) => for f in ud.fields.iter().flatten() { collect_generics_type(&f.ty.ty, out); },
        _ => {}
    }
}

/// Extract a plain integer-literal value from a default-argument expression, for
/// carrying across a module boundary (sic.md §"Default parameters"). Handles
/// int/uint/char/bool literals and a unary `-`/`~`; anything else → `None` (such a
/// default remains a same-unit-only convenience).
fn const_int_literal(e: &Expr) -> Option<i64> {
    use crate::ast::{ExprKind as E, UnOpKind as U};
    match &e.kind {
        E::IntLit(v, _) => Some(*v),
        E::UIntLit(v, _) => Some(*v as i64),
        E::CharLit(v) => Some(*v as i64),
        E::BoolLit(b) => Some(if *b { 1 } else { 0 }),
        E::Unary { op: U::Neg, expr } => const_int_literal(expr).map(|v| -v),
        E::Unary { op: U::BitNot, expr } => const_int_literal(expr).map(|v| !v),
        _ => None,
    }
}

fn collect_generics_decl(d: &Decl, out: &mut Vec<(String, Vec<QualType>)>) {
    match d {
        Decl::Var { base_ty, declarators, .. } => {
            collect_generics_type(&base_ty.ty, out);
            for dc in declarators { collect_generics_type(&dc.ty.ty, out); }
        }
        Decl::Func { ret_ty, params, body, .. } => {
            collect_generics_type(&ret_ty.ty, out);
            for p in params { collect_generics_type(&p.ty.ty, out); }
            if let Some(b) = body { for s in b { collect_generics_stmt(s, out); } }
        }
        Decl::TypeDef { names, .. } => { for (_, qt) in names { collect_generics_type(&qt.ty, out); } }
        Decl::StructDecl(sd) => collect_generics_type(&AstType::Struct(sd.clone()), out),
        _ => {}
    }
}

fn collect_generics_stmt(s: &Stmt, out: &mut Vec<(String, Vec<QualType>)>) {
    match s {
        Stmt::Decl(d) => collect_generics_decl(d, out),
        Stmt::Block(ss, _) | Stmt::Unsafe(ss, _) => for x in ss { collect_generics_stmt(x, out); },
        Stmt::Guard { binding, else_body, .. } => {
            if let Some((Some(ty), _)) = binding { collect_generics_type(&ty.ty, out); }
            collect_generics_stmt(else_body, out);
        }
        Stmt::If { then, else_, .. } => {
            collect_generics_stmt(then, out);
            if let Some(e) = else_ { collect_generics_stmt(e, out); }
        }
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } | Stmt::Switch { body, .. }
        | Stmt::Label(_, body, _) | Stmt::Default(body, _) | Stmt::Defer(body, _)
        | Stmt::Case(_, body, _) | Stmt::CaseRange(_, _, body, _) => collect_generics_stmt(body, out),
        Stmt::For { init, body, .. } => {
            if let Some(crate::ast::ForInit::Decl(d)) = init { collect_generics_decl(d, out); }
            collect_generics_stmt(body, out);
        }
        Stmt::Match { arms, .. } => for a in arms { collect_generics_stmt(&a.body, out); },
        _ => {}
    }
}

fn collect_stmt_names(s: &Stmt, out: &mut Vec<String>) {
    match s {
        Stmt::Decl(d) => collect_decl_names(d, out),
        Stmt::Expr(e, _) | Stmt::GotoIndirect(e, _) => collect_expr_names(e, out),
        Stmt::Block(ss, _) => { for s in ss { collect_stmt_names(s, out); } }
        Stmt::If { cond, then, else_, .. } => {
            collect_expr_names(cond, out);
            collect_stmt_names(then, out);
            if let Some(e) = else_ { collect_stmt_names(e, out); }
        }
        Stmt::While { cond, body, .. } => { collect_expr_names(cond, out); collect_stmt_names(body, out); }
        Stmt::DoWhile { body, cond, .. } => { collect_stmt_names(body, out); collect_expr_names(cond, out); }
        Stmt::For { init, cond, post, body, .. } => {
            match init {
                Some(ForInit::Decl(d)) => collect_decl_names(d, out),
                Some(ForInit::Expr(e)) => collect_expr_names(e, out),
                None => {}
            }
            if let Some(e) = cond { collect_expr_names(e, out); }
            if let Some(e) = post { collect_expr_names(e, out); }
            collect_stmt_names(body, out);
        }
        Stmt::Return(Some(e), _) => collect_expr_names(e, out),
        Stmt::Label(_, body, _) => collect_stmt_names(body, out),
        Stmt::Case(e, body, _) => { collect_expr_names(e, out); collect_stmt_names(body, out); }
        Stmt::CaseRange(lo, hi, body, _) => {
            collect_expr_names(lo, out); collect_expr_names(hi, out); collect_stmt_names(body, out);
        }
        Stmt::Default(body, _) => collect_stmt_names(body, out),
        Stmt::Defer(body, _) => collect_stmt_names(body, out),
        Stmt::Delete(e, _) => collect_expr_names(e, out),
        Stmt::Switch { val, body, .. } => { collect_expr_names(val, out); collect_stmt_names(body, out); }
        Stmt::Match { scrutinee, arms, .. } => {
            collect_expr_names(scrutinee, out);
            for a in arms { collect_stmt_names(&a.body, out); }
        }
        Stmt::Unsafe(body, _) => { for s in body { collect_stmt_names(s, out); } }
        Stmt::ForEach { name, iterable, body, .. } => {
            collect_expr_names(iterable, out);
            out.push(name.clone());
            collect_stmt_names(body, out);
        }
        Stmt::Guard { binding, cond, else_body, .. } => {
            collect_expr_names(cond, out);
            if let Some((_, n)) = binding { out.push(n.clone()); }
            collect_stmt_names(else_body, out);
        }
        Stmt::Asm(a) => {
            for o in a.outputs.iter().chain(&a.inputs) { collect_expr_names(&o.expr, out); }
        }
        Stmt::Return(None, _) | Stmt::Break(_) | Stmt::Continue(_)
        | Stmt::Goto(_, _) | Stmt::AddrLabels(_) | Stmt::Null(_) | Stmt::Fallthrough(_) | Stmt::Fence { .. } | Stmt::UnknownType(..) => {}
    }
}

fn collect_decl_names(d: &Decl, out: &mut Vec<String>) {
    if let Decl::Var { declarators, .. } = d {
        for decl in declarators {
            if let Some(init) = &decl.init { collect_init_names(init, out); }
            // A `__attribute__((cleanup(fn)))` function is referenced only by the
            // cleanup emission, not by an Ident — record it so a `static inline`
            // cleanup (glib's `g_autoptr`) is still emitted.
            if let Some(f) = &decl.cleanup { out.push(f.clone()); }
        }
    }
}

/// An expression of type `long double` the constant folder knows: a literal,
/// a conversion to `long double`, or arithmetic with one of those.
fn is_f80_expr(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::F80Lit(_) => true,
        ExprKind::Cast { ty, .. } => matches!(ty.ty, AstType::LongDouble),
        ExprKind::Unary { op: UnOpKind::Neg, expr } => is_f80_expr(expr),
        ExprKind::BinOp { op: BinOpKind::Add | BinOpKind::Sub | BinOpKind::Mul | BinOpKind::Div, lhs, rhs } =>
            is_f80_expr(lhs) || is_f80_expr(rhs),
        _ => false,
    }
}

fn collect_expr_names(e: &Expr, out: &mut Vec<String>) {
    use ExprKind::*;
    match &e.kind {
        Ident(name) => out.push(name.clone()),
        BinOp { lhs, rhs, .. } | Comma(lhs, rhs) => {
            collect_expr_names(lhs, out); collect_expr_names(rhs, out);
        }
        Assign { lhs, rhs, .. } | Swap { lhs, rhs } => { collect_expr_names(lhs, out); collect_expr_names(rhs, out); }
        Unary { expr, .. } | PreInc { expr, .. } | PostInc { expr, .. }
        | SizeofExpr(expr) | AlignofExpr(expr) => collect_expr_names(expr, out),
        Ternary { cond, then, else_ } => {
            collect_expr_names(cond, out); collect_expr_names(then, out); collect_expr_names(else_, out);
        }
        Elvis { cond, else_ } => { collect_expr_names(cond, out); collect_expr_names(else_, out); }
        Match { scrutinee, arms } => {
            collect_expr_names(scrutinee, out);
            for a in arms {
                if let Some(b) = &a.binding { out.push(b.clone()); }
                collect_stmt_names(&a.body, out);
            }
        }
        ChooseExpr { cond, then, else_ } => {
            collect_expr_names(cond, out); collect_expr_names(then, out); collect_expr_names(else_, out);
        }
        Call { func, args } => {
            collect_expr_names(func, out);
            for a in args { collect_expr_names(a, out); }
        }
        GenericRef { name, .. } => out.push(name.clone()),
        NamedArg { value, .. } => collect_expr_names(value, out),
        Index { base, index } => { collect_expr_names(base, out); collect_expr_names(index, out); }
        Slice { base, lo, hi } => {
            collect_expr_names(base, out);
            if let Some(e) = lo { collect_expr_names(e, out); }
            if let Some(e) = hi { collect_expr_names(e, out); }
        }
        New { args, .. } => { for e in args { collect_expr_names(e, out); } }
        Ref { expr, .. } => collect_expr_names(expr, out),
        Field { base, .. } | Arrow { base, .. } => collect_expr_names(base, out),
        Cast { expr, .. } => collect_expr_names(expr, out),
        Generic { controlling, assocs } => {
            collect_expr_names(controlling, out);
            for (_, e) in assocs { collect_expr_names(e, out); }
        }
        StmtExpr(stmts) => { for s in stmts { collect_stmt_names(s, out); } }
        CompoundLiteral { init, .. } => {
            for it in init {
                for d in &it.designators {
                    if let Designator::Index(e) | Designator::IndexRange(e, _) = d {
                        collect_expr_names(e, out);
                    }
                }
                collect_init_names(&it.init, out);
            }
        }
        VaStart { list, last } => { collect_expr_names(list, out); collect_expr_names(last, out); }
        VaArg { list, .. } => collect_expr_names(list, out),
        VaEnd { list } => collect_expr_names(list, out),
        VaCopy { dst, src } => { collect_expr_names(dst, out); collect_expr_names(src, out); }
        OffsetOf { designators, .. } => {
            for d in designators {
                if let OffsetDesignator::Index(e) = d { collect_expr_names(e, out); }
            }
        }
        TupleExpr(elems) => { for e in elems { collect_expr_names(e, out); } }
        Lambda { body, .. } => { for s in body { collect_stmt_names(s, out); } }
        Guard { body, .. } => { for s in body { collect_stmt_names(s, out); } }
        OptField { base, .. } => collect_expr_names(base, out),
        // `typeid(e)` inspects only the type — `e` is never evaluated.
        TypeId(_) => {}
        IntLit(..) | UIntLit(..) | BoolLit(_) | BigIntLit(_) | DecimalLit(_) | FloatLit(_) | F80Lit(_) | StringLit(_) | WideStringLit(..) | CharLit(_) | Nullptr | LabelAddr(_)
        | SizeofType(_) | AlignofType(_) | TypesCompatible(..) | EnumVariant { .. } | TypeMember { .. } | TypeIdOf(_) => {}
    }
}

/// Give an error raised without a location (e.g. "unknown type" from type
/// lowering) the location of the statement/declaration being lowered. An error
/// that already has one keeps it.
pub(crate) fn locate_error(mut e: CompileError, file: Option<std::rc::Rc<str>>, line: u32, col: u32) -> CompileError {
    if e.file.is_none() && e.line == 0 && line > 0 {
        e.file = file;
        e.line = line;
        e.col = col;
    }
    e
}

/// The source location of a declaration, where its span records one:
/// (file, line, column).
pub(crate) fn decl_loc(d: &Decl) -> (Option<std::rc::Rc<str>>, u32, u32) {
    match d {
        Decl::Var { span, .. } | Decl::Func { span, .. } | Decl::TypeDef { span, .. }
        | Decl::ExprStmt(_, span) | Decl::Import { span, .. } | Decl::Namespace { span, .. }
        | Decl::StaticAssert { span, .. } =>
            (span.file.clone(), span.line, span.col),
        _ => (None, 0, 0),
    }
}

/// The qualifiers (const, volatile) of each pointee level of a pointer or
/// array type, outermost first: `const int * const p` → [(const)]. None when
/// a level is a typedef name (its qualifiers are not visible here).
/// The declared object itself is `const`: `const int x`, `int *const p`.
pub(crate) fn qt_top_const(qt: &QualType) -> bool {
    qt.is_const() || matches!(&qt.ty, AstType::Pointer { quals, .. } if quals.contains(&TypeQual::Const))
}

pub(crate) fn pointee_quals(qt: &QualType) -> Option<Vec<(bool, bool)>> {
    let mut out = Vec::new();
    let mut cur = qt;
    loop {
        match &cur.ty {
            AstType::Pointer { base, .. } | AstType::Array { base, .. } => {
                out.push((base.is_const(), base.qualifiers.contains(&TypeQual::Volatile)));
                cur = base;
            }
            // A typedef name, `typeof` or `auto` hides its own qualifiers: unknown
            // at the top, and the levels above it are all that is known below a
            // pointer.
            AstType::Named(_) | AstType::Typeof(_) | AstType::Auto =>
                return if out.is_empty() { None } else { Some(out) },
            _ => return Some(out),
        }
    }
}

/// The generic operations on an `any`'s value (`Lowerer::ensure_any_op_fn`).
#[derive(Clone, Copy)]
enum AnyOp { Retain, Release, FromWord, Clone }

/// A sic function written `auto f(…)` (the `auto` storage class, with C's
/// implicit `int`): its result type is inferred from its body, not `int`.
pub(crate) fn auto_result(sic: bool, storage: &Option<StorageClass>, ret_ty: &QualType) -> bool {
    sic && matches!(storage, Some(StorageClass::Auto)) && matches!(ret_ty.ty, AstType::Int { signed: true })
}

/// A function defined twice, or a global initialized twice, in one unit is an
/// error, as GCC's "redefinition of". The later one silently won (a function)
/// or lost (a global). A C `inline` definition may be repeated (GNU `extern
/// inline` then the real one); a generic function's instances are named apart,
/// and weak definitions merge.
fn check_redefinitions(tu: &TranslationUnit, sic: bool) -> Result<()> {
    // Weak definitions merge: sic's runtimes are prepended to each file of a
    // folder module that uses them, as weak functions.
    let weak: HashSet<&str> = tu.weak_fns.iter().map(|s| s.as_str()).collect();
    let mut defs: Vec<(&str, &crate::lexer::Span)> = Vec::new();
    for d in &tu.decls {
        match d {
            Decl::Func { name, body: Some(_), type_params, inline, span, .. }
                if type_params.is_empty() && (sic || !*inline) && !weak.contains(name.as_str()) => defs.push((name, span)),
            Decl::Var { base_ty, declarators, span, weak: false, .. } if base_ty.storage != Some(StorageClass::Extern)
                && base_ty.storage != Some(StorageClass::Typedef) =>
            {
                for de in declarators.iter().filter(|de| de.init.is_some()) { defs.push((&de.name, span)); }
            }
            _ => {}
        }
    }
    let mut seen: HashMap<&str, &crate::lexer::Span> = HashMap::default();
    for (name, span) in defs {
        if let Some(first) = seen.get(name) {
            // A file's own static (`h$file`, see `localize_statics`) by its name.
            let shown = name.split('$').next().unwrap_or(name);
            let at = match &first.file { Some(f) => format!("{}:{}", f, first.line), None => format!("line {}", first.line) };
            return Err(CompileError::at(format!("redefinition of '{}' (first defined at {})", shown, at),
                span.file.clone(), span.line, span.col));
        }
        seen.insert(name, span);
    }
    Ok(())
}
