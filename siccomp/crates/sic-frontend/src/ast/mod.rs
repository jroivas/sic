pub mod fold;

use crate::lexer::Span;

pub type BoxExpr = Box<Expr>;
pub type BoxStmt = Box<Stmt>;

// ─── Types ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct QualType {
    pub ty: AstType,
    pub qualifiers: Vec<TypeQual>,
    pub storage: Option<StorageClass>,
}

impl QualType {
    pub fn new(ty: AstType) -> Self { QualType { ty, qualifiers: vec![], storage: None } }
    pub fn is_const(&self) -> bool { self.qualifiers.contains(&TypeQual::Const) }
    /// The alignment this type has from a typedef: its own, or its element's.
    /// `TypeAlign` or `TypeAlignExpr`; `lower::types::type_align_of` has the value.
    pub fn type_align(&self) -> Option<&TypeQual> {
        let own = self.qualifiers.iter().find(|q| matches!(q, TypeQual::TypeAlign(_) | TypeQual::TypeAlignExpr(_)));
        match &self.ty {
            AstType::Array { base, .. } if own.is_none() => base.type_align(),
            _ => own,
        }
    }
}

/// An alignment expression as a qualifier. Qualifiers are compared to find the
/// plain ones; these two never decide anything, so they compare equal.
#[derive(Debug, Clone)]
pub struct AlignExpr(pub BoxExpr);
impl PartialEq for AlignExpr { fn eq(&self, _: &AlignExpr) -> bool { true } }
impl Eq for AlignExpr {}
/// The hidden member of a struct with a `~S()`: its objects' shared count
/// (sic.md §"Copying"). Every copy of the object holds the same block.
pub const STRUCT_RC_FIELD: &str = "__sic_rc";

/// sic `await t` (sic.md §"Async") parses as a call of this compiler function.
pub const AWAIT_FN: &str = "__sic_await";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeQual {
    Const, Volatile, Restrict, Atomic,
    /// `_Alignas(N)` / `alignas(N)` — the requested alignment in bytes.
    Align(u32),
    /// The alignment of a typedef name with `__attribute__((aligned(N)))`, on a
    /// type written with that name: raises or lowers the natural one, as IR scalar
    /// types have no alignment of their own. See `QualType::type_align`.
    TypeAlign(u32),
    /// As `TypeAlign`, for a value that needs type sizes (`__alignof__(u32)`):
    /// evaluated when lowering.
    TypeAlignExpr(AlignExpr),
    /// `inline` function specifier (carried on the decl-specifier `QualType` so
    /// function definitions can record it; see `Decl::Func::inline`).
    Inline,
    /// sic-only: `@T` / `@mut T` reference type (sic.md §"References"). A scoped,
    /// reference-counted borrow; codegen-wise it is the underlying pointer type.
    Reference { mutable: bool },
    /// sic strict mode (sic.md §"Strict mode"): `mut` — the declared variable
    /// may be changed (strict code makes variables immutable by default).
    Mut,
    /// sic strict mode: `strict` on a function — its variables are immutable
    /// unless `mut`.
    Strict,
    /// `__attribute__((ms_abi))` on a function type (or on a typedef name of
    /// one): the function is called with the Microsoft x64 convention.
    MsAbi,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageClass {
    Auto, Register, Static, Extern, Typedef,
}

#[derive(Debug, Clone)]
pub enum AstType {
    Void,
    Char { signed: Option<bool> },        // char / signed char / unsigned char
    Short { signed: bool },
    Int { signed: bool },
    Long { signed: bool },
    LongLong { signed: bool },
    Float,
    Double,
    LongDouble,
    Bool,
    /// `_Complex T`: a real and an imaginary `T`.
    Complex(Box<AstType>),
    Pointer { base: Box<QualType>, quals: Vec<TypeQual> },
    /// `vector`: a GCC `vector_size` vector (operators act element-wise and it
    /// does not decay), rather than a C array.
    Array { base: Box<QualType>, size: Option<BoxExpr>, vector: bool },
    Function { ret: Box<QualType>, params: Vec<Param>, variadic: bool },
    Struct(StructDef),
    Union(UnionDef),
    Enum(EnumDef),
    /// sic-only (sic.md §"Bitfields"): a `bitfield B { A, B, C }` flag set. Member
    /// `i` has value `1 << i`; only `& | ^ ~` are allowed, and it converts to an
    /// integer only via an explicit width-checked cast / `.as_uN`.
    Bitfield(BitfieldDef),
    Named(String),    // typedef name
    Builtin(String),  // __builtin_va_list etc.
    Typeof(BoxExpr),  // typeof(expr) — resolved to the operand's type
    /// A `typeof` already resolved where it stood: the lowering of a struct
    /// member needs no scope, the operand may have needed one.
    Lowered(sic_ir::Type),
    /// sic-only: the `tuple` type (sic.md §"Tuples"). Its concrete positional
    /// field types are resolved from context (initializer / return value).
    Tuple,
    /// sic-only: the fixed-point type `fixed<integral,fraction>` (sic.md §"Built-in
    /// fixed point"). `None` is a dimension left open (`fixed<,F>`, `fixed<I,>`,
    /// bare `fixed`): it has no digit limit.
    Fixed { integral: Option<u32>, fraction: Option<u32> },
    /// sic-only (sic.md §"Match"): a generic-enum instantiation `Name<Arg, …>`,
    /// e.g. `Option<int>` / `Result<string,int>`. Monomorphized to a concrete
    /// tagged enum when resolved.
    Generic { name: String, args: Vec<QualType> },
    /// sic-only (sic.md §"Lambdas"): an inferred type — the return type of a lambda
    /// with no explicit `-> T`, resolved from its body. Only produced internally;
    /// never resolved by `lower_type` directly (the function lowerer infers it).
    Auto,
    /// sic-only (sic.md §"Lambdas"): a nameable closure type `Fn<ret(params)>` — the
    /// type of a capturing closure with the given callable signature, usable as a
    /// parameter, return, or variable type (unlike a plain function pointer, it
    /// accepts closures that carry captured state).
    Closure { ret: Box<QualType>, params: Vec<QualType> },
    /// sic-only (sic.md §"Weak"): `weak<T>` — a non-owning reference to a
    /// reference-counted container (`list`/`dict`/`set`). It does not keep the
    /// container alive; `.get` upgrades it to a strong handle if still live (else
    /// null), which is how reference cycles are broken.
    Weak(Box<QualType>),
}

// ─── Struct / Union / Enum ─────────────────────────────────────────────────────

/// sic struct field-ordering mode (sic.md §"Struct reordering"), set per struct by
/// an `order_*` attribute and defaulted globally by `-fstruct-order`.
#[derive(Debug, Clone, PartialEq)]
pub enum StructOrder {
    /// No `order_*` attribute: follow the global `-fstruct-order` default (which
    /// itself falls back to `Sic` for `.sic` sources and `C` for C sources).
    Default,
    /// `order_sic`: size-based reorder to minimize padding.
    Sic,
    /// `order_c` / `__order__` / `packed`: keep declaration order (the C layout).
    C,
    /// `order_random[(seed)]`: randomize the layout (randstruct-style hardening).
    /// `Some(seed)` pins it; `None` uses the process-wide build seed.
    Random(Option<u64>),
    /// `order(a, b, c)`: an explicit permutation of the field names.
    Custom(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct StructDef {
    pub name: Option<String>,
    /// `#pragma pack(n)` at the definition: members align to at most `n`.
    pub pack: Option<u32>,
    pub fields: Option<Vec<FieldDecl>>,
    /// Type-level `__attribute__((aligned(N)))` — on the tag (`struct
    /// __attribute__((aligned(N))) T {...}`) or the typedef name (`typedef
    /// struct {...} T QEMU_ALIGNED(N)`). Raises the whole type's alignment.
    pub align: Option<u32>,
    /// An `aligned(EXPR)` whose value needs type sizes (`sizeof(struct S)`,
    /// `sizeof(typedef)`): evaluated when lowering; the alignment is the larger
    /// of the two.
    pub align_expr: Option<BoxExpr>,
    /// `__attribute__((packed))` on the type (before the tag or after the
    /// closing brace): members are 1-byte aligned and there is no padding.
    pub packed: bool,
    /// sic struct field ordering (sic.md §"Struct reordering"): the mode requested
    /// by this struct's `order_*` attribute, or `Default` to follow the global
    /// `-fstruct-order` default. `packed` forces `C` (declaration order).
    pub order: StructOrder,
    /// sic member functions (sic.md §"Memory safety"): the constructor `S()`,
    /// destructor `~S()`, and methods `Ret m(S* self){…}` declared in the body.
    /// Empty for C structs and for bodiless `struct S` references.
    pub methods: Vec<StructMethod>,
    /// sic (sic.md §"Namespace"): `private struct` — withhold this type from the
    /// module's manifest so consumers cannot name it.
    pub private: bool,
    pub span: Span,
}

/// A sic struct member function (sic.md §"Memory safety" / §"Iterators").
#[derive(Debug, Clone)]
pub struct StructMethod {
    pub kind: MethodKind,
    /// The method's name; for a constructor/destructor this is the struct's name.
    pub name: String,
    pub ret_ty: QualType,
    /// Explicit parameters as written, including the leading `self` for a plain
    /// method (`Ret m(S* self)`). A constructor/destructor takes an implicit `self`
    /// and lists none.
    pub params: Vec<Param>,
    pub variadic: bool,
    pub body: Vec<Stmt>,
    /// `async` (sic.md §"Async"): a plain method only.
    pub is_async: bool,
    /// `__attribute__((noinline))` / `((always_inline))` on a plain method.
    pub noinline: bool,
    pub always_inline: bool,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodKind { Method, Ctor, Dtor }

#[derive(Debug, Clone)]
pub struct UnionDef {
    pub name: Option<String>,
    /// See `StructDef::pack`.
    pub pack: Option<u32>,
    pub fields: Option<Vec<FieldDecl>>,
    /// Type-level `__attribute__((aligned(N)))` (see `StructDef::align`).
    pub align: Option<u32>,
    /// See `StructDef::align_expr`.
    pub align_expr: Option<BoxExpr>,
    /// `__attribute__((packed))` (see `StructDef::packed`).
    pub packed: bool,
    /// sic (sic.md §"Namespace"): `private union` — withhold from the manifest.
    pub private: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FieldDecl {
    pub name: Option<String>,
    pub ty: QualType,
    pub bit_width: Option<BoxExpr>,
    /// `__attribute__((aligned(N)))` on the member: forces the member's (and
    /// hence the aggregate's) alignment to at least N bytes. QEMU's `FPReg`
    /// union uses this on its `floatx80 d` member to make the whole union
    /// 16-aligned, which shifts every following field in `CPUX86State`.
    pub align: Option<u32>,
    /// See `StructDef::align_expr`.
    pub align_expr: Option<BoxExpr>,
    /// `__attribute__((packed))` on the member: alignment 1 (Linux's
    /// `compat_sigset_t sa_mask __packed;`).
    pub packed: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumDef {
    pub name: Option<String>,
    pub variants: Option<Vec<EnumVariant>>,
    /// `__attribute__((packed))`: underlying type is the smallest integer that
    /// holds all enumerators (1 byte for small values), affecting struct layout.
    pub packed: bool,
    /// sic-only (sic.md §"Match"): generic type parameters, e.g. `T`/`E` in
    /// `enum Option<T> { Some(T), None }`. Empty for an ordinary enum. A generic
    /// enum is a monomorphization *template*, instantiated per concrete `<...>`.
    pub type_params: Vec<String>,
    /// sic (sic.md §"Namespace"): `private enum` — withhold from the manifest.
    pub private: bool,
    pub span: Span,
}

/// sic-only (sic.md §"Bitfields"): a `bitfield B { A, B, C }` declaration. Each
/// member `i` implicitly has value `1 << i`; the set's storage is `u32` (≤32
/// members) or `u64` (≤64). Only `& | ^ ~` are permitted on values.
#[derive(Debug, Clone)]
pub struct BitfieldDef {
    pub name: String,
    pub members: Vec<String>,
    /// sic (sic.md §"Namespace"): `private bitfield` — withhold from the manifest.
    pub private: bool,
    pub span: Span,
}

/// sic-only (sic.md §"Lambdas"): one entry of a lambda capture list — `x` (by
/// value / copy), `@x` (shared borrow), or `@mut x` (mutable borrow). Empty
/// capture list `[]` means the lambda is captureless (a plain function).
#[derive(Debug, Clone)]
pub struct LambdaCapture {
    pub name: String,
    pub by_ref: bool,
    pub mutable: bool,
    /// sic (sic.md §"Weak"): `[weak x]` — capture a container without keeping it
    /// alive, so a closure stored inside the container it captures does not form an
    /// ownership cycle. Upgraded in the body via `x.get`.
    pub weak: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumVariant {
    pub name: String,
    pub value: Option<BoxExpr>,
    /// sic-only (sic.md §"Match"): a payload type turns this into a tagged-union
    /// variant, e.g. `Some<int>` or `CUSTOM(int)`. `None` = plain C enumerator.
    pub payload: Option<QualType>,
    pub span: Span,
}

// ─── Declarations ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Param {
    pub name: Option<String>,
    pub ty: QualType,
    /// sic default argument (sic.md §"Default parameters"): `int b = 5`. When a
    /// call omits this (trailing) argument, the default expression is supplied at
    /// the call site. `None` for an ordinary parameter.
    pub default: Option<Expr>,
    pub span: Span,
}

/// A single declarator within a declaration: name + optional init.
#[derive(Debug, Clone)]
pub struct Declarator {
    pub name: String,
    pub ty: QualType,            // fully resolved type (pointer levels etc. applied)
    pub init: Option<Initializer>,
    /// `__attribute__((cleanup(fn)))`: call `fn(&var)` when the variable goes
    /// out of scope (glib's `g_autoptr`, QEMU's `QEMU_LOCK_GUARD`).
    pub cleanup: Option<String>,
    /// `__attribute__((aligned(N)))` on the variable (or on its whole group).
    pub align: Option<u32>,
    /// See `StructDef::align_expr`.
    pub align_expr: Option<BoxExpr>,
    /// `__attribute__((unused))` / `[[maybe_unused]]`: no -Wunused-variable.
    pub unused: bool,
    /// `__attribute__((section("name")))`: the object goes in that section.
    pub section: Option<String>,
    /// `register T x asm("rax")` in a function: `x` is in that register as an asm
    /// operand, and nowhere else.
    pub reg: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Initializer {
    Expr(Expr),
    List(Vec<InitItem>),
}

/// One element of a brace initializer list, with any leading designators
/// (`.field` / `[index]`, possibly chained: `.a.b[2] = ...`). Empty designators
/// means the element is positional.
#[derive(Debug, Clone)]
pub struct InitItem {
    pub designators: Vec<Designator>,
    pub init: Initializer,
}

#[derive(Debug, Clone)]
pub enum Designator {
    Field(String),
    Index(Box<Expr>),
    /// GNU range designator `[lo ... hi] = ...`: fills every index lo..=hi.
    IndexRange(Box<Expr>, Box<Expr>),
}

/// A top-level declaration.
#[derive(Debug, Clone)]
pub enum Decl {
    Var {
        base_ty: QualType,
        declarators: Vec<Declarator>,
        /// `__attribute__((weak))` on the declaration: emit each declared symbol
        /// with weak linkage so duplicate definitions across objects merge.
        weak: bool,
        /// `__thread`/`_Thread_local`: file-scope declarators get per-thread
        /// storage (emitted into TLS, accessed via the TLS ABI).
        thread_local: bool,
        span: Span,
    },
    Func {
        name: String,
        ret_ty: QualType,
        params: Vec<Param>,
        variadic: bool,
        /// sic generic functions (sic.md §"Generics"): the `<T, U>` type-parameter
        /// list from `T add<T>(T a, T b)`. Empty for an ordinary function. A
        /// non-empty list makes this a *template* — kept un-lowered and
        /// monomorphized per concrete call, not emitted directly.
        type_params: Vec<String>,
        /// sic generic functions (sic.md §"Generics"): for a template, its exact
        /// source text, captured so a module can export it in its manifest for a
        /// consumer to re-instantiate. `None` for ordinary functions.
        template_src: Option<String>,
        body: Option<Vec<Stmt>>,   // None = prototype only
        storage: Option<StorageClass>,
        /// `inline` keyword present. An inline definition may be omitted when
        /// unreferenced (GNU/C99 inline semantics) — this lets sic skip the
        /// thousands of unused `extern __inline` SIMD intrinsics in system
        /// headers instead of trying to lower their unimplemented builtins.
        inline: bool,
        /// `__attribute__((constructor[(prio)]))`: run before `main` via
        /// `.init_array`. `Some(priority)` (lower priority runs earlier).
        constructor: Option<sic_ir::RunAt>,
        /// sic `async` (sic.md §"Async"): the function is asynchronous — it returns
        /// a `Task<ret>`, and each `return v` wraps `v` into a task. `await` runs it.
        is_async: bool,
        span: Span,
    },
    TypeDef {
        names: Vec<(String, QualType)>,
        span: Span,
    },
    StructDecl(StructDef),
    UnionDecl(UnionDef),
    EnumDecl(EnumDef),
    /// Top-level standalone expression statement (SIC "fake main" mode)
    ExprStmt(Expr, Span),
    /// `_Static_assert(cond, "message")` (C11; C23 also `static_assert` and no
    /// message): at file scope, in a block, or as a struct member.
    StaticAssert { cond: Expr, msg: Option<String>, span: Span },
    /// sic-only: `module x;` — this translation unit belongs to module `x`; its
    /// non-`static` top-level symbols are exported (mangled `x_sym`). sic.md §"Imports".
    Module(String, Span),
    /// sic-only: `import x;` / `import x.sym;` / `import x.sym as alias;` — make a
    /// module's exports available (namespaced, selective, or renamed). `sym` is
    /// `None` for a whole-module import; `alias` renames a selective import.
    Import { module: String, sym: Option<String>, alias: Option<String>, span: Span },
    /// sic-only (sic.md §"Namespace"): `namespace N { decls }` — a compile-time
    /// scope. Members are flattened to mangled top-level symbols and accessed as
    /// `N::member`.
    Namespace { name: String, decls: Vec<Decl>, span: Span },
}

// ─── Statements ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum Stmt {
    Decl(Decl),
    Expr(Expr, Span),
    Block(Vec<Stmt>, Span),
    If { cond: Expr, then: BoxStmt, else_: Option<BoxStmt>, span: Span },
    While { cond: Expr, body: BoxStmt, span: Span },
    DoWhile { body: BoxStmt, cond: Expr, span: Span },
    For {
        init: Option<ForInit>,
        cond: Option<Expr>,
        post: Option<Expr>,
        body: BoxStmt,
        span: Span,
    },
    /// sic range-`for` (sic.md §"Iterators"): `for (auto item : iterable) body`.
    /// `ty` is the binding's declared type (`storage: Auto` means infer the element
    /// type from the iterable). Works over arrays, strings, enum types, and any
    /// struct with a `next()` method.
    ForEach {
        ty: QualType,
        name: String,
        iterable: Expr,
        body: BoxStmt,
        span: Span,
    },
    Return(Option<Expr>, Span),
    Break(Span),
    Continue(Span),
    /// sic-only: explicit `fallthrough;` inside a switch (sic.md §"Switch - case").
    /// Semantically a no-op — control simply falls into the next case.
    Fallthrough(Span),
    /// sic-only: `defer <stmt>;` — run the statement at scope exit / return
    /// (sic.md §"Defer keyword").
    Defer(BoxStmt, Span),
    /// sic-only: `del <expr>;` — free a `new`-allocated pointer (refcount--,
    /// free at 0). sic.md §"Scopes and automatic release".
    Delete(Expr, Span),
    Goto(String, Span),
    /// GNU `goto *expr;`.
    GotoIndirect(Expr, Span),
    /// The labels whose address the function takes (`&&name`), first in its body.
    /// A `&&name` is the label's position here plus one.
    AddrLabels(Vec<(String, Span)>),
    Label(String, BoxStmt, Span),
    Case(Expr, BoxStmt, Span),
    /// GCC case-range extension: `case LOW ... HIGH:`.
    CaseRange(Expr, Expr, BoxStmt, Span),
    Default(BoxStmt, Span),
    Switch { val: Expr, body: BoxStmt, span: Span },
    /// sic-only: `match (e) { Variant(bind): stmt; _: stmt }` over a tagged enum
    /// (sic.md §"Match").
    Match { scrutinee: Expr, arms: Vec<MatchArm>, span: Span },
    /// sic-only: `unsafe { … }` — inside, integer overflow and `÷0` trap (raise an
    /// exception) instead of the default wrap / `→0` (sic.md §"Integer overflow").
    Unsafe(Vec<Stmt>, Span),
    /// sic-only (sic.md §"Match"): a guard `… else <stmt>`. Two forms:
    /// - bind: `auto x = opt else return;` — `binding = Some((ty?, name))`; binds
    ///   the present payload (Option/Result) or non-null pointer into the CURRENT
    ///   scope, running `else_body` (which must diverge) when absent.
    /// - boolean: `cond else return;` (`binding = None`) — runs `else_body` when
    ///   `cond` is false (a terse `if (!cond)` that reduces nesting).
    Guard { binding: Option<(Option<QualType>, String)>, cond: Expr, else_body: BoxStmt, span: Span },
    /// GNU inline assembly `asm [volatile] ("tmpl" : outs : ins : clobbers);`.
    /// Cranelift has no inline asm, so lowering recognises a fixed set of x86-64
    /// templates (see `lower/expr/asm.rs`); anything else warns and traps.
    Asm(Box<AsmStmt>),
    /// sic-only memory barriers (sic.md §"Memory barriers"): `fence;` is a full,
    /// sequentially consistent fence (CPU + compiler); `barrier;` (`full ==
    /// false`) is compiler-only — no memory access is cached or moved across it,
    /// but no instruction is emitted.
    Fence { full: bool, span: Span },
    /// `Name name …` where `Name` is not a type: an unknown type name, reported
    /// by lowering (which knows the imported modules' types, for the
    /// "write `mod::Type`" hint).
    UnknownType(String, Span),
    Null(Span),
}

/// A GNU extended-asm statement. Operands are numbered outputs first, then
/// inputs (`%0`, `%1`, …), as in GCC.
#[derive(Debug, Clone)]
pub struct AsmStmt {
    /// The template with string-literal escapes already decoded.
    pub template: String,
    pub outputs: Vec<AsmOperand>,
    pub inputs: Vec<AsmOperand>,
    pub clobbers: Vec<String>,
    /// `asm goto` (has a label list).
    pub goto: bool,
    /// `asm goto`'s labels: `%l[name]` / `%lN` jump to them.
    pub labels: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AsmOperand {
    /// `[name]` symbolic operand name, if any.
    pub name: Option<String>,
    pub constraint: String,
    pub expr: Expr,
}

/// sic exception-guard kind (sic.md §"Integer overflow", §"Errors and exceptions").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardKind {
    /// `overflow { … }` — catch integer overflow.
    Overflow,
    /// `divide_by_zero { … }` — catch division by zero.
    DivZero,
    /// `exception { … }` — catch any of the above.
    Exception,
}

/// One arm of a `match` (sic.md §"Match"): `Variant(binding): body`. A `variant`
/// of `None` is the `_` wildcard; `binding` names the unwrapped payload.
#[derive(Debug, Clone)]
pub struct MatchArm {
    pub variant: Option<String>,
    pub binding: Option<String>,
    pub body: BoxStmt,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum ForInit {
    Decl(Decl),
    Expr(Expr),
}

// ─── Expressions ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

impl Expr {
    pub fn new(kind: ExprKind, span: Span) -> Self { Expr { kind, span } }
}

#[derive(Debug, Clone)]
pub enum ExprKind {
    /// Integer literal; the bool is `true` when its C type is 64-bit (from an
    /// `L`/`LL` suffix or a value that doesn't fit any 32-bit type).
    IntLit(i64, bool),
    UIntLit(u64, bool),
    /// sic-only: a `bool` literal (`true`/`false`), typed `bool` (sic.md §"Types").
    /// Kept `bool` through inference; converted to int only at a use site so it
    /// never silently mixes with integers and boxes into `any` with the BOOL type.
    BoolLit(bool),
    /// sic-only: a decimal integer literal too large for `u64` (sic.md §"Integer
    /// sizes"). Carries the digit string (with optional sign) for the bigint
    /// runtime to parse; only meaningful in a `bigint` context.
    BigIntLit(String),
    /// sic-only: a plain decimal-point literal, kept as its EXACT source text
    /// (sic.md §"Built-in fixed point"). In a `fixed` context it is parsed as an
    /// exact fixed-point value (never via a float); anywhere else it behaves as a
    /// `double` (the text is parsed to `f64`).
    DecimalLit(String),
    /// sic-only (sic.md §"RTTI"): `typeid(expr)` / `type(expr)` — a `type` value
    /// (a `const __sic_type_info*`) for the operand's type. The operand is not
    /// evaluated. Compile-time-known for statically-typed operands.
    TypeId(BoxExpr),
    /// sic-only (sic.md §"RTTI"): the `type` value of a named type — from
    /// `typeid(int)` or a bare type name in value position (`… == i64`).
    TypeIdOf(QualType),
    /// sic-only (sic.md §"Match"): none/null-safe access `base?.field`. If `base`
    /// is a present Option/Result or a non-null pointer, yields the field; else a
    /// zero value of the field's type. Chains via zero-propagation.
    OptField { base: BoxExpr, name: String },
    /// sic-only: an exception-guard block `overflow { … }` /
    /// `divide_by_zero { … }` / `exception { … }` (sic.md §"Integer overflow",
    /// §"Errors and exceptions"). Runs the body; if the guarded exception occurs,
    /// the offending operation is not committed, the rest of the body is skipped,
    /// and the expression yields `1` (else `0`).
    Guard { kind: GuardKind, body: Vec<Stmt> },
    FloatLit(f64),
    /// A `long double` literal (`0.1L`), exactly: its x87 image, of type
    /// `long double`.
    F80Lit(sic_ir::f80::F80),
    StringLit(String),
    /// A wide string literal: its code units (no terminator) and the prefix,
    /// `'L'` (wchar_t = int), `'u'` (char16_t) or `'U'` (char32_t).
    WideStringLit(Vec<u32>, char),
    CharLit(i32),
    Ident(String),
    Nullptr,           // C23 null pointer constant
    LabelAddr(i64),    // GNU `&&label`, see `Stmt::AddrLabels`

    /// sic tuple pack `tuple(e0, e1, …)` (sic.md §"Tuples"). Used as a value it
    /// builds a tuple; on the left of `=` it is an unpack pattern of lvalues.
    TupleExpr(Vec<Expr>),

    /// sic-only (sic.md §"Lambdas"): a C++-style lambda
    /// `[captures](params) -> ret { body }` (or the `=> expr` sugar, normalized to
    /// a single `return`). A captureless lambda lowers to a plain function and
    /// yields a function pointer. `ret` is `None` when it is inferred from `body`.
    Lambda {
        captures: Vec<LambdaCapture>,
        params: Vec<Param>,
        ret: Option<QualType>,
        body: Vec<Stmt>,
    },

    /// SIC tagged-enum path `Enum::Variant` (sic.md §"Match"). As a call target
    /// it constructs (`Option::Some(5)`) or, when the argument is an instance of
    /// the enum, unwraps (`Test::CUSTOM(inst)`); bare it names the variant value.
    EnumVariant { enum_name: String, variant: String },

    /// Binary operation
    BinOp { op: BinOpKind, lhs: BoxExpr, rhs: BoxExpr },

    /// Compound assignment: a += b, a -= b, etc.
    Assign { op: Option<BinOpKind>, lhs: BoxExpr, rhs: BoxExpr },

    /// SIC swap operator `a <> b`: exchange two same-typed lvalues (sic.md §"Swap").
    Swap { lhs: BoxExpr, rhs: BoxExpr },

    /// SIC substring slice `s[lo:hi]` (sic.md §"Built-in string"): a half-open,
    /// byte-offset view into a `string`. Either bound may be omitted (`s[lo:]`,
    /// `s[:hi]`, `s[:]`), defaulting `lo` to 0 and `hi` to the string's size.
    Slice { base: BoxExpr, lo: Option<BoxExpr>, hi: Option<BoxExpr> },

    /// SIC `new T` / `new T(count)` (sic.md §"Scopes and automatic release"):
    /// allocate `count` (default 1) elements of `T` with a refcount header;
    /// yields `T*`.
    /// sic `new T` / `new T(n)` / `new T(args…)` (sic.md §"Memory safety"). The
    /// parenthesized list is: empty for `new T`/`new T()` (one object); a single
    /// count for a scalar/no-ctor `new T(n)` (array of n); or the constructor
    /// arguments when `T` is a struct with a constructor.
    /// sic `new T` / `new T(args)` / `new T[count]` (sic.md §"Scopes and automatic
    /// release"). `array` marks the `[count]` form — a heap array of `count`
    /// elements — which always means an element count, never a constructor call.
    New { ty: QualType, args: Vec<Expr>, array: bool },

    /// SIC `@expr` / `@mut expr` (sic.md §"References"): form a scoped
    /// reference-counted borrow of `expr` — retains the referent's allocation for
    /// the enclosing scope. Value is the referent pointer.
    Ref { mutable: bool, expr: BoxExpr },

    /// Unary prefix
    Unary { op: UnOpKind, expr: BoxExpr },

    /// Pre-increment / pre-decrement
    PreInc { inc: bool, expr: BoxExpr },

    /// Post-increment / post-decrement
    PostInc { inc: bool, expr: BoxExpr },

    /// Ternary: cond ? a : b
    Ternary { cond: BoxExpr, then: BoxExpr, else_: BoxExpr },
    /// sic `match` used as an expression (sic.md §"Match"): each arm yields a value
    /// of a common type. Arm bodies are the same `MatchArm`s as the statement form;
    /// in expression position an arm's value is its trailing expression.
    Match { scrutinee: BoxExpr, arms: Vec<MatchArm> },

    /// GNU `a ?: b`: value is `a` when `a` is truthy, else `b`. `a` is evaluated
    /// exactly once.
    Elvis { cond: BoxExpr, else_: BoxExpr },

    /// Function call: f(args)
    Call { func: BoxExpr, args: Vec<Expr> },

    /// sic named argument (sic.md §"Named parameters"): `name = value` in a call's
    /// argument list. Purely a caller-side construct — the call site maps it to the
    /// callee's parameter of that name (or, for a variadic argument, drops the name
    /// and passes the value positionally; a future `va_dict` will capture the
    /// name/value pairs). Only ever appears inside `Call`/`GenericRef` argument
    /// lists; it is resolved away before ordinary expression lowering.
    NamedArg { name: String, value: BoxExpr },

    /// sic generic functions (sic.md §"Generics"): an explicit-type-argument
    /// reference `name<T, U>` (turbofish), used as a call target
    /// (`add<int>(1, 2)`). Carries the written type arguments so the call site can
    /// monomorphize without inference.
    GenericRef { name: String, type_args: Vec<QualType> },
    /// sic: a member of a generic type made concrete in the expression —
    /// `m::Map<i64, string>::new` (a Rust generic's associated function).
    TypeMember { ty: QualType, member: String },

    /// Array subscript: a[i]
    Index { base: BoxExpr, index: BoxExpr },

    /// Field access: a.field
    Field { base: BoxExpr, name: String },

    /// Arrow access: a->field
    Arrow { base: BoxExpr, name: String },

    /// sizeof(expr) or sizeof(type)
    SizeofExpr(BoxExpr),
    SizeofType(QualType),
    AlignofType(QualType),
    AlignofExpr(BoxExpr),

    /// `__builtin_choose_expr(const_cond, then, else)`: a compile-time selection.
    /// Only the selected branch is lowered/type-checked.
    ChooseExpr { cond: BoxExpr, then: BoxExpr, else_: BoxExpr },
    /// `__builtin_types_compatible_p(type1, type2)`: 1 if the types are the same
    /// (ignoring qualifiers), else 0.
    TypesCompatible(QualType, QualType),

    /// Cast: (type)expr
    Cast { ty: QualType, expr: BoxExpr },

    /// C11 `_Generic(controlling, T1: e1, ..., default: eN)`. Each association
    /// pairs an optional type (`None` for `default`) with an expression; the
    /// one whose type matches the controlling expression's type is selected.
    Generic { controlling: BoxExpr, assocs: Vec<(Option<QualType>, BoxExpr)> },

    /// `__builtin_offsetof(type, member)` — byte offset of `member` within
    /// `type`. `designators` is the member path (`.field` / `[index]`).
    OffsetOf { ty: QualType, designators: Vec<OffsetDesignator> },

    /// Comma expression: a, b
    Comma(BoxExpr, BoxExpr),

    /// GCC statement expression: ({ stmts... }). Value is the last statement
    /// when it is an expression statement, otherwise void.
    StmtExpr(Vec<Stmt>),

    /// Compound literal: (Type){ ... }
    CompoundLiteral { ty: QualType, init: Vec<InitItem> },

    /// __builtin_va_start / va_arg / va_end / va_copy
    VaStart { list: BoxExpr, last: BoxExpr },
    VaArg { list: BoxExpr, ty: QualType },
    VaEnd { list: BoxExpr },
    VaCopy { dst: BoxExpr, src: BoxExpr },
}

/// A member designator step inside `__builtin_offsetof(type, member)`.
#[derive(Debug, Clone)]
pub enum OffsetDesignator {
    Field(String),
    Index(BoxExpr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOpKind {
    Add, Sub, Mul, Div, Rem,
    BitAnd, BitOr, BitXor,
    Shl, Shr,
    RotL, RotR,
    Eq, Ne, Lt, Le, Gt, Ge,
    LogAnd, LogOr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOpKind {
    Neg,      // -x
    Not,      // !x
    BitNot,   // ~x
    Addr,     // &x
    Deref,    // *x
}

/// The translation unit: a list of top-level declarations.
#[derive(Debug, Clone)]
pub struct TranslationUnit {
    pub decls: Vec<Decl>,
    pub source_file: String,
    /// Types named inside expressions (`m::Map<i64, string>::new()`), for the
    /// generic-instance pass, which otherwise sees only declared types.
    pub expr_types: Vec<QualType>,
    /// sic strict mode (sic.md §"Strict mode"): the files that say `using
    /// strict;` — every function defined in them is strict.
    pub strict_files: Vec<String>,
    /// Functions declared `__attribute__((always_inline))` (GCC's intrinsics):
    /// inlined at every call when optimizing.
    pub always_inline: Vec<String>,
    /// Functions declared `__attribute__((noinline))`: never inlined.
    pub noinline: Vec<String>,
    /// The text of each file-scope `asm("…");`, in source order.
    pub file_asm: Vec<String>,
    /// Functions declared `__attribute__((weak))`, by a definition or a prototype.
    pub weak_fns: Vec<String>,
    /// Symbols declared with hidden visibility (attribute or pragma).
    pub hidden: Vec<String>,
    /// Symbols with an explicit `visibility("default")`: `-fvisibility=` leaves them.
    pub visible: Vec<String>,
    /// Functions declared `__attribute__((used))`: emitted even if nothing in
    /// the C code calls them (asm or a linker script may).
    pub used_fns: Vec<String>,
    /// Functions with `__attribute__((section("name")))`: (function, section).
    pub fn_sections: Vec<(String, String)>,
    /// Functions declared `__attribute__((no_stack_protector))` (Linux's code
    /// that runs before the guard is set up).
    pub no_stack_protector: Vec<String>,
    /// `__attribute__((patchable_function_entry(N, M)))`: (function, N, M) — N
    /// bytes of padding, M of them before the entry (Linux's `notrace` is 0, 0).
    pub patchable_entry: Vec<(String, u32, u32)>,
    /// Functions with `__attribute__((target("…")))`: GCC's option string.
    pub fn_targets: Vec<(String, String)>,
    /// Functions declared `_Noreturn` / `__attribute__((noreturn))`.
    pub noreturn: Vec<String>,
    /// Functions declared `__attribute__((ms_abi))` (the Microsoft x64
    /// convention; EFI's `__efiapi`).
    pub ms_abi_fns: Vec<String>,
    /// Register variables named after a register (`register T x asm("rsp")`):
    /// (variable, register). At file scope one is a global register variable —
    /// the register itself, with no storage (Linux's `current_stack_pointer`).
    pub reg_vars: Vec<(String, String)>,
    /// sic `private` functions and globals (sic.md §"Imports"): like `static`,
    /// not exported, but visible to the other files of a folder module, where a
    /// `static` is its file's only.
    pub private_syms: Vec<String>,
}

// ─── Reachability helpers (jump targets inside statements) ────────────────────

/// The statements of GNU statement expressions `({ … })` inside `e` (a lambda
/// body is its own function and is not entered).
fn expr_stmts<'a>(e: &'a Expr, out: &mut Vec<&'a Stmt>) {
    use ExprKind::*;
    let go = |x: &'a Expr, out: &mut Vec<&'a Stmt>| expr_stmts(x, out);
    match &e.kind {
        StmtExpr(v) | Guard { body: v, .. } => out.extend(v.iter()),
        BinOp { lhs, rhs, .. } | Assign { lhs, rhs, .. } | Swap { lhs, rhs } | Comma(lhs, rhs)
        | Index { base: lhs, index: rhs } | VaStart { list: lhs, last: rhs } => { go(lhs, out); go(rhs, out); }
        Ternary { cond, then, else_ } | ChooseExpr { cond, then, else_ } => {
            go(cond, out); go(then, out); go(else_, out);
        }
        Elvis { cond, else_ } => { go(cond, out); go(else_, out); }
        Unary { expr, .. } | PreInc { expr, .. } | PostInc { expr, .. } | Ref { expr, .. }
        | Cast { expr, .. } | SizeofExpr(expr) | AlignofExpr(expr) | TypeId(expr)
        | Field { base: expr, .. } | Arrow { base: expr, .. } | OptField { base: expr, .. }
        | NamedArg { value: expr, .. } | VaArg { list: expr, .. } | VaEnd { list: expr } => go(expr, out),
        Call { func, args } => { go(func, out); for a in args { go(a, out); } }
        New { args, .. } | TupleExpr(args) => { for a in args { go(a, out); } }
        Slice { base, lo, hi } => {
            go(base, out);
            if let Some(x) = lo { go(x, out); }
            if let Some(x) = hi { go(x, out); }
        }
        Match { scrutinee, arms } => { go(scrutinee, out); out.extend(arms.iter().map(|a| a.body.as_ref())); }
        Generic { controlling, assocs } => { go(controlling, out); for (_, a) in assocs { go(a, out); } }
        CompoundLiteral { init, .. } => { for it in init { init_stmts(&it.init, out); } }
        _ => {}
    }
}

fn init_stmts<'a>(i: &'a Initializer, out: &mut Vec<&'a Stmt>) {
    match i {
        Initializer::Expr(e) => expr_stmts(e, out),
        Initializer::List(items) => { for it in items { init_stmts(&it.init, out); } }
    }
}

/// The statements nested in `s`: directly, and inside its expressions'
/// statement expressions.
fn child_stmts(s: &Stmt) -> Vec<&Stmt> {
    let mut v = direct_child_stmts(s);
    let mut ex: Vec<&Expr> = Vec::new();
    match s {
        Stmt::Expr(e, _) | Stmt::GotoIndirect(e, _) | Stmt::Return(Some(e), _) | Stmt::Delete(e, _) => ex.push(e),
        Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. }
        | Stmt::Guard { cond, .. } => ex.push(cond),
        Stmt::Switch { val, .. } => ex.push(val),
        Stmt::Match { scrutinee, .. } => ex.push(scrutinee),
        Stmt::ForEach { iterable, .. } => ex.push(iterable),
        Stmt::For { init, cond, post, .. } => {
            if let Some(ForInit::Expr(e)) = init { ex.push(e); }
            if let Some(Some(ForInit::Decl(Decl::Var { declarators, .. }))) = Some(init) {
                for d in declarators { if let Some(i) = &d.init { init_stmts(i, &mut v); } }
            }
            if let Some(e) = cond { ex.push(e); }
            if let Some(e) = post { ex.push(e); }
        }
        Stmt::Decl(Decl::Var { declarators, .. }) => {
            for d in declarators { if let Some(i) = &d.init { init_stmts(i, &mut v); } }
        }
        _ => {}
    }
    for e in ex { expr_stmts(e, &mut v); }
    v
}

/// The statements directly nested in `s` (not through expressions).
fn direct_child_stmts(s: &Stmt) -> Vec<&Stmt> {
    match s {
        Stmt::Block(v, _) | Stmt::Unsafe(v, _) => v.iter().collect(),
        Stmt::If { then, else_, .. } => {
            let mut v = vec![then.as_ref()];
            if let Some(e) = else_ { v.push(e.as_ref()); }
            v
        }
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } | Stmt::For { body, .. }
        | Stmt::ForEach { body, .. } | Stmt::Switch { body, .. } => vec![body.as_ref()],
        Stmt::Label(_, b, _) | Stmt::Case(_, b, _) | Stmt::CaseRange(_, _, b, _)
        | Stmt::Default(b, _) | Stmt::Defer(b, _) => vec![b.as_ref()],
        Stmt::Guard { else_body, .. } => vec![else_body.as_ref()],
        Stmt::Match { arms, .. } => arms.iter().map(|a| a.body.as_ref()).collect(),
        _ => Vec::new(),
    }
}

/// Count every `goto L` in `s`, per label.
pub fn count_gotos(s: &Stmt, out: &mut sic_ir::fast_hash::HashMap<String, usize>) {
    if let Stmt::Goto(l, _) = s { *out.entry(l.clone()).or_insert(0) += 1; }
    if let Stmt::Asm(a) = s { for l in &a.labels { *out.entry(l.clone()).or_insert(0) += 1; } }
    if let Stmt::AddrLabels(ls) = s { for (l, _) in ls { *out.entry(l.clone()).or_insert(0) += 1; } }
    for c in child_stmts(s) { count_gotos(c, out); }
}

/// Whether control can enter `s` other than by falling into its start: it holds
/// a `case`/`default` of the enclosing switch (not inside a nested `switch`), or
/// a label that a goto OUTSIDE `s` targets (`total` counts the function's gotos).
/// A constant-false branch for which this holds must not be dropped.
pub fn reachable_from_outside(s: &Stmt, total: &sic_ir::fast_hash::HashMap<String, usize>) -> bool {
    fn walk(s: &Stmt, in_switch: bool, labels: &mut Vec<String>, inner: &mut sic_ir::fast_hash::HashMap<String, usize>, case: &mut bool) {
        match s {
            Stmt::Case(..) | Stmt::CaseRange(..) | Stmt::Default(..) if !in_switch => *case = true,
            Stmt::Label(l, _, _) => labels.push(l.clone()),
            Stmt::Goto(l, _) => *inner.entry(l.clone()).or_insert(0) += 1,
            Stmt::Asm(a) => for l in &a.labels { *inner.entry(l.clone()).or_insert(0) += 1; },
            _ => {}
        }
        let nested = in_switch || matches!(s, Stmt::Switch { .. });
        for c in child_stmts(s) { walk(c, nested, labels, inner, case); }
    }
    let (mut labels, mut inner, mut case) = (Vec::new(), sic_ir::fast_hash::HashMap::default(), false);
    walk(s, false, &mut labels, &mut inner, &mut case);
    case || labels.iter().any(|l| total.get(l).copied().unwrap_or(0) > inner.get(l).copied().unwrap_or(0))
}

/// Whether `s` holds any jump target control could enter it by — a `case` of
/// the enclosing switch or any label — without knowing where the gotos are.
pub fn may_be_entered(s: &Stmt) -> bool {
    let mut labels = sic_ir::fast_hash::HashMap::default();
    fn collect(s: &Stmt, out: &mut sic_ir::fast_hash::HashMap<String, usize>) {
        if let Stmt::Label(l, _, _) = s { out.insert(l.clone(), usize::MAX); }
        for c in child_stmts(s) { collect(c, out); }
    }
    collect(s, &mut labels);
    reachable_from_outside(s, &labels)
}

// ─── Unreachable code (`-Wunreachable-code`) ──────────────────────────────────

/// Functions that never return: a call to one, as a statement, ends its block.
/// Only names the C standard library (or sic) reserves, so a program's own
/// function of the name cannot exist.
pub fn never_returns(name: &str) -> bool {
    matches!(name, "abort" | "exit" | "_exit" | "_Exit" | "quick_exit" | "__sic_unreachable"
        | "__builtin_trap" | "__builtin_unreachable" | "__assert_fail" | "longjmp" | "siglongjmp"
        | "_longjmp" | "pthread_exit" | "thrd_exit")
}

/// The function a statement `name(…);` calls when it never returns.
pub fn stmt_never_returns(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Call { func, .. } if matches!(&func.kind, ExprKind::Ident(n) if never_returns(n)))
}

fn const_true(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::IntLit(v, _) => *v != 0,
        ExprKind::UIntLit(v, _) => *v != 0,
        ExprKind::BoolLit(b) => *b,
        _ => false,
    }
}

/// Whether `s` holds a `break` (with `loops_only`: a `continue`) that leaves the
/// statement it is in — not one belonging to a loop or switch nested inside.
fn has_exit(s: &Stmt, continue_too: bool) -> bool {
    match s {
        Stmt::Break(_) => true,
        Stmt::Continue(_) => continue_too,
        Stmt::While { .. } | Stmt::DoWhile { .. } | Stmt::For { .. } | Stmt::ForEach { .. } => false,
        // a switch takes the `break`s, not the `continue`s
        Stmt::Switch { body, .. } => continue_too && has_continue(body),
        _ => direct_child_stmts(s).into_iter().any(|c| has_exit(c, continue_too)),
    }
}

fn has_continue(s: &Stmt) -> bool {
    match s {
        Stmt::Continue(_) => true,
        Stmt::While { .. } | Stmt::DoWhile { .. } | Stmt::For { .. } | Stmt::ForEach { .. } => false,
        _ => direct_child_stmts(s).into_iter().any(has_continue),
    }
}

/// The statements of a function body that no path reaches — after a `return`,
/// `break`, `continue`, `goto`, `unreachable`, a call that never returns, or a
/// loop that never ends — each with the line where control last left. One per
/// dead stretch (its first statement); a jump target (a label some `goto` names,
/// a `case`) starts a live one again. Apple's "goto fail" bug is the classic: a
/// repeated `goto fail;` skipped the certificate check after it.
pub fn unreachable_code(body: &[Stmt]) -> Vec<(&Stmt, u32)> {
    let mut gotos = sic_ir::fast_hash::HashMap::default();
    for s in body { count_gotos(s, &mut gotos); }
    let mut dead = Vec::new();
    block_completes(body, &gotos, &mut dead);
    dead
}

/// Whether control can fall out of the end of `ss`; records its dead stretches.
fn block_completes<'a>(ss: &'a [Stmt], gotos: &sic_ir::fast_hash::HashMap<String, usize>, dead: &mut Vec<(&'a Stmt, u32)>) -> bool {
    let mut live = true;
    let mut left = 0u32;            // the line of the statement control did not pass
    let mut reported = false;
    for s in ss {
        if !live && reachable_from_outside(s, gotos) {
            live = true;
            reported = false;
        }
        if !live {
            // An empty statement, a `break` after a `return` (C style), a
            // declaration without code, or an `unreachable` (it says so itself)
            // is no dead code worth reporting.
            let trivial = match s {
                Stmt::Null(_) | Stmt::Break(_) | Stmt::Fallthrough(_) => true,
                Stmt::Expr(e, _) => matches!(&e.kind, ExprKind::Call { func, .. }
                    if matches!(&func.kind, ExprKind::Ident(n) if n == "__sic_unreachable")),
                Stmt::Decl(Decl::Var { declarators, .. }) => declarators.iter().all(|d| d.init.is_none()),
                Stmt::Decl(_) => true,
                _ => false,
            };
            if !trivial && !reported {
                dead.push((s, left));
                reported = true;
            }
            continue;
        }
        if !stmt_completes(s, gotos, dead) {
            live = false;
            left = stmt_line_of(s);
        }
    }
    live
}

fn stmt_line_of(s: &Stmt) -> u32 {
    match s {
        Stmt::Expr(_, sp) | Stmt::Return(_, sp) | Stmt::Break(sp) | Stmt::Continue(sp)
        | Stmt::Goto(_, sp) | Stmt::Block(_, sp) | Stmt::Label(_, _, sp) | Stmt::Unsafe(_, sp) => sp.line,
        Stmt::If { span, .. } | Stmt::While { span, .. } | Stmt::DoWhile { span, .. }
        | Stmt::For { span, .. } | Stmt::Switch { span, .. } | Stmt::Match { span, .. } => span.line,
        _ => 0,
    }
}

/// Whether control can leave `s` by reaching its end; records dead code inside.
fn stmt_completes<'a>(s: &'a Stmt, gotos: &sic_ir::fast_hash::HashMap<String, usize>, dead: &mut Vec<(&'a Stmt, u32)>) -> bool {
    match s {
        Stmt::Return(..) | Stmt::Goto(..) | Stmt::Break(_) | Stmt::Continue(_) => false,
        Stmt::Expr(e, _) => !stmt_never_returns(e),
        Stmt::Block(ss, _) | Stmt::Unsafe(ss, _) => block_completes(ss, gotos, dead),
        Stmt::If { then, else_, .. } => {
            let a = stmt_completes(then, gotos, dead);
            let b = else_.as_ref().map_or(true, |e| stmt_completes(e, gotos, dead));
            a || b
        }
        Stmt::While { cond, body, .. } => {
            stmt_completes(body, gotos, dead);
            !const_true(cond) || has_exit(body, false)
        }
        Stmt::For { cond, body, .. } => {
            stmt_completes(body, gotos, dead);
            !cond.as_ref().map_or(true, const_true) || has_exit(body, false)
        }
        Stmt::DoWhile { body, cond, .. } => {
            let through = stmt_completes(body, gotos, dead);
            if const_true(cond) { has_exit(body, false) } else { through || has_exit(body, true) }
        }
        Stmt::ForEach { body, .. } | Stmt::Defer(body, _) => { stmt_completes(body, gotos, dead); true }
        Stmt::Switch { body, .. } => { stmt_completes(body, gotos, dead); true }
        Stmt::Match { arms, .. } => {
            let mut any = arms.is_empty();
            for a in arms { any |= stmt_completes(&a.body, gotos, dead); }
            any
        }
        Stmt::Label(_, b, _) | Stmt::Case(_, b, _) | Stmt::CaseRange(_, _, b, _) | Stmt::Default(b, _) => {
            stmt_completes(b, gotos, dead)
        }
        Stmt::Guard { else_body, .. } => { stmt_completes(else_body, gotos, dead); true }
        _ => true,
    }
}
