use sic_ir::fast_hash::HashMap;
use std::cell::RefCell;
use crate::ast::*;
use crate::Result;
use crate::CompileError;
use sic_ir::{Type, StructType, UnionType, FunctionType};

thread_local! {
    /// File-scope enum constants, published by the Lowerer so that array
    /// dimensions like `T arr[MODULE_INIT_MAX]` (an enum constant) resolve during
    /// the scope-less `lower_type` path. Without this a global array sized by an
    /// enum comes out length 0 — QEMU's `init_type_list[MODULE_INIT_MAX]` then
    /// overlaps the next global and crashes at startup.
    static ENUM_CONSTS: RefCell<HashMap<String, i64>> = RefCell::new(HashMap::default());
    /// A SIC source: its built-in type names (`string`, `set`, `i8`, …) are
    /// reserved. In C they are ordinary names, a typedef's first.
    static SIC_SOURCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Typedef names that denote an integer/bool type (`uint8_t` → u8), recorded
    /// as typedefs are registered, so type-blind constant folding can apply a
    /// cast to one: `(uint8_t)(U8 + 100)` must fold to 44, not 300 (a folded
    /// `if` condition took the wrong branch).
    static INT_TYPEDEFS: RefCell<HashMap<String, Type>> = RefCell::new(HashMap::default());
    /// File-scope variable types seen so far (source order), so a struct field
    /// dimension like `int v[sizeof(g) / sizeof(g[0])]` (QEMU's ARRAY_SIZE of a
    /// global) folds in the scope-less path — it came out 0, silently.
    static GLOBAL_VAR_TYPES: RefCell<HashMap<String, Type>> = RefCell::new(HashMap::default());
    static LOCAL_VAR_TYPES: RefCell<HashMap<String, Type>> = RefCell::new(HashMap::default());
}

/// The current function's variables, while a `static` of it is initialized:
/// `typeof(local)` there is a type, whatever the value.
pub fn set_local_var_types(vars: HashMap<String, Type>) {
    LOCAL_VAR_TYPES.with(|m| *m.borrow_mut() = vars);
}

/// What the function `name` returns: any declared so far, also a skipped inline.
pub fn function_return_type(name: &str) -> Option<Type> {
    GLOBAL_VAR_TYPES.with(|m| match m.borrow().get(name) {
        Some(Type::Function(sig)) => Some(sig.ret.clone()),
        _ => None,
    })
}

thread_local! {
    static GLOBAL_ALIGNS: std::cell::RefCell<HashMap<String, u32>> = std::cell::RefCell::new(HashMap::default());
}

/// Record file-scope variable `name`'s type for constant folding.
pub fn note_global_var(name: &str, ty: &Type) {
    GLOBAL_VAR_TYPES.with(|m| { m.borrow_mut().insert(name.to_string(), ty.clone()); });
}

/// Forget all recorded file-scope variables (start of a translation unit).
/// `name`'s alignment, if it has its own: `aligned`, `_Alignas`, a typedef's.
pub fn note_global_align(name: &str, align: u32) {
    GLOBAL_ALIGNS.with(|g| {
        let mut g = g.borrow_mut();
        let a = g.entry(name.to_string()).or_insert(0);
        *a = (*a).max(align);
    });
}

pub fn global_align(name: &str) -> Option<u32> {
    GLOBAL_ALIGNS.with(|g| g.borrow().get(name).copied())
}

pub fn clear_global_vars() {
    GLOBAL_ALIGNS.with(|g| g.borrow_mut().clear());
    GLOBAL_VAR_TYPES.with(|m| m.borrow_mut().clear());
}

/// The type of a `sizeof`/`typeof` operand built only from file-scope variables
/// (`g`, `g[i]`, `*g`, `&g[0]`), for scope-less constant folding.
fn global_expr_type(e: &Expr) -> Option<Type> {
    use crate::ast::{ExprKind, UnOpKind};
    match &e.kind {
        ExprKind::Ident(n) => GLOBAL_VAR_TYPES.with(|m| m.borrow().get(n).cloned()),
        ExprKind::StringLit(s) => Some(Type::Array { elem: Box::new(Type::i8()), len: s.len() + 1 }),
        ExprKind::IntLit(_, wide) => Some(if *wide { Type::i64() } else { Type::i32() }),
        ExprKind::Index { base, .. } => match global_expr_type(base)? {
            Type::Array { elem, .. } | Type::Pointer(elem) => Some(*elem),
            _ => None,
        },
        ExprKind::Unary { op: UnOpKind::Deref, expr } => match global_expr_type(expr)? {
            Type::Array { elem, .. } | Type::Pointer(elem) => Some(*elem),
            _ => None,
        },
        ExprKind::Unary { op: UnOpKind::Addr, expr } => Some(Type::Pointer(Box::new(global_expr_type(expr)?))),
        _ => None,
    }
}

/// Record typedef `name` → `ty` for constant folding (an integer/bool type is
/// remembered; any other type shadows an earlier integer typedef of that name).
pub fn note_typedef(name: &str, ty: &Type) {
    INT_TYPEDEFS.with(|m| {
        let mut m = m.borrow_mut();
        if matches!(ty, Type::Int { .. } | Type::Bool) { m.insert(name.to_string(), ty.clone()); }
        else { m.remove(name); }
    });
}

/// Forget all recorded typedefs (start of a translation unit).
pub fn clear_typedefs() {
    INT_TYPEDEFS.with(|m| m.borrow_mut().clear());
}

/// The integer/bool type a typedef name denotes, if recorded.
pub fn int_typedef(name: &str) -> Option<Type> {
    INT_TYPEDEFS.with(|m| m.borrow().get(name).cloned())
}

/// Publish the current file-scope enum constants for array-dimension folding.
pub fn set_enum_consts(m: &HashMap<String, i64>) {
    ENUM_CONSTS.with(|c| *c.borrow_mut() = m.clone());
}

/// The x86-64 System V `__builtin_va_list`: `__va_list_tag[1]`, where the tag is
/// `{u32 gp_offset; u32 fp_offset; void* overflow_arg_area; void* reg_save_area;}`
/// (24 bytes). Modeling it as a one-element array gives the correct C decay:
/// passing `ap` yields `&ap[0]`, matching what glibc's `vfprintf` expects.
///
/// On i386 it is a `char *` walking the stack arguments.
pub fn va_list_type() -> Type {
    if sic_ir::target::is_i386() {
        return Type::Pointer(Box::new(Type::Int { bits: 8, signed: true }));
    }
    let tag = Type::Struct(StructType::plain(
        Some("__va_list_tag".to_string()),
        vec![
            ("gp_offset".to_string(), Type::Int { bits: 32, signed: false }),
            ("fp_offset".to_string(), Type::Int { bits: 32, signed: false }),
            ("overflow_arg_area".to_string(), Type::Pointer(Box::new(Type::Void))),
            ("reg_save_area".to_string(), Type::Pointer(Box::new(Type::Void))),
        ],
        false,
    ));
    Type::Array { elem: Box::new(tag), len: 1 }
}

/// Convert an AST type to an IR type.
/// Type equality for `_Generic` association matching (file-scope variant of the
/// FuncCtx `generic_type_eq`): named aggregates compare by name, since a pointee
/// may be stored opaque in one place and fully populated in another.
pub fn type_matches_generic(a: &Type, b: &Type) -> bool {
    match (a, b) {
        (Type::Pointer(x), Type::Pointer(y)) => type_matches_generic(x, y),
        (Type::Struct(s1), Type::Struct(s2)) => match (&s1.name, &s2.name) {
            (Some(n1), Some(n2)) => n1 == n2,
            _ => a == b,
        },
        (Type::Union(u1), Type::Union(u2)) => match (&u1.name, &u2.name) {
            (Some(n1), Some(n2)) => n1 == n2,
            _ => a == b,
        },
        _ => a == b,
    }
}

/// An enum's underlying integer type is signed only if some enumerator is
/// negative; otherwise it is unsigned (matching GCC/Clang). Enumerator values
/// are auto-incremented from 0, so a negative value can only come from an
/// explicit negative initializer — evaluate those; unresolvable ones are assumed
/// non-negative (the common case).
fn enum_is_signed(e: &EnumDef) -> bool {
    let Some(variants) = &e.variants else { return false };
    let empty = HashMap::default();
    let mut next: i64 = 0;
    for v in variants {
        let val = match &v.value {
            Some(expr) => match super::eval_const_expr(expr, &empty) {
                Ok(n) => n,
                Err(_) => { next = next.saturating_add(1); continue; }
            },
            None => next,
        };
        if val < 0 { return true; }
        next = val.saturating_add(1);
    }
    false
}

/// The underlying integer type of an enum. Normally `int` (32-bit); a
/// `__attribute__((packed))` enum uses the smallest standard integer that holds
/// every enumerator (1/2/4/8 bytes), which shrinks any struct containing it
/// (QEMU's `FloatClass` is packed → 1 byte → `FloatParts128` is 24 not 32).
/// A sic tagged enum (sic.md §"Match") — one with at least one payload-carrying
/// variant — is represented as a struct `{ i32 tag; union{ payloads } data }`.
/// The union sizes/aligns the payload area to the largest variant. Returns `None`
/// for a plain C enum (no payloads), which stays a scalar integer.
pub fn tagged_enum_type(
    e: &EnumDef,
    named: &HashMap<String, Type>,
    ptr_size: u32,
) -> Option<Result<Type>> {
    let variants = e.variants.as_ref()?;
    // A generic enum template (`enum Option<T> {…}`) is not a concrete type — its
    // payloads mention unbound type params. Only its `Option<int>` monomorphs are
    // real; the bare template lowers to a placeholder int (sic.md §"Match").
    if !e.type_params.is_empty() {
        return None;
    }
    if !variants.iter().any(|v| v.payload.is_some()) {
        return None;
    }
    let mut fields: Vec<(String, Type)> = Vec::new();
    for v in variants {
        if let Some(p) = &v.payload {
            match lower_type(p, named, ptr_size) {
                Ok(t) => fields.push((v.name.clone(), t)),
                Err(e) => return Some(Err(e)),
            }
        }
    }
    let data = Type::Union(UnionType { pack_limit: None,
        packed: false, field_packed: Vec::new(),
        name: None,
        fields,
        field_aligns: vec![],
        min_align: None,
    });
    let st = StructType::plain(
        e.name.clone(),
        vec![
            ("tag".to_string(), Type::Int { bits: 32, signed: true }),
            ("data".to_string(), data),
        ],
        false,
    );
    Some(Ok(Type::Struct(st)))
}

pub(crate) fn enum_int_type(e: &EnumDef) -> Type {
    let signed = enum_is_signed(e);
    if !e.packed {
        return Type::Int { bits: 32, signed };
    }
    // Compute the value range to pick the smallest fitting width.
    let empty = HashMap::default();
    let (mut lo, mut hi): (i64, i64) = (0, 0);
    let mut next: i64 = 0;
    if let Some(variants) = &e.variants {
        for v in variants {
            let val = match &v.value {
                Some(expr) => match super::eval_const_expr(expr, &empty) {
                    Ok(n) => n,
                    Err(_) => { next = next.saturating_add(1); continue; }
                },
                None => next,
            };
            lo = lo.min(val);
            hi = hi.max(val);
            next = val.saturating_add(1);
        }
    }
    let bits = if signed {
        if lo >= i8::MIN as i64 && hi <= i8::MAX as i64 { 8 }
        else if lo >= i16::MIN as i64 && hi <= i16::MAX as i64 { 16 }
        else if lo >= i32::MIN as i64 && hi <= i32::MAX as i64 { 32 }
        else { 64 }
    } else if hi <= u8::MAX as i64 { 8 }
    else if hi <= u16::MAX as i64 { 16 }
    else if hi <= u32::MAX as i64 { 32 }
    else { 64 };
    Type::Int { bits, signed }
}

pub fn lower_type(qt: &QualType, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<Type> {
    let ty = lower_ast_type(&qt.ty, named, ptr_size)?;
    // `ms_abi` on a function type (or a typedef name of one).
    if qt.qualifiers.contains(&TypeQual::MsAbi) {
        if let Type::Function(ft) = ty {
            let ft = super::with_cc(*ft, sic_ir::CallConv::Win64, ptr_size);
            super::check_cc(&ft, "an `ms_abi` function type")?;
            return Ok(Type::Function(Box::new(ft)));
        }
    }
    Ok(ty)
}

/// Like lower_type, but array parameters decay to pointer-to-element (C semantics).
pub fn lower_param_type(qt: &QualType, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<Type> {
    let ty = lower_type(qt, named, ptr_size)?;
    // Only a *syntactic* array parameter (`T a[N]`) decays to a pointer. A vector
    // (`vector_size`) type is written as a typedef name that merely *resolves* to
    // an array; it is passed by value like a struct and must not decay.
    let syntactic_array = matches!(qt.ty, AstType::Array { .. });
    Ok(match ty {
        Type::Array { elem, .. } if syntactic_array => Type::Pointer(elem),
        other => other,
    })
}

/// Struct-name marker distinguishing a sic tuple (sic.md §"Tuples") from an
/// ordinary struct. Not a valid C identifier, so it can never collide.
pub const TUPLE_MARKER: &str = "(tuple)";

/// The heap **layout** struct of a tuple (the pointee): positional fields named
/// "0", "1", … in declaration order. A tuple lives in a refcounted heap block
/// `[ size | refcount | this struct ]`; see [`tuple_type`].
pub fn tuple_layout(elems: Vec<Type>) -> Type {
    let fields = elems.into_iter().enumerate()
        .map(|(i, t)| (i.to_string(), t))
        .collect();
    Type::Struct(StructType::plain(Some(TUPLE_MARKER.to_string()), fields, false))
}

/// A tuple **value** is a pointer to its refcounted heap block (sic.md §"Tuples").
/// Tuples are immutable, so they are shared by pointer and passed cheaply; the
/// block is freed when the last reference is released.
pub fn tuple_type(elems: Vec<Type>) -> Type {
    Type::Pointer(Box::new(tuple_layout(elems)))
}

/// Struct-name marker for a sic `bigint` value (sic.md §"Integer sizes"). A
/// bigint is an opaque pointer to this marker struct. It is deliberately DISTINCT
/// from the runtime's own `struct __sic_bi` so that compiling the runtime (which
/// is prepended into the same sic translation unit) does not itself trip the
/// bigint value-semantics lowering. The two are ABI-identical (both pointers).
pub const BIGINT_MARKER: &str = "(bigint)";

/// A `bigint` value: an opaque pointer to the runtime's heap block.
pub fn bigint_type() -> Type {
    Type::Pointer(Box::new(Type::Struct(StructType::plain(
        Some(BIGINT_MARKER.to_string()), vec![], false))))
}

// ─── `dict`: a built-in hash map (sic.md §"Dict") ─────────────────────────────
//
// A `dict<K,V>` value is an opaque pointer to the runtime's `__sic_dict` heap table
// (like `bigint`). The key/value types are encoded in the marker struct's name —
// `(dict|<mangled K>|<mangled V>)` — so they can be recovered for type-checking and
// for boxing keys / typing reads. Plain `dict` is `dict<any,any>`.

/// Build a `dict<K,V>` value type.
pub fn dict_type(key: &Type, val: &Type) -> Type {
    let name = format!("(dict|{}|{})", mangle_type_name(key), mangle_type_name(val));
    Type::Pointer(Box::new(Type::Struct(StructType::plain(Some(name), vec![], false))))
}

/// True if `t` is a `dict` value (including a `va_dict`).
pub fn is_dict(t: &Type) -> bool {
    dict_marker(t).is_some()
}

fn dict_marker(t: &Type) -> Option<&str> {
    match t {
        Type::Pointer(inner) => match inner.as_ref() {
            Type::Struct(st) => {
                let n = st.name.as_deref()?;
                if n.starts_with("(dict|") || n.starts_with("(set|") || n == VA_DICT_MARKER { Some(n) } else { None }
            }
            _ => None,
        },
        _ => None,
    }
}

/// The `(key, value)` types of a `dict`, or `None` if `t` is not a dict. A
/// `va_dict` is a `dict<string, any>`; a `set<T>` is a `dict<T, bool>`.
pub fn dict_kv(t: &Type, ptr_size: u32) -> Option<(Type, Type)> {
    let n = dict_marker(t)?;
    if n == VA_DICT_MARKER {
        return Some((sic_string_type(ptr_size), any_type()));
    }
    if let Some(body) = n.strip_prefix("(set|").and_then(|b| b.strip_suffix(')')) {
        return Some((demangle_type(body, ptr_size), Type::Bool));
    }
    let body = n.strip_prefix("(dict|")?.strip_suffix(')')?;
    let (k, v) = body.split_once('|')?;
    Some((demangle_type(k, ptr_size), demangle_type(v, ptr_size)))
}

// ─── `list<T>`: a growable array (sic.md §"List") ─────────────────────────────

/// Build a `list<T>` value type — an opaque pointer to the runtime's growable array.
pub fn list_type(elem: &Type) -> Type {
    let name = format!("(list|{})", mangle_type_name(elem));
    Type::Pointer(Box::new(Type::Struct(StructType::plain(Some(name), vec![], false))))
}

/// True if `t` is a `list<T>` value.
pub fn is_list(t: &Type) -> bool {
    matches!(t, Type::Pointer(inner)
        if matches!(inner.as_ref(), Type::Struct(st) if st.name.as_deref().map_or(false, |n| n.starts_with("(list|"))))
}

/// The element type `T` of a `list<T>`.
pub fn list_elem(t: &Type, ptr_size: u32) -> Type {
    match t {
        Type::Pointer(inner) => match inner.as_ref() {
            Type::Struct(st) => match st.name.as_deref().and_then(|n| n.strip_prefix("(list|")).and_then(|n| n.strip_suffix(')')) {
                Some(e) => demangle_type(e, ptr_size),
                None => any_type(),
            },
            _ => any_type(),
        },
        _ => any_type(),
    }
}

// ─── `set<T>`: a hash set, a `dict<T, bool>` under the hood (sic.md §"Set") ────

/// Build a `set<T>` value type (reuses the dict runtime; membership is a `true`
/// value). Recognized by `is_dict`, so subscript/ownership/`del` all apply.
pub fn set_type(elem: &Type) -> Type {
    let name = format!("(set|{})", mangle_type_name(elem));
    Type::Pointer(Box::new(Type::Struct(StructType::plain(Some(name), vec![], false))))
}

/// True if `t` is a `set<T>` value.
pub fn is_set(t: &Type) -> bool {
    matches!(t, Type::Pointer(inner)
        if matches!(inner.as_ref(), Type::Struct(st) if st.name.as_deref().map_or(false, |n| n.starts_with("(set|"))))
}

/// The element type `T` of a `set<T>`.
pub fn set_elem(t: &Type, ptr_size: u32) -> Type {
    dict_kv(t, ptr_size).map(|(k, _)| k).unwrap_or_else(any_type)
}

// ─── `weak<T>` container element (sic.md §"Weak") ─────────────────────────────
//
// A `list`/`set` element or `dict` value declared `weak<T>` is a NON-owning
// reference to a container — the element type is a distinct marker so boxing/reads
// know to weak-retain rather than own it, and `elem.get` upgrades it. ABI-identical
// to the inner handle (both pointers).

/// Build a weak container-element type wrapping the strong container type `inner`.
pub fn weak_ref_type(inner: &Type) -> Type {
    let name = format!("(weak|{})", mangle_type_name(inner));
    Type::Pointer(Box::new(Type::Struct(StructType::plain(Some(name), vec![], false))))
}

/// Build a weak container-element type directly from an already-mangled inner name.
fn weak_ref_type_raw(inner_mangle: &str) -> Type {
    Type::Pointer(Box::new(Type::Struct(StructType::plain(
        Some(format!("(weak|{})", inner_mangle)), vec![], false))))
}

/// True if `t` is a weak container-element reference.
pub fn is_weak_ref(t: &Type) -> bool {
    matches!(t, Type::Pointer(inner)
        if matches!(inner.as_ref(), Type::Struct(st) if st.name.as_deref().map_or(false, |n| n.starts_with("(weak|"))))
}

/// The strong container type `T` a `weak<T>` element refers to.
pub fn weak_ref_inner(t: &Type, ptr_size: u32) -> Type {
    match t {
        Type::Pointer(inner) => match inner.as_ref() {
            Type::Struct(st) => match st.name.as_deref().and_then(|n| n.strip_prefix("(weak|")).and_then(|n| n.strip_suffix(')')) {
                Some(e) => demangle_type(e, ptr_size),
                None => any_type(),
            },
            _ => any_type(),
        },
        _ => any_type(),
    }
}

// ─── `va_dict`: named-varargs capture (sic.md §"Named parameters"/§"Dict") ─────

pub const VA_DICT_MARKER: &str = "__sic_va_dict";

/// The `va_dict` value type — a `dict<string, any>` handle that a variadic function
/// declares as a trailing parameter to receive the call's *named* arguments.
pub fn va_dict_type() -> Type {
    Type::Pointer(Box::new(Type::Struct(StructType::plain(
        Some(VA_DICT_MARKER.to_string()), vec![], false))))
}

/// True if `t` is a `va_dict` (the named-varargs collector).
pub fn is_va_dict(t: &Type) -> bool {
    matches!(t, Type::Pointer(inner)
        if matches!(inner.as_ref(), Type::Struct(st) if st.name.as_deref() == Some(VA_DICT_MARKER)))
}

/// Split a mangled type-list on `|` at the top level (paren depth 0), so a field
/// whose own mangle contains `|` inside balanced `(...)` (a nested list/dict/tuple)
/// is not split apart. Used to decode a tuple's `(tuple|f0|f1|…)` field list.
fn split_top_level(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            '|' if depth == 0 => { out.push(s[start..i].to_string()); start = i + 1; }
            _ => {}
        }
    }
    out.push(s[start..].to_string());
    out
}

/// Reconstruct a `Type` from a [`mangle_type_name`] string, for the subset used as
/// dict key/value types. Unknown forms fall back to `any`.
fn demangle_type(s: &str, ptr_size: u32) -> Type {
    match s {
        "void" => Type::Void,
        "bool" => Type::Bool,
        "f32" => Type::Float32,
        "f64" => Type::Float64,
        "f80" => Type::Float80,
        "string" => sic_string_type(ptr_size),
        "bigint" => bigint_type(),
        "s___sic_any" => any_type(),
        _ => {
            // A tuple element carries its layout as `(tuple|f0|f1|…)` (or `(tuple)`
            // when empty/opaque) — reconstruct the positional fields so `l[i][j]`
            // is typed. Fields are split at top-level `|` (nested markers keep their
            // own `|` inside balanced parens).
            if s == "(tuple)" { return tuple_type(vec![]); }
            // `fixed<I,F>`, an open dimension marked `?` (it came back as `any`).
            if let Some(body) = s.strip_prefix("fixed<").and_then(|b| b.strip_suffix('>')) {
                let dim = |x: &str| match x.strip_suffix('?') {
                    Some(n) => n.parse().ok().map(|n| (n, true)),
                    None => x.parse().ok().map(|n| (n, false)),
                };
                if let Some((Some((i, i_open)), Some((f, f_open)))) = body.split_once(',').map(|(a, b)| (dim(a), dim(b))) {
                    return fixed_type_dims(FixedDims { i, f, i_open, f_open });
                }
            }
            if let Some(inner) = s.strip_prefix("(tuple|").and_then(|b| b.strip_suffix(')')) {
                let fields = split_top_level(inner).into_iter()
                    .map(|f| demangle_type(&f, ptr_size)).collect();
                return tuple_type(fields);
            }
            // A weak container-element reference is `w_<inner>` (sic.md §"Weak").
            if let Some(inner) = s.strip_prefix("w_") {
                return weak_ref_type_raw(inner);
            }
            // A pointer is `p_<inner>` — peel it outermost-first (before the
            // `s_`/`u_` aggregate prefixes) so `p_s_<name>` round-trips to a real
            // pointer-to-aggregate instead of a struct whose name ends in `p`.
            if let Some(inner) = s.strip_prefix("p_") {
                return Type::Pointer(Box::new(demangle_type(inner, ptr_size)));
            }
            // A named struct/union (`s_Name`/`u_Name`) reconstructs as an opaque
            // aggregate — the caller `resolve_aggregate`s it against the type table.
            if let Some(n) = s.strip_prefix("s_") {
                return Type::Struct(StructType::plain(Some(n.to_string()), vec![], false));
            }
            if let Some(n) = s.strip_prefix("u_") {
                return Type::Union(UnionType { pack_limit: None, packed: false, field_packed: Vec::new(), name: Some(n.to_string()), fields: vec![], field_aligns: vec![], min_align: None });
            }
            if let Some(bits) = s.strip_prefix('i').and_then(|b| b.parse::<u32>().ok()) {
                return Type::Int { bits, signed: true };
            }
            if let Some(bits) = s.strip_prefix('u').and_then(|b| b.parse::<u32>().ok()) {
                return Type::Int { bits, signed: false };
            }
            any_type()
        }
    }
}

// ─── `Task<T>`: an async result handle (sic.md §"Async") ──────────────────────
//
// A `Task<T>` is an opaque pointer to the runtime's task object (like `bigint`),
// carrying the eventual `T`. `async` functions return it; `await` drives it to
// completion and yields the `T`. The element type is encoded in the marker name.

/// The destructor of a `Task<T>` handle (the task runtime's).
pub const TASK_DROP: &str = "__sic_task_drop";

/// Build a `Task<T>` value type: a handle to the runtime's task, a struct with
/// a destructor, so its copies share a count like any such struct's and the
/// last one releases the task (`TASK_DROP`). The layout is the runtime's.
pub fn task_type(elem: &Type) -> Type {
    let name = format!("(task|{})", mangle_type_name(elem));
    Type::Struct(StructType::plain(Some(name), vec![
        ("h".to_string(), Type::void_ptr()),
        (crate::ast::STRUCT_RC_FIELD.to_string(), Type::Pointer(Box::new(Type::u64()))),
    ], false))
}

/// True if `t` is a `Task<T>` value.
pub fn is_task(t: &Type) -> bool {
    matches!(t, Type::Struct(st) if st.name.as_deref().map_or(false, |n| n.starts_with("(task|")))
}

/// The result type `T` of a `Task<T>` (defaults to `void`).
pub fn task_elem(t: &Type, ptr_size: u32) -> Type {
    match t {
        Type::Struct(st) => match st.name.as_deref().and_then(|n| n.strip_prefix("(task|")).and_then(|n| n.strip_suffix(')')) {
            Some(e) => demangle_type(e, ptr_size),
            None => Type::Void,
        },
        _ => Type::Void,
    }
}

/// True if `t` is a `bigint` value (a pointer to the `__sic_bi` struct).
pub fn is_bigint(t: &Type) -> bool {
    matches!(t, Type::Pointer(inner)
        if matches!(inner.as_ref(), Type::Struct(st) if st.name.as_deref() == Some(BIGINT_MARKER)))
}

/// The digit counts of a `fixed` type (sic.md §"Built-in fixed point"): `i`
/// integral and `f` fraction digits. An open dimension (`fixed<,F>`, `fixed<I,>`,
/// a bare `fixed`) has no limit; its count is only the digits shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedDims { pub i: u32, pub f: u32, pub i_open: bool, pub f_open: bool }

impl FixedDims {
    pub fn bounded(i: u32, f: u32) -> Self { FixedDims { i, f, i_open: false, f_open: false } }
    /// Both parts open: a bare `fixed`.
    pub fn open(i: u32, f: u32) -> Self { FixedDims { i, f, i_open: true, f_open: true } }
}

/// A `fixed<I,F>` value (sic.md §"Built-in fixed point"): at runtime an exact
/// rational (`__sic_rat*`). The digit counts are carried in the marker struct
/// name (`(fixed:I,F)`, an open dimension marked `?`), distinct from a plain
/// bigint so arithmetic dispatch stays separate. Both are pointers (ABI-eq).
pub fn fixed_type_dims(d: FixedDims) -> Type {
    let q = |open: bool| if open { "?" } else { "" };
    Type::Pointer(Box::new(Type::Struct(StructType::plain(
        Some(format!("(fixed:{}{},{}{})", d.i, q(d.i_open), d.f, q(d.f_open))), vec![], false))))
}

/// A bare `fixed`: no digit limit, default shown decimals.
pub fn fixed_any() -> Type { fixed_type_dims(FixedDims::open(0, 0)) }

/// True if `t` is a `fixed` value.
pub fn is_fixed(t: &Type) -> bool {
    fixed_full_dims(t).is_some()
}

/// The `(integral, fraction)` digit counts of a `fixed` value type, or `None`.
pub fn fixed_dims(t: &Type) -> Option<(u32, u32)> {
    fixed_full_dims(t).map(|d| (d.i, d.f))
}

/// The digit counts of a `fixed` value type with their open flags, or `None`.
pub fn fixed_full_dims(t: &Type) -> Option<FixedDims> {
    let name = match t {
        Type::Pointer(inner) => match inner.as_ref() {
            Type::Struct(st) => st.name.as_deref()?,
            _ => return None,
        },
        _ => return None,
    };
    let body = name.strip_prefix("(fixed:")?.strip_suffix(')')?;
    let (i, f) = body.split_once(',')?;
    let dim = |s: &str| -> Option<(u32, bool)> {
        match s.strip_suffix('?') { Some(n) => Some((n.parse().ok()?, true)), None => Some((s.parse().ok()?, false)) }
    };
    let ((i, i_open), (f, f_open)) = (dim(i)?, dim(f)?);
    Some(FixedDims { i, f, i_open, f_open })
}

// ─── RTTI: the `type` value (sic.md §"RTTI") ──────────────────────────────────
//
// A `type` value is a pointer to a static `__sic_type_info` record, laid out (on
// a 64-bit target) as opaque bytes: `[ char* name @0 | u64 id @8 | u32 size @16 |
// u32 kind @20 | clone @24 | share @32 | retain @40 | release @48 ]` (56 bytes);
// `clone(void *p)` makes a byte copy of a value at `p` independent (sic.md
// §"Copying: clone"), null when the bytes are the whole value. `share`,
// `retain` and `release` are how a copy of a value at `p` is owned, as the
// compiler owns one (`share` before copying a counted struct, `retain` the
// copy, `release` it), null when the type owns nothing: an `any` holding the
// value uses them. `id` is a stable 64-bit FNV-1a hash of the canonical
// type name, so equality is consistent across translation units. The value type
// is a marker pointer (`Pointer(Struct("__sic_type_info"))`), like `fixed`.

pub const TYPEINFO_MARKER: &str = "__sic_type_info";
pub const TYPEINFO_REC_SIZE: usize = 56;
pub const TYPEINFO_OFF_NAME: usize = 0;
pub const TYPEINFO_OFF_ID: usize = 8;
pub const TYPEINFO_OFF_SIZE: usize = 16;
pub const TYPEINFO_OFF_KIND: usize = 20;
pub const TYPEINFO_OFF_CLONE: usize = 24;
pub const TYPEINFO_OFF_SHARE: usize = 32;
pub const TYPEINFO_OFF_RETAIN: usize = 40;
pub const TYPEINFO_OFF_RELEASE: usize = 48;

/// The `type` value type — a pointer to a `__sic_type_info` record.
pub fn type_info_type() -> Type {
    Type::Pointer(Box::new(Type::Struct(StructType::plain(
        Some(TYPEINFO_MARKER.to_string()), vec![], false))))
}

/// True if `t` is a `type` value (an RTTI type-info pointer).
pub fn is_type_info(t: &Type) -> bool {
    matches!(t, Type::Pointer(inner)
        if matches!(inner.as_ref(), Type::Struct(st) if st.name.as_deref() == Some(TYPEINFO_MARKER)))
}

// ─── `any`: a boxed dynamically-typed value (sic.md std) ──────────────────────
//
// `any` is a 32-byte value `{ const __sic_type_info* ty; u8 value[24] }`: `ty`
// is the boxed value's runtime type (so `type(x)` reads it), and the value is
// held in it — a scalar's bits, a pointer or handle (`fixed`, `bigint`, tuple,
// container, closure) in the first word (`slot`), an aggregate of up to
// `ANY_INLINE` bytes (a `string`'s descriptor, a small struct) in all three
// words, and a bigger aggregate as a pointer in `slot`. An `any` a variable or
// field holds owns its value (retained through `ty`'s functions; a bigger
// aggregate is its own heap copy); one made for a call's argument (`va_array`)
// borrows it. It's the element type of a `va_array`.

pub const ANY_MARKER: &str = "__sic_any";

/// The bytes an `any` holds an aggregate in, inline.
pub const ANY_INLINE: u64 = 24;

/// The `any` value type — `{ ty; slot; w1; w2 }` (32 bytes).
pub fn any_type() -> Type {
    Type::Struct(StructType::plain(Some(ANY_MARKER.to_string()), vec![
        ("ty".to_string(), type_info_type()),
        ("slot".to_string(), Type::Int { bits: 64, signed: false }),
        ("w1".to_string(), Type::Int { bits: 64, signed: false }),
        ("w2".to_string(), Type::Int { bits: 64, signed: false }),
    ], false))
}

/// True if an `any` holds a value of type `t` in its three words (an aggregate
/// small enough), rather than its bits or its address in `slot`. The runtime
/// tells it from the type info: an aggregate kind (`any_aggregate_kind`) and a
/// size of at most `ANY_INLINE`.
pub fn any_holds_inline(t: &Type, ptr_size: u32) -> bool {
    any_aggregate_kind(type_kind(t)) && t.size_of(ptr_size) <= ANY_INLINE
}

/// The type kinds an `any` holds by value (inline or as its own copy) rather
/// than as bits: string, array, struct, union.
pub fn any_aggregate_kind(kind: u32) -> bool {
    matches!(kind, 9 | 11 | 12 | 13)
}

/// True if `t` is the `any` value struct.
pub fn is_any(t: &Type) -> bool {
    matches!(t, Type::Struct(st) if st.name.as_deref() == Some(ANY_MARKER))
}

// ─── `va_array`: Python-style varargs, an array<any> slice (sic.md std) ────────

pub const VA_ARRAY_MARKER: &str = "__sic_va_array";

/// The `va_array` value type — a `{ any* data; usize len }` slice (a fat pointer
/// over a run of boxed `any` arguments).
pub fn va_array_type(ptr_size: u32) -> Type {
    let usize_ty = Type::Int { bits: ptr_size * 8, signed: false };
    Type::Struct(StructType::plain(Some(VA_ARRAY_MARKER.to_string()), vec![
        ("data".to_string(), Type::Pointer(Box::new(any_type()))),
        ("len".to_string(), usize_ty),
    ], false))
}

/// True if `t` is a `va_array` value.
pub fn is_va_array(t: &Type) -> bool {
    matches!(t, Type::Struct(st) if st.name.as_deref() == Some(VA_ARRAY_MARKER))
}

// ─── `u8char`: a Unicode code point (sic.md §"Integer sizes") ──────────────────

pub const U8CHAR_MARKER: &str = "__sic_u8char";

/// The `u8char` value type — a Unicode scalar held in 32 bits (a `{ u32 cp }`
/// struct so it is a distinct type). `sizeof(u8char) == 4` (storage), while
/// `c.size` is the value's UTF-8 encoded byte length (1..4, computed at runtime).
// ─── `_Complex T` ──────────────────────────────────────────────────────────────
//
// A struct of a real and an imaginary `T` under a name C cannot spell: its layout
// and its System V passing (`_Complex float` in one SSE register, `_Complex
// double` in two, an integer one in general registers) are those of the struct.

pub const COMPLEX_MARKER: &str = sic_ir::abi::COMPLEX_PREFIX;

thread_local! {
    /// Whether this translation unit has a complex type or an imaginary constant:
    /// until it does, no expression needs the complex checks.
    static COMPLEX_SEEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn note_complex() { COMPLEX_SEEN.with(|c| c.set(true)); }
pub fn complex_seen() -> bool { COMPLEX_SEEN.with(|c| c.get()) }

/// The `_Complex elem` type.
pub fn complex_type(elem: Type) -> Type {
    let name = format!("{}{}", COMPLEX_MARKER, elem);
    Type::Struct(StructType::plain(Some(name), vec![
        ("re".to_string(), elem.clone()),
        ("im".to_string(), elem),
    ], false))
}

/// The element type of a `_Complex` type, else None.
pub fn complex_elem(t: &Type) -> Option<&Type> {
    match t {
        Type::Struct(st) if st.name.as_deref().map_or(false, |n| n.starts_with(COMPLEX_MARKER))
            && st.fields.len() == 2 => Some(&st.fields[0].1),
        _ => None,
    }
}

pub fn is_complex(t: &Type) -> bool { complex_elem(t).is_some() }

pub fn u8char_type() -> Type {
    Type::Struct(StructType::plain(Some(U8CHAR_MARKER.to_string()), vec![
        ("cp".to_string(), Type::Int { bits: 32, signed: false }),
    ], false))
}

/// True if `t` is the `u8char` code-point value type.
pub fn is_u8char(t: &Type) -> bool {
    matches!(t, Type::Struct(st) if st.name.as_deref() == Some(U8CHAR_MARKER))
}

pub const U8CHAR_ARR_MARKER: &str = "__sic_u8char_arr";

/// The `u8char[]` type produced by `string.utf8` — a `{ u8char* data; usize
/// length; usize size }` slice over a decoded run of code points. Fields named
/// `length` (code-point count) and `size` (UTF-8 byte total) so both read as plain
/// struct fields; indexing yields a `u8char`.
pub fn u8char_arr_type(ptr_size: u32) -> Type {
    let usize_ty = Type::Int { bits: ptr_size * 8, signed: false };
    Type::Struct(StructType::plain(Some(U8CHAR_ARR_MARKER.to_string()), vec![
        ("data".to_string(), Type::Pointer(Box::new(u8char_type()))),
        ("length".to_string(), usize_ty.clone()),
        ("size".to_string(), usize_ty),
    ], false))
}

/// True if `t` is the `u8char[]` slice produced by `string.utf8`.
pub fn is_u8char_arr(t: &Type) -> bool {
    matches!(t, Type::Struct(st) if st.name.as_deref() == Some(U8CHAR_ARR_MARKER))
}

/// The `kind` discriminant stored in a `__sic_type_info` record — a coarse
/// classification the runtime formatter switches on (sic.md §"RTTI").
pub fn type_kind(t: &Type) -> u32 {
    if is_sic_string(t) { return 9; }
    if is_fixed(t)      { return 10; }
    if is_bigint(t)     { return 16; }
    if is_tuple(t)      { return 15; }
    if is_type_info(t)  { return 17; }
    match t {
        Type::Void => 0,
        Type::Bool => 1,
        Type::Int { signed: true, .. } => 2,
        Type::Int { signed: false, .. } => 3,
        Type::Float32 => 4,
        Type::Float64 => 5,
        Type::Float80 => 6,
        // `char*` prints as a C string; other pointers as an address.
        Type::Pointer(inner) if matches!(inner.as_ref(), Type::Int { bits: 8, .. }) => 8,
        Type::Pointer(_) => 7,
        Type::Array { .. } => 11,
        Type::Struct(_) => 12,
        Type::Union(_) => 13,
        _ => 99,
    }
}

/// Stable 64-bit FNV-1a hash of a type's canonical name — the RTTI `id`.
pub fn type_id_hash(name: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in name.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// sic capturing closures (sic.md §"Lambdas"): the name prefix of a closure's
/// environment struct. A closure VALUE is a pointer to such a heap struct whose
/// first field `__code` is the generated function pointer, followed by the
/// captured values.
pub const CLOSURE_ENV_PREFIX: &str = "__sic_closure_env_";

/// True if `t` is a closure value — a pointer to a `__sic_closure_env_*` struct.
pub fn is_closure(t: &Type) -> bool {
    matches!(t, Type::Pointer(inner)
        if matches!(inner.as_ref(), Type::Struct(st)
            if st.name.as_deref().map_or(false, |n| n.starts_with(CLOSURE_ENV_PREFIX))))
}

/// The (structural) environment-struct name for a closure with the given callable
/// signature and capture fields. Derived from the types alone so a lambda's type
/// is stable across inference and lowering (two lambdas with the same shape share
/// the env *type*; their differing code pointers are stored per instance).
pub fn closure_env_name(sig: &FunctionType, caps: &[(String, Type)]) -> String {
    let mut s = String::from(CLOSURE_ENV_PREFIX);
    s.push_str(&mangle_type_name(&sig.ret));
    for p in &sig.params { s.push('_'); s.push_str(&mangle_type_name(p)); }
    for (cn, ct) in caps { s.push_str("__"); s.push_str(cn); s.push('_'); s.push_str(&mangle_type_name(ct)); }
    s
}

/// The type of a closure's destructor pointer (`__dtor`): `void (*)(void*)`. It
/// releases the closure's retained (refcounted) captures when the environment is
/// freed; NULL when there are none. Stored so a release through `Fn<…>` or across
/// a module — which cannot see the concrete captures — still frees them.
pub fn closure_dtor_ptr_ty(ptr_size: u32) -> Type {
    let sig = super::build_fn_sig(Type::Void, vec![Type::void_ptr()], false, ptr_size);
    Type::Pointer(Box::new(Type::Function(Box::new(sig))))
}

/// Build a closure's environment struct type: `{ __code, __dtor, <captures…> }`.
/// `code_fn_ty` is the generated function's signature (its first parameter is the
/// environment pointer). `env_name` comes from [`closure_env_name`].
pub fn closure_env_type(env_name: &str, code_fn_ty: &FunctionType, caps: &[(String, Type)], ptr_size: u32) -> Type {
    let mut fields = vec![
        ("__code".to_string(), Type::Pointer(Box::new(Type::Function(Box::new(code_fn_ty.clone()))))),
        ("__dtor".to_string(), closure_dtor_ptr_ty(ptr_size)),
    ];
    for (cn, ct) in caps { fields.push((cn.clone(), ct.clone())); }
    Type::Struct(StructType::plain(Some(env_name.to_string()), fields, false))
}

/// The `Fn<…>` type of a closure value of type `t` (its callable signature),
/// or None for anything else.
pub fn closure_as_fn(t: &Type, ptr_size: u32) -> Option<Type> {
    if !is_closure(t) { return None; }
    let Type::Pointer(inner) = t else { return None };
    let Type::Struct(st) = inner.as_ref() else { return None };
    let code = st.fields.iter().find(|(n, _)| n == "__code").map(|(_, t)| t)?;
    let Type::Pointer(f) = code else { return None };
    let Type::Function(sig) = f.as_ref() else { return None };
    Some(closure_fn_type(sig.ret.clone(), sig.params.iter().skip(1).cloned().collect(), ptr_size))
}

/// The type of a nameable `Fn<ret(params)>` closure (sic.md §"Lambdas"): a pointer
/// to a minimal environment "header" `{ __code }`. Every concrete closure's
/// environment begins with the same `__code` field, so a concrete closure is
/// layout-compatible and assigns to an `Fn<…>` slot by a pointer cast; calling
/// one loads `__code` (which knows its own full environment) and invokes it.
pub fn closure_fn_type(ret: Type, params: Vec<Type>, ptr_size: u32) -> Type {
    let mut code_params = vec![Type::void_ptr()];
    code_params.extend(params);
    let code_sig = super::build_fn_sig(ret, code_params, false, ptr_size);
    let mut name = format!("{}fn", CLOSURE_ENV_PREFIX);
    name.push('_'); name.push_str(&mangle_type_name(&code_sig.ret));
    for p in &code_sig.params { name.push('_'); name.push_str(&mangle_type_name(p)); }
    let hdr = StructType::plain(Some(name), vec![
        ("__code".to_string(), Type::Pointer(Box::new(Type::Function(Box::new(code_sig))))),
        ("__dtor".to_string(), closure_dtor_ptr_ty(ptr_size)),
    ], false);
    Type::Pointer(Box::new(Type::Struct(hdr)))
}

/// True if `t` is a tuple value — a pointer to the `(tuple)` layout struct.
pub fn is_tuple(t: &Type) -> bool {
    matches!(t, Type::Pointer(inner)
        if matches!(inner.as_ref(), Type::Struct(st) if st.name.as_deref() == Some(TUPLE_MARKER)))
}

/// If `t` is a tuple value, its layout struct (the pointee).
pub fn tuple_layout_of(t: &Type) -> Option<Type> {
    match t {
        Type::Pointer(inner) if is_tuple(t) => Some((**inner).clone()),
        _ => None,
    }
}

/// Lower a container element/value type argument, wrapping a `weak<T>` argument in
/// the weak-element marker (sic.md §"Weak") — a non-owning reference that
/// `elem.get` upgrades. A missing argument defaults to `any`.
fn container_arg_type(arg: Option<&AstType>, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<Type> {
    match arg {
        Some(AstType::Weak(inner)) => Ok(weak_ref_type(&lower_ast_type(&inner.ty, named, ptr_size)?)),
        Some(other) => lower_ast_type(other, named, ptr_size),
        None => Ok(any_type()),
    }
}

pub fn lower_ast_type(ty: &AstType, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<Type> {
    Ok(match ty {
        // A bare `tuple` type with no element info yet — resolved from context at
        // the declaration/return site; this placeholder should not be lowered
        // directly, but return an empty tuple rather than erroring.
        AstType::Tuple       => tuple_type(vec![]),
        // `fixed<I,F>` → its runtime rational pointer; an open dimension has no
        // digit limit (a bare `fixed` local takes its shown digits from its
        // initializer at the decl site).
        AstType::Fixed { integral, fraction } => fixed_type_dims(FixedDims {
            i: integral.unwrap_or(0), f: fraction.unwrap_or(0),
            i_open: integral.is_none(), f_open: fraction.is_none() }),
        AstType::Void        => Type::Void,
        AstType::Bool        => Type::Bool,
        AstType::Char { signed } => {
            Type::Int { bits: 8, signed: signed.unwrap_or(true) }
        }
        AstType::Short { signed } => Type::Int { bits: 16, signed: *signed },
        AstType::Int   { signed } => Type::Int { bits: 32, signed: *signed },
        AstType::Long  { signed } => {
            // On 64-bit, long is 64 bits; on 32-bit it would be 32.
            Type::Int { bits: if ptr_size >= 8 { 64 } else { 32 }, signed: *signed }
        }
        AstType::LongLong { signed } => Type::Int { bits: 64, signed: *signed },
        AstType::Float       => Type::Float32,
        AstType::Double      => Type::Float64,
        AstType::LongDouble  => Type::Float80,
        AstType::Complex(t)  => {
            let elem = lower_type(&QualType::new((**t).clone()), named, ptr_size)?;
            if !matches!(elem, Type::Int { .. } | Type::Float32 | Type::Float64 | Type::Float80) {
                return Err(CompileError::new("_Complex needs an arithmetic type"));
            }
            complex_type(elem)
        }
        AstType::Pointer { base, .. } => {
            let inner = lower_type(base, named, ptr_size)?;
            // A container handle (`dict`/`list`/`set`) is ALREADY a heap pointer, so
            // a pointer-to-handle (`dict *p`) is redundant — collapse it to the
            // handle itself, so `dict *p = new dict` and `dict d` behave identically
            // and both subscript/iterate directly (sic.md §"Dict"/§"List"/§"Set").
            // (Container markers aren't valid C names, so this only affects sic.)
            if is_dict(&inner) || is_list(&inner) {
                return Ok(inner);
            }
            // Keep pointee aggregates *opaque* (name only, no fields). A pointer
            // is always `ptr_size` bytes, so the pointee's layout is not needed
            // here — and fully expanding it makes densely pointer-connected
            // struct graphs blow up (each shared pointee is cloned into every
            // referrer, an exponential in the DAG). Field access / sizeof of the
            // pointee re-resolves the full definition by name via `named`.
            Type::Pointer(Box::new(opaque_aggregate(inner)))
        }
        AstType::Array { base, size, .. } => {
            let elem = lower_type(base, named, ptr_size)?;
            let len = if let Some(sz) = size {
                // Fold the (constant) length expression — handles arithmetic like
                // `3 << 27` or `800 * 512 * 4`, and `sizeof(T)` / `offsetof(...)`
                // (needed for e.g. `u8 space[offsetof(SrcList,a)+sizeof(SrcItem)]`).
                // Genuine VLAs / non-constant sizes evaluate to 0, as before.
                // Enum constants resolve via the published `ENUM_CONSTS`.
                ENUM_CONSTS.with(|ec| {
                    eval_const_size(sz, named, ptr_size, &ec.borrow())
                        .filter(|&v| v >= 0)
                        .map(|v| v as usize)
                })
                .unwrap_or(0)
            } else {
                0 // incomplete array type
            };
            Type::Array { elem: Box::new(elem), len }
        }
        AstType::Function { ret, params, variadic } => {
            let ret_ty = lower_type(ret, named, ptr_size)?;
            let param_tys: crate::Result<Vec<_>> = params.iter().map(|p| {
                lower_param_type(&p.ty, named, ptr_size)
            }).collect();
            // Apply the aggregate-return sret ABI so function-pointer types match
            // the (sret-lowered) functions assigned to them and called indirectly.
            Type::Function(Box::new(super::build_fn_sig(ret_ty, param_tys?, *variadic, ptr_size)))
        }
        AstType::Struct(s) => lower_struct(s, named, ptr_size)?,
        AstType::Union(u)  => lower_union(u, named, ptr_size)?,
        // sic bitfield (sic.md §"Bitfields"): its storage is an unsigned integer
        // wide enough for every flag — `u32` for ≤32 bit positions, `u64` for
        // ≤64. The set identity (for strict `& | ^ ~`-only typing) is tracked
        // separately in the lowerer's `bitfield_defs`.
        AstType::Bitfield(b) => bitfield_storage_type(b.members.len())?,
        // sic lambda inferred return (sic.md §"Lambdas"): resolved by the function
        // lowerer from the body, never here — reaching this path is a bug.
        AstType::Auto => return Err(CompileError::new(
            "internal: `auto` type reached lower_type (should be inferred)".to_string())),
        // sic nameable closure type `Fn<ret(params)>` (sic.md §"Lambdas").
        AstType::Closure { ret, params } => {
            let r = lower_type(ret, named, ptr_size)?;
            let ps: crate::Result<Vec<_>> = params.iter()
                .map(|p| lower_param_type(p, named, ptr_size)).collect();
            closure_fn_type(r, ps?, ptr_size)
        }
        // sic `weak<T>` (sic.md §"Weak"): a weak reference is the same handle bits
        // as the strong container; its non-owning behavior is tracked by the lowerer.
        AstType::Weak(inner) => lower_type(inner, named, ptr_size)?,
        // An enum's underlying type is unsigned when every enumerator is
        // non-negative (GCC/Clang behaviour), signed otherwise. This matters for
        // enum-typed bit-fields: QEMU's TCGTemp has `TCGTempKind kind:3`, and a
        // value like `TEMP_CONST` (4 = 0b100) must read back as 4, not sign-extend
        // to -4 (which made TCG liveness analysis hit g_assert_not_reached).
        AstType::Enum(e)   => {
            // sic tagged enum → its `{ tag; union }` struct; plain C enum → int.
            if let Some(res) = tagged_enum_type(e, named, ptr_size) {
                return res;
            }
            // A reference by tag takes the definition's type (registered by
            // `register_enum`): a packed enum's width, its signedness.
            if let (None, Some(n)) = (&e.variants, &e.name) {
                if let Some(t) = named.get(&format!("enum {}", n)) { return Ok(t.clone()); }
            }
            enum_int_type(e)
        }
        AstType::Typeof(e) => typeof_expr_type(e, named, ptr_size).ok_or_else(|| CompileError::at(
            "the type of this `typeof` operand is not known outside a function",
            e.span.file.clone(), e.span.line, e.span.col))?,
        AstType::Lowered(t) => t.clone(),
        AstType::Named(n) | AstType::Builtin(n) => {
            if n == "__builtin_va_list" {
                return Ok(va_list_type());
            }
            // The Microsoft x64 one (`ms_abi` functions): a pointer into the
            // arguments' 8-byte slots.
            if n == "__builtin_ms_va_list" {
                return Ok(Type::Pointer(Box::new(Type::Int { bits: 8, signed: true })));
            }
            if !SIC_SOURCE.with(|s| s.get()) {
                if let Some(t) = named.get(n) { return Ok(t.clone()); }
            }
            // sic/Rust-style primitive type aliases (canonical short forms). The
            // long forms (`int8`, `uint8`, …) are deliberately not aliases, so a
            // user typedef/identifier of that name wins; C's `__int128` family is
            // kept. `int8_t`/`uint8_t` remain available via <stdint.h>.
            match n.as_str() {
                "i8"   => return Ok(Type::Int { bits: 8,   signed: true  }),
                "i16"  => return Ok(Type::Int { bits: 16,  signed: true  }),
                "i32"  => return Ok(Type::Int { bits: 32,  signed: true  }),
                "i64"  => return Ok(Type::Int { bits: 64,  signed: true  }),
                "i128" | "__int128" | "__int128_t" => return Ok(Type::Int { bits: 128, signed: true  }),
                "__uint128_t" => return Ok(Type::Int { bits: 128, signed: false }),
                "u8"   => return Ok(Type::Int { bits: 8,   signed: false }),
                "u16"  => return Ok(Type::Int { bits: 16,  signed: false }),
                "u32"  => return Ok(Type::Int { bits: 32,  signed: false }),
                "u64"  => return Ok(Type::Int { bits: 64,  signed: false }),
                "u128" => return Ok(Type::Int { bits: 128, signed: false }),
                "isize"           => return Ok(Type::Int { bits: ptr_size * 8, signed: true  }),
                "usize"           => return Ok(Type::Int { bits: ptr_size * 8, signed: false }),
                // sic float aliases (sic.md §"Built-in fixed point").
                "f32"             => return Ok(Type::Float32),
                "f64"             => return Ok(Type::Float64),
                // sic native string: a non-owning slice `{ char* data; usize size }`
                // (sic.md §"Built-in string").
                "string"          => return Ok(sic_string_type(ptr_size)),
                // sic `any`: a boxed dynamically-typed value (sic.md std).
                "any"             => return Ok(any_type()),
                // sic `u8char`: a Unicode code point (32-bit; `.size` = UTF-8 len).
                "u8char"          => return Ok(u8char_type()),
                // sic `va_array`: Python-style varargs (an array<any>).
                "va_array"        => return Ok(va_array_type(ptr_size)),
                // sic built-in hash map (sic.md §"Dict"): plain `dict` = dict<any,any>.
                "dict"            => return Ok(dict_type(&any_type(), &any_type())),
                // sic named-varargs collector (sic.md §"Named parameters").
                "va_dict"         => return Ok(va_dict_type()),
                // sic built-in hash set (sic.md §"Set"): plain `set` = set<any>.
                "set"             => return Ok(set_type(&any_type())),
                // sic built-in growable array (sic.md §"List"): plain `list` = list<any>.
                "list"            => return Ok(list_type(&any_type())),
                // sic arbitrary-precision integer (sic.md §"Integer sizes"): an
                // opaque pointer to a heap block managed by the bigint runtime.
                "bigint"          => return Ok(bigint_type()),
                // Extended float types. sic has no true 128/80-bit float codegen,
                // so these share `Float80` (16-byte x87 image, computed as f64;
                // NOT the IEEE binary128 layout of `__float128`) — enough to
                // compile code that merely passes them around. `_Float16` is 2
                // bytes, `_Float32`/`_Float64` map to float/double. sic's `f128`
                // (sic.md §"Built-in fixed point") and `f80` also map here — real
                // arbitrary precision lives in `bigint`/`fixed`.
                "f128" | "f80"
                | "__float128" | "_Float128" | "_Float128x" | "__float80" | "__ibm128"
                | "_Float64x"     => return Ok(Type::Float80),
                "_Float64"        => return Ok(Type::Float64),
                "_Float32" | "_Float32x" => return Ok(Type::Float32),
                // 16-bit floats: sic has no half/bfloat16 codegen, so carry them
                // as a 2-byte scalar (enough to parse & pass around intrinsics).
                "_Float16" | "__bf16" | "__fp16" => return Ok(Type::Int { bits: 16, signed: false }),
                _ => {}
            }
            let key = scoped_type_key(n, |k| named.contains_key(k));
            match named.get(&key) {
                Some(t) => t.clone(),
                // A bare name outside its namespace: the one namespace type of
                // that name (`S` for `N__S`), when it is unambiguous.
                None => match unique_ns_type(named, &key) {
                    Some(k) => named[&k].clone(),
                    None => return Err(CompileError::new(format!("unknown type '{}'", n))),
                },
            }
        }
        // sic generic-enum instantiation `Option<int>` (sic.md §"Match"): resolves
        // to the concrete monomorph, pre-registered under a mangled name by the
        // instantiation pass.
        // sic `tuple<T0, T1, …>`: a statically typed tuple (sic.md §"Tuples").
        AstType::Generic { name, args } if name == "tuple" => {
            let mut elems = Vec::with_capacity(args.len());
            for a in args { elems.push(lower_ast_type(&a.ty, named, ptr_size)?); }
            tuple_type(elems)
        }
        // sic `list<T>` growable array (sic.md §"List").
        AstType::Generic { name, args } if name == "list" => {
            let e = container_arg_type(args.get(0).map(|a| &a.ty), named, ptr_size)?;
            list_type(&e)
        }
        // sic `set<T>` hash set (sic.md §"Set").
        AstType::Generic { name, args } if name == "set" => {
            let e = container_arg_type(args.get(0).map(|a| &a.ty), named, ptr_size)?;
            set_type(&e)
        }
        // sic `Task<T>` async handle (sic.md §"Async").
        AstType::Generic { name, args } if name == "Task" => {
            let e = args.get(0).map(|a| lower_ast_type(&a.ty, named, ptr_size))
                .transpose()?.unwrap_or(Type::Void);
            task_type(&e)
        }
        // sic built-in `dict<K,V>` (sic.md §"Dict").
        AstType::Generic { name, args } if name == "dict" => {
            let k = args.get(0).map(|a| lower_ast_type(&a.ty, named, ptr_size))
                .transpose()?.unwrap_or_else(any_type);
            // A `weak<V>` value is a non-owning reference (sic.md §"Weak"); a weak key
            // is meaningless (keys are matched by value) so only the value is wrapped.
            let v = container_arg_type(args.get(1).map(|a| &a.ty), named, ptr_size)?;
            dict_type(&k, &v)
        }
        AstType::Generic { name, args } => {
            let mut arg_tys = Vec::new();
            for a in args { arg_tys.push(lower_ast_type(&a.ty, named, ptr_size)?); }
            let mangled = generic_enum_mangled(name, &arg_tys);
            named.get(&mangled).cloned().ok_or_else(|| CompileError::new(format!(
                "generic enum `{}` used before instantiation (monomorphization pending)", name)))?
        }
    })
}

/// The unsigned storage type for a bitfield with `nbits` declared positions
/// (sic.md §"Bitfields"): `u32` for ≤32, `u64` for ≤64, otherwise an error.
pub fn bitfield_storage_type(nbits: usize) -> crate::Result<Type> {
    if nbits <= 32 {
        Ok(Type::Int { bits: 32, signed: false })
    } else if nbits <= 64 {
        Ok(Type::Int { bits: 64, signed: false })
    } else {
        Err(CompileError::new(format!(
            "bitfield has {} members; a bitfield supports at most 64", nbits)))
    }
}

/// The internal mangled name of a concrete generic-enum monomorph, e.g.
/// `Option<i32>` (sic.md §"Match"). Registered in `struct_types`/`enum_defs`.
pub fn generic_enum_mangled(name: &str, args: &[Type]) -> String {
    let mut s = format!("{}<", name);
    for (i, a) in args.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push_str(&mangle_type_name(a));
    }
    s.push('>');
    s
}

/// sic generic functions (sic.md §"Generics"): the linker symbol of a concrete
/// monomorph, e.g. `add<i32>` → `add$i32`, `cast<i32,f64>` → `cast$i32$f64`. Unlike
/// `generic_enum_mangled` (an internal type-table key that may contain `<`/`>`),
/// this must be a valid identifier, so the type list is `$`-separated.
pub fn generic_fn_mangled(name: &str, args: &[Type]) -> String {
    let mut s = name.to_string();
    for a in args { s.push('$'); s.push_str(&mangle_type_name(a)); }
    s
}

/// A short human-readable name for a type, for diagnostics.
pub fn type_display_name(t: &Type) -> String { mangle_type_name(t) }

fn mangle_type_name(t: &Type) -> String {
    if let Some(d) = fixed_full_dims(t) {
        let q = |open: bool| if open { "?" } else { "" };
        return format!("fixed<{}{},{}{}>", d.i, q(d.i_open), d.f, q(d.f_open));
    }
    if is_sic_string(t) { return "string".to_string(); }
    if is_bigint(t) { return "bigint".to_string(); }
    // A weak container-element reference `(weak|<inner>)` mangles as `w_<inner>`.
    if let Type::Pointer(inner) = t {
        if let Type::Struct(st) = inner.as_ref() {
            if let Some(body) = st.name.as_deref()
                .and_then(|n| n.strip_prefix("(weak|")).and_then(|b| b.strip_suffix(')')) {
                return format!("w_{}", body);
            }
        }
    }
    // A tuple carries its element layout in the mangle (`(tuple|f0|f1|…)`), so a tuple
    // stored inside a container (`list<tuple>`, `dict<K,tuple>`) keeps its element
    // types — otherwise `l[i][j]` sees an opaque `(tuple)` with no fields.
    if is_tuple(t) {
        if let Type::Pointer(inner) = t {
            if let Type::Struct(st) = inner.as_ref() {
                if st.fields.is_empty() { return "(tuple)".to_string(); }
                let parts: Vec<String> = st.fields.iter().map(|(_, ft)| mangle_type_name(ft)).collect();
                return format!("(tuple|{})", parts.join("|"));
            }
        }
    }
    match t {
        Type::Void => "void".to_string(),
        Type::Bool => "bool".to_string(),
        Type::Int { bits, signed } => format!("{}{}", if *signed { 'i' } else { 'u' }, bits),
        Type::Float32 => "f32".to_string(),
        Type::Float64 => "f64".to_string(),
        Type::Float80 => "f80".to_string(),
        // A leading `p_` marks a pointer (unambiguous vs. the `s_`/`u_` aggregate
        // prefixes): a `p`-suffix would be swallowed by `s_<name>` when the pointee
        // is a struct, so `p_<inner>` and demangle-outermost-first round-trips
        // pointer-to-aggregate — e.g. `list<list<int>>` elements (sic.md §"List").
        Type::Pointer(inner) => format!("p_{}", mangle_type_name(inner)),
        Type::Struct(st) => format!("s_{}", st.name.clone().unwrap_or_default()),
        Type::Union(u) => format!("u_{}", u.name.clone().unwrap_or_default()),
        _ => "x".to_string(),
    }
}

/// Reduce a named struct/union to an opaque (field-less) reference. Used for
/// pointer pointees so the type graph stays small; the full definition is
/// recovered on demand with [`resolve_aggregate`].
pub fn opaque_aggregate(t: Type) -> Type {
    match t {
        // `_Complex T` has no entry in the type table: it stays whole.
        Type::Struct(_) if is_complex(&t) => t,
        Type::Struct(st) if st.name.is_some() =>
            Type::Struct(StructType::plain(st.name, vec![], st.packed)),
        Type::Union(u) if u.name.is_some() =>
            Type::Union(UnionType { pack_limit: None, packed: u.packed, field_packed: Vec::new(), name: u.name, fields: vec![], field_aligns: vec![], min_align: u.min_align }),
        other => other,
    }
}

/// If `ty` is an opaque (field-less) named struct/union, return its full
/// definition from the type table; otherwise return `ty` unchanged.
pub fn resolve_aggregate(ty: &Type, named: &HashMap<String, Type>) -> Type {
    let name = match ty {
        Type::Struct(st) if st.fields.is_empty() && st.name.is_some() => st.name.as_ref().unwrap(),
        Type::Union(u)  if u.fields.is_empty()  && u.name.is_some()  => u.name.as_ref().unwrap(),
        _ => return ty.clone(),
    };
    named.get(name).cloned().unwrap_or_else(|| ty.clone())
}

fn lower_struct(s: &StructDef, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<Type> {
    // Check if it's a forward reference (just a name, no fields)
    if s.fields.is_none() {
        let align = attr_align(s.align, &s.align_expr, named, ptr_size)?;
        if let Some(name) = &s.name {
            if let Some(ty) = named.get(name) {
                return Ok(with_min_align(ty.clone(), align));
            }
            // `struct S` outside the namespace that defines it (`N__S`).
            if let Some(k) = unique_ns_type(named, name) {
                return Ok(with_min_align(named[&k].clone(), align));
            }
        }
        // Forward declaration — use an opaque struct
        return Ok(Type::Struct(StructType::plain(s.name.clone(), vec![], false)));
    }
    let fields = s.fields.as_ref().unwrap();
    let mut ir_fields = Vec::new();
    let mut bitfields = Vec::new();
    let mut field_aligns = Vec::new();
    let mut field_packed = Vec::new();
    let mut any_bitfield = false;
    let mut any_align = false;
    for f in fields {
        let fname = f.name.clone().unwrap_or_default();
        check_member_dims(&f.ty.ty, named, ptr_size)?;
        let mut fty = lower_type(&f.ty, named, ptr_size)?;
        let bw = f.bit_width.as_ref().map(|e| eval_bit_width(e, named, ptr_size)).transpose()?;
        fty = c_bitfield_field_type(fty, bw);
        if bw.is_some() { any_bitfield = true; }
        let (falign, fpacked) = member_align(f, s.packed, named, ptr_size)?;
        if falign.is_some() { any_align = true; }
        ir_fields.push((fname, fty));
        bitfields.push(bw);
        field_aligns.push(falign);
        field_packed.push(fpacked);
    }
    let any_packed = field_packed.iter().any(|p| *p);
    Ok(Type::Struct(StructType { pack_limit: s.pack,
        name: s.name.clone(),
        fields: ir_fields,
        packed: s.packed,
        bitfields: if any_bitfield { bitfields } else { Vec::new() },
        field_aligns: if any_align { field_aligns } else { Vec::new() },
        field_packed: if any_packed { field_packed } else { Vec::new() },
        min_align: attr_align(s.align, &s.align_expr, named, ptr_size)?,
        // Inline/anonymous struct types keep declaration order; sic reordering is
        // applied to named structs at registration (register_struct_type_from_def).
        layout_order: None,
    }))
}

/// Type-aware constant folder for array dimensions. Extends the plain integer
/// arithmetic of [`super::eval_const_expr`] with `sizeof(T)` and
/// `__builtin_offsetof(T, ...)`, which need the type table and pointer width.
/// Returns `None` for non-constant (e.g. VLA) expressions.
/// An `aligned` attribute's value: the parser's constant `n` and/or an
/// expression that needs type sizes (`aligned(sizeof(struct S))`, Linux's
/// call_single_data_t), the larger of the two. An expression that does not
/// fold is an error, as in GCC.
/// A member's `aligned` value and whether it is packed. A typedef's alignment may
/// be below the natural one, so such a member is packed and then aligned, which is
/// exact either way; `packed` beats it, and `aligned` on the member only raises it.
pub(crate) fn member_align(f: &crate::ast::FieldDecl, aggregate_packed: bool, named: &HashMap<String, Type>, ptr_size: u32) -> Result<(Option<u32>, bool)> {
    let falign = attr_align(f.align, &f.align_expr, named, ptr_size)?;
    match type_align_of(&f.ty, named, ptr_size)? {
        Some(a) if !f.packed && !aggregate_packed => Ok((falign.max(Some(a)), true)),
        _ => Ok((falign, f.packed)),
    }
}

/// The value of `qt`'s alignment from a typedef, see `QualType::type_align`.
pub(crate) fn type_align_of(qt: &QualType, named: &HashMap<String, Type>, ptr_size: u32) -> Result<Option<u32>> {
    match qt.type_align() {
        Some(crate::ast::TypeQual::TypeAlign(n)) => Ok(Some(*n)),
        Some(crate::ast::TypeQual::TypeAlignExpr(e)) => attr_align(None, &Some(e.0.clone()), named, ptr_size),
        _ => Ok(None),
    }
}

pub(crate) fn attr_align(n: Option<u32>, e: &Option<crate::ast::BoxExpr>, named: &HashMap<String, Type>, ptr_size: u32) -> Result<Option<u32>> {
    let Some(e) = e else { return Ok(n) };
    let v = ENUM_CONSTS.with(|ec| eval_const_size(e, named, ptr_size, &ec.borrow()))
        .filter(|v| *v > 0 && (*v as u64).is_power_of_two())
        .ok_or_else(|| CompileError::at("requested alignment is not a positive power of 2".to_string(),
            e.span.file.clone(), e.span.line, e.span.col))?;
    Ok(Some(n.unwrap_or(0).max(v as u32)))
}

/// `t` with its alignment raised to `align` (a typedef or tag reference
/// carrying an `aligned` attribute).
fn with_min_align(t: Type, align: Option<u32>) -> Type {
    let Some(a) = align else { return t };
    match t {
        Type::Struct(mut st) => { st.min_align = Some(st.min_align.unwrap_or(0).max(a)); Type::Struct(st) }
        Type::Union(mut u) => { u.min_align = Some(u.min_align.unwrap_or(0).max(a)); Type::Union(u) }
        other => other,
    }
}

pub fn eval_const_size(
    e: &Expr,
    named: &HashMap<String, Type>,
    ptr_size: u32,
    enum_consts: &HashMap<String, i64>,
) -> Option<i64> {
    eval_const_size_typed(e, named, ptr_size, enum_consts).map(|c| c.v)
}

/// Typed variant of [`eval_const_size`] (see [`super::ConstInt`]): folds the same
/// `sizeof`/`alignof`/`offsetof`-aware constant expressions but tracks each value's
/// C type, so arithmetic / comparisons apply integer promotion and the usual
/// arithmetic conversions (a mixed-sign compare or `~unsigned` folds the same way
/// the runtime path would). `sizeof`/`alignof`/`offsetof` yield `size_t` (unsigned,
/// pointer-width). Delegates the op logic to the shared `super::const_binop` /
/// `super::const_unary` so it can never diverge from the plain evaluator.
fn eval_const_size_typed(
    e: &Expr,
    named: &HashMap<String, Type>,
    ptr_size: u32,
    enum_consts: &HashMap<String, i64>,
) -> Option<super::ConstInt> {
    use crate::ast::{ExprKind, UnOpKind, OffsetDesignator};
    use super::ConstInt;
    let size_t = |v: i64| ConstInt::new(v, ptr_size * 8, false);
    match &e.kind {
        ExprKind::IntLit(v, wide) => Some(ConstInt::new(*v, if *wide { 64 } else { 32 }, true)),
        ExprKind::UIntLit(v, wide) => Some(ConstInt::new(*v as i64, if *wide { 64 } else { 32 }, false)),
        ExprKind::CharLit(v) => Some(ConstInt::new(*v as i64, 32, true)),
        ExprKind::Ident(name) => enum_consts.get(name.as_str()).map(|v| super::const_int_for(*v)),
        ExprKind::SizeofType(qt) => {
            let t = lower_ast_type(&qt.ty, named, ptr_size).ok()?;
            Some(size_t(c_size_of(&t, ptr_size) as i64))
        }
        ExprKind::AlignofType(qt) => {
            if let Some(a) = type_align_of(qt, named, ptr_size).ok()? { return Some(size_t(a as i64)); }
            let t = lower_ast_type(&qt.ty, named, ptr_size).ok()?;
            Some(size_t(t.align_of(ptr_size) as i64))
        }
        ExprKind::SizeofExpr(x) => {
            let Some(t) = const_operand_type(x, named, ptr_size, enum_consts) else {
                // A constant expression: its type is the folded value's
                // (Linux's `sizeof(n) <= 4` in `ilog2(n)`). Not a call's: a
                // bswap16 folds to `int` but has type `u16`.
                if matches!(x.kind, ExprKind::Call { .. }) { return None; }
                let c = eval_const_size_typed(x, named, ptr_size, enum_consts)?;
                return Some(size_t(c.bits as i64 / 8));
            };
            if matches!(t, Type::Array { len: 0, .. }) { return None; }
            Some(size_t(c_size_of(&resolve_elements(&t, named), ptr_size) as i64))
        }
        ExprKind::AlignofExpr(x) => {
            if let ExprKind::Ident(n) = &x.kind {
                if let Some(a) = global_align(n) { return Some(size_t(a as i64)); }
            }
            let t = global_expr_type(x).or_else(|| typeof_expr_type(x, named, ptr_size))?;
            Some(size_t(resolve_elements(&t, named).align_of(ptr_size) as i64))
        }
        // `__builtin_types_compatible_p(typeof(g), typeof(&g[0]))` (QEMU_IS_ARRAY).
        ExprKind::TypesCompatible(a, b) => {
            let ty_of = |qt: &crate::ast::QualType| match &qt.ty {
                AstType::Typeof(x) => const_operand_type(x, named, ptr_size, enum_consts),
                other => lower_ast_type(other, named, ptr_size).ok(),
            };
            // `long` and `long long` are one IR type, not one C type.
            let kind = |qt: &crate::ast::QualType| match &qt.ty {
                AstType::Typeof(_) => None,
                other => super::ckind::ast_kind(other),
            };
            let (ta, tb) = (ty_of(a)?, ty_of(b)?);
            let same = ta == tb && !super::ckind::differ(kind(a), kind(b));
            Some(ConstInt::new(same as i64, 32, true))
        }
        ExprKind::OffsetOf { ty, designators } => {
            let mut cur = lower_ast_type(&ty.ty, named, ptr_size).ok()?;
            let mut offset: i64 = 0;
            for d in designators {
                match d {
                    OffsetDesignator::Field(name) => {
                        // Use the offset-aware resolver so a member reached
                        // through an anonymous struct/union counts its enclosing
                        // member's offset too. QEMU's VirtIODevice wraps
                        // `host_features` in an anonymous union, and
                        // `offsetof(VirtIODevice, host_features)` in the static
                        // `virtio_properties[]` initializer failed to fold with the
                        // plain direct-field lookup — zeroing the whole array.
                        let resolved = resolve_aggregate(&cur, named);
                        let (foff, fty, _bf) =
                            super::expr::resolve_field_access(&resolved, name, ptr_size, named)?;
                        offset += foff as i64;
                        cur = fty;
                    }
                    OffsetDesignator::Index(ie) => {
                        let i = eval_const_size(ie, named, ptr_size, enum_consts)?;
                        let elem = match &cur {
                            Type::Array { elem, .. } => *elem.clone(),
                            Type::Pointer(t) => *t.clone(),
                            other => other.clone(),
                        };
                        offset += i.wrapping_mul(elem.size_of(ptr_size) as i64);
                        cur = elem;
                    }
                }
            }
            Some(size_t(offset))
        }
        ExprKind::Unary { op: op @ (UnOpKind::Neg | UnOpKind::BitNot | UnOpKind::Not), expr } =>
            Some(super::const_unary(*op, eval_const_size_typed(expr, named, ptr_size, enum_consts)?)),
        ExprKind::BinOp { op, lhs, rhs } => {
            let l = eval_const_size_typed(lhs, named, ptr_size, enum_consts)?;
            let r = eval_const_size_typed(rhs, named, ptr_size, enum_consts)?;
            super::const_binop(*op, l, r)
        }
        ExprKind::Ternary { cond, then, else_ } | ExprKind::ChooseExpr { cond, then, else_ } => {
            let (taken, other) = if eval_const_size_typed(cond, named, ptr_size, enum_consts)?.v != 0 { (then, else_) } else { (else_, then) };
            let c = eval_const_size_typed(taken, named, ptr_size, enum_consts)?;
            // `__builtin_choose_expr` is the chosen arm, type and all.
            if matches!(e.kind, ExprKind::ChooseExpr { .. }) { return Some(c); }
            Some(super::const_conditional(c, eval_const_size_typed(other, named, ptr_size, enum_consts)))
        }
        // GNU `a ?: b`: `a` when nonzero (Linux's `__aligned((__VA_ARGS__ + 0) ? :
        // SMP_CACHE_BYTES)`).
        ExprKind::Elvis { cond, else_ } => {
            let c = eval_const_size_typed(cond, named, ptr_size, enum_consts)?;
            if c.v != 0 { Some(c) } else { eval_const_size_typed(else_, named, ptr_size, enum_consts) }
        }
        ExprKind::Cast { ty, expr } => {
            let inner = eval_const_size_typed(expr, named, ptr_size, enum_consts)?;
            // A cast to a primitive integer re-types (truncates / re-signs) to that
            // width; a non-primitive target keeps the value and type unchanged.
            Some(match lower_type(ty, named, ptr_size) {
                Ok(Type::Int { bits, signed }) => ConstInt::new(inner.v, bits, signed),
                Ok(Type::Bool) => ConstInt::new((inner.v != 0) as i64, 32, true),
                _ => inner,
            })
        }
        // A builtin of a value only this evaluator folds (Linux's `ilog2(2 *
        // PAGE_SIZE / sizeof(struct page))`, `63 - __builtin_clzll(n)`).
        ExprKind::Call { func, args } if matches!(&func.kind, ExprKind::Ident(n) if super::const_bit_builtin(n).is_some() || super::const_bswap_bits(n).is_some()) => {
            let args = args.iter().map(|a| {
                let c = eval_const_size_typed(a, named, ptr_size, enum_consts)?;
                Some(crate::ast::Expr::new(ExprKind::IntLit(c.v, true), a.span.clone()))
            }).collect::<Option<Vec<_>>>()?;
            let call = crate::ast::Expr::new(ExprKind::Call { func: func.clone(), args }, e.span.clone());
            super::eval_const_typed(&call, enum_consts).ok()
        }
        // Fall back to the plain typed integer evaluator for anything else.
        _ => super::eval_const_typed(e, enum_consts).ok(),
    }
}

/// `sizeof` of a type. GNU: `void` and a function have size 1 (what
/// `__is_constexpr` tells from `int`).
/// `t` with its array elements complete: a type taken when its struct was only
/// declared (GLib's `typedef struct _T T;` before the definition) has none in it.
pub(crate) fn resolve_elements(t: &Type, named: &HashMap<String, Type>) -> Type {
    match t {
        Type::Array { elem, len } => Type::Array { elem: Box::new(resolve_elements(elem, named)), len: *len },
        other => resolve_aggregate(other, named),
    }
}

pub(crate) fn c_size_of(t: &Type, ptr_size: u32) -> u64 {
    if matches!(t, Type::Void | Type::Function(_)) { 1 } else { t.size_of(ptr_size) }
}

/// The type of `sizeof`'s operand where no object is read: a global, or an
/// expression of casts, dereferences and members (Linux's
/// `sizeof(*((struct s *)NULL)->member)`).
fn const_operand_type(e: &Expr, named: &HashMap<String, Type>, ptr_size: u32, enum_consts: &HashMap<String, i64>) -> Option<Type> {
    use crate::ast::{ExprKind, UnOpKind};
    let operand = |x: &Expr| const_operand_type(x, named, ptr_size, enum_consts);
    let pointee = |t: Type| match t {
        Type::Pointer(p) => Some(resolve_aggregate(&p, named)),
        Type::Array { elem, .. } => Some(resolve_aggregate(&elem, named)),
        _ => None,
    };
    let member = |agg: Type, name: &str| {
        super::expr::resolve_field_access(&resolve_aggregate(&agg, named), name, ptr_size, named).map(|(_, t, _)| t)
    };
    // A null pointer constant: an integer 0, as such or cast to `void *`.
    let is_null = |x: &Expr| {
        let inner = match &x.kind {
            ExprKind::Cast { ty, expr } if matches!(lower_type(ty, named, ptr_size), Ok(Type::Pointer(p)) if matches!(*p, Type::Void)) => expr,
            _ => x,
        };
        eval_const_size_typed(inner, named, ptr_size, enum_consts).is_some_and(|c| c.v == 0)
    };
    match &e.kind {
        ExprKind::Cast { ty, .. } => lower_type(ty, named, ptr_size).ok(),
        ExprKind::Unary { op: UnOpKind::Deref, expr } => pointee(operand(expr)?),
        ExprKind::Index { base, .. } => pointee(operand(base)?),
        ExprKind::Unary { op: UnOpKind::Addr, expr } => Some(Type::Pointer(Box::new(operand(expr)?))),
        ExprKind::Arrow { base, name } => member(pointee(operand(base)?)?, name),
        ExprKind::Field { base, name } => member(operand(base)?, name),
        // A null pointer constant takes the other arm's type; `void *` and another
        // pointer make `void *` (C11 6.5.15p6): how `__is_constexpr` works.
        ExprKind::Ternary { then, else_, .. } => {
            if is_null(then) { return operand(else_); }
            if is_null(else_) { return operand(then); }
            let (t, f) = (operand(then)?, operand(else_)?);
            if matches!(&f, Type::Pointer(p) if matches!(**p, Type::Void)) { Some(f) } else { Some(t) }
        }
        _ => global_expr_type(e),
    }
}

/// An array member's length must be a constant: an unknown one would give the
/// member size 0 and every later member the wrong offset, with no sign of it
/// (Linux's `vmemmap_tails[NR_VMEMMAP_TAILS]`). A flexible array has no length.
pub(crate) fn check_member_dims(ty: &AstType, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<()> {
    let AstType::Array { base, size, .. } = ty else { return Ok(()) };
    if let Some(sz) = size {
        if ENUM_CONSTS.with(|ec| eval_const_size(sz, named, ptr_size, &ec.borrow())).is_none() {
            return Err(CompileError::at("the size of this array member is not a compile-time constant".to_string(),
                sz.span.file.clone(), sz.span.line, sz.span.col));
        }
    }
    check_member_dims(&base.ty, named, ptr_size)
}

/// Evaluate a bit-field width (a constant integer expression).
/// The storage type a bit-field is read and written through. A `bool x:1`
/// bit-field lives in a BYTE unit: as `i1` its read-modify-write masks were
/// 1-bit (`and i1 x, -3` == x), so -O2's algebraic pass rightly dropped them and
/// the bit was never cleared (QEMU's decode loop `e->is_decode = false` ran
/// forever: qemu-system-i386 ate all memory on the first BIOS instruction).
/// Same size, so the layout is unchanged. Used by every struct-lowering path.
pub(crate) fn c_bitfield_field_type(fty: Type, bw: Option<u32>) -> Type {
    if bw.is_some() && matches!(fty, Type::Bool) {
        return Type::Int { bits: 8, signed: false };
    }
    fty
}

/// A union member's type. An unnamed bit-field holds its bytes, without the
/// alignment of its declared type (SysV ABI).
pub(crate) fn union_member_type(f: &crate::ast::FieldDecl, fty: Type, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<Type> {
    let unnamed = f.name.as_deref().unwrap_or("").is_empty();
    match &f.bit_width {
        Some(w) if unnamed => {
            let bits = eval_bit_width(w, named, ptr_size)? as usize;
            Ok(Type::Array { elem: Box::new(Type::Int { bits: 8, signed: false }), len: (bits + 7) / 8 })
        }
        _ => Ok(fty),
    }
}

pub(crate) fn eval_bit_width(e: &crate::ast::Expr, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<u32> {
    ENUM_CONSTS.with(|ec| eval_const_size(e, named, ptr_size, &ec.borrow())).map(|v| v as u32)
        .ok_or_else(|| CompileError::at("bit-field width is not an integer constant".to_string(),
            e.span.file.clone(), e.span.line, e.span.col))
}

fn lower_union(u: &UnionDef, named: &HashMap<String, Type>, ptr_size: u32) -> crate::Result<Type> {
    if u.fields.is_none() {
        let align = attr_align(u.align, &u.align_expr, named, ptr_size)?;
        if let Some(name) = &u.name {
            if let Some(ty) = named.get(name) {
                return Ok(with_min_align(ty.clone(), align));
            }
            if let Some(k) = unique_ns_type(named, name) {
                return Ok(with_min_align(named[&k].clone(), align));
            }
        }
        return Ok(Type::Union(UnionType { pack_limit: None, packed: false, field_packed: Vec::new(), name: u.name.clone(), fields: vec![], field_aligns: vec![], min_align: None }));
    }
    let fields = u.fields.as_ref().unwrap();
    let mut ir_fields = Vec::new();
    let mut field_aligns = Vec::new();
    let mut field_packed = Vec::new();
    let mut any_align = false;
    for f in fields {
        let fname = f.name.clone().unwrap_or_default();
        check_member_dims(&f.ty.ty, named, ptr_size)?;
        let fty = union_member_type(f, lower_type(&f.ty, named, ptr_size)?, named, ptr_size)?;
        let (falign, fpacked) = member_align(f, u.packed, named, ptr_size)?;
        if falign.is_some() { any_align = true; }
        ir_fields.push((fname, fty));
        field_aligns.push(falign);
        field_packed.push(fpacked);
    }
    let any_packed = field_packed.iter().any(|p| *p);
    Ok(Type::Union(UnionType { pack_limit: u.pack,
        packed: u.packed, field_packed: if any_packed { field_packed } else { Vec::new() },
        name: u.name.clone(),
        fields: ir_fields,
        field_aligns: if any_align { field_aligns } else { Vec::new() },
        min_align: attr_align(u.align, &u.align_expr, named, ptr_size)?,
    }))
}

/// Best-effort standalone type of a `typeof(expr)` operand, used when resolving
/// types outside a function body (typedefs, globals) where no variable scope is
/// available. Covers the constant/literal cases that appear in system headers
/// (notably `typeof(nullptr)` in C23 `<stddef.h>`); unknown expressions fall
/// back to `int`.
pub(crate) fn typeof_expr_type(e: &Expr, named: &HashMap<String, Type>, ptr_size: u32) -> Option<Type> {
    let member = |agg: &Type, name: &str| {
        let resolved = resolve_aggregate(agg, named);
        super::expr::resolve_field_access(&resolved, name, ptr_size, named).map(|(_, t, _)| t)
    };
    Some(match &e.kind {
        ExprKind::ChooseExpr { cond, then, else_ } => {
            // An undecided condition: the first, as for a ternary.
            let c = ENUM_CONSTS.with(|ec| eval_const_size(cond, named, ptr_size, &ec.borrow())).unwrap_or(1);
            return typeof_expr_type(if c != 0 { then } else { else_ }, named, ptr_size);
        }
        ExprKind::Nullptr | ExprKind::LabelAddr(_) => Type::void_ptr(),
        ExprKind::CharLit(_) => Type::i32(),
        ExprKind::IntLit(_, is64) => if *is64 { Type::i64() } else { Type::i32() },
        ExprKind::UIntLit(_, is64) => if *is64 { Type::Int { bits: 64, signed: false } } else { Type::u32() },
        ExprKind::FloatLit(_) => Type::Float64,
        ExprKind::F80Lit(_) => Type::Float80,
        ExprKind::StringLit(_) => Type::char_ptr(),
        ExprKind::Cast { ty, .. } => lower_type(ty, named, ptr_size).ok()?,
        ExprKind::SizeofType(_) | ExprKind::SizeofExpr(_)
        | ExprKind::AlignofType(_) | ExprKind::AlignofExpr(_) => Type::u64(),
        ExprKind::Ident(n) => match LOCAL_VAR_TYPES.with(|m| m.borrow().get(n).cloned())
            .or_else(|| GLOBAL_VAR_TYPES.with(|m| m.borrow().get(n).cloned())) {
            Some(t) => t,
            // An enumerator is an `int`, or the first wider type that holds it.
            None => {
                let v = ENUM_CONSTS.with(|ec| ec.borrow().get(n).copied())?;
                if i32::try_from(v).is_ok() { Type::i32() }
                else if u32::try_from(v).is_ok() { Type::u32() }
                else { Type::i64() }
            }
        },
        ExprKind::Unary { op: UnOpKind::Addr, expr } => {
            Type::Pointer(Box::new(typeof_expr_type(expr, named, ptr_size)?))
        }
        ExprKind::Unary { op: UnOpKind::Deref, expr } | ExprKind::Index { base: expr, .. } => {
            match typeof_expr_type(expr, named, ptr_size)? {
                Type::Pointer(inner) => *inner,
                Type::Array { elem, .. } => *elem,
                _ => return None,
            }
        }
        ExprKind::Call { func, .. } => match typeof_expr_type(func, named, ptr_size)? {
            Type::Function(sig) => sig.ret,
            Type::Pointer(p) => match *p {
                Type::Function(sig) => sig.ret,
                _ => return None,
            },
            _ => return None,
        },
        ExprKind::Field { base, name } => member(&typeof_expr_type(base, named, ptr_size)?, name)?,
        ExprKind::Arrow { base, name } => match typeof_expr_type(base, named, ptr_size)? {
            Type::Pointer(inner) | Type::Array { elem: inner, .. } => member(&inner, name)?,
            _ => return None,
        },
        ExprKind::Comma(_, rhs) => typeof_expr_type(rhs, named, ptr_size)?,
        ExprKind::Unary { op: UnOpKind::Not, .. } => Type::i32(),
        ExprKind::Unary { op: UnOpKind::Neg | UnOpKind::BitNot, expr } => {
            let t = typeof_expr_type(expr, named, ptr_size)?;
            if t.is_float() { t } else { sic_ir::types::usual_arith_conv(&t, &t) }
        }
        ExprKind::BinOp { op, lhs, rhs } => {
            use BinOpKind::*;
            if matches!(op, Eq | Ne | Lt | Le | Gt | Ge | LogAnd | LogOr) { return Some(Type::i32()); }
            let l = typeof_expr_type(lhs, named, ptr_size)?;
            let arith = |t: &Type| !matches!(t, Type::Pointer(_) | Type::Array { .. });
            if matches!(op, Shl | Shr) {
                if !arith(&l) { return None; }
                return Some(sic_ir::types::usual_arith_conv(&l, &l));
            }
            let r = typeof_expr_type(rhs, named, ptr_size)?;
            if !arith(&l) || !arith(&r) { return None; }
            sic_ir::types::usual_arith_conv(&l, &r)
        }
        // Both arms the same is all this path can type without the conversions.
        ExprKind::Ternary { then, else_, .. } => {
            let t = typeof_expr_type(then, named, ptr_size)?;
            if t != typeof_expr_type(else_, named, ptr_size)? { return None; }
            t
        }
        _ => return None,
    })
}

/// Whether the unit being lowered is a SIC source (see `SIC_SOURCE`).
pub(crate) fn set_sic_source(on: bool) {
    SIC_SOURCE.with(|s| s.set(on));
}

/// The IR type of sic's native `string`: a refcounted RAII slice
/// `struct __sic_string { char* data; usize size; usize* rc }` (sic.md
/// §"Built-in string"). `size` is the byte length; the slice is not assumed
/// NUL-terminated. `rc` points at the owned block's refcount cell, or is NULL for
/// non-owning strings (literals). Copies retain, scope exit releases.
pub fn sic_string_type(ptr_size: u32) -> Type {
    let usize_ty = Type::Int { bits: ptr_size * 8, signed: false };
    Type::Struct(StructType::plain(
        Some(SIC_STRING_NAME.to_string()),
        vec![
            ("data".to_string(), Type::char_ptr()),
            ("size".to_string(), usize_ty.clone()),
            ("rc".to_string(), Type::Pointer(Box::new(usize_ty))),
        ],
        false,
    ))
}

/// Reserved tag for the native `string` slice struct.
pub const SIC_STRING_NAME: &str = "__sic_string";

/// Whether `ty` is sic's native `string` slice type.
pub fn is_sic_string(ty: &Type) -> bool {
    matches!(ty, Type::Struct(st) if st.name.as_deref() == Some(SIC_STRING_NAME))
}

/// The registry key of a possibly scope-qualified type name (sic.md
/// §"Namespace"). A type declared in a namespace is registered mangled
/// (`namespace Thread { enum Status }` → `Thread__Status`), so two namespaces can
/// each have a `Status`. A path resolves to its LONGEST suffix that names a known
/// type, joined with `__`: `std::Thread::Status` → `Thread__Status` (the module
/// prefix is not part of the key). Types still hoisted under their bare name
/// (structs) resolve by the last segment, as before. An unqualified name is
/// returned unchanged.
pub(crate) fn scoped_type_key(path: &str, known: impl Fn(&str) -> bool) -> String {
    if !path.contains("::") { return path.to_string(); }
    let segs: Vec<&str> = path.split("::").collect();
    for start in 0..segs.len() {
        let key = segs[start..].join("__");
        if known(&key) { return key; }
    }
    segs[segs.len() - 1].to_string()
}

/// The registry key of the single namespace type whose own name is `name`
/// (`N__S` for `S`), if exactly one exists.
pub(crate) fn unique_ns_type(named: &HashMap<String, Type>, name: &str) -> Option<String> {
    if name.contains("__") || name.is_empty() { return None; }
    let suffix = format!("__{}", name);
    let mut found: Option<&String> = None;
    for k in named.keys() {
        if k.ends_with(&suffix) && k.len() > suffix.len() {
            if found.is_some() { return None; }
            found = Some(k);
        }
    }
    found.cloned()
}

/// The element type of a wide string literal: `L` → wchar_t (`int` on
/// x86-64 Linux, `unsigned short` with -fshort-wchar), `u` → char16_t,
/// `U` → char32_t.
pub(crate) fn wide_char_type(prefix: char) -> Type {
    match prefix {
        'u' => Type::Int { bits: 16, signed: false },
        'U' => Type::Int { bits: 32, signed: false },
        _ if crate::target::short_wchar() => Type::Int { bits: 16, signed: false },
        _ => Type::Int { bits: 32, signed: true },
    }
}

/// Whether a wide literal with `prefix` is UTF-16 (`u`, or `L` with
/// -fshort-wchar), so its units are 2 bytes.
pub(crate) fn wide_is_utf16(prefix: char) -> bool {
    prefix == 'u' || (prefix == 'L' && crate::target::short_wchar())
}

/// A wide string literal's bytes for `len` elements: the units, then zeros
/// (the terminator and any padding); truncated when `len` is shorter.
pub(crate) fn wide_string_bytes(units: &[u32], prefix: char, len: usize) -> Vec<u8> {
    let w = if wide_is_utf16(prefix) { 2 } else { 4 };
    let mut out = vec![0u8; len * w];
    for (i, u) in units.iter().take(len).enumerate() {
        out[i * w..(i + 1) * w].copy_from_slice(&u.to_le_bytes()[..w]);
    }
    out
}
