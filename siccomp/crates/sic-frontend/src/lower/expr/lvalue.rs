use crate::ast::{Expr, ExprKind, UnOpKind};
use crate::{Result, CompileError};
use super::super::func::{FuncCtx, LookupResult};
use super::super::ckind::{self, IntKind, Kind};
#[allow(unused_imports)]
use super::*;

impl<'m> FuncCtx<'m> {
    /// The declared (AST) type of an lvalue, where it is known: a variable, a
    /// cast, or `*`/`[]` through one. `None` when it is not (a call result, a
    /// typedef'd pointer); then no `const` is known either.
    pub(crate) fn lvalue_qt(&self, e: &Expr) -> Option<crate::ast::QualType> {
        use crate::ast::AstType;
        match &e.kind {
            ExprKind::Ident(n) => match self.lookup(n) {
                Some(LookupResult::Local(_, vid)) => self.vid_qtypes.get(&vid).cloned(),
                // A `static` local is a global too, under its own declaration.
                Some(LookupResult::Global(..)) if self.static_locals.contains_key(n) => self.static_locals.get(n).map(|s| s.3.clone()),
                Some(LookupResult::Global(..)) => self.lowerer.global_qtypes.get(n).cloned(),
                _ => None,
            },
            ExprKind::Cast { ty, .. } => Some(ty.clone()),
            ExprKind::Unary { op: UnOpKind::Deref, expr } | ExprKind::Index { base: expr, .. } => {
                match self.lvalue_qt(expr)?.ty {
                    AstType::Pointer { base, .. } | AstType::Array { base, .. } => Some(*base),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// `typeof(e)` stands for `e`'s declared type: follow it to that, as far as
    /// it is known. A redeclared global can name itself (`extern int x;
    /// typeof(x) x;`), so the walk is bounded; a local cannot, see
    /// `define_local`.
    pub(crate) fn typeof_operand_qt(&self, qt: &crate::ast::QualType) -> Option<crate::ast::QualType> {
        let mut qt = qt.clone();
        for _ in 0..16 {
            match &qt.ty {
                crate::ast::AstType::Typeof(e) => qt = self.lvalue_qt(e)?,
                _ => return Some(qt),
            }
        }
        None
    }

    /// The name a write to `e` would change, when that is `const`: a `const`
    /// variable, an element or pointee of `const` type, a member declared
    /// `const`, or a member of a `const` struct.
    fn const_target(&self, e: &Expr) -> Option<String> {
        // `x` for a variable, `*p` / `p[…]` for what `p` points to.
        fn name(e: &Expr) -> String {
            match &e.kind {
                ExprKind::Ident(n) => n.clone(),
                ExprKind::Unary { op: UnOpKind::Deref, expr } => format!("*{}", name(expr)),
                ExprKind::Index { base, .. } => format!("{}[…]", name(base)),
                ExprKind::Field { base, name: f } => format!("{}.{}", name(base), f),
                ExprKind::Arrow { base, name: f } => format!("{}->{}", name(base), f),
                _ => "(…)".to_string(),
            }
        }
        match &e.kind {
            ExprKind::Field { base, name: f } | ExprKind::Arrow { base, name: f } => {
                let arrow = matches!(e.kind, ExprKind::Arrow { .. });
                let bt = self.infer_expr_type(base).ok()?;
                let st = match (arrow, bt) {
                    (true, Type::Pointer(p)) => *p,
                    (false, t) => t,
                    _ => return None,
                };
                let st = super::super::types::resolve_aggregate(&st, &self.lowerer.struct_types);
                if let Type::Struct(s) = &st {
                    if let Some(sn) = &s.name {
                        if self.lowerer.const_fields.contains(&(sn.clone(), f.clone())) { return Some(name(e)); }
                    }
                }
                // A member of a `const` struct (`c.x`, `cp->x` with `const S *cp`).
                let holder = if arrow {
                    match self.lvalue_qt(base)?.ty {
                        crate::ast::AstType::Pointer { base, .. } => *base,
                        _ => return None,
                    }
                } else {
                    if self.const_target(base).is_some() { return Some(name(e)); }
                    self.lvalue_qt(base)?
                };
                holder.is_const().then(|| name(e))
            }
            _ => self.lvalue_qt(e).filter(super::super::qt_top_const).map(|_| name(e)),
        }
    }

    /// A write to `e` (`=`, a compound assignment, `++`/`--`) must not change
    /// something `const`.
    pub(crate) fn check_writable(&self, e: &Expr) -> Result<()> {
        // A `string`'s bytes may be shared (a copy, a slice, a literal's
        // read-only data): they are never changed in place.
        if let ExprKind::Index { base, .. } = &e.kind {
            if self.is_sic() && matches!(self.infer_expr_type(base), Ok(t) if super::super::types::is_sic_string(&t)) {
                return Err(CompileError::at(
                    "cannot change a byte of a `string`: strings are immutable (build a new string, \
                     or copy the bytes into a `char` array)".to_string(),
                    e.span.file.clone(), e.span.line, e.span.col));
            }
        }
        if let Some(n) = self.const_target(e) {
            return Err(CompileError::at(format!("cannot assign to '{}': it is const", n),
                e.span.file.clone(), e.span.line, e.span.col));
        }
        self.check_mutable(e)
    }

    /// The variable a write to `e` changes in place: `x`, `x.f`, `x[i]` of an
    /// array, list or dict. A write through a pointer (`p->f`, `*p`, `p[i]`)
    /// changes what it points to instead — `None`.
    fn write_root<'e>(&self, e: &'e Expr) -> Option<&'e Expr> {
        match &e.kind {
            ExprKind::Ident(_) => Some(e),
            ExprKind::Field { base, .. } | ExprKind::Index { base, .. } => {
                let bt = self.infer_expr_type(base).ok()?;
                let t = &bt;
                let by_value = !matches!(t, Type::Pointer(_))
                    || super::super::types::is_list(t) || super::super::types::is_dict(t)
                    || super::super::types::is_set(t);
                if by_value { self.write_root(base) } else { None }
            }
            _ => None,
        }
    }

    /// Strict mode (sic.md §"Strict mode"): a write must not change an
    /// immutable variable — one not declared `mut` — except the one assignment
    /// that initializes a local declared without a value (`late_init_ok`).
    pub(crate) fn check_mutable(&self, e: &Expr) -> Result<()> {
        // Code the compiler wrote (a tail call's parameter update) has no position.
        if e.span.line == 0 { return Ok(()); }
        let Some(root) = self.write_root(e) else { return Ok(()) };
        let ExprKind::Ident(n) = &root.kind else { return Ok(()) };
        let err = |msg: String| Err(CompileError::at(msg, e.span.file.clone(), e.span.line, e.span.col));
        match self.lookup(n) {
            Some(LookupResult::Local(_, vid)) => {
                let Some(&has_init) = self.immutable_vids.get(&vid) else { return Ok(()) };
                let direct = std::ptr::eq(root, e);
                if direct && !has_init && self.late_init_ok.contains(&super::super::strict::site_of(e)) {
                    return Ok(());
                }
                if direct && !has_init {
                    return err(format!("`{}` is immutable and may already be assigned here; \
                        it can be assigned once, on each path (declare it `mut` to change it)", n));
                }
                if direct { err(format!("cannot assign to `{}`: it is immutable (declare it `mut`)", n)) }
                else { err(format!("cannot change `{}`: it is immutable (declare it `mut`)", n)) }
            }
            Some(LookupResult::Global(..)) if !self.static_locals.contains_key(n)
                && self.lowerer.immutable_globals.contains(n) =>
                err(format!("cannot change the global `{}`: it is immutable (declare it `mut`)", n)),
            _ => Ok(()),
        }
    }

    pub(crate) fn lower_lvalue(&mut self, expr: &Expr) -> Result<LValue> {
        let mut lv = self.lower_lvalue_inner(expr)?;
        lv.volatile = self.is_volatile_access(expr);
        Ok(lv)
    }

    /// The declared type of what `e` names, through members and pointers as far
    /// as a declaration says.
    fn access_qt(&self, e: &Expr) -> Option<crate::ast::QualType> {
        use crate::ast::{AstType, BinOpKind};
        let mut qt = match &e.kind {
            ExprKind::Field { base, name } | ExprKind::Arrow { base, name } => {
                let mut t = self.infer_expr_type(base).ok()?;
                if let (ExprKind::Arrow { .. }, Type::Pointer(p)) = (&e.kind, &t) { t = (**p).clone(); }
                let Type::Struct(st) = super::super::types::resolve_aggregate(&t, &self.lowerer.struct_types) else {
                    let Type::Union(u) = super::super::types::resolve_aggregate(&t, &self.lowerer.struct_types) else { return None };
                    return self.lowerer.field_qtypes.get(&(u.name?, name.clone())).cloned();
                };
                self.lowerer.field_qtypes.get(&(st.name?, name.clone())).cloned()?
            }
            ExprKind::Unary { op: UnOpKind::Deref, expr } | ExprKind::Index { base: expr, .. } => {
                match self.access_qt(expr)?.ty {
                    AstType::Pointer { base, .. } | AstType::Array { base, .. } => *base,
                    _ => return None,
                }
            }
            ExprKind::BinOp { op: BinOpKind::Add | BinOpKind::Sub, lhs, .. } => self.access_qt(lhs)?,
            _ => self.lvalue_qt(e)?,
        };
        // `volatile typeof(x)`: the operand's type, with these qualifiers too.
        if let AstType::Typeof(_) = qt.ty {
            let quals = qt.qualifiers.clone();
            qt = self.typeof_operand_qt(&qt)?;
            qt.qualifiers.extend(quals);
        }
        Some(qt)
    }

    /// Whether an access to `e` is to a `volatile` object: declared so, or a member
    /// of one.
    pub(crate) fn is_volatile_access(&self, e: &Expr) -> bool {
        use crate::ast::{AstType, TypeQual};
        // Without a copy of the declaration: this is asked of every variable read.
        if let ExprKind::Ident(n) = &e.kind {
            if let Some(LookupResult::Local(_, vid)) = self.lookup(n) {
                return self.vid_qtypes.get(&vid).is_some_and(|q| q.qualifiers.contains(&TypeQual::Volatile));
            }
            if !self.static_locals.contains_key(n) {
                return self.lowerer.global_qtypes.get(n).is_some_and(|q| q.qualifiers.contains(&TypeQual::Volatile));
            }
        }
        if self.access_qt(e).is_some_and(|q| q.qualifiers.contains(&TypeQual::Volatile)) { return true; }
        match &e.kind {
            ExprKind::Field { base, .. } => self.is_volatile_access(base),
            ExprKind::Arrow { base, .. } => matches!(self.access_qt(base).map(|q| q.ty),
                Some(AstType::Pointer { base, .. }) if base.qualifiers.contains(&TypeQual::Volatile)),
            _ => false,
        }
    }

    fn lower_lvalue_inner(&mut self, expr: &Expr) -> Result<LValue> {
        // Only an access form takes `addr_only` (a compound literal's elements,
        // say, are accesses of their own).
        if !matches!(expr.kind, ExprKind::Index { .. } | ExprKind::Field { .. } | ExprKind::Arrow { .. }
            | ExprKind::Unary { op: UnOpKind::Deref, .. })
        {
            self.addr_only = false;
        }
        if let Some(lv) = self.complex_part_lvalue(expr)? { return Ok(lv); }
        // A global register variable has no storage; only asm operands name it.
        if let ExprKind::Ident(n) = &expr.kind {
            if self.global_reg_var(n).is_some() {
                let sp = &expr.span;
                return Err(crate::CompileError::at(
                    format!("global register variable `{}` cannot be assigned or have its address taken", n),
                    sp.file.clone(), sp.line, sp.col));
            }
        }
        match &expr.kind {
            // sic (sic.md §"Namespace"): `N::member` as an lvalue is the member's
            // mangled global.
            ExprKind::EnumVariant { enum_name, variant }
                if self.is_sic()
                    && self.lowerer.namespace_members.contains_key(&(enum_name.clone(), variant.clone())) =>
            {
                let mangled = self.lowerer.namespace_members[&(enum_name.clone(), variant.clone())].clone();
                self.lower_lvalue(&Expr { kind: ExprKind::Ident(mangled), span: expr.span.clone() })
            }
            // sic (sic.md §"Imports"): an imported module's global `m::x` /
            // `m::ns::x` (a method receiver `m::ns::S.f()`, an assignment).
            ExprKind::EnumVariant { enum_name, variant }
                if self.is_sic() && {
                    let (head, _) = super::calls::module_scoped_sym(enum_name, variant);
                    self.lowerer.imported_modules.contains_key(head)
                } =>
            {
                let (head, sym) = super::calls::module_scoped_sym(enum_name, variant);
                let head = head.to_string();
                match self.resolve_module_global(&head, &sym) {
                    Some((g, ty)) => Ok(LValue::plain(Val::Global(g), ty)),
                    None => Err(CompileError::at(
                        format!("'{}::{}' is not an lvalue", enum_name, variant),
                        expr.span.file.clone(), expr.span.line, expr.span.col)),
                }
            }
            ExprKind::Ident(name) => {
                let atomic = self.is_atomic_name(name);
                match self.lookup(name) {
                    Some(LookupResult::Local(ty, vid)) => {
                        let ty = ty.clone();
                        Ok(LValue { atomic, ..LValue::plain(Val::Local(vid), ty) })
                    }
                    Some(LookupResult::Global(ty, gref)) => {
                        let ty = ty.clone();
                        Ok(LValue { atomic, ..LValue::plain(Val::Global(gref), ty) })
                    }
                    None if self.imported_global_expr(name, &expr.span).is_some() => {
                        let g = self.imported_global_expr(name, &expr.span).unwrap();
                        self.lower_lvalue(&g)
                    }
                    _ => Err(CompileError::at(
                        format!("'{}' is not an lvalue", name),
                        expr.span.file.clone(), expr.span.line, expr.span.col,
                    ))
                }
            }
            ExprKind::Unary { op: UnOpKind::Deref, expr: inner } => {
                let addr_only = std::mem::take(&mut self.addr_only);
                let ptr = self.lower_expr(inner)?;
                let ptr_ty = self.val_type(&ptr);
                // `*x`: if `x` is an array it decays to a pointer to its element, so
                // the deref yields the element (`*arr` == `arr[0]`); if `x` is a
                // pointer-to-array it yields the whole array. The C type of `x`
                // disambiguates (both are `Pointer(Array)` in the IR).
                let inner_ty = match self.infer_expr_type(inner) {
                    Ok(Type::Array { elem, .. }) => {
                        super::super::types::resolve_aggregate(&elem, &self.lowerer.struct_types)
                    }
                    Ok(Type::Pointer(t)) => {
                        super::super::types::resolve_aggregate(&t, &self.lowerer.struct_types)
                    }
                    _ => self.pointee_of(&ptr_ty),
                };
                if !addr_only { self.check_deref(inner, &ptr, &inner_ty)?; }
                Ok(LValue::plain(ptr, inner_ty))
            }
            ExprKind::Index { base, index } => self.lower_lvalue_index(base, index),
            ExprKind::Field { base, name } => self.lower_lvalue_field(base, name),
            ExprKind::Arrow { base, name }  => self.lower_lvalue_arrow(base, name),
            ExprKind::CompoundLiteral { ty, .. } => {
                // A compound literal is an lvalue: materialize the temporary and
                // use its address (its rvalue lowering already yields that pointer).
                let ir_ty = self.lower_type(ty)?;
                let ptr = self.lower_expr(expr)?;
                Ok(LValue::plain(ptr, ir_ty))
            }
            // `T *p = …` with `T` an unresolved name parses as `T * p = …`: report
            // the unknown name (with the module-path hint for an imported type).
            ExprKind::BinOp { op: crate::ast::BinOpKind::Mul, lhs, .. }
                if matches!(&lhs.kind, ExprKind::Ident(n) if self.lookup(n).is_none()) =>
            {
                let ExprKind::Ident(n) = &lhs.kind else { unreachable!() };
                Err(self.undefined_name_error(n, &lhs.span))
            }
            _ => {
                // Not a simple lvalue.
                Err(CompileError::at(
                    "expression is not an lvalue",
                    expr.span.file.clone(), expr.span.line, expr.span.col,
                ))
            }
        }
    }

    /// An array index as an i64. In C, a `+ - *` tree over signed integers
    /// narrower than 64 bits (and constants) is evaluated directly in 64 bits:
    /// equal to sign-extending the `int` result, because signed overflow is
    /// undefined. Codegen then shares one `sext` per variable across `a[j]`,
    /// `a[j-1]`, `b[y*W + x]` and folds constants into the address (it was a
    /// 32-bit op + `movslq` per access). SIC defines wrap-around, so it keeps the
    /// exact form.
    fn lower_index_i64(&mut self, index: &Expr) -> Result<Val> {
        if !self.is_sic() && matches!(&index.kind, ExprKind::BinOp { .. }) && self.widenable(index, 0) {
            return self.lower_widened(index);
        }
        let idx_val = self.lower_expr(index)?;
        self.coerce(idx_val, &Type::i64())
    }

    /// `e` is a `+ - *` tree whose operators work on signed narrow integers, with
    /// leaves that are such values or small constants (see `lower_index_i64`).
    fn widenable(&self, e: &Expr, depth: usize) -> bool {
        use crate::ast::BinOpKind as B;
        if depth > 8 { return false; }
        let narrow_signed = |t: &Type| matches!(t, Type::Int { bits, signed: true } if *bits < 64);
        match &e.kind {
            ExprKind::BinOp { op: B::Add | B::Sub | B::Mul, lhs, rhs } =>
                matches!(self.infer_expr_type(e), Ok(t) if narrow_signed(&t))
                    && self.widenable(lhs, depth + 1) && self.widenable(rhs, depth + 1),
            _ => match super::super::eval_const_expr(e, &self.lowerer.enum_consts) {
                Ok(c) => c.abs() < (1 << 20),
                Err(_) => matches!(self.infer_expr_type(e), Ok(t) if narrow_signed(&t)),
            },
        }
    }

    fn lower_widened(&mut self, e: &Expr) -> Result<Val> {
        use crate::ast::BinOpKind as B;
        if let ExprKind::BinOp { op: op @ (B::Add | B::Sub | B::Mul), lhs, rhs } = &e.kind {
            let l = self.lower_widened(lhs)?;
            let r = self.lower_widened(rhs)?;
            let dest = self.alloc_val();
            let op = match op { B::Add => BinOp::Add, B::Sub => BinOp::Sub, _ => BinOp::Mul };
            self.push_instr(Instr::BinOp { dest, op, lhs: l, rhs: r, ty: Type::i64() });
            self.val_types.insert(dest.0, Type::i64());
            return Ok(Val::Local(dest));
        }
        if let Ok(c) = super::super::eval_const_expr(e, &self.lowerer.enum_consts) {
            return Ok(Constant::int(c));
        }
        let v = self.lower_expr(e)?;
        self.coerce(v, &Type::i64())
    }

    pub(crate) fn lower_lvalue_index(&mut self, base: &Expr, index: &Expr) -> Result<LValue> {
        // `&a[i]` forms an address; it is not an access (see `addr_only`).
        let addr_only = std::mem::take(&mut self.addr_only);
        // C subscript is commutative: `a[b]` == `*(a + b)` == `b[a]`. When the
        // "base" is a plain integer and the "index" is the pointer/array (`3[arr]`,
        // `i[p]`), swap them so the pointer is the base — otherwise the address
        // arithmetic uses the integer as the base and dereferences garbage. Guarded
        // so the ordinary `arr[i]` / `p[i]` forms are untouched.
        let (base, index) = if self.index_operands_reversed(base, index) {
            (index, base)
        } else {
            (base, index)
        };

        // sic tuple element access `t[const]` (sic.md §"Tuples").
        if self.is_sic() {
            if matches!(self.infer_expr_type(base), Ok(t) if super::super::types::is_tuple(&t)) {
                return self.tuple_field_lvalue(base, index, &base.span);
            }
            // sic `va_array` element `va[i]` (sic.md std): a pointer to the i-th
            // boxed `any` (also the lvalue used by `lower_aggregate_ptr`).
            if matches!(self.infer_expr_type(base), Ok(t) if super::super::types::is_va_array(&t)) {
                let elem = self.lower_va_array_index(base, index, &base.span)?;
                return Ok(LValue::plain(elem, super::super::types::any_type()));
            }
            // sic `u8char[]` element `cps[i]` (from `string.utf8`).
            if matches!(self.infer_expr_type(base), Ok(t) if super::super::types::is_u8char_arr(&t)) {
                let elem = self.lower_u8char_arr_index(base, index, &base.span)?;
                return Ok(LValue::plain(elem, super::super::types::u8char_type()));
            }
            // sic `dict[key]` whose value is an aggregate (`string`, a struct, `any`):
            // the dict-get result is a pointer to the value, usable as a (read)
            // lvalue so `d[k].field` works. (A write `d[k] = v` is intercepted in
            // `lower_assign`, so this read-lvalue is never used for assignment.)
            if matches!(self.infer_expr_type(base), Ok(t) if super::super::types::is_dict(&t)
                || matches!(&t, Type::Pointer(i) if super::super::types::is_dict(i)))
            {
                let (_k, v) = self.dict_kv_of(base);
                if matches!(v, Type::Struct(_) | Type::Union(_)) {
                    let ptr = self.lower_dict_get(base, index, &base.span)?;
                    return Ok(LValue::plain(ptr, v));
                }
            }
            // sic `list[i]` (sic.md §"List"): the element, in place — read,
            // written, `l[i].field`, `l[i] += 1` (after the bounds check).
            if matches!(self.infer_expr_type(base), Ok(t) if super::super::types::is_list(&t)
                || matches!(&t, Type::Pointer(i) if super::super::types::is_list(i)))
            {
                let (ptr, v) = self.list_elem_addr(base, index)?;
                return Ok(LValue::plain(ptr, v));
            }
        }
        let base_val = self.lower_expr(base)?;
        let idx_i64 = self.lower_index_i64(index)?;

        let base_ty = self.val_type(&base_val);

        // sic bounds checks (sic.md §"Bounds"). The object a pointer points into
        // is checked after the address is computed, below.
        let mut range: Option<ObjBounds> = None;
        // Loop bounds-check elimination skips the per-access check when an
        // enclosing counting loop already proved this exact `arr[index]`
        // in-bounds via a hoisted check on the loop's index extremes.
        let proven = matches!(&base.kind, ExprKind::Ident(name) if {
            let key = super::super::func::bce_index_key(index);
            self.bce_proven.iter().any(|(a, k)| a == name && *k == key)
        });
        if self.is_sic() && !addr_only && !proven {
            let fat = matches!(&base.kind, ExprKind::Ident(name) if self.is_fat_local(name));
            let logical = self.infer_expr_type(base).ok();
            if fat {
                // `name[i]` where `name` is a never-moved `new`/`@` pointer:
                // verify `i*elem_size < header.size`.
                {
                    let elem = match &base_ty {
                        Type::Pointer(t) => super::super::types::resolve_aggregate(t, &self.lowerer.struct_types),
                        _ => Type::i32(),
                    };
                    let esz = elem.size_of(self.ptr_size()).max(1);
                    self.emit_bounds_check(base_val.clone(), idx_i64.clone(), esz)?;
                }
            } else if let Some(Type::Array { len, .. }) = logical {
                // An array object `T a[N]` (a variable, member or element): the
                // index is below N. A struct's trailing `[0]`/`[1]` member is the
                // C idiom for data past the struct and is not checked.
                if len > 0 && !self.is_trailing_array_member(base) {
                    let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
                    let n = self.coerce(Constant::uint(len as u64), &usize_ty)?;
                    self.emit_index_below(idx_i64.clone(), n)?;
                } else if len == 0 {
                    // A variable-length array: its size is known at run time.
                    range = self.expr_bounds(base, Some(base_val.clone()))?;
                }
            } else if matches!(logical, Some(Type::Pointer(_))) {
                range = self.expr_bounds(base, Some(base_val.clone()))?;
            }
        }

        // `Pointer(Array[T;N])` is ambiguous in the IR: it is both the address of
        // an array *variable* `T v[N]` (where `v[i]` is a `T`) and the value of a
        // pointer-to-array `T (*e)[N]` (where `e[i]` is the whole `T[N]`). The C
        // type of `base` disambiguates: an array-typed base indexes to its element,
        // a pointer-typed base dereferences one level.
        let logical = self.infer_expr_type(base).ok();
        let elem_ty = match &base_ty {
            Type::Pointer(t) => match t.as_ref() {
                Type::Array { .. } if matches!(logical, Some(Type::Pointer(_))) => {
                    // pointer-to-array: one index yields the whole array element
                    super::super::types::resolve_aggregate(t, &self.lowerer.struct_types)
                }
                Type::Array { elem, .. } => *elem.clone(),
                other => super::super::types::resolve_aggregate(other, &self.lowerer.struct_types),
            },
            Type::Array { elem, .. } => *elem.clone(),
            _ => Type::i32(),
        };

        let elem_size = elem_ty.size_of(self.ptr_size());
        let dest = self.alloc_val();
        let result_ty = Type::Pointer(Box::new(elem_ty.clone()));
        self.push_instr(Instr::GetElemPtr { dest, base: base_val, index: idx_i64, elem_size, result_ty });
        if let Some(b) = range {
            self.emit_range_check(Val::Local(dest), elem_size, b)?;
        }
        Ok(LValue::plain(Val::Local(dest), elem_ty))
    }

    /// True for the commutative subscript form `int[ptr]` (e.g. `3[arr]`): the
    /// base is an integer/bool and the index is a pointer/array, so the two must be
    /// swapped. The ordinary `arr[i]`/`p[i]` forms (pointer/array base) return false.
    pub(crate) fn index_operands_reversed(&mut self, base: &Expr, index: &Expr) -> bool {
        let base_is_int = matches!(self.infer_expr_type(base), Ok(Type::Int { .. } | Type::Bool));
        let index_is_ptr = matches!(self.infer_expr_type(index), Ok(Type::Pointer(_) | Type::Array { .. }));
        base_is_int && index_is_ptr
    }

    /// sic (sic.md §"Match"): true if `ty` is a pointer to a *plain* aggregate — a
    /// user `struct`/`union`, not one of sic's built-in pointer-shaped aggregates
    /// (string/tuple/fixed/bigint/dict/list/set/…). Such a pointer auto-derefs under
    /// `.`/`?.`, so `p.field` means `p->field` (the `->` form still works too).
    pub(crate) fn is_plain_aggregate_ptr(&self, ty: &Type) -> bool {
        if let Type::Pointer(inner) = ty {
            let special = super::super::types::is_sic_string(ty) || super::super::types::is_tuple(ty)
                || super::super::types::is_fixed(ty) || super::super::types::is_bigint(ty)
                || super::super::types::is_dict(ty) || super::super::types::is_list(ty)
                || super::super::types::is_va_array(ty) || super::super::types::is_any(ty)
                || super::super::types::is_u8char(ty) || super::super::types::is_type_info(ty);
            if special { return false; }
            let resolved = super::super::types::resolve_aggregate(inner, &self.lowerer.struct_types);
            return matches!(resolved, Type::Struct(_) | Type::Union(_));
        }
        false
    }

    /// Whether `base.field` should auto-deref (sic): `base` is a plain-aggregate
    /// pointer, so `.` behaves like `->`.
    pub(crate) fn field_auto_derefs(&self, base: &Expr) -> bool {
        self.is_sic() && matches!(self.infer_expr_type(base), Ok(t) if self.is_plain_aggregate_ptr(&t))
    }

    pub(crate) fn lower_lvalue_field(&mut self, base: &Expr, name: &str) -> Result<LValue> {
        // sic `module.var` (sic.md §"Imports"): an imported module's exported global
        // is an lvalue over the module's extern symbol (readable and writable).
        if self.is_sic() && self.is_module_global(base, name) {
            if let ExprKind::Ident(m) = &base.kind {
                if let Some((g, ty)) = self.resolve_module_global(&m.clone(), name) {
                    return Ok(LValue::plain(Val::Global(g), ty));
                }
            }
        }
        // sic: `.` on a plain-struct pointer auto-derefs (like `->`), so `p.field`
        // and `p->field` are interchangeable (sic.md §"Match").
        if self.field_auto_derefs(base) {
            return self.lower_lvalue_arrow(base, name);
        }
        // Not a member of the base's struct (`f().dup`, a computed accessor):
        // fail before lowering the base, which the caller's fallback lowers
        // again; a call in it would run twice.
        if let Ok(ty) = self.infer_expr_type(base) {
            let ty = super::super::types::resolve_aggregate(&ty, &self.lowerer.struct_types);
            if matches!(ty, Type::Struct(_) | Type::Union(_))
                && super::resolve_field_access(&ty, name, self.ptr_size(), &self.lowerer.struct_types).is_none()
            {
                return Err(CompileError::at(
                    format!("no field '{}'", name),
                    base.span.file.clone(), base.span.line, base.span.col));
            }
        }
        // `&s.f`: the member of a struct place; the place itself is an access
        // only through a pointer, which `s` is not.
        self.addr_only = false;
        // base is normally a struct lvalue; but it can also be a struct *rvalue*
        // (e.g. `f().field` where `f` returns a struct by value), whose address is
        // the materialized temporary.
        let lv = match self.lower_lvalue(base) {
            Ok(lv) => lv,
            Err(_) => {
                let ptr = self.lower_aggregate_ptr(base)?;
                let ty = self.infer_expr_type(base)?;
                LValue::plain(ptr, ty)
            }
        };
        self.field_ptr_from(lv, name, false, &base.span)
    }

    pub(crate) fn lower_lvalue_arrow(&mut self, base: &Expr, name: &str) -> Result<LValue> {
        // base is a pointer to struct — or an array, which decays to a pointer
        // to its first element (`arr->field` ≡ `arr[0].field`).
        let addr_only = std::mem::take(&mut self.addr_only);
        let ptr = self.lower_expr(base)?;
        let ptr_ty = self.val_type(&ptr);
        let struct_ty = match &ptr_ty {
            Type::Pointer(t) => match t.as_ref() {
                Type::Array { elem, .. } => (**elem).clone(),
                _ => (**t).clone(),
            },
            Type::Array { elem, .. } => (**elem).clone(),
            _ => return Err(CompileError::at(
                format!("-> applied to non-pointer (field '{}')", name),
                base.span.file.clone(), base.span.line, base.span.col)),
        };
        let lv = LValue::plain(ptr.clone(), struct_ty.clone());
        let field = self.field_ptr_from(lv, name, true, &base.span)?;
        // sic (sic.md §"Bounds"): the member lies in the object `base` points into.
        if self.is_sic() && !addr_only {
            let size = if field.bitfield.is_some() || !matches!(field.ty, Type::Array { len: 0, .. }) {
                field.ty.size_of(self.ptr_size())
            } else { 0 };
            let at_start = matches!(&base.kind, ExprKind::Ident(n) if self.is_fat_local(n));
            let offset = super::resolve_field_access(&struct_ty, name, self.ptr_size(), &self.lowerer.struct_types)
                .map(|(off, _, _)| off);
            match offset {
                // `p->f` on a `new` allocation's own variable: the member ends
                // `offset + size` bytes into it, within the header's size.
                Some(off) if at_start && size > 0 => {
                    let b = self.expr_bounds(base, Some(ptr))?.expect("a `new` variable's bounds");
                    let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
                    let end = self.coerce(Constant::uint(off + size), &usize_ty)?;
                    let short = self.alloc_val();
                    self.push_instr(Instr::Cmp { dest: short, op: CmpOp::IULt, lhs: b.size, rhs: end, ty: usize_ty });
                    self.emit_bounds_fail_if(Val::Local(short))?;
                }
                _ => {
                    if let Some(b) = self.expr_bounds(base, Some(ptr))? {
                        self.emit_range_check(field.ptr.clone(), size, b)?;
                    }
                }
            }
        }
        Ok(field)
    }

    pub(crate) fn field_ptr_from(&mut self, lv: LValue, field_name: &str, via_ptr: bool, sp: &crate::lexer::Span) -> Result<LValue> {
        let struct_ty = if via_ptr {
            match &lv.ty {
                Type::Pointer(t) => *t.clone(),
                other => other.clone(),
            }
        } else {
            lv.ty.clone()
        };

        // Resolve the member — including through anonymous struct/union members —
        // to a cumulative byte offset, type, and (if any) bit-field descriptor.
        let (byte_offset, field_ty, bitfield) =
            match resolve_field_access(&struct_ty, field_name, self.ptr_size(), &self.lowerer.struct_types) {
                Some(r) => r,
                None => return Err(self.no_member_error(&struct_ty, field_name, sp)),
            };

        let atomic = self.is_atomic_field(&struct_ty, field_name);
        let base_ptr = lv.ptr;
        let dest = self.alloc_val();
        let result_ty = Type::Pointer(Box::new(field_ty.clone()));
        self.push_instr(Instr::GetFieldPtr {
            dest, base: base_ptr, field_idx: 0, struct_name: None, byte_offset, result_ty,
        });
        Ok(LValue { ptr: Val::Local(dest), ty: field_ty, bitfield, atomic, volatile: false })
    }

    /// "no field 'x' in type" with the type named — and, for a tagged enum
    /// (`Option<T>`, `Result<T, E>`, …) whose payload has that member, a hint to
    /// unwrap it first: `g.gen64()` on an `Option<SplitMix64>` (std::random's
    /// constructors return one) said only "no field 'gen64' in type".
    pub(crate) fn no_member_error(&self, ty: &Type, member: &str, sp: &crate::lexer::Span) -> CompileError {
        let resolved = super::super::types::resolve_aggregate(ty, &self.lowerer.struct_types);
        let name = match &resolved {
            Type::Struct(st) => st.name.clone(),
            Type::Union(u) => u.name.clone(),
            _ => None,
        };
        let shown = name.as_deref().map(pretty_type_name).unwrap_or_else(|| "this type".to_string());
        let what = if self.is_sic() { "field or method" } else { "field" };
        let mut msg = match &name {
            Some(_) => format!("'{}' has no {} '{}'", shown, what, member),
            None => format!("no {} '{}' in this type", what, member),
        };
        // A tagged enum whose payload has the member: unwrap first.
        if let Some(info) = name.as_ref().and_then(|n| self.lowerer.enum_defs.get(n)) {
            let has = |t: &Type| -> bool {
                let t = match t { Type::Pointer(inner) => inner.as_ref().clone(), t => t.clone() };
                match super::super::types::resolve_aggregate(&t, &self.lowerer.struct_types) {
                    Type::Struct(st) => st.fields.iter().any(|(f, _)| f == member)
                        || st.name.as_ref().map_or(false, |sn| self.lowerer.struct_methods.contains_key(&(sn.clone(), member.to_string()))),
                    _ => false,
                }
            };
            if let Some(v) = info.variants.iter().find(|v| v.payload.as_ref().map_or(false, |p| has(p))) {
                msg.push_str(&format!(
                    "; the value is an enum — unwrap it first, e.g. `auto v = x else return …;` \
                     or `match (x) {{ {}(v): … v.{} …; _: … }}`", v.name, member));
            }
        }
        CompileError::at(msg, sp.file.clone(), sp.line, sp.col)
    }

    /// Whether `field` of struct type `struct_ty` is declared `atomic` (sic).
    pub(crate) fn is_atomic_field(&self, struct_ty: &Type, field: &str) -> bool {
        if !self.is_sic() || self.lowerer.atomic_fields.is_empty() { return false; }
        match super::super::types::resolve_aggregate(struct_ty, &self.lowerer.struct_types) {
            Type::Struct(st) => st.name.map_or(false, |n| self.lowerer.atomic_fields.contains(&(n, field.to_string()))),
            _ => false,
        }
    }

    /// Whether `e` is `s.f` / `p->f` naming an atomic struct field.
    pub(crate) fn is_atomic_field_expr(&self, e: &Expr) -> bool {
        let (base, name, via_ptr) = match &e.kind {
            ExprKind::Field { base, name } => (base, name, false),
            ExprKind::Arrow { base, name } => (base, name, true),
            _ => return false,
        };
        let Ok(bt) = self.infer_expr_type(base) else { return false };
        // `.` on a struct pointer auto-derefs in sic, like `->`.
        let st = match bt {
            Type::Pointer(t) => *t,
            t if !via_ptr => t,
            _ => return false,
        };
        self.is_atomic_field(&st, name)
    }

    // ─── Type inference ───────────────────────────────────────────────────────

    /// Resolve a `_Generic` selection to the index of the matching association.
    /// The controlling expression's type undergoes lvalue conversion (array /
    /// function decay); it is compared against each association's lowered type,
    /// falling back to the `default` association. Matching is done on the IR
    /// `Type`, which is qualifier-insensitive — adequate because only the
    /// selected branch is ever lowered.
    /// The C integer kind of a written type (`typeof(e)`: of `e`), where the IR
    /// type does not tell it (see `ckind`).
    pub(crate) fn qt_int_kind(&self, qt: &crate::ast::QualType) -> Option<Kind> {
        match &qt.ty {
            crate::ast::AstType::Typeof(e) => self.expr_int_kind(e),
            t => ckind::ast_kind(t),
        }
    }

    /// The C integer kind of an expression's value: what its declaration, cast,
    /// literal or function says, and C's conversions for arithmetic.
    pub(crate) fn expr_int_kind(&self, e: &Expr) -> Option<Kind> {
        use crate::ast::BinOpKind as B;
        const INT: Kind = (0, IntKind::Int);
        // The usual arithmetic conversions: the higher rank, which is
        // `long long` even when the other operand's is not known. Pointer
        // arithmetic keeps the pointer's; a pointer difference is a `long`.
        let arith = |a: Option<Kind>, b: Option<Kind>, sub: bool| match (a, b) {
            (Some((da, _)), Some((db, _))) if da > 0 && db > 0 && sub => Some((0, IntKind::Long)),
            (Some(p @ (d, _)), _) | (_, Some(p @ (d, _))) if d > 0 => Some(p),
            (Some(x), Some(y)) => Some(x.max(y).max(INT)),
            (Some(k @ (0, IntKind::LongLong)), None) | (None, Some(k @ (0, IntKind::LongLong))) => Some(k),
            _ => None,
        };
        match &e.kind {
            // A 64-bit literal is `long` or `long long` (`L`, `LL`): not kept.
            ExprKind::IntLit(_, wide) | ExprKind::UIntLit(_, wide) => if *wide { None } else { Some(INT) },
            ExprKind::CharLit(_) => Some(INT),
            ExprKind::SizeofExpr(_) | ExprKind::SizeofType(_) | ExprKind::AlignofExpr(_) | ExprKind::AlignofType(_) => Some((0, IntKind::Long)),
            ExprKind::Cast { ty, .. } => self.qt_int_kind(ty),
            ExprKind::Call { func, .. } => match &func.kind {
                ExprKind::Ident(n) => ckind::function_kind(n),
                _ => None,
            },
            ExprKind::BinOp { op, lhs, rhs } => match op {
                B::Lt | B::Gt | B::Le | B::Ge | B::Eq | B::Ne | B::LogAnd | B::LogOr => Some(INT),
                // The promoted left operand's.
                B::Shl | B::Shr | B::RotL | B::RotR => self.expr_int_kind(lhs).map(|k| k.max(INT)),
                _ => arith(self.expr_int_kind(lhs), self.expr_int_kind(rhs), *op == B::Sub),
            },
            ExprKind::Unary { op: UnOpKind::Neg | UnOpKind::BitNot, expr } =>
                self.expr_int_kind(expr).map(|k| k.max(INT)),
            ExprKind::Unary { op: UnOpKind::Not, .. } => Some(INT),
            ExprKind::Unary { op: UnOpKind::Addr, expr } => self.expr_int_kind(expr).map(|(d, k)| (d + 1, k)),
            ExprKind::Ternary { then, else_, .. } => arith(self.expr_int_kind(then), self.expr_int_kind(else_), false),
            ExprKind::Comma(_, rhs) => self.expr_int_kind(rhs),
            ExprKind::Assign { lhs, .. } => self.expr_int_kind(lhs),
            _ => self.access_qt(e).and_then(|qt| self.qt_int_kind(&qt)),
        }
    }

    /// `__builtin_types_compatible_p(t1, t2)`: one type, `long` and `long long`
    /// told apart where the IR has one type for both.
    pub(crate) fn types_compatible(&self, t1: &crate::ast::QualType, t2: &crate::ast::QualType) -> bool {
        match (self.lower_type(t1), self.lower_type(t2)) {
            (Ok(a), Ok(b)) => self.types_equal(&a, &b) && !ckind::differ(self.qt_int_kind(t1), self.qt_int_kind(t2)),
            _ => false,
        }
    }

    pub(crate) fn select_generic(&self, controlling: &Expr, assocs: &[(Option<crate::ast::QualType>, Box<Expr>)]) -> Result<usize> {
        fn decay(t: Type) -> Type {
            match t {
                Type::Array { elem, .. } => Type::Pointer(elem),
                // A function designator decays to a pointer to that function
                // type (C 6.3.2.1p4), so it matches a function-pointer type.
                f @ Type::Function(_) => Type::Pointer(Box::new(f)),
                other => other,
            }
        }
        // A function name (`foo` / `&foo`) has its function-pointer type here:
        // plain inference reports functions as `void*`.
        let ctrl_ty = match self.lowerer.generic_fn_ctrl_type(controlling) {
            Some(t) => t,
            None => decay(self.infer_expr_type(controlling)?),
        };
        // The declared pointee qualifiers take part too, where they are known
        // (`const int *` is not `int *`); top-level qualifiers are dropped.
        let ctrl_quals = self.lvalue_qt(controlling)
            .and_then(|qt| self.typeof_operand_qt(&qt))
            .as_ref()
            .and_then(super::super::pointee_quals);
        let ctrl_kind = self.expr_int_kind(controlling);
        let mut default_idx = None;
        for (i, (aty, _)) in assocs.iter().enumerate() {
            match aty {
                None => default_idx = Some(i),
                Some(qt) => {
                    if generic_type_eq(&decay(self.lower_type(qt)?), &ctrl_ty)
                        && !ckind::differ(ctrl_kind, self.qt_int_kind(qt))
                    {
                        let aq = match &qt.ty {
                            crate::ast::AstType::Typeof(_) => self.typeof_operand_qt(qt)
                                .as_ref()
                                .and_then(super::super::pointee_quals),
                            _ => super::super::pointee_quals(qt),
                        };
                        // Each side may stop early at a typedef: compare the
                        // levels both of them know.
                        let quals_match = match (&ctrl_quals, aq) {
                            (Some(c), Some(a)) => c.iter().zip(&a).all(|(x, y)| x == y),
                            _ => true,
                        };
                        if quals_match { return Ok(i); }
                    }
                }
            }
        }
        let sp = &controlling.span;
        default_idx.ok_or_else(|| CompileError::at(
            "no matching association in _Generic selection",
            sp.file.clone(), sp.line, sp.col,
        ))
    }

    /// Compute the byte offset of a member designator within a type, for
    /// `__builtin_offsetof`. Walks `.field` (struct/union) and `[index]` (array)
    /// steps, summing struct field offsets and array element strides.
    /// Lower `offsetof(T, ...designators...)` to a `size_t` value. A constant
    /// index folds into the constant offset; a NON-constant array index (a GCC
    /// extension, e.g. `offsetof(CPU, segs[i].base)`) makes offsetof a runtime
    /// value `const_offset + index * elem_size`. QEMU registers its per-segment
    /// TCG globals in a loop with exactly this form; treating the index as 0
    /// pointed every segment base at segs[0], breaking CS-relative addressing.
    pub(crate) fn lower_offsetof(&mut self, ty: &crate::ast::QualType, designators: &[crate::ast::OffsetDesignator]) -> Result<Val> {
        use crate::ast::OffsetDesignator;
        let mut cur = self.lower_type(ty)?;
        let mut const_off: u64 = 0;
        let mut runtime: Option<Val> = None; // accumulated runtime byte offset
        for d in designators {
            match d {
                OffsetDesignator::Field(name) => {
                    let resolved = super::super::types::resolve_aggregate(&cur, &self.lowerer.struct_types);
                    let (off, fty, _) = resolve_field_access(&resolved, name, self.ptr_size(), &self.lowerer.struct_types)
                        .ok_or_else(|| CompileError::new(format!("no field '{}' in offsetof", name)))?;
                    const_off += off;
                    cur = fty;
                }
                OffsetDesignator::Index(e) => {
                    let elem = match &cur {
                        Type::Array { elem, .. } => *elem.clone(),
                        Type::Pointer(t) => *t.clone(),
                        other => other.clone(),
                    };
                    let esz = elem.size_of(self.ptr_size());
                    if let Ok(i) = super::super::eval_const_expr(e, &self.lowerer.enum_consts) {
                        const_off += (i as u64).wrapping_mul(esz);
                    } else {
                        // Runtime index: emit `index * elem_size` and add it.
                        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
                        let iv = self.lower_expr(e)?;
                        let iv = self.coerce(iv, &usize_ty)?;
                        let term = self.alloc_val();
                        self.push_instr(Instr::BinOp { dest: term, op: BinOp::Mul, lhs: iv, rhs: Constant::uint(esz), ty: usize_ty.clone() });
                        runtime = Some(match runtime {
                            None => Val::Local(term),
                            Some(acc) => {
                                let s = self.alloc_val();
                                self.push_instr(Instr::BinOp { dest: s, op: BinOp::Add, lhs: acc, rhs: Val::Local(term), ty: usize_ty.clone() });
                                Val::Local(s)
                            }
                        });
                    }
                    cur = elem;
                }
            }
        }
        match runtime {
            None => self.coerce(Constant::uint(const_off), &Type::u64()),
            Some(rt) => {
                let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
                let dest = self.alloc_val();
                self.push_instr(Instr::BinOp { dest, op: BinOp::Add, lhs: rt, rhs: Constant::uint(const_off), ty: usize_ty });
                Ok(Val::Local(dest))
            }
        }
    }
}

/// A registry type name as the user writes it: generic arguments without the
/// `s_` struct prefix (`Option<s_SplitMix64>` → `Option<SplitMix64>`) and
/// namespace mangling undone (`Thread__Status` → `Thread::Status`).
fn pretty_type_name(n: &str) -> String {
    n.replace("<s_", "<").replace(",s_", ",").replace("__", "::")
}
