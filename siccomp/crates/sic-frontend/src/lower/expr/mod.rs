use crate::ast::{self, Expr, ExprKind, BinOpKind, UnOpKind};
use crate::{Result, CompileError};
use sic_ir::*;
use super::func::{FuncCtx, LookupResult};

mod numeric;
mod simd;
mod complex;
mod native_asm;
mod ia32;
mod enums;
pub(crate) use enums::PayloadOwn;
mod calls;
mod builtins;
pub(crate) use builtins::extra_builtin_names as builtin_extra_names;
mod clone;
mod lvalue;
mod infer;
mod asm;
mod warnings;


/// The result of lowering a "location" (lvalue) — a pointer to the storage.
/// The object a pointer points into (sic.md §"Bounds"): its first byte and its
/// size in bytes. `known` is false for a pointer local's remembered object,
/// whose start is 0 when the local holds a raw pointer.
pub(crate) struct ObjBounds {
    pub(crate) lo: Val,
    pub(crate) size: Val,
    pub(crate) known: bool,
}

/// `e` names a place whose address can be computed again without side
/// effects: variables, members, elements at side-effect-free indices.
pub(crate) fn pure_place(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Ident(_) | ExprKind::IntLit(..) | ExprKind::UIntLit(..) | ExprKind::CharLit(_) => true,
        ExprKind::Field { base, .. } | ExprKind::Arrow { base, .. } => pure_place(base),
        ExprKind::Index { base, index } => pure_place(base) && pure_place(index),
        ExprKind::Unary { op: UnOpKind::Deref | UnOpKind::Neg | UnOpKind::BitNot, expr } => pure_place(expr),
        ExprKind::Cast { expr, .. } => pure_place(expr),
        ExprKind::BinOp { lhs, rhs, .. } => pure_place(lhs) && pure_place(rhs),
        _ => false,
    }
}

pub(crate) struct LValue {
    pub(crate) ptr: Val,
    ty: Type,    // type of the pointee
    /// Set when the location is a bit-field: (bit offset within the storage unit
    /// pointed to by `ptr`, width in bits, whether the field is signed). Reads
    /// and writes go through masked load/store.
    bitfield: Option<BitField>,
    /// sic `atomic` (sic.md §"Atomics"): the location holds an atomic object, so
    /// reads/stores/RMW go through the atomic IR ops.
    atomic: bool,
    /// The access is to a `volatile` object: it must happen, as written.
    volatile: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct BitField {
    pub(crate) bit_offset: u32,
    pub(crate) width: u32,
    pub(crate) signed: bool,
}

impl BitField {
    pub(crate) fn new(bit_offset: u32, width: u32, signed: bool) -> Self {
        BitField { bit_offset, width, signed }
    }

    /// The bytes a field reaches past its declared type, when it does: a
    /// packed struct's bit-field can straddle (`unsigned b:30` at bit 3 spans
    /// 33 bits). Such a field is accessed byte by byte over exactly the bytes
    /// it covers (never past the struct); None for an ordinary field.
    pub(crate) fn straddle_bytes(&self, ty_bits: u32) -> Option<u32> {
        let need = self.bit_offset + self.width;
        (need > ty_bits).then(|| (need + 7) / 8)
    }
}

/// Which AES-NI round intrinsic to emulate.
#[derive(Clone, Copy)]
pub(crate) enum AesMode { Enc, EncLast, Dec, DecLast, Imc }

/// AES forward S-box.
static AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

/// AES inverse S-box.
static AES_INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

impl LValue {
    pub(crate) fn plain(ptr: Val, ty: Type) -> Self { LValue { ptr, ty, bitfield: None, atomic: false, volatile: false } }
}

impl<'m> FuncCtx<'m> {
    /// Emit a NUL-terminated string as a private global and return a pointer to
    /// its first element (the decayed `char *` value).
    pub fn emit_cstring(&mut self, s: &str) -> Val {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0); // null terminate
        let name = format!(".str.{}", self.lowerer.module.globals.len());
        let len = bytes.len();
        let g = Global {
            name,
            ty: Type::Array { elem: Box::new(Type::i8()), len },
            init: Some(Constant::Bytes(bytes)),
            linkage: Linkage::Private,
            constant: true,
            thread_local: false, align: None,
        };
        let gref = self.lowerer.module.add_global(g);
        let ptr_id = self.alloc_val();
        self.push_instr(Instr::GetElemPtr {
            dest: ptr_id,
            base: Val::Global(gref),
            index: Constant::zero(),
            elem_size: 1,
            result_ty: Type::char_ptr(),
        });
        Val::Local(ptr_id)
    }

    /// Emit (once per canonical name) a static `__sic_type_info` record and return
    /// a `type` value pointing at it (sic.md §"RTTI"). `name` is the canonical
    /// spelling (`type_name_of`); `kind`/`size` classify the type for formatters.
    pub(crate) fn emit_type_info(&mut self, name: &str, kind: u32, size: u32, fns: super::func::TypeFns) -> Val {
        use super::types as t;
        let gref = self.lowerer.type_info_global(name, kind, size, fns);
        let ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr {
            dest: ptr, base: Val::Global(gref), index: Constant::zero(),
            elem_size: 1, result_ty: t::type_info_type(),
        });
        self.val_types.insert(ptr.0, t::type_info_type());
        Val::Local(ptr)
    }

    /// Load a field from a `type` value's `__sic_type_info` record (sic.md §"RTTI").
    /// `.str`/`.name` → `char*`; `.id` → `u64`; `.size`/`.kind` → `u32`.
    pub(crate) fn emit_type_info_field(&mut self, base: &Expr, name: &str) -> Result<Val> {
        use super::types as t;
        let rec = self.lower_expr(base)?; // pointer to the record
        let (off, fty) = match name {
            "str" | "name" => (t::TYPEINFO_OFF_NAME, Type::char_ptr()),
            "id"           => (t::TYPEINFO_OFF_ID, Type::u64()),
            "size"         => (t::TYPEINFO_OFF_SIZE, Type::u32()),
            _              => (t::TYPEINFO_OFF_KIND, Type::u32()), // "kind"
        };
        let fptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr {
            dest: fptr, base: rec, index: Constant::int(off as i64),
            elem_size: 1, result_ty: Type::Pointer(Box::new(fty.clone())),
        });
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(fptr), ty: fty.clone() });
        self.val_types.insert(dest.0, fty);
        Ok(Val::Local(dest))
    }

    /// Load the `id` (u64) from a `type` value's record (sic.md §"RTTI").
    fn load_type_id(&mut self, e: &Expr) -> Result<Val> {
        use super::types as t;
        let rec = self.lower_expr(e)?;
        let fptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr {
            dest: fptr, base: rec, index: Constant::int(t::TYPEINFO_OFF_ID as i64),
            elem_size: 1, result_ty: Type::Pointer(Box::new(Type::u64())),
        });
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(fptr), ty: Type::u64() });
        self.val_types.insert(dest.0, Type::u64());
        Ok(Val::Local(dest))
    }

    /// Lower `type(a) == type(b)` / `!=` by comparing the records' `id` fields
    /// (sic.md §"RTTI") → an `i32` boolean.
    fn lower_type_compare(&mut self, op: BinOpKind, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        let a = self.load_type_id(lhs)?;
        let b = self.load_type_id(rhs)?;
        self.emit_binop(op, a, b)
    }

    /// Lower a `type` value for a concrete IR type (sic.md §"RTTI").
    pub(crate) fn lower_type_value(&mut self, ty: &Type) -> Val {
        let name = self.type_name_of(ty);
        let kind = super::types::type_kind(ty);
        let size = ty.size_of(self.ptr_size()) as u32;
        let fns = self.lowerer.type_fns(ty);
        self.emit_type_info(&name, kind, size, fns)
    }

    /// Box a value into an `any` (sic.md std): `{ ty = typeid(static type); slot =
    /// the value }` — the slot holds a scalar's bits (int zero/sign-extended, float
    /// bit-cast) or a pointer for an aggregate (string/fixed/bigint/…). Returns a
    /// pointer to the `any` struct (aggregate-by-pointer rvalue); an already-`any`
    /// value passes through.
    pub(crate) fn box_any(&mut self, e: &Expr) -> Result<Val> {
        let ty = self.infer_expr_type(e).unwrap_or_else(|_| Type::i32());
        if super::types::is_any(&ty) { return self.lower_expr(e); }
        let sp = e.span.clone();
        let tyval = self.lower_type_value(&ty);
        let any_ty = super::types::any_type();
        let p = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: p, ty: any_ty.clone(), align: None });
        self.val_types.insert(p.0, any_ty.clone());
        let ty_lv = self.field_ptr_from(LValue::plain(Val::Local(p), any_ty.clone()), "ty", false, &sp)?;
        self.store_lvalue(&ty_lv, tyval)?;
        let slot_lv = self.field_ptr_from(LValue::plain(Val::Local(p), any_ty.clone()), "slot", false, &sp)?;
        let ps = self.ptr_size();
        if super::types::any_holds_inline(&ty, ps) {
            // A small aggregate (a `string`'s descriptor) is held in the words: a
            // copy, which borrows what it owns until the `any` is kept (retained).
            let src = self.lower_aggregate_ptr(e)?;
            self.share_counted_at(&src, &ty)?;
            self.push_instr(Instr::MemCopy { dst: slot_lv.ptr, src, size: ty.size_of(ps), align: 8 });
        } else {
            // A bigger aggregate by its address (the `any` makes its own copy
            // when kept); a scalar, pointer or handle as it is.
            if super::types::any_aggregate_kind(super::types::type_kind(&ty)) {
                let src = self.lower_aggregate_ptr(e)?;
                self.share_counted_at(&src, &ty)?;
                let w = self.alloc_val();
                self.push_instr(Instr::Cast { dest: w, op: CastOp::PtrToInt, val: src, to_ty: Type::u64() });
                self.store_lvalue(&slot_lv, Val::Local(w))?;
            } else {
                let slot = self.box_slot(e, &ty)?;
                self.store_lvalue(&slot_lv, slot)?;
            }
        }
        Ok(Val::Local(p))
    }

    /// Lower `va[i]` (sic.md std): `data + i*sizeof(any)` — a pointer to the i-th
    /// boxed `any` (the aggregate-by-pointer rvalue).
    fn lower_va_array_index(&mut self, base: &Expr, index: &Expr, sp: &crate::lexer::Span) -> Result<Val> {
        let any_ty = super::types::any_type();
        let any_sz = any_ty.size_of(self.ptr_size()) as i64;
        let p = self.lower_aggregate_ptr(base)?;
        let data_lv = self.field_ptr_from(LValue::plain(p, super::types::va_array_type(self.ptr_size())), "data", false, sp)?;
        let data = self.load_lvalue(&data_lv)?; // any*
        let iv = self.lower_expr(index)?;
        let iv = self.coerce(iv, &Type::i64())?;
        let elem = self.alloc_val();
        self.push_instr(Instr::GetElemPtr {
            dest: elem, base: data, index: iv,
            elem_size: any_sz as u64, result_ty: Type::Pointer(Box::new(any_ty.clone())),
        });
        self.val_types.insert(elem.0, any_ty);
        Ok(Val::Local(elem))
    }

    /// Lower `cps[i]` on a `u8char[]` (from `string.utf8`) → a pointer to the i-th
    /// `u8char` (aggregate-by-pointer rvalue).
    fn lower_u8char_arr_index(&mut self, base: &Expr, index: &Expr, sp: &crate::lexer::Span) -> Result<Val> {
        let u8c = super::types::u8char_type();
        let u8c_sz = u8c.size_of(self.ptr_size()) as i64;
        let p = self.lower_aggregate_ptr(base)?;
        let data_lv = self.field_ptr_from(LValue::plain(p, super::types::u8char_arr_type(self.ptr_size())), "data", false, sp)?;
        let data = self.load_lvalue(&data_lv)?; // u8char*
        let iv = self.lower_expr(index)?;
        let iv = self.coerce(iv, &Type::i64())?;
        let elem = self.alloc_val();
        self.push_instr(Instr::GetElemPtr {
            dest: elem, base: data, index: iv,
            elem_size: u8c_sz as u64, result_ty: Type::Pointer(Box::new(u8c.clone())),
        });
        self.val_types.insert(elem.0, u8c);
        Ok(Val::Local(elem))
    }

    /// Pack a call's trailing arguments into a `va_array` (sic.md std): box each
    /// into an `any`, lay them out in a stack array, and build the `{ data, len }`
    /// slice. Returns a pointer to the slice value (aggregate-by-pointer).
    fn pack_va_array(&mut self, args: &[Expr], sp: &crate::lexer::Span) -> Result<Val> {
        let any_ty = super::types::any_type();
        let any_sz = any_ty.size_of(self.ptr_size());
        let any_al = any_ty.align_of(self.ptr_size());
        let n = args.len();
        // A run of `n` boxed `any` values (n == 0 → a 1-elem alloca, len stays 0).
        let arr = self.alloc_val();
        let arr_ty = Type::Array { elem: Box::new(any_ty.clone()), len: n.max(1) };
        self.push_instr(Instr::Alloca { dest: arr, ty: arr_ty, align: None });
        for (i, a) in args.iter().enumerate() {
            let boxed = self.box_any(a)?; // pointer to a fresh `any`
            let slot = self.alloc_val();
            self.push_instr(Instr::GetElemPtr {
                dest: slot, base: Val::Local(arr), index: Constant::int((i * any_sz as usize) as i64),
                elem_size: 1, result_ty: Type::Pointer(Box::new(any_ty.clone())),
            });
            self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: boxed, size: any_sz, align: any_al });
        }
        // Build the { data, len } slice.
        let va_ty = super::types::va_array_type(self.ptr_size());
        let p = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: p, ty: va_ty.clone(), align: None });
        self.val_types.insert(p.0, va_ty.clone());
        let data_lv = self.field_ptr_from(LValue::plain(Val::Local(p), va_ty.clone()), "data", false, sp)?;
        let dptr = self.coerce(Val::Local(arr), &Type::Pointer(Box::new(any_ty)))?;
        self.store_lvalue(&data_lv, dptr)?;
        let len_lv = self.field_ptr_from(LValue::plain(Val::Local(p), va_ty.clone()), "len", false, sp)?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let lenv = self.coerce(Constant::uint(n as u64), &usize_ty)?;
        self.store_lvalue(&len_lv, lenv)?;
        Ok(Val::Local(p))
    }

    /// Pack a call's *named* trailing arguments into a `va_dict` (sic.md §"Named
    /// parameters"): a fresh `dict<string, any>` mapping each argument's name to its
    /// value boxed as `any`. Returns the dict handle.
    fn pack_va_dict(&mut self, named: &[Expr], sp: &crate::lexer::Span) -> Result<Val> {
        let vd_ty = super::types::va_dict_type();
        // No named arguments → pass a null handle (no allocation). The runtime
        // treats a null dict as empty, so a lookup on it just misses.
        if named.is_empty() {
            let z = self.alloc_val();
            self.push_instr(Instr::Cast { dest: z, op: CastOp::BitCast, val: Constant::uint(0), to_ty: vd_ty.clone() });
            self.val_types.insert(z.0, vd_ty);
            return Ok(Val::Local(z));
        }
        let handle = self.lower_dict_new(&vd_ty, sp)?;
        // Free this per-call va_dict at the end of the statement (the callee only
        // borrows it for the duration of the call).
        self.va_dict_temps.push(handle.clone());
        let set = self.dict_runtime_fn("__sic_dict_set");
        for arg in named {
            if let ExprKind::NamedArg { name, value } = &arg.kind {
                // Key: the argument name as a string (kind 2 = string bytes).
                let name_data = self.emit_cstring(name);
                let ka = self.alloc_val();
                self.push_instr(Instr::Cast { dest: ka, op: CastOp::BitCast, val: name_data, to_ty: Type::u64() });
                self.val_types.insert(ka.0, Type::u64());
                let kb = Constant::uint(name.len() as u64);
                // Value: box into (type-info, slot).
                let ety = self.infer_expr_type(value).unwrap_or_else(|_| Type::i32());
                let tyval = self.lower_type_value(&ety);
                let tyw = self.alloc_val();
                self.push_instr(Instr::Cast { dest: tyw, op: CastOp::BitCast, val: tyval, to_ty: Type::u64() });
                self.val_types.insert(tyw.0, Type::u64());
                let slot = self.box_slot(value, &ety)?;
                self.push_instr(Instr::Call {
                    dest: None, func: set,
                    // vowned = 0: the values borrow the caller's temporaries, which
                    // outlive the call the va_dict is consumed in.
                    args: vec![handle.clone(), Constant::int(2), Val::Local(ka), kb, Val::Local(tyw), slot, Constant::int(0)],
                    ret_ty: Type::Void,
                });
            }
        }
        Ok(handle)
    }

    /// The 64-bit slot for the number `v` of type `ty`: a float's bits, an
    /// integer widened.
    fn number_slot(&mut self, v: Val, ty: &Type) -> Result<Val> {
        if matches!(ty, Type::Float32 | Type::Float64 | Type::Float80) {
            let d = self.coerce(v, &Type::Float64)?;
            let mem = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: mem, ty: Type::Float64, align: None });
            self.push_instr(Instr::Store { val: d, ptr: Val::Local(mem) });
            let out = self.alloc_val();
            self.push_instr(Instr::Load { dest: out, ptr: Val::Local(mem), ty: Type::u64() });
            self.val_types.insert(out.0, Type::u64());
            return Ok(Val::Local(out));
        }
        self.coerce(v, &Type::u64())
    }

    /// The 64-bit `slot` stored in an `any` for a value of type `ty`.
    fn box_slot(&mut self, e: &Expr, ty: &Type) -> Result<Val> {
        // Store the value's address. `fixed`/`bigint`/pointer rvalues are already a
        // pointer-typed value; `string`/tuple/struct rvalues are the STRUCT type but
        // a pointer at the machine level, so take their address via
        // `lower_aggregate_ptr` (a real pointer-typed value) before reinterpreting.
        // A tuple is boxed as its handle (the block pointer), like any pointer.
        let is_ptr_val = super::types::is_fixed(ty) || super::types::is_bigint(ty)
            || matches!(ty, Type::Pointer(_));
        let is_aggr = super::types::is_sic_string(ty)
            || matches!(ty, Type::Struct(_) | Type::Union(_) | Type::Array { .. });
        if is_ptr_val || is_aggr {
            let v = if is_ptr_val { self.lower_expr(e)? } else { self.lower_aggregate_ptr(e)? };
            let dest = self.alloc_val();
            self.push_instr(Instr::Cast { dest, op: CastOp::BitCast, val: v, to_ty: Type::u64() });
            self.val_types.insert(dest.0, Type::u64());
            return Ok(Val::Local(dest));
        }
        let v = self.lower_expr(e)?;
        if matches!(ty, Type::Float32 | Type::Float64 | Type::Float80) {
            // Reinterpret the float's bits as u64 via a memory round-trip (a
            // float↔int BitCast converts the value here, not the bits).
            let d = self.coerce(v, &Type::Float64)?;
            let mem = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: mem, ty: Type::Float64, align: None });
            self.push_instr(Instr::Store { val: d, ptr: Val::Local(mem) });
            let out = self.alloc_val();
            self.push_instr(Instr::Load { dest: out, ptr: Val::Local(mem), ty: Type::u64() });
            self.val_types.insert(out.0, Type::u64());
            return Ok(Val::Local(out));
        }
        self.coerce(v, &Type::u64()) // int / bool / char → zero/sign-extend
    }

    /// Downcast an `any` value to `target` (sic.md std): read the `slot` and
    /// reinterpret it as the target — a scalar's bits (int truncate, float bit-cast)
    /// or an aggregate pointer (string/fixed/bigint/…). No runtime type check yet.
    fn unbox_any(&mut self, inner: &Expr, target: &Type, _sp: &crate::lexer::Span) -> Result<Val> {
        let p = self.lower_aggregate_ptr(inner)?;
        // A cast: a float or `fixed` it holds may become an integer.
        let prev = std::mem::replace(&mut self.explicit_conv, true);
        let r = self.unbox_any_val(p, target);
        self.explicit_conv = prev;
        r
    }

    /// Downcast an already-lowered `any` value (a pointer to the `{ ty, slot }`
    /// struct) to `target`, reinterpreting its `slot`. Used for the implicit
    /// `any → T` conversion in `coerce` (sic.md std: an `any` converts to the
    /// assigned type without a cast when the reinterpretation is well-defined).
    pub(crate) fn unbox_any_val(&mut self, any_ptr: Val, target: &Type) -> Result<Val> {
        let sp = crate::lexer::Span::default();
        let any_ty = super::types::any_type();
        // An element of a dynamically typed tuple converts only to its exact type.
        if let Val::Local(id) = &any_ptr {
            if let Some(iv) = self.strict_anys.get(&id.0).cloned() {
                let ty_lv = self.field_ptr_from(LValue::plain(any_ptr.clone(), any_ty.clone()), "ty", false, &sp)?;
                let got = self.load_lvalue(&ty_lv)?;
                let got = self.coerce(got, &Type::void_ptr())?;
                let want = self.lower_type_value(target);
                let want = self.coerce(want, &Type::void_ptr())?;
                let f = self.tuple_runtime_fn("__sic_tuple_expect");
                self.push_instr(Instr::Call { dest: None, func: f, args: vec![got, want, iv], ret_ty: Type::Void });
            }
        }
        let slot_lv = self.field_ptr_from(LValue::plain(any_ptr.clone(), any_ty.clone()), "slot", false, &sp)?;
        let slot = self.load_lvalue(&slot_lv)?; // u64
        // sic (sic.md std): NUMERIC targets convert by the `any`'s runtime kind, not
        // a bit-reinterpret — `any a = 3; double d = a;` yields 3.0 and `any a = 3.5;
        // int i = a;` yields 3. The `__sic_any_to_{i64,f64}` helpers dispatch on the
        // type-info `kind` (a boxed float's slot is its f64 bits; an int's slot holds
        // the value). Other targets (pointer/string/struct/…) still reinterpret.
        if self.is_sic() && matches!(target, Type::Int { .. } | Type::Bool | Type::Float32 | Type::Float64 | Type::Float80) {
            let ty_lv = self.field_ptr_from(LValue::plain(any_ptr, any_ty), "ty", false, &sp)?;
            let tyv = self.load_lvalue(&ty_lv)?;
            let tyv = self.coerce(tyv, &Type::void_ptr())?;
            let slot_u64 = self.coerce(slot, &Type::u64())?;
            if matches!(target, Type::Float32 | Type::Float64 | Type::Float80) {
                let f = self.lowerer.ensure_any_to_f64_fn();
                let d = self.alloc_val();
                self.push_instr(Instr::Call { dest: Some(d), func: f, args: vec![tyv, slot_u64], ret_ty: Type::Float64 });
                self.val_types.insert(d.0, Type::Float64);
                return self.coerce(Val::Local(d), target);
            } else {
                let f = self.lowerer.ensure_any_to_i64_fn(!self.explicit_conv);
                let n = self.alloc_val();
                self.push_instr(Instr::Call { dest: Some(n), func: f, args: vec![tyv, slot_u64], ret_ty: Type::i64() });
                self.val_types.insert(n.0, Type::i64());
                return self.coerce(Val::Local(n), target);
            }
        }
        // A small aggregate is held in the `any`'s words: its address there.
        if super::types::any_holds_inline(target, self.ptr_size()) {
            let slot_lv = self.field_ptr_from(LValue::plain(any_ptr, any_ty), "slot", false, &sp)?;
            let d = self.alloc_val();
            self.push_instr(Instr::Cast { dest: d, op: CastOp::BitCast, val: slot_lv.ptr, to_ty: Type::void_ptr() });
            self.val_types.insert(d.0, target.clone());
            return Ok(Val::Local(d));
        }
        self.reinterpret_slot(slot, target)
    }

    /// Reinterpret a 64-bit `slot` (from an `any` box or a dict value) as `target`:
    /// a float's bits (memory round-trip), an aggregate/pointer address (bit-cast,
    /// aggregate-by-pointer rvalue), or a scalar (coerce).
    fn reinterpret_slot(&mut self, slot: Val, target: &Type) -> Result<Val> {
        if matches!(target, Type::Float32 | Type::Float64 | Type::Float80) {
            // Reinterpret the u64 bits as a float via a memory round-trip.
            let mem = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: mem, ty: Type::u64(), align: None });
            self.push_instr(Instr::Store { val: slot, ptr: Val::Local(mem) });
            let dest = self.alloc_val();
            self.push_instr(Instr::Load { dest, ptr: Val::Local(mem), ty: Type::Float64 });
            self.val_types.insert(dest.0, Type::Float64);
            return self.coerce(Val::Local(dest), target);
        }
        // Aggregates / pointers: the slot holds the value's address; reinterpret it
        // as a pointer and label it as the value type (aggregate-by-pointer rvalue).
        if super::types::is_sic_string(target) || super::types::is_fixed(target)
            || super::types::is_bigint(target) || super::types::is_tuple(target)
            || matches!(target, Type::Pointer(_) | Type::Struct(_) | Type::Union(_))
        {
            let dest = self.alloc_val();
            self.push_instr(Instr::Cast { dest, op: CastOp::BitCast, val: slot, to_ty: Type::void_ptr() });
            self.val_types.insert(dest.0, target.clone());
            return Ok(Val::Local(dest));
        }
        // Scalar integer / bool / char.
        self.coerce(slot, target)
    }

    /// Lower an expression, returning its rvalue.
    pub fn lower_expr(&mut self, expr: &Expr) -> Result<Val> {
        if let Some(wrapped) = self.function_as_closure(expr)? { return self.lower_expr_inner(&wrapped); }
        let v = self.lower_expr_inner(expr)?;
        // A read of a `volatile` object: most reads come here, not by an LValue.
        if let (Val::Local(id), ExprKind::Ident(_) | ExprKind::Field { .. } | ExprKind::Arrow { .. }
            | ExprKind::Index { .. } | ExprKind::Unary { op: UnOpKind::Deref, .. }) = (&v, &expr.kind) {
            let id = *id;
            if self.is_volatile_access(expr) {
                // The load that gave `v`, or, for a bit-field, the last one: `v` is
                // the field shifted out of it.
                let block = self.current_block_mut();
                let is_load = |i: &Instr, only: Option<ValId>| matches!(i, Instr::Load { dest, .. } if only.is_none_or(|d| d == *dest));
                let found = block.instrs.iter().rposition(|i| is_load(i, Some(id)))
                    .filter(|p| block.instrs.len() - p <= 8)
                    .or_else(|| block.instrs.iter().rev().take(5).position(|i| is_load(i, None)).map(|p| block.instrs.len() - 1 - p));
                if let Some(p) = found {
                    if let Instr::Load { dest, ptr, ty } = block.instrs[p].clone() {
                        block.instrs[p] = Instr::VolatileLoad { dest, ptr, ty };
                    }
                }
            }
        }
        Ok(v)
    }

    /// The signature of the closure type `t`, as written: without the environment
    /// (and the hidden result pointer before it).
    pub(crate) fn closure_signature(&self, t: &Type) -> Option<(Type, Vec<Type>)> {
        let Type::Pointer(p) = t else { return None };
        let Type::Struct(hdr) = &**p else { return None };
        let Type::Pointer(c) = &hdr.fields.first()?.1 else { return None };
        let Type::Function(sig) = &**c else { return None };
        let skip = 1 + sic_ir::abi::ret_in_memory(&sig.ret, self.ptr_size()) as usize;
        Some((sig.ret.clone(), sig.params.iter().skip(skip).cloned().collect()))
    }

    /// A plain function where a closure is wanted (`Fn<int()> g = f;`): the lambda
    /// `[](a0, …) { return f(a0, …); }`. It has no environment to call it with.
    fn function_as_closure(&mut self, expr: &Expr) -> Result<Option<Expr>> {
        use crate::ast::{AstType, Param, QualType, Stmt};
        let ExprKind::Ident(name) = &expr.kind else { return Ok(None) };
        let Some(want) = self.expected_ty.clone().filter(super::types::is_closure) else { return Ok(None) };
        if !matches!(self.lookup(name), Some(LookupResult::Func(_))) { return Ok(None); }
        let Some((ret, params)) = self.closure_signature(&want) else { return Ok(None) };
        let sp = &expr.span;
        let lowered = |t: &Type| QualType::new(AstType::Lowered(t.clone()));
        let names: Vec<String> = (0..params.len()).map(|i| format!("__a{}", i)).collect();
        let ps = params.iter().zip(&names).map(|(t, n)| Param { name: Some(n.clone()), ty: lowered(t), default: None, span: sp.clone() }).collect();
        let args = names.iter().map(|n| Expr::new(ExprKind::Ident(n.clone()), sp.clone())).collect();
        let call = Expr::new(ExprKind::Call { func: Box::new(expr.clone()), args }, sp.clone());
        let body = if ret == Type::Void {
            vec![Stmt::Expr(call, sp.clone())]
        } else {
            vec![Stmt::Return(Some(call), sp.clone())]
        };
        Ok(Some(Expr::new(ExprKind::Lambda { captures: vec![], params: ps, ret: Some(lowered(&ret)), body }, sp.clone())))
    }

    fn lower_expr_inner(&mut self, expr: &Expr) -> Result<Val> {
        // sic bitfield/enum shorthand (sic.md §"Bitfields", §"Enums"): the expected
        // strict type for a bare member reaches here through the determining sites
        // and the flag/comparison operators only. Take it now so every OTHER
        // expression kind starts with no context — a bare member never resolves by
        // leaking through an unrelated parent (a call arg, an index, …).
        let bf_ctx = std::mem::take(&mut self.bf_ctx);
        if let Some(v) = self.try_lower_complex(expr)? { return Ok(v); }
        match &expr.kind {
            ExprKind::Generic { controlling, assocs } => {
                let idx = self.select_generic(controlling, assocs)?;
                self.lower_expr(&assocs[idx].1)
            }
            ExprKind::OffsetOf { ty, designators } => {
                self.lower_offsetof(ty, designators)
            }
            // Widen a 64-bit literal to its declared width so its runtime type
            // isn't the default 32-bit (needed for e.g. `1LL << 40`). For a
            // large-magnitude value `val_type` already reports 64-bit, so the
            // coercion is a no-op there and only kicks in for small-valued but
            // suffix-typed literals.
            ExprKind::IntLit(v, is64) => {
                let c = Constant::int(*v);
                if *is64 { self.coerce(c, &Type::i64()) } else { Ok(c) }
            }
            // An `unsigned int` past INT_MAX (`3000000000u`): its own width, which
            // its value alone would make 64 bits.
            ExprKind::UIntLit(v, is64) => {
                let c = Constant::uint(*v);
                if *is64 { self.coerce(c, &Type::Int { bits: 64, signed: false }) }
                else { self.coerce(c, &Type::u32()) }
            }
            // sic `true`/`false`: a `bool`-typed constant (its `val_type` is `Bool`).
            // Any conversion to int happens later at a use site via `coerce`.
            ExprKind::BoolLit(b) => Ok(Val::Const(Constant::Bool(*b))),
            ExprKind::FloatLit(v) => Ok(Val::Const(Constant::Float(*v))),
            ExprKind::F80Lit(x) => Ok(Val::Const(Constant::F80(*x))),
            // A plain decimal literal in a non-fixed context is a `double` — parse
            // its exact text to f64. (A `fixed` binding intercepts it earlier and
            // never goes through this float path.)
            ExprKind::DecimalLit(text) => {
                let v: f64 = text.parse().unwrap_or(0.0);
                Ok(Val::Const(Constant::Float(v)))
            }
            // sic RTTI (sic.md §"RTTI"): `typeid(x)` / `type(x)` → a `type` value.
            // The operand is not evaluated — only its static type is used. A bare
            // decimal literal reports its natural `fixed<I,F>` (matching typestr).
            ExprKind::TypeId(inner) => {
                let ty = self.infer_expr_type(inner).unwrap_or(Type::i32());
                // `type(anyval)` is DYNAMIC — read the boxed value's runtime `ty`
                // field (sic.md std) — unlike a statically-typed operand.
                if super::types::is_any(&ty) {
                    let p = self.lower_aggregate_ptr(inner)?;
                    let lv = self.field_ptr_from(LValue::plain(p, super::types::any_type()), "ty", false, &expr.span)?;
                    return self.load_lvalue(&lv);
                }
                let name = self.type_name_string(inner, &ty);
                let kind = super::types::type_kind(&ty);
                let size = ty.size_of(self.ptr_size()) as u32;
                let fns = self.lowerer.type_fns(&ty);
                Ok(self.emit_type_info(&name, kind, size, fns))
            }
            ExprKind::TypeIdOf(qty) => {
                let ty = self.lower_type(qty)?;
                Ok(self.lower_type_value(&ty))
            }
            // sic none/null-safe access `base?.field` (sic.md §"Match").
            ExprKind::OptField { base, name } => self.lower_opt_field(base, name, &expr.span),
            // sic exception-guard block (sic.md §"Integer overflow", §"Errors and
            // exceptions"): run `body` with the matching exception caught; yields
            // `0` on clean completion, `1` if the exception fired.
            ExprKind::Guard { kind, body } => self.lower_guard(*kind, body),
            ExprKind::CharLit(v) => Ok(Constant::int(*v as i64)),
            // A wide string literal decays to a pointer to its first unit.
            ExprKind::WideStringLit(units, p) => {
                let elem = super::types::wide_char_type(*p);
                let gref = self.lowerer.add_wide_string_global(units, *p);
                let dest = self.alloc_val();
                self.push_instr(Instr::GetElemPtr {
                    dest, base: Val::Global(gref), index: Constant::zero(),
                    elem_size: 1, result_ty: Type::Pointer(Box::new(elem.clone())),
                });
                self.val_types.insert(dest.0, Type::Pointer(Box::new(elem)));
                Ok(Val::Local(dest))
            }
            ExprKind::StringLit(s) => {
                let data = self.emit_cstring(s);
                // sic (sic.md §"Strings"): a string literal is a native `string` view
                // over the static bytes — unless a `char*` is wanted (assigned to a
                // `char*`, a `char*` parameter, or C). Then it stays the raw pointer.
                if !self.is_sic() || self.expected_is_char_ptr() {
                    return Ok(data);
                }
                // View: {data, size = compile-time length, rc = NULL (static, never freed)}.
                let size = self.coerce(Constant::int(s.len() as i64),
                    &Type::Int { bits: self.ptr_size() * 8, signed: false })?;
                let rc = self.coerce(Constant::zero(), &self.rc_ptr_ty())?;
                self.make_string_val(data, size, rc)
            }
            ExprKind::Nullptr => Ok(Constant::null()),
            ExprKind::LabelAddr(id) => self.coerce(Constant::int(*id), &Type::void_ptr()),

            ExprKind::Ident(name) => {
                if let Some(v) = self.read_global_reg(name, &expr.span)? { return Ok(v); }
                let atomic = self.is_atomic_name(name);
                match self.lookup(name) {
                    Some(LookupResult::Local(ty, vid)) => {
                        let ty = ty.clone();
                        // Arrays and structs decay to pointer-to-first-element in rvalue context
                        if matches!(ty, Type::Array { .. }) {
                            return Ok(Val::Local(vid));
                        }
                        // sic `any` is an aggregate handled by-pointer (box/unbox/
                        // copy) — decay to its address, labeled `any`, so an implicit
                        // `any → T` conversion in `coerce` finds the `{ty,slot}`
                        // struct (matching the container-read convention). Otherwise
                        // a whole-struct Load would hand `coerce` a non-address.
                        if self.is_sic() && super::types::is_any(&ty) {
                            let a = self.alloc_val();
                            self.push_instr(Instr::Cast { dest: a, op: CastOp::BitCast, val: Val::Local(vid), to_ty: Type::void_ptr() });
                            self.val_types.insert(a.0, super::types::any_type());
                            return Ok(Val::Local(a));
                        }
                        let dest = self.alloc_val();
                        if atomic {
                            self.push_instr(Instr::AtomicLoad { dest, ptr: Val::Local(vid), ty });
                        } else {
                            self.push_instr(Instr::Load { dest, ptr: Val::Local(vid), ty });
                        }
                        Ok(Val::Local(dest))
                    }
                    Some(LookupResult::Global(ty, gref)) => {
                        let ty = ty.clone();
                        // Arrays decay to pointer in rvalue context
                        if matches!(ty, Type::Array { .. }) {
                            return Ok(Val::Global(gref));
                        }
                        // A `const` integer global with a known value is that value.
                        if !atomic {
                            if let Some(&v) = self.lowerer.const_global_vals.get(&gref.0) {
                                return self.coerce(Constant::int(v), &ty);
                            }
                        }
                        let dest = self.alloc_val();
                        if atomic {
                            self.push_instr(Instr::AtomicLoad { dest, ptr: Val::Global(gref), ty });
                        } else {
                            self.push_instr(Instr::Load { dest, ptr: Val::Global(gref), ty });
                        }
                        Ok(Val::Local(dest))
                    }
                    // A bare tagged-enum variant is its integer discriminant here;
                    // an int→enum-struct `coerce` builds the value when the target
                    // is the enum (e.g. `Test x = BLACK;`), and enum→int reads the
                    // tag (`(int)x`). See `coerce`.
                    Some(LookupResult::EnumConst(v)) => {
                        // sic shorthand gating (sic.md §"Bitfields", §"Enums"): a bare
                        // member of a *named* enum or a bitfield resolves only when the
                        // surrounding type is that same type. Otherwise its type is
                        // ambiguous — require the explicit `Type::Member` form. (Loose
                        // / anonymous-enum constants have no owner and stay free.)
                        if self.is_sic() {
                            if let Some(owner) = self.strict_const_owner(name) {
                                use super::func::BfCtx;
                                // Resolve when the surrounding type is this owner, or
                                // when the context is neutral (`Any`); reject when it
                                // is a plain-integer context (`Forbid`) or a different
                                // enum/bitfield (`Expect(other)`).
                                let ok = matches!(&bf_ctx, BfCtx::Any)
                                    || matches!(&bf_ctx, BfCtx::Expect(b) if *b == owner);
                                if !ok {
                                    let kind = if self.lowerer.bitfield_defs.contains_key(&owner)
                                        { "bitfield" } else { "enum" };
                                    return Err(CompileError::at(format!(
                                        "bare {} member `{}` — its type can't be determined here; \
                                         write `{}::{}`", kind, name, owner, name),
                                        expr.span.file.clone(), expr.span.line, expr.span.col));
                                }
                            }
                        }
                        Ok(Constant::int(v))
                    }
                    Some(LookupResult::Func(fref)) => Ok(Val::Func(fref)),
                    None => {
                        // Compiler-provided predefined identifiers that expand to a
                        // string literal naming the enclosing function. Unlike
                        // __FILE__/__LINE__ these are not preprocessor macros, so we
                        // synthesize them here natively.
                        match name.as_str() {
                            "__func__" | "__FUNCTION__" => {
                                let fname = self.func_ref().name.clone();
                                return Ok(self.emit_cstring(&fname));
                            }
                            "__PRETTY_FUNCTION__" => {
                                let pretty = self.pretty_func.clone();
                                return Ok(self.emit_cstring(&pretty));
                            }
                            _ => {}
                        }
                        if let Some(g) = self.imported_global_expr(name, &expr.span) {
                            return self.lower_expr(&g);
                        }
                        Err(self.undefined_name_error(name, &expr.span))
                    }
                }
            }

            ExprKind::BinOp { op, lhs, rhs } => {
                // Re-establish the shorthand context so `lower_binop` can decide how
                // it flows to the operands (`& | ^` and comparisons propagate it).
                self.bf_ctx = bf_ctx;
                self.warn_const_operand(*op, lhs, rhs, &expr.span);
                self.lower_binop(*op, lhs, rhs)
            }

            ExprKind::Assign { op, lhs, rhs } => {
                if let Some(o) = op { self.warn_const_operand(*o, lhs, rhs, &expr.span); }
                self.lower_assign(*op, lhs, rhs)
            }

            ExprKind::Swap { lhs, rhs } => self.lower_swap(lhs, rhs),

            ExprKind::Slice { base, lo, hi } => self.lower_slice(base, lo.as_deref(), hi.as_deref()),

            ExprKind::New { ty, args, array } => {
                let v = self.lower_new(ty, args, *array)?;
                // sic container producer (sic.md §"List"/§"Dict"): `new list/dict/set`
                // owns one reference. Record it so an untaken producer (`new list;`
                // discarded, or `f(new list)`) is released at statement end; a binding
                // that keeps it transfers ownership out via `take_container_temp`.
                self.record_container_producer(&v);
                Ok(v)
            }

            ExprKind::Ref { expr, .. } => self.lower_ref(expr),

            ExprKind::Unary { op, expr: inner } => {
                // `~flags` stays in the flag domain — propagate the shorthand context
                // to the operand so `~Two` resolves under an expected bitfield type.
                if matches!(op, UnOpKind::BitNot) { self.bf_ctx = bf_ctx; }
                self.lower_unary(*op, inner)
            }

            ExprKind::PreInc { inc, expr: inner } => {
                self.own_before_write(inner)?;
                self.lower_pre_inc(*inc, inner)
            }
            ExprKind::PostInc { inc, expr: inner } => {
                self.own_before_write(inner)?;
                self.lower_post_inc(*inc, inner)
            }

            ExprKind::Ternary { cond, then, else_ } => self.lower_ternary(cond, then, else_),
            ExprKind::Elvis { cond, else_ } => self.lower_elvis(cond, else_),
            ExprKind::Match { scrutinee, arms } => self.lower_match_expr(scrutinee, arms, &expr.span),

            ExprKind::Call { func, args } => {
                let v = self.lower_call(func, args, &expr.span)?;
                // sic closure (sic.md §"Lambdas"): a call that RETURNS a closure
                // yields a fresh refcounted environment. Register it as a temporary
                // freed at scope exit — covering both an unbound result
                // (`add(10)(32)`) and one bound to a local (`auto g = add(2)`); a
                // `return` retains it first so it escapes to the caller.
                if self.is_sic() && super::types::is_closure(&self.val_type(&v)) {
                    self.register_closure_release(v.clone())?;
                }
                // sic container producer (sic.md §"List"/§"Dict"): a call to a
                // container-returning FUNCTION return-retains (func.rs return path), so
                // its result owns one reference — record it for statement-end release
                // unless a binding transfers it out. Method-syntax calls (`c.add(x)`,
                // `d.keys`) are excluded: they return void, an alias for chaining, or
                // self-register elsewhere (`.keys`/`.values` use `list_temps`).
                if !matches!(&func.kind, ExprKind::Field { .. } | ExprKind::Arrow { .. }) {
                    self.record_container_producer(&v);
                }
                Ok(v)
            }

            // sic `await expr` (sic.md §"Async").

            // sic named argument (sic.md §"Named parameters") outside a call's
            // argument list — the call site resolves these, so reaching here means
            // `name = value` was written where a value was expected.
            ExprKind::NamedArg { name, .. } => Err(CompileError::at(
                format!("named argument `{} = …` is only allowed in a function call", name),
                expr.span.file.clone(), expr.span.line, expr.span.col)),

            // sic generic functions (sic.md §"Generics"): `add<int>` outside a call
            // has no single symbol to name — it must be applied.
            ExprKind::TypeMember { ty, member } => {
                let shown = match &ty.ty { crate::ast::AstType::Generic { name, .. } => name.clone(), _ => "type".into() };
                Err(CompileError::at(format!("`{}<…>::{}` must be called", shown, member),
                    expr.span.file.clone(), expr.span.line, expr.span.col))
            }
            ExprKind::GenericRef { name, .. } => Err(CompileError::at(
                format!("generic function `{}` must be called (`{}<…>(…)`)", name, name),
                expr.span.file.clone(), expr.span.line, expr.span.col)),

            // Bare tagged-enum variant used as a value, e.g. `Option::None`
            // (a payload-less constructor). A payload variant needs `(...)`.
            ExprKind::EnumVariant { enum_name, variant } => {
                // sic (sic.md §"Imports"): `module::var` — read an imported module's
                // exported global via the scope form (mirrors `module.var`).
                // `module::ns::var` names the export `ns__var` (std::math::pi).
                let (head, sym) = calls::module_scoped_sym(enum_name, variant);
                if self.is_sic() && self.lowerer.imported_modules.contains_key(head) {
                    if let Some((g, ty)) = self.resolve_module_global(head, &sym) {
                        let lv = LValue::plain(Val::Global(g), ty);
                        // An aggregate (a `string` global too) is its address, as
                        // every aggregate value is; loading the struct and using
                        // that as a pointer read garbage (`m::NAME.size`).
                        if matches!(lv.ty, Type::Array { .. } | Type::Struct(_) | Type::Union(_)) { return Ok(lv.ptr); }
                        return self.load_lvalue(&lv);
                    }
                }
                // sic (sic.md §"Namespace"): `N::member` is a namespace member value.
                if self.is_sic() {
                    if let Some(mangled) = self.lowerer.namespace_members.get(&(enum_name.clone(), variant.clone())).cloned() {
                        return self.lower_expr(&Expr { kind: ExprKind::Ident(mangled), span: expr.span.clone() });
                    }
                }
                // sic bitfield member `Bits::Flag` (sic.md §"Bitfields") → `1 <<
                // index`, its power-of-two value.
                if self.is_sic() {
                    if let Some(members) = self.lowerer.bitfield_defs.get(enum_name) {
                        match members.iter().position(|m| m == variant && m != "_") {
                            Some(idx) => return Ok(Constant::int(1i64 << idx)),
                            None => return Err(CompileError::at(
                                format!("no flag `{}` in bitfield `{}`", variant, enum_name),
                                expr.span.file.clone(), expr.span.line, expr.span.col)),
                        }
                    }
                }
                self.construct_enum(enum_name, variant, &[], &expr.span)
            }

            // sic tuple pack `tuple(e0, e1, …)` (sic.md §"Tuples"). As an rvalue
            // it builds the tuple; the unpack form (LHS of `=`) is handled in
            // `lower_assign`, so reaching here as a value is always a pack.
            ExprKind::TupleExpr(elems) => self.construct_tuple(elems, &expr.span),

            // sic lambda (sic.md §"Lambdas"): a captureless lambda is lifted to a
            // synthetic top-level function and evaluates to its function pointer.
            ExprKind::Lambda { captures, params, ret, body } =>
                self.lower_lambda(captures, params, ret, body, &expr.span),

            // sic oversized decimal literal → a fresh `bigint` (sic.md §"Integer
            // sizes"). Reaches here when used as a value directly.
            ExprKind::BigIntLit(_) => self.to_bigint(expr),

            ExprKind::Index { base, index } => {
                // sic `list[i]` read (sic.md §"List").
                if self.is_sic() && matches!(self.infer_expr_type(base), Ok(t) if super::types::is_list(&t)
                    || matches!(&t, Type::Pointer(i) if super::types::is_list(i))) {
                    return self.lower_list_get(base, index, &expr.span);
                }
                // sic `dict[key]` read (sic.md §"Dict").
                if self.is_sic() && matches!(self.infer_expr_type(base), Ok(t) if super::types::is_dict(&t)
                    || matches!(&t, Type::Pointer(i) if super::types::is_dict(i))) {
                    return self.lower_dict_get(base, index, &expr.span);
                }
                // sic `va_array` element `args[i]` → a pointer to the i-th `any`
                // (aggregate-by-pointer rvalue), sic.md std.
                if self.is_sic() && matches!(self.infer_expr_type(base), Ok(t) if super::types::is_va_array(&t)) {
                    return self.lower_va_array_index(base, index, &expr.span);
                }
                if self.is_sic() && matches!(self.infer_expr_type(base), Ok(t) if super::types::is_u8char_arr(&t)) {
                    return self.lower_u8char_arr_index(base, index, &expr.span);
                }
                // sic `string[i]` → the byte at index i (`"hello"[1]` → 'e'), with a
                // bounds check (compile-time for a literal + constant index).
                if self.is_sic() && matches!(self.infer_expr_type(base), Ok(t) if super::types::is_sic_string(&t)) {
                    return self.lower_string_index(base, index, &expr.span);
                }
                let lv = self.lower_lvalue_index(base, index)?;
                // An array element that is itself an array decays to a pointer to
                // its first element (`a[i]` in `a[i][j]` yields the row address,
                // not a load of the whole row).
                if matches!(lv.ty, Type::Array { .. }) {
                    return Ok(lv.ptr);
                }
                if let Some(p) = self.any_by_address(&lv.ptr, &lv.ty) { return Ok(p); }
                let dest = self.alloc_val();
                let ty = lv.ty.clone();
                self.push_instr(Instr::Load { dest, ptr: lv.ptr, ty });
                Ok(Val::Local(dest))
            }

            ExprKind::Field { base, name } => {
                // sic weak `.get` (sic.md §"Weak"): upgrade a weak reference to a
                // strong container handle — a fresh strong reference if the container
                // is still live, else a null handle.
                if self.is_sic() && name == "get" {
                    if let Some(cty) = self.weak_ref_container_type(base) {
                        let is_dict = super::types::is_dict(&cty) || super::types::is_set(&cty);
                        let w = self.lower_expr(base)?;
                        let wv = self.coerce(w, &Type::void_ptr())?;
                        let up = if is_dict { self.dict_runtime_fn("__sic_dict_upgrade") }
                                 else { self.list_runtime_fn("__sic_vec_upgrade") };
                        let dest = self.alloc_val();
                        self.push_instr(Instr::Call { dest: Some(dest), func: up, args: vec![wv], ret_ty: cty.clone() });
                        self.val_types.insert(dest.0, cty.clone());
                        // The upgrade is a fresh strong reference; free it at scope
                        // exit whether it is bound to a local or used inline.
                        self.register_container_release(Val::Local(dest), &cty)?;
                        return Ok(Val::Local(dest));
                    }
                }
                // sic `module.var` (sic.md §"Imports"): read an imported module's
                // exported global. Checked before base-type inference (the base is a
                // module name, not a value).
                if self.is_sic() && self.is_module_global(base, name) {
                    let lv = self.lower_lvalue_field(base, name)?;
                    if matches!(lv.ty, Type::Array { .. }) { return Ok(lv.ptr); }
                    return self.load_lvalue(&lv);
                }
                // sic bitfield → integer accessors (sic.md §"Bitfields"):
                // `flags.as_u32` / `flags.as_u64` yield the underlying value, legal
                // only when the target width covers the whole set (its widest flag).
                if self.is_sic() && matches!(name.as_str(), "as_u32" | "as_u64") {
                    if let super::func::BitfieldClass::Bitfield(bf) = self.bitfield_class(base) {
                        let (bits, to) = if name == "as_u32" {
                            (32u32, Type::Int { bits: 32, signed: false })
                        } else {
                            (64, Type::Int { bits: 64, signed: false })
                        };
                        let required = self.bitfield_required_bits(&bf);
                        if bits < required {
                            return Err(CompileError::at(format!(
                                "cannot read bitfield `{}` as u{}: it needs at least {} bits \
                                 (its widest flag is `1 << {}`)",
                                bf, bits, required, required - 1),
                                expr.span.file.clone(), expr.span.line, expr.span.col));
                        }
                        let v = self.lower_expr(base)?;
                        return self.coerce(v, &to);
                    }
                }
                // sic RTTI accessors (sic.md §"RTTI"): on a `type` value, `.str` /
                // `.name` give the canonical spelling, `.id` the stable hash, `.size`
                // the byte size, `.kind` the classification. Loaded from the record.
                if self.is_sic() && matches!(name.as_str(), "str" | "name" | "id" | "size" | "kind") {
                    if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_type_info(&t)) {
                        return self.emit_type_info_field(base, name);
                    }
                }
                // sic native-string computed accessors (sic.md §"Built-in string").
                // sic `u8char`: `.size` is the code point's UTF-8 byte length (1..4).
                if self.is_sic() && name == "size"
                    && matches!(self.infer_expr_type(base), Ok(t) if super::types::is_u8char(&t))
                {
                    let cp = self.u8char_cp(base)?;
                    return self.u8char_encoded_len(cp);
                }
                // sic `string.utf8` — decode the string's bytes into a `u8char[]`.
                if self.is_sic() && name == "utf8"
                    && matches!(self.infer_expr_type(base), Ok(t) if super::types::is_sic_string(&t))
                {
                    return self.lower_string_utf8(base);
                }
                // `.size` / `.data` are ordinary struct fields and fall through.
                // `.str` is an alias for `.ptr` (the NUL-terminated C string).
                if self.is_sic() && (name == "ptr" || name == "str" || name == "length") {
                    if let Ok(bt) = self.infer_expr_type(base) {
                        if super::types::is_sic_string(&bt) {
                            return if name == "length" {
                                self.emit_string_length(base)
                            } else {
                                self.emit_string_cptr(base)
                            };
                        }
                    }
                }
                // sic `s.dup` — an owned heap copy of a `string` or a C string
                // (`char*`/`char[]`), so it can outlive a local buffer it came from.
                if self.is_sic() && name == "dup" {
                    if let Ok(bt) = self.infer_expr_type(base) {
                        let is_cstr = super::types::is_sic_string(&bt)
                            || matches!(&bt, Type::Pointer(i) if matches!(i.as_ref(), Type::Int { bits: 8, .. }))
                            || matches!(&bt, Type::Array { elem, .. } if matches!(elem.as_ref(), Type::Int { bits: 8, .. }));
                        if is_cstr {
                            return self.emit_string_dup(base);
                        }
                    }
                }
                // sic array accessors (sic.md §"Arrays and lists"): `.length` is the
                // element count, `.size` the byte size. Both fold from the array
                // type (fixed arrays and concat temporaries alike).
                if self.is_sic() && (name == "length" || name == "size") {
                    if let Ok(Type::Array { elem, len }) = self.infer_expr_type(base) {
                        let n = len as u64;
                        let v = if name == "length" { n } else { n * elem.size_of(self.ptr_size()) };
                        return Ok(self.size_t_val(v));
                    }
                    // sic tuple `.length`/`.size` (sic.md §"Tuples"): its runtime
                    // element count (e.g. `split` reports 1 when the separator was
                    // absent, 2 otherwise). A tuple value IS the heap-block pointer,
                    // so `lower_expr` (not `lower_aggregate_ptr`, which would give the
                    // address of the variable's slot) yields the block to read from.
                    if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_tuple(&t)) {
                        let p = self.lower_expr(base)?;
                        return self.tuple_len_val(p);
                    }
                    // sic `va_array` (sic.md std): `.length`/`.size` = its `len` field.
                    if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_va_array(&t)) {
                        let p = self.lower_aggregate_ptr(base)?;
                        let lv = self.field_ptr_from(LValue::plain(p, super::types::va_array_type(self.ptr_size())), "len", false, &expr.span)?;
                        return self.load_lvalue(&lv);
                    }
                    // sic `dict`/`set` (sic.md §"Dict", §"Set"): entry count.
                    if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_dict(&t)
                        || matches!(&t, Type::Pointer(i) if super::types::is_dict(i))) {
                        let d = self.dict_handle(base)?;
                        let f = self.dict_runtime_fn("__sic_dict_len");
                        let r = self.alloc_val();
                        self.push_instr(Instr::Call { dest: Some(r), func: f, args: vec![d], ret_ty: Type::u64() });
                        self.val_types.insert(r.0, Type::u64());
                        return Ok(Val::Local(r));
                    }
                    // sic `list` (sic.md §"List"): element count.
                    if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_list(&t)
                        || matches!(&t, Type::Pointer(i) if super::types::is_list(i))) {
                        return self.list_len_inline(base);
                    }
                }
                // sic `.keys` / `.values` (sic.md §"Iterators"): materialize a
                // `list` of a dict/set/list's keys or values.
                if self.is_sic() && (name == "keys" || name == "values") {
                    if matches!(self.infer_expr_type(base), Ok(t)
                        if super::types::is_dict(&t) || super::types::is_list(&t)
                            || matches!(&t, Type::Pointer(i) if super::types::is_dict(i) || super::types::is_list(i)))
                    {
                        return self.lower_container_projection(base, name == "values");
                    }
                }
                // sic `enumvalue.str` → a native `"EnumName::Variant"` string
                // (sic.md §"Match"). A bare constant is statically known; an
                // enum-typed variable maps its runtime value to the variant name.
                if self.is_sic() && name == "str" {
                    if let ExprKind::Ident(id) = &base.kind {
                        if let Some(en) = self.enum_locals.get(id).cloned() {
                            let vs = self.lowerer.c_enum_defs.get(&en).cloned().unwrap_or_default();
                            return self.emit_enum_str(base, &en, &vs);
                        }
                        if let Some(en) = self.lowerer.c_enum_variant.get(id).cloned() {
                            return self.enum_str_literal(&format!("{}::{}", en, id));
                        }
                    }
                    // `E::A.str` is known now; any other expression of a payload-
                    // less enum (`((E)k).str`, `f().str`) maps its value at run time.
                    if let ExprKind::EnumVariant { enum_name, variant } = &base.kind {
                        if self.lowerer.c_enum_defs.contains_key(enum_name) {
                            return self.enum_str_literal(&format!("{}::{}", enum_name, variant));
                        }
                    }
                    if let Some(en) = self.str_enum(base) {
                        let vs = self.lowerer.c_enum_defs.get(&en).cloned().unwrap_or_default();
                        return self.emit_enum_str(base, &en, &vs);
                    }
                    // A tagged-enum value (any expression) → its variant name from
                    // the runtime tag.
                    if let Ok(t) = self.infer_expr_type(base) {
                        if self.is_tagged_enum_struct(&t) {
                            return self.emit_tagged_enum_str(base, &t, &expr.span);
                        }
                    }
                }
                // sic bigint accessors (sic.md §"Integer sizes"): `.str` is a fresh
                // decimal `char*` (freed at scope exit); `.int` is the value as a
                // fixed 64-bit int (low bits). A cast, by contrast, only
                // reinterprets the pointer — it never converts.
                // sic fixed `.str` — decimal string with the point (sic.md §"Built-in
                // fixed point"). A cast only reinterprets the pointer.
                if self.is_sic() && name == "str" && self.is_fixed_typed(base) {
                    return self.fixed_to_str(base);
                }
                // sic fixed `.int` — the value truncated toward zero to a 64-bit
                // integer (sic.md §"Built-in fixed point").
                if self.is_sic() && name == "int" && self.is_fixed_typed(base) {
                    let (r, _, _) = self.fixed_operand(base)?;
                    return self.emit_bigint_call("__sic_rat_to_i64", vec![r], Type::i64());
                }
                if self.is_sic() && (name == "str" || name == "int") && self.is_bigint_operand(base) {
                    let b = self.to_bigint(base)?;
                    return if name == "int" {
                        self.emit_bigint_call("__sic_bi_to_i64", vec![b], Type::i64())
                    } else {
                        let s = self.emit_bigint_call("__sic_bi_to_str", vec![b], Type::char_ptr())?;
                        let slot = self.alloc_val();
                        self.push_instr(Instr::Alloca { dest: slot, ty: Type::char_ptr(), align: None });
                        self.push_instr(Instr::Store { val: s.clone(), ptr: Val::Local(slot) });
                        self.register_scope_exit(super::func::Cleanup::FreePtr { slot: Val::Local(slot) });
                        Ok(s)
                    };
                }
                let lv = self.lower_lvalue_field(base, name)?;
                // An array member decays to a pointer to its first element.
                if matches!(lv.ty, Type::Array { .. }) {
                    return Ok(lv.ptr);
                }
                self.load_lvalue(&lv)
            }

            ExprKind::Arrow { base, name } => {
                // sic containers: a `list*`/`dict*`/`set*` IS the container handle
                // (pointer-to-handle collapses), so `p->length` / `p->keys` mean the
                // same as `p.length` — route to the `.` accessors instead of a
                // (nonexistent) struct field.
                if self.is_sic() && matches!(self.infer_expr_type(base), Ok(t)
                    if super::types::is_dict(&t) || super::types::is_list(&t)
                        || matches!(&t, Type::Pointer(i) if super::types::is_dict(i) || super::types::is_list(i)))
                {
                    let as_field = Expr { kind: ExprKind::Field { base: base.clone(), name: name.clone() }, span: expr.span.clone() };
                    return self.lower_expr(&as_field);
                }
                let lv = self.lower_lvalue_arrow(base, name)?;
                if matches!(lv.ty, Type::Array { .. }) {
                    return Ok(lv.ptr);
                }
                self.load_lvalue(&lv)
            }

            // `(void)name` reads nothing unless the name is volatile: no reference
            // stays behind (Linux's `(void)RCU` names a token no object defines).
            ExprKind::Cast { ty, expr: inner }
                if matches!(ty.ty, crate::ast::AstType::Void) && matches!(inner.kind, ExprKind::Ident(_))
                    && !self.lvalue_qt(inner).is_some_and(|q| q.qualifiers.contains(&crate::ast::TypeQual::Volatile)) =>
                Ok(Constant::zero()),
            ExprKind::Cast { ty, expr: inner } => {
                let target = self.lower_type(ty)?;
                // `(struct S)s` on a value of that same struct/union type (a GNU
                // extension): the value itself (aggregates flow by address). It
                // was treated as a scalar conversion and crashed.
                if matches!(target, Type::Struct(_) | Type::Union(_)) {
                    let rt = super::types::resolve_aggregate(&target, &self.lowerer.struct_types);
                    if let Ok(src) = self.infer_expr_type(inner) {
                        let rs = super::types::resolve_aggregate(&src, &self.lowerer.struct_types);
                        if rs == rt {
                            return self.lower_aggregate_ptr(inner);
                        }
                    }
                }
                // sic shorthand context (sic.md §"Bitfields", §"Enums"): a cast TO a
                // bitfield/enum anchors that type for a bare member operand
                // (`(Perm)x` / `(enum Color)y`); a cast to anything else clears it,
                // so `(int)Two` is rejected while `(int)Perm::Two` is fine.
                if self.is_sic() {
                    let owner = self.bitfield_name_of(&ty.ty).or_else(|| self.c_enum_name_of(&ty.ty));
                    self.bf_ctx = self.dest_ctx(owner, &target);
                }
                // sic `any` (sic.md std): `(any)x` boxes; `(T)anyval` downcasts
                // (reads the slot back out as T).
                if self.is_sic() && super::types::is_any(&target) {
                    return self.box_any(inner);
                }
                if self.is_sic() && matches!(self.infer_expr_type(inner), Ok(t) if super::types::is_any(&t)) {
                    return self.unbox_any(inner, &target, &expr.span);
                }
                // sic `(string)cstr`: wrap a NUL-terminated `char*` / `char[]` as a
                // `string` view (strlen), exactly like `string s = cstr;`. Without
                // this the cast reinterpreted the pointer as the descriptor itself
                // (garbage data/size/rc → empty string or a crash in retain). A view
                // of a LOCAL stack array (possibly through `(char*)buf`) gets the
                // copy-on-escape sentinel.
                if self.is_sic() && super::types::is_sic_string(&target) {
                    let src_ty = self.infer_expr_type(inner)?;
                    let is_cstr = matches!(&src_ty, Type::Pointer(p) if matches!(p.as_ref(), Type::Int { bits: 8, .. }))
                        || matches!(&src_ty, Type::Array { elem, .. } if matches!(elem.as_ref(), Type::Int { bits: 8, .. }));
                    if is_cstr {
                        let mut base = inner.as_ref();
                        while let ExprKind::Cast { expr: e2, .. } = &base.kind { base = e2.as_ref(); }
                        let rc = if self.needs_copy_on_escape(base) { Self::RC_LOCAL_SENTINEL } else { 0 };
                        let v = self.lower_expr(inner)?;
                        return self.cstr_to_string_rc(v, rc);
                    }
                }
                // sic `u8char` (sic.md §"Integer sizes"): `(u8char)i` builds a code
                // point from an integer; `(int)c` / `(u32)c` extracts the code point.
                if self.is_sic() && super::types::is_u8char(&target) {
                    let v = self.lower_expr(inner)?;
                    let cp = self.coerce(v, &Type::Int { bits: 32, signed: false })?;
                    return self.make_u8char(cp);
                }
                if self.is_sic()
                    && matches!(target, Type::Int { .. } | Type::Bool | Type::Float32 | Type::Float64 | Type::Float80)
                    && matches!(self.infer_expr_type(inner), Ok(t) if super::types::is_u8char(&t))
                {
                    let cp = self.u8char_cp(inner)?;
                    return self.coerce(cp, &target);
                }
                // sic bitfield → integer (sic.md §"Bitfields"): `(uN)flags`. Legal
                // only when the target is wide enough for the whole set (its
                // highest flag), regardless of the runtime value — a set that could
                // hold `1 << 8` cannot be cast to `u8`.
                if self.is_sic() {
                    if let (Type::Int { bits, .. }, super::func::BitfieldClass::Bitfield(bf)) =
                        (&target, self.bitfield_class(inner))
                    {
                        let required = self.bitfield_required_bits(&bf);
                        if *bits < required {
                            return Err(CompileError::at(format!(
                                "cannot cast bitfield `{}` to a {}-bit integer: it needs at least {} bits \
                                 (its widest flag is `1 << {}`)",
                                bf, bits, required, required - 1),
                                expr.span.file.clone(), expr.span.line, expr.span.col));
                        }
                        let v = self.lower_expr(inner)?;
                        return self.coerce(v, &target);
                    }
                }
                // sic: `(int)enum_value` yields the discriminant (sic.md §"Match").
                if self.is_sic() && matches!(target, Type::Int { .. } | Type::Bool) {
                    if let Ok(src_ty) = self.infer_expr_type(inner) {
                        if self.is_tagged_enum_struct(&src_ty) {
                            let ptr = self.lower_aggregate_ptr(inner)?;
                            let tag = self.load_enum_tag(ptr, &src_ty, &expr.span)?;
                            return self.coerce(tag, &target);
                        }
                    }
                }
                // sic `fixed` → numeric cast (sic.md §"Built-in fixed point"): a
                // `fixed` is an exact rational, so `(double)f`/`(int)f` CONVERT the
                // value (unlike a `bigint`, whose cast only reinterprets its pointer).
                // Integer targets truncate toward zero; float targets resolve num/den.
                if self.is_sic() && super::types::is_fixed(&target) {
                    return self.lower_fixed_cast(inner, &target);
                }
                if self.is_sic() && matches!(self.infer_expr_type(inner), Ok(t) if super::types::is_fixed(&t)) {
                    if matches!(target, Type::Float32 | Type::Float64 | Type::Float80) {
                        let (r, _, _) = self.fixed_operand(inner)?;
                        let d = self.emit_bigint_call("__sic_rat_to_double", vec![r], Type::Float64)?;
                        return self.coerce(d, &target);
                    }
                    if matches!(target, Type::Int { .. } | Type::Bool) {
                        let (r, _, _) = self.fixed_operand(inner)?;
                        let iv = self.emit_bigint_call("__sic_rat_to_i64", vec![r], Type::i64())?;
                        return self.coerce(iv, &target);
                    }
                }
                // sic `bigint` → numeric cast (sic.md §"Integer sizes"): a `bigint`
                // is arbitrary-precision, so `(int)b`/`(long)b` CONVERT and truncate
                // toward the target width (like `.int`), and `(double)b` converts to
                // floating point. Anything else (`(char*)b`, `(void*)b`) still just
                // reinterprets the underlying pointer.
                if self.is_sic() && self.is_bigint_operand(inner) {
                    if matches!(target, Type::Int { .. } | Type::Bool) {
                        let b = self.to_bigint(inner)?;
                        let iv = self.emit_bigint_call("__sic_bi_to_i64", vec![b], Type::i64())?;
                        return self.coerce(iv, &target);
                    }
                    if matches!(target, Type::Float32 | Type::Float64 | Type::Float80) {
                        let b = self.to_bigint(inner)?;
                        let d = self.emit_bigint_call("__sic_bi_to_double", vec![b], Type::Float64)?;
                        return self.coerce(d, &target);
                    }
                }
                // GCC vector ↔ integer of the same size (`(__m64)i`, `(long long)m`):
                // the same bits, through memory (a vector is an aggregate). GCC
                // rejects float ↔ vector casts.
                if let Ok(src_ty) = self.infer_expr_type(inner) {
                    let scalar = |t: &Type| matches!(t, Type::Int { .. });
                    let ps = self.ptr_size();
                    if matches!(target, Type::Array { .. }) && scalar(&src_ty) && src_ty.size_of(ps) == target.size_of(ps) {
                        let v = self.lower_expr(inner)?;
                        let v = self.coerce(v, &src_ty)?;
                        let slot = self.alloc_val();
                        self.push_instr(Instr::Alloca { dest: slot, ty: target.clone(), align: None });
                        self.push_instr(Instr::Store { val: v, ptr: Val::Local(slot) });
                        return Ok(Val::Local(slot));
                    }
                    if scalar(&target) && matches!(src_ty, Type::Array { .. }) && src_ty.size_of(ps) == target.size_of(ps)
                        && !self.is_c_array_object(inner) {
                        let p = self.lower_aggregate_ptr(inner)?;
                        let d = self.alloc_val();
                        self.push_instr(Instr::Load { dest: d, ptr: p, ty: target.clone() });
                        return Ok(Val::Local(d));
                    }
                }
                let v = self.lower_expr(inner)?;
                // The cast is the conversion written out: a float may become an
                // integer here, nowhere implicitly (`coerce`).
                let prev = std::mem::replace(&mut self.explicit_conv, true);
                let r = self.coerce(v, &target);
                self.explicit_conv = prev;
                r
            }

            ExprKind::SizeofType(ty) => {
                let ir_ty = self.lower_type(ty)?;
                let size = super::types::c_size_of(&ir_ty, self.ptr_size());
                Ok(self.size_t_val(size))
            }

            ExprKind::SizeofExpr(inner) => {
                // `sizeof vla` is its runtime byte size.
                if let ExprKind::Ident(n) = &inner.kind {
                    if let Some(super::func::LookupResult::Local(_, vid)) = self.lookup(n) {
                        if let Some(slot) = self.vla_sizes.get(&vid).cloned() {
                            let v = self.alloc_val();
                            self.push_instr(Instr::Load { dest: v, ptr: Val::Local(slot), ty: Type::i64() });
                            let st = Type::Int { bits: self.ptr_size() * 8, signed: false };
                            return self.coerce(Val::Local(v), &st);
                        }
                    }
                }
                // The operand's type, without evaluating it. An unresolved name
                // is an error — it used to infer `int`, so `sizeof(undeclared)`
                // was silently 4.
                // GNU: a function name here does not decay; its size is 1.
                if !self.is_sic() && matches!(&inner.kind, ExprKind::Ident(n) if matches!(self.lookup(n), Some(super::func::LookupResult::Func(_)))) {
                    return Ok(self.size_t_val(1));
                }
                let ty = self.sizeof_operand_type(inner)?;
                let size = super::types::c_size_of(&ty, self.ptr_size());
                Ok(self.size_t_val(size))
            }

            ExprKind::ChooseExpr { cond, then, else_ } => {
                // Compile-time selection: only the chosen branch is lowered.
                if self.eval_choose_cond(cond) != 0 { self.lower_expr(then) }
                else { self.lower_expr(else_) }
            }
            ExprKind::TypesCompatible(t1, t2) => Ok(Constant::int(if self.types_compatible(t1, t2) { 1 } else { 0 })),

            ExprKind::AlignofType(ty) => {
                if let crate::ast::AstType::Typeof(e) = &ty.ty {
                    if let Some(a) = self.object_align(e) { return Ok(self.size_t_val(a)); }
                }
                let a = match super::types::type_align_of(ty, &self.lowerer.struct_types, self.ptr_size())? {
                    Some(a) => a as u64,
                    None => self.lower_type(ty)?.align_of(self.ptr_size()),
                };
                Ok(self.size_t_val(a))
            }
            ExprKind::AlignofExpr(inner) => {
                let a = match self.object_align(inner) {
                    Some(a) => a,
                    None => self.sizeof_operand_type(inner)?.align_of(self.ptr_size()),
                };
                Ok(self.size_t_val(a))
            }

            ExprKind::Comma(lhs, rhs) => {
                self.lower_expr(lhs)?;
                self.lower_expr(rhs)
            }

            ExprKind::StmtExpr(stmts) => {
                // GCC statement expression: the value is that of the last
                // statement when it is an expression statement, else void (0).
                self.enter_scope();
                let mut result = Constant::zero();
                let n = stmts.len();
                for (i, stmt) in stmts.iter().enumerate() {
                    // Code after a `goto` is dead up to the next label.
                    if self.is_terminated() && !matches!(stmt, ast::Stmt::Label(..)) { continue; }
                    if i + 1 == n {
                        // The last statement may carry labels: `out: sz;` in
                        // Linux's FIND_NEXT_BIT. Its value is still the result.
                        let mut last = stmt;
                        while let ast::Stmt::Label(name, inner, sp) = last {
                            self.lower_label(name, sp)?;
                            last = inner;
                        }
                        if let ast::Stmt::Expr(e, _) = last {
                            // An aggregate's value is its address, as everywhere
                            // (a load would be read through again: Linux's
                            // READ_ONCE() of a `pmd_t`).
                            let t = self.infer_expr_type(e).map(|t| super::types::resolve_aggregate(&t, &self.lowerer.struct_types));
                            result = if !self.is_sic() && matches!(t, Ok(Type::Struct(_) | Type::Union(_))) {
                                self.lower_aggregate_ptr(e)?
                            } else {
                                self.lower_expr(e)?
                            };
                        } else {
                            self.lower_stmt(last)?;
                        }
                        continue;
                    }
                    self.lower_stmt(stmt)?;
                }
                self.exit_scope();
                Ok(result)
            }

            ExprKind::CompoundLiteral { ty, init } => {
                // An implicit-length array literal `(T[]){ a, b, c }` lowers to
                // `[T; 0]`; size it from the initializer so the alloca reserves the
                // full array. Otherwise the element stores overflow a 1-byte slot
                // into neighboring stack storage (QEMU's virtio_pci_types_register
                // `.interfaces = (const InterfaceInfo[]) { {..}, {..}, {} }` got
                // clobbered by a later g_strdup_printf).
                let ir_ty = self.lowerer.compound_literal_type(self.lower_type(ty)?, init);
                let vid = self.alloc_val();
                self.push_instr(Instr::Alloca { dest: vid, ty: ir_ty.clone(), align: None });
                // Zero first
                let size = ir_ty.size_of(self.ptr_size());
                if size > 0 {
                    self.push_instr(Instr::MemSet {
                        dst: Val::Local(vid), val: Constant::zero(), size,
                        align: ir_ty.align_of(self.ptr_size()),
                    });
                }
                let ptr = Val::Local(vid);
                // Reuse the full brace-initializer lowering (handles designators,
                // nested aggregates, and cursor positioning).
                let list = crate::ast::Initializer::List(init.clone());
                self.lower_initializer(&list, ptr.clone(), &ir_ty)?;
                // A compound literal decays to a pointer to its temporary.
                Ok(ptr)
            }

            ExprKind::VaStart { list, last } => {
                let _ = last;
                // The list's kind must be the function's convention's: the
                // back end makes the one its convention passes arguments for.
                let ms = self.is_ms_va_list(list);
                let ms_fn = self.lowerer.fn_cc(&self.cur_fn) == CallConv::Win64;
                if ms != ms_fn {
                    let sp = &expr.span;
                    return Err(CompileError::at(if ms_fn {
                        "an `ms_abi` function's variable arguments need a `__builtin_ms_va_list` and `__builtin_ms_va_start`"
                    } else {
                        "`__builtin_ms_va_start` needs an `ms_abi` function"
                    }.to_string(), sp.file.clone(), sp.line, sp.col));
                }
                let list_ptr = self.lower_va_list_ptr(list)?;
                self.push_instr(Instr::VaStart { list_ptr });
                Ok(Constant::zero())
            }

            ExprKind::VaArg { list, ty } => {
                let ms = self.is_ms_va_list(list);
                let list_ptr = self.lower_va_list_ptr(list)?;
                let ir_ty = self.lower_type(ty)?;
                if ms { return self.ms_va_arg(list_ptr, ir_ty); }
                if !sic_ir::target::is_i386() && matches!(ir_ty, Type::Struct(_) | Type::Union(_)) {
                    return self.sysv_va_arg_agg(list_ptr, ir_ty);
                }
                let dest = self.alloc_val();
                self.push_instr(Instr::VaArg { dest, list_ptr, ty: ir_ty });
                Ok(Val::Local(dest))
            }

            ExprKind::VaEnd { list } => {
                // A Microsoft x64 list is a plain pointer: nothing to end.
                if self.is_ms_va_list(list) { return Ok(Constant::zero()); }
                let list_ptr = self.lower_va_list_ptr(list)?;
                self.push_instr(Instr::VaEnd { list_ptr });
                Ok(Constant::zero())
            }

            ExprKind::VaCopy { dst, src } => {
                // va_copy(d, s): duplicate the whole va_list state.
                let dptr = self.lower_va_list_ptr(dst)?;
                let sptr = self.lower_va_list_ptr(src)?;
                if self.is_ms_va_list(dst) {
                    let p = self.alloc_val();
                    self.push_instr(Instr::Load { dest: p, ptr: sptr, ty: Type::void_ptr() });
                    self.push_instr(Instr::Store { val: Val::Local(p), ptr: dptr });
                    return Ok(Constant::zero());
                }
                let vl = super::types::va_list_type();
                let size = vl.size_of(self.ptr_size());
                let align = vl.align_of(self.ptr_size());
                self.push_instr(Instr::MemCopy { dst: dptr, src: sptr, size, align });
                Ok(Constant::zero())
            }
        }
    }

    /// Whether `list` is a Microsoft x64 `va_list` (`__builtin_ms_va_list`, a
    /// `char *`) — on x86-64, where the System V one is an array of a struct.
    fn is_ms_va_list(&mut self, list: &Expr) -> bool {
        !sic_ir::target::is_i386() && matches!(self.infer_expr_type(list),
            Ok(Type::Pointer(p)) if matches!(*p, Type::Int { bits: 8, .. }))
    }

    /// `va_arg` of a Microsoft x64 list: every argument is one 8-byte slot (an
    /// aggregate of other than 1, 2, 4 or 8 bytes is there as the address of
    /// the caller's copy); the list moves on by 8.
    fn ms_va_arg(&mut self, list_ptr: Val, ty: Type) -> Result<Val> {
        let ptr_size = self.ptr_size();
        let cur = self.alloc_val();
        self.push_instr(Instr::Load { dest: cur, ptr: list_ptr.clone(), ty: Type::void_ptr() });
        let next = self.alloc_val();
        self.push_instr(Instr::PtrOffset { dest: next, base: Val::Local(cur), offset: Constant::int(8) });
        self.push_instr(Instr::Store { val: Val::Local(next), ptr: list_ptr });
        let agg = matches!(ty, Type::Struct(_) | Type::Union(_) | Type::Array { .. });
        if agg {
            // An aggregate value is its address.
            let in_slot = matches!(sic_ir::abi::classify_param_cc(&ty, ptr_size, CallConv::Win64),
                sic_ir::abi::ParamPass::Direct(_));
            let addr = if in_slot {
                cur
            } else {
                let a = self.alloc_val();
                self.push_instr(Instr::Load { dest: a, ptr: Val::Local(cur), ty: Type::void_ptr() });
                a
            };
            self.val_types.insert(addr.0, ty);
            return Ok(Val::Local(addr));
        }
        if matches!(ty, Type::Float80) {
            return Err(CompileError::new("`va_arg` of a `long double` is not supported with `ms_abi`".to_string()));
        }
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(cur), ty });
        Ok(Val::Local(dest))
    }

    /// `va_arg` of a struct or union from a System V list, as the caller
    /// passed it: an aggregate of register class from the register save area
    /// (its integer eightbytes at `gp_offset`, its SSE ones at `fp_offset`)
    /// when all of them are left there, else — like a MEMORY-class one — in
    /// place in the overflow area. Gives the aggregate's address.
    fn sysv_va_arg_agg(&mut self, lp: Val, ty: Type) -> Result<Val> {
        use sic_ir::abi::{classify_struct_union, AggClass, RegClass};
        let ptr_size = self.ptr_size();
        let (u32t, i64t, vp) = (Type::Int { bits: 32, signed: false }, Type::i64(), Type::void_ptr());
        let size = ty.size_of(ptr_size);
        let align = ty.align_of(ptr_size).max(1);
        let at = |this: &mut Self, base: Val, off: i64| -> Val {
            if off == 0 { return base; }
            let d = this.alloc_val();
            this.push_instr(Instr::PtrOffset { dest: d, base, offset: Constant::int(off) });
            Val::Local(d)
        };
        let load = |this: &mut Self, ptr: Val, ty: &Type| -> Val {
            let d = this.alloc_val();
            this.push_instr(Instr::Load { dest: d, ptr, ty: ty.clone() });
            Val::Local(d)
        };
        let bin = |this: &mut Self, op: BinOp, lhs: Val, rhs: Val, ty: &Type| -> Val {
            let d = this.alloc_val();
            this.push_instr(Instr::BinOp { dest: d, op, lhs, rhs, ty: ty.clone() });
            Val::Local(d)
        };
        let select = |this: &mut Self, cond: Val, a: Val, b: Val, ty: &Type| -> Val {
            let d = this.alloc_val();
            this.push_instr(Instr::Select { dest: d, cond, on_true: a, on_false: b, ty: ty.clone() });
            Val::Local(d)
        };
        // The overflow area's next argument, aligned past 8 bytes as the type asks.
        let ovf_at = at(self, lp.clone(), 8);
        let ovf = load(self, ovf_at.clone(), &vp);
        let ovf = if align > 8 {
            let i = self.alloc_val();
            self.push_instr(Instr::Cast { dest: i, op: CastOp::PtrToInt, val: ovf, to_ty: i64t.clone() });
            let up = bin(self, BinOp::Add, Val::Local(i), Constant::int(align as i64 - 1), &i64t);
            let al = bin(self, BinOp::And, up, Constant::int(-(align as i64)), &i64t);
            let p = self.alloc_val();
            self.push_instr(Instr::Cast { dest: p, op: CastOp::IntToPtr, val: al, to_ty: vp.clone() });
            Val::Local(p)
        } else { ovf };
        let ovf_next = at(self, ovf.clone(), ((size + 7) & !7) as i64);
        let chunks = match classify_struct_union(&ty, ptr_size) {
            AggClass::Regs(c) => c,
            AggClass::Memory(_) => {
                self.push_instr(Instr::Store { val: ovf_next, ptr: ovf_at });
                let Val::Local(id) = ovf else { unreachable!() };
                self.val_types.insert(id.0, ty);
                return Ok(Val::Local(id));
            }
        };
        let n_gp = chunks.iter().filter(|c| c.class == RegClass::Int).count() as i64;
        let n_fp = chunks.len() as i64 - n_gp;
        let fp_at = at(self, lp.clone(), 4);
        let gp = load(self, lp.clone(), &u32t);
        let fp = load(self, fp_at.clone(), &u32t);
        let rsa_at = at(self, lp.clone(), 16);
        let rsa = load(self, rsa_at, &vp);
        // All its eightbytes still fit in the registers' save area?
        let fits = |this: &mut Self, off: Val, limit: i64| -> Val {
            let d = this.alloc_val();
            this.push_instr(Instr::Cmp { dest: d, op: CmpOp::IULe, lhs: off, rhs: Constant::int(limit), ty: u32t.clone() });
            Val::Local(d)
        };
        let gp_ok = fits(self, gp.clone(), 48 - 8 * n_gp);
        let fp_ok = fits(self, fp.clone(), 176 - 16 * n_fp);
        let in_regs = select(self, gp_ok, fp_ok, Constant::bool_val(false), &Type::Bool);
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: ty.clone(), align: None });
        let (mut gi, mut fi) = (0i64, 0i64);
        for c in &chunks {
            let (off, k) = match c.class {
                RegClass::Int => { gi += 1; (gp.clone(), 8 * (gi - 1)) }
                RegClass::Sse => { fi += 1; (fp.clone(), 16 * (fi - 1)) }
            };
            let off64 = self.alloc_val();
            self.push_instr(Instr::Cast { dest: off64, op: CastOp::ZExt, val: off, to_ty: i64t.clone() });
            let o = bin(self, BinOp::Add, Val::Local(off64), Constant::int(k), &i64t);
            let r = self.alloc_val();
            self.push_instr(Instr::PtrOffset { dest: r, base: rsa.clone(), offset: o });
            let m = at(self, ovf.clone(), c.offset as i64);
            let src = select(self, in_regs.clone(), Val::Local(r), m, &vp);
            let dst = at(self, Val::Local(slot), c.offset as i64);
            self.push_instr(Instr::MemCopy { dst, src, size: c.bytes as u64, align: 1 });
        }
        let gp2 = bin(self, BinOp::Add, gp.clone(), Constant::int(8 * n_gp), &u32t);
        let gp2 = select(self, in_regs.clone(), gp2, gp, &u32t);
        self.push_instr(Instr::Store { val: gp2, ptr: lp });
        let fp2 = bin(self, BinOp::Add, fp.clone(), Constant::int(16 * n_fp), &u32t);
        let fp2 = select(self, in_regs.clone(), fp2, fp, &u32t);
        self.push_instr(Instr::Store { val: fp2, ptr: fp_at });
        let ovf2 = select(self, in_regs, ovf.clone(), ovf_next, &vp);
        self.push_instr(Instr::Store { val: ovf2, ptr: ovf_at });
        self.val_types.insert(slot.0, ty);
        Ok(Val::Local(slot))
    }

    /// The function-pointer type of a lambda (sic.md §"Lambdas"): its parameter
    /// types plus a return type that is explicit (`-> T`) or inferred from the body.
    pub(crate) fn lambda_fn_type(&mut self, params: &[ast::Param],
        ret: &Option<ast::QualType>, body: &[ast::Stmt]) -> Result<FunctionType> {
        let mut ir_params = Vec::new();
        for p in params {
            ir_params.push(super::types::lower_param_type(&p.ty, &self.lowerer.struct_types, self.lowerer.ptr_size)?);
        }
        let ir_ret = match ret {
            Some(r) => self.lower_type(r)?,
            None => self.lowerer.infer_body_return_type(body, params, &ir_params),
        };
        Ok(super::build_fn_sig(ir_ret, ir_params, false, self.lowerer.ptr_size))
    }

    /// The shape of a capturing closure (sic.md §"Lambdas"): each capture as
    /// `(name, value-type, by_ref)` (inferred in the *current* scope), the
    /// user-visible callable signature, the environment struct name/type, and the
    /// generated function's signature (its first parameter is the environment
    /// pointer). A by-value capture stores a copy; a by-reference (`@`/`@mut`)
    /// capture stores a pointer to the original. Scalar/pointer captures only.
    fn closure_shape(&mut self, captures: &[ast::LambdaCapture], params: &[ast::Param],
        ret: &Option<ast::QualType>, body: &[ast::Stmt], span: &crate::lexer::Span)
        -> Result<(Vec<(String, Type, bool, bool)>, FunctionType, String, FunctionType, Type)> {
        let mut caps: Vec<(String, Type, bool, bool)> = Vec::new();
        for c in captures {
            let id = Expr::new(ExprKind::Ident(c.name.clone()), span.clone());
            let ty = self.infer_expr_type(&id).map_err(|_| CompileError::at(
                format!("cannot capture `{}` — not visible in this scope", c.name),
                span.file.clone(), span.line, span.col))?;
            // A `weak` capture (sic.md §"Weak") holds a container without owning it —
            // stored by value (the handle) but weak-counted, so a closure kept inside
            // the very container it captures does not form an ownership cycle. Only
            // the reference-counted containers can be captured weakly.
            if c.weak && !(super::types::is_list(&ty) || super::types::is_dict(&ty)
                || super::types::is_set(&ty)) {
                return Err(CompileError::at(
                    format!("`weak` capture of `{}` requires a list/dict/set", c.name),
                    span.file.clone(), span.line, span.col));
            }
            // A scalar/pointer captures by value (a cheap copy). A refcounted value
            // (`string`, `tuple`, closure) is captured by value too but *retained*,
            // so its lifetime is bound to the closure (see `lower_lambda`). Any other
            // larger value (plain struct, …) captures by reference to avoid a copy.
            // An explicit `@`/`@mut` always captures by reference.
            let scalar = matches!(ty, Type::Int { .. } | Type::Bool
                | Type::Float32 | Type::Float64 | Type::Float80 | Type::Pointer(_));
            let retained = super::types::is_sic_string(&ty) || super::types::is_tuple(&ty)
                || super::types::is_closure(&ty);
            let by_ref = !c.weak && (c.by_ref || (!scalar && !retained));
            caps.push((c.name.clone(), ty, by_ref, c.weak));
        }
        // Environment field types: a by-reference capture is stored as a pointer; a
        // weak or by-value capture stores its value type (a container handle for a
        // weak one).
        let cap_fields: Vec<(String, Type)> = caps.iter().map(|(n, t, by_ref, _)|
            (n.clone(), if *by_ref { Type::Pointer(Box::new(t.clone())) } else { t.clone() })).collect();
        // The user-visible signature, with captures (as their value type) in scope
        // for return-type inference.
        let extra: Vec<(String, Type)> = caps.iter().map(|(n, t, _, _)| (n.clone(), t.clone())).collect();
        let mut ir_params = Vec::new();
        for p in params {
            ir_params.push(super::types::lower_param_type(&p.ty, &self.lowerer.struct_types, self.lowerer.ptr_size)?);
        }
        let ir_ret = match ret {
            Some(r) => self.lower_type(r)?,
            None => self.lowerer.infer_body_return_type_ext(body, params, &ir_params, &extra),
        };
        let user_sig = super::build_fn_sig(ir_ret, ir_params, false, self.lowerer.ptr_size);
        let env_name = super::types::closure_env_name(&user_sig, &cap_fields);
        // The generated function takes the environment pointer as a hidden first
        // parameter; an opaque pointer to the named struct avoids a self-cycle.
        let env_opaque = Type::Pointer(Box::new(Type::Struct(
            sic_ir::StructType::plain(Some(env_name.clone()), vec![], false))));
        let mut code_params = vec![env_opaque];
        code_params.extend(user_sig.params.clone());
        let code_fn_ty = FunctionType { cc: Default::default(), ret: user_sig.ret.clone(), params: code_params, variadic: false };
        let env_ty = super::types::closure_env_type(&env_name, &code_fn_ty, &cap_fields, self.lowerer.ptr_size);
        Ok((caps, user_sig, env_name, code_fn_ty, env_ty))
    }

    /// The value type of a lambda expression: a plain function pointer when
    /// captureless, or a closure (environment pointer) when it captures.
    pub(crate) fn lambda_value_type(&mut self, captures: &[ast::LambdaCapture],
        params: &[ast::Param], ret: &Option<ast::QualType>, body: &[ast::Stmt],
        span: &crate::lexer::Span) -> Result<Type> {
        if captures.is_empty() {
            let sig = self.lambda_fn_type(params, ret, body)?;
            return Ok(Type::Pointer(Box::new(Type::Function(Box::new(sig)))));
        }
        let (_, _, _, _, env_ty) = self.closure_shape(captures, params, ret, body, span)?;
        Ok(Type::Pointer(Box::new(env_ty)))
    }

    /// Lower a lambda (sic.md §"Lambdas"): lift its body to a synthetic top-level
    /// function. Captureless → the function's pointer; capturing → a heap
    /// environment holding the code pointer plus the captured values (a closure).
    fn lower_lambda(&mut self, captures: &[ast::LambdaCapture], params: &[ast::Param],
        ret: &Option<ast::QualType>, body: &[ast::Stmt], span: &crate::lexer::Span) -> Result<Val> {
        // An inferred result: what the `Fn` it becomes returns, if it is one.
        let wanted = self.expected_ty.as_ref().filter(|t| ret.is_none() && super::types::is_closure(t))
            .and_then(|t| self.closure_signature(t))
            .map(|(r, _)| ast::QualType::new(ast::AstType::Lowered(r)));
        let ret = &ret.clone().or(wanted);
        let ret_qt = ret.clone().unwrap_or_else(|| ast::QualType::new(ast::AstType::Auto));
        // Captureless: normally a plain function pointer (zero runtime). But when the
        // context wants a closure (`Fn<…>`), box it into a closure environment (with
        // no captures) so it is uniform with capturing closures at that boundary.
        let want_closure = matches!(&self.expected_ty, Some(t) if super::types::is_closure(t));
        if captures.is_empty() && !want_closure {
            let n = self.lowerer.lambda_counter;
            self.lowerer.lambda_counter += 1;
            let name = format!("__sic_lambda_{}", n);
            self.lowerer.lower_function(&name, &ret_qt, params, false, body,
                &Some(ast::StorageClass::Static), false, None, false)?;
            let fref = self.lowerer.module.func_ref_by_name(&name).ok_or_else(||
                CompileError::new("internal: lambda function was not registered".to_string()))?;
            return Ok(Val::Func(fref));
        }

        // Capturing: build the environment struct + a function taking the env as a
        // hidden first parameter (`__self`), with the captures loaded from it.
        let (caps, _user_sig, env_name, _code_fn_ty, env_ty) =
            self.closure_shape(captures, params, ret, body, span)?;
        self.lowerer.struct_types.insert(env_name.clone(), env_ty.clone());
        // A `weak` capture becomes a weak field of the environment struct, so that
        // `name.get` inside the body upgrades it through the ordinary weak-field path.
        let weak_caps: Vec<(String, Type)> = caps.iter()
            .filter(|(_, _, _, weak)| *weak).map(|(cn, ty, _, _)| (cn.clone(), ty.clone())).collect();
        if !weak_caps.is_empty() {
            self.lowerer.struct_weak_fields.insert(env_name.clone(), weak_caps);
        }

        let n = self.lowerer.lambda_counter;
        self.lowerer.lambda_counter += 1;
        let fn_name = format!("__sic_lambda_{}", n);
        let self_param = ast::Param {
            name: Some("__self".to_string()),
            ty: ast::QualType::new(ast::AstType::Pointer {
                base: Box::new(ast::QualType::new(ast::AstType::Named(env_name.clone()))),
                quals: vec![],
            }),
            default: None,
            span: span.clone(),
        };
        let mut fn_params = vec![self_param];
        fn_params.extend(params.iter().cloned());

        // Per-capture mode. A `retained` capture (string/tuple/closure/container) is
        // stored by value and reference-counted so its lifetime is bound to the
        // closure — it stays alive as long as the closure and is released with it.
        let cap_retained = |ty: &Type| super::types::is_sic_string(ty) || super::types::is_tuple(ty)
            || super::types::is_closure(ty) || super::types::is_list(ty)
            || super::types::is_dict(ty) || super::types::is_set(ty);

        // Build the generated body: a by-reference capture rewrites uses of the name
        // to `*(__self->name)`; a retained capture to `__self->name` (the value lives
        // in the env, no local copy that would double-release); a plain by-value
        // scalar prepends `auto name = __self->name;` (a private copy).
        let mut user_body: Vec<ast::Stmt> = body.to_vec();
        for (cn, ty, by_ref, weak) in &caps {
            if *by_ref || *weak || cap_retained(ty) {
                for s in &mut user_body { rewrite_capture_ref(s, cn, *by_ref); }
            }
        }
        let mut fn_body: Vec<ast::Stmt> = Vec::with_capacity(caps.len() + user_body.len());
        for (cn, ty, by_ref, weak) in &caps {
            if *by_ref || *weak || cap_retained(ty) { continue; }
            let init = ast::Initializer::Expr(Expr::new(ExprKind::Arrow {
                base: Box::new(Expr::new(ExprKind::Ident("__self".to_string()), span.clone())),
                name: cn.clone(),
            }, span.clone()));
            let auto_qt = ast::QualType {
                ty: ast::AstType::Int { signed: true }, qualifiers: vec![],
                storage: Some(ast::StorageClass::Auto),
            };
            fn_body.push(ast::Stmt::Decl(ast::Decl::Var {
                base_ty: auto_qt.clone(),
                declarators: vec![ast::Declarator {
                    name: cn.clone(), ty: auto_qt, init: Some(init), cleanup: None, align: None, align_expr: None, unused: false, section: None, reg: None, span: span.clone(),
                }],
                weak: false, thread_local: false, span: span.clone(),
            }));
        }
        fn_body.extend(user_body);
        self.lowerer.lower_function(&fn_name, &ret_qt, &fn_params, false, &fn_body,
            &Some(ast::StorageClass::Static), false, None, false)?;
        let code_fref = self.lowerer.module.func_ref_by_name(&fn_name).ok_or_else(||
            CompileError::new("internal: closure function was not registered".to_string()))?;

        // The retained captures (with their env-field types) get released by the
        // environment's destructor; the weak ones get weak-released there.
        let retained: Vec<(String, Type)> = caps.iter()
            .filter(|(_, ty, by_ref, weak)| !*by_ref && !*weak && cap_retained(ty))
            .map(|(cn, ty, _, _)| (cn.clone(), ty.clone())).collect();
        let weak_release: Vec<(String, Type)> = caps.iter()
            .filter(|(_, _, _, weak)| *weak)
            .map(|(cn, ty, _, _)| (cn.clone(), ty.clone())).collect();
        let dtor = self.lowerer.ensure_closure_dtor(&env_ty, &retained, &weak_release);

        // Allocate the environment; store the code pointer, the destructor pointer,
        // and the captures. A by-reference capture stores the address; any other
        // stores the value, and a retained one is additionally reference-counted.
        let env_ptr = self.emit_rc_alloc(&env_ty)?;
        let code_lv = self.field_ptr_from(LValue::plain(env_ptr.clone(), env_ty.clone()), "__code", false, span)?;
        self.store_lvalue(&code_lv, Val::Func(code_fref))?;
        let dtor_lv = self.field_ptr_from(LValue::plain(env_ptr.clone(), env_ty.clone()), "__dtor", false, span)?;
        let dtor_val = match dtor { Some(fr) => Val::Func(fr), None => self.coerce(Constant::zero(), &Type::void_ptr())? };
        self.store_lvalue(&dtor_lv, dtor_val)?;
        for (cn, ty, by_ref, weak) in &caps {
            let id = Expr::new(ExprKind::Ident(cn.clone()), span.clone());
            let fld = self.field_ptr_from(LValue::plain(env_ptr.clone(), env_ty.clone()), cn, false, span)?;
            if !*by_ref && matches!(ty, Type::Struct(_) | Type::Union(_)) {
                // A by-value aggregate (e.g. `string`) is copied field-for-field.
                let src = self.lower_aggregate_ptr(&id)?;
                let size = ty.size_of(self.ptr_size());
                let align = ty.align_of(self.ptr_size());
                self.push_instr(Instr::MemCopy { dst: fld.ptr.clone(), src, size, align });
            } else {
                let v = if *by_ref { self.lower_lvalue(&id)?.ptr } else { self.lower_expr(&id)? };
                self.store_lvalue(&fld, v)?;
            }
            if *weak {
                // A weak capture takes a weak count only — it never keeps the
                // container alive (released via the env dtor's weak_release).
                let h = self.load_lvalue(&fld)?;
                self.container_weak_op(h, ty, true)?;
            } else if !*by_ref && cap_retained(ty) {
                // Retain the referent so it lives as long as the closure.
                if super::types::is_sic_string(ty) {
                    self.retain_string_at(&fld.ptr)?;
                } else if super::types::is_list(ty) || super::types::is_dict(ty) || super::types::is_set(ty) {
                    let h = self.load_lvalue(&fld)?;
                    self.container_retain(h, ty)?;
                } else {
                    let h = self.load_lvalue(&fld)?;
                    self.emit_rc_retain(h)?;
                }
            }
        }
        // Released at scope exit (or when the last owner drops it) via its dtor.
        self.register_closure_release(env_ptr.clone())?;
        Ok(env_ptr)
    }

    fn lower_binop(&mut self, op: BinOpKind, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        // sic shorthand context (sic.md §"Bitfields", §"Enums"): a bare member on
        // one side of `& | ^` or a comparison takes its type from the strict type
        // on the other side, or from the type the surrounding expression expects.
        // Taken here so the special operand paths below (string/bigint/…) start
        // clean; re-established just before the generic integer operands lower.
        let bf_incoming = std::mem::take(&mut self.bf_ctx);
        let bf_operand_ctx = self.binop_operand_ctx(op, lhs, rhs, bf_incoming);
        // Short-circuit for logical ops
        if op == BinOpKind::LogAnd || op == BinOpKind::LogOr {
            return self.lower_logical(op == BinOpKind::LogAnd, lhs, rhs);
        }

        // sic strict enum typing (sic.md §"Enums"): a payload-less enum has no
        // arithmetic — `e + 1` must be `(int)e + 1`. Comparisons are allowed.
        self.check_enum_arith(op, lhs, rhs)?;

        // sic bitfield typing (sic.md §"Bitfields"): only `& | ^` (+ `== !=`)
        // are allowed on a flag set — no arithmetic, shifts, or ordering.
        self.check_bitfield_arith(op, lhs, rhs)?;

        // sic array concatenation `a + b` (sic.md §"Arrays and lists"): two array
        // operands joined into a fresh array of the combined length. Checked
        // before the GCC vector path, which in sic would otherwise read `+` as an
        // element-wise op (the two share one IR array type). C is unaffected.
        if self.is_sic() && op == BinOpKind::Add {
            if let (Ok(Type::Array { .. }), Ok(Type::Array { .. })) =
                (self.infer_expr_type(lhs), self.infer_expr_type(rhs))
            {
                return self.lower_array_concat(lhs, rhs);
            }
        }

        // sic `u8char` (sic.md §"Integer sizes"): a code point participates in
        // comparisons/arithmetic through its `cp` value — extract it (u32) from
        // either operand and operate on the integers, so `c == 'A'` etc. are stable
        // (comparing the raw 4-byte struct is not).
        if self.is_sic() {
            let lu = matches!(self.infer_expr_type(lhs), Ok(t) if super::types::is_u8char(&t));
            let ru = matches!(self.infer_expr_type(rhs), Ok(t) if super::types::is_u8char(&t));
            if lu || ru {
                let l = if lu { self.u8char_cp(lhs)? } else { self.lower_expr(lhs)? };
                let r = if ru { self.u8char_cp(rhs)? } else { self.lower_expr(rhs)? };
                return self.emit_binop(op, l, r);
            }
        }

        if !self.is_sic() && matches!(op, BinOpKind::Add | BinOpKind::Sub) {
            if let Some(v) = self.lower_pointer_to_array_arith(op, lhs, rhs)? { return Ok(v); }
        }

        // GCC vector extension: when both operands are vector (array) types an
        // arithmetic/bitwise/comparison operator is element-wise, not scalar.
        // An operand declared as a C array decays to a pointer instead
        // (`__stop_x - __start_x` is a pointer difference): vectors and arrays
        // share the IR type, so the declaration decides.
        if !matches!(op, BinOpKind::LogAnd | BinOpKind::LogOr)
            && !self.is_c_array_object(lhs) && !self.is_c_array_object(rhs)
        {
            if let (Ok(lt @ Type::Array { .. }), Ok(Type::Array { .. })) =
                (self.infer_expr_type(lhs), self.infer_expr_type(rhs))
            {
                return self.lower_vector_binop(op, lhs, rhs, lt);
            }
        }

        // sic string concatenation `a + b` (sic.md §"Built-in string"): build a
        // fresh joined string only when BOTH sides are string-ish — a native
        // `string`, a string literal, or a C string (`char*`/`char[]`). A string
        // literal (now a `string`) plus an integer — `"abc" + 1` — is pointer
        // arithmetic, not concat, so a non-stringy operand disables concat.
        if self.is_sic() && op == BinOpKind::Add {
            let stringish = |this: &mut Self, e: &Expr| -> bool {
                if matches!(&e.kind, ExprKind::StringLit(_)) { return true; }
                match this.infer_expr_type(e) {
                    Ok(t) => super::types::is_sic_string(&t)
                        || matches!(&t, Type::Pointer(i) if matches!(i.as_ref(), Type::Int { bits: 8, .. }))
                        || matches!(&t, Type::Array { elem, .. } if matches!(elem.as_ref(), Type::Int { bits: 8, .. })),
                    Err(_) => false,
                }
            };
            if stringish(self, lhs) && stringish(self, rhs) {
                return self.lower_string_concat(lhs, rhs);
            }
            // `string + int` is a cheap view offset — `s + n` ≡ `s[n:]` (drop the
            // first n bytes): `"hello" + 1` → "ello", `"hello" + 5` → "". A native
            // `string` or string literal on the left with an integer on the right;
            // a real `char*` keeps C pointer arithmetic. For a literal + constant
            // offset the bounds are checked at compile time (sic.md §"Strings").
            let lhs_is_string = matches!(&lhs.kind, ExprKind::StringLit(_)) || self.is_string_operand(lhs);
            let rhs_is_int = matches!(self.infer_expr_type(rhs),
                Ok(Type::Int { .. }) | Ok(Type::Bool));
            if lhs_is_string && rhs_is_int {
                if let ExprKind::StringLit(s) = &lhs.kind {
                    if let Ok(off) = crate::lower::eval_const_expr(rhs, &self.lowerer.enum_consts) {
                        if off < 0 || off as usize > s.len() {
                            return Err(CompileError::at(
                                format!("offset {} is out of bounds for a string of length {}", off, s.len()),
                                rhs.span.file.clone(), rhs.span.line, rhs.span.col));
                        }
                    }
                }
                // `char*` target ("if char* detected, don't use string") → plain
                // pointer arithmetic on the bytes; otherwise a `string` view.
                if self.expected_is_char_ptr() {
                    return self.lower_string_offset_cptr(lhs, rhs);
                }
                return self.lower_slice(lhs, Some(rhs), None);
            }
        }

        // sic RTTI type comparison `type(x) == i64` (sic.md §"RTTI"): compare the
        // records' `id` fields, so equality is correct even across TUs (records for
        // the same type may have different addresses).
        if self.is_sic() && matches!(op, BinOpKind::Eq | BinOpKind::Ne)
            && (matches!(self.infer_expr_type(lhs), Ok(t) if super::types::is_type_info(&t))
                || matches!(self.infer_expr_type(rhs), Ok(t) if super::types::is_type_info(&t)))
        {
            return self.lower_type_compare(op, lhs, rhs);
        }

        // sic native string comparison `a == b` / `a != b` (sic.md §"Built-in
        // string"): compare bytes directly (no `.str`, no copy). Triggered when a
        // real `string`/slice is on either side; the other side may be a literal.
        if self.is_sic() && matches!(op, BinOpKind::Eq | BinOpKind::Ne)
            && (self.is_string_operand(lhs) || self.is_string_operand(rhs))
        {
            return self.lower_string_compare(op, lhs, rhs);
        }

        // sic tagged-enum equality `a == b` / `a != b` (sic.md §"Match"): compare the
        // discriminant TAGS, so `status == Enum::Variant` tests the variant. (Without
        // this the two `{tag,union}` temporaries compare by address — always unequal.
        // Payload equality is not implied; use `match` to inspect a payload.)
        if self.is_sic() && matches!(op, BinOpKind::Eq | BinOpKind::Ne)
            && (matches!(self.infer_expr_type(lhs), Ok(t) if self.is_tagged_enum_struct(&t))
                || matches!(self.infer_expr_type(rhs), Ok(t) if self.is_tagged_enum_struct(&t)))
        {
            // A bare variant name on either side (`res != FileStatus::Read`) is
            // just that variant's TAG — even for a payload variant, which could
            // not be constructed without its value. Compares the variant only.
            let lty = self.infer_expr_type(lhs).ok();
            let rty = self.infer_expr_type(rhs).ok();
            let lt = match self.bare_variant_tag(lhs, rty.as_ref()) { Some(t) => Constant::int(t), None => self.enum_operand_tag(lhs)? };
            let rt = match self.bare_variant_tag(rhs, lty.as_ref()) { Some(t) => Constant::int(t), None => self.enum_operand_tag(rhs)? };
            let dest = self.alloc_val();
            let cmp = if op == BinOpKind::Eq { CmpOp::IEq } else { CmpOp::INe };
            self.push_instr(Instr::Cmp { dest, op: cmp, lhs: lt, rhs: rt, ty: Type::i32() });
            self.val_types.insert(dest.0, Type::Bool);
            return Ok(Val::Local(dest));
        }

        // sic `bigint` arithmetic / comparison (sic.md §"Integer sizes"): if either
        // side is a bigint, the op runs through the arbitrary-precision runtime.
        if self.is_sic() && (self.is_bigint_operand(lhs) || self.is_bigint_operand(rhs)) {
            use BinOpKind::*;
            match op {
                Add | Sub | Mul | Div | Rem | BitAnd | BitOr | BitXor | Shl | Shr =>
                    return self.lower_bigint_binop(op, lhs, rhs),
                Eq | Ne | Lt | Le | Gt | Ge => return self.lower_bigint_cmp(op, lhs, rhs),
                _ => {}
            }
        }

        // sic `fixed` arithmetic / comparison (sic.md §"Built-in fixed point"): a
        // fixed operand routes through the EXACT rational ops (num/den, no scale). A
        // bare decimal literal alone stays a `double`; it only becomes fixed when
        // paired with a real `fixed` operand.
        if self.is_sic() {
            let fl = self.is_fixed_typed(lhs);
            let fr = self.is_fixed_typed(rhs);
            if fl || fr {
                use BinOpKind::*;
                match op {
                    Add | Sub | Mul | Div | Rem => return self.lower_fixed_binop(op, lhs, rhs),
                    Eq | Ne | Lt | Le | Gt | Ge => return self.lower_fixed_cmp(op, lhs, rhs),
                    _ => {}
                }
            }
        }

        self.bf_ctx = bf_operand_ctx.clone();
        let l = self.lower_expr(lhs)?;
        self.bf_ctx = bf_operand_ctx;
        let r = self.lower_expr(rhs)?;
        self.emit_binop(op, l, r)
    }

    // ─── bigint (sic.md §"Integer sizes") ──────────────────────────────────────

    /// Emit a call to a bigint runtime function (defined by the prepended
    /// runtime). Returns its result value.
    pub(crate) fn emit_bigint_call(&mut self, name: &str, args: Vec<Val>, ret: Type) -> Result<Val> {
        let fref = self.lowerer.module.func_ref_by_name(name).ok_or_else(|| CompileError::new(
            format!("internal: bigint runtime function '{}' not found", name)))?;
        if ret == Type::Void {
            self.push_instr(Instr::Call { dest: None, func: fref, args, ret_ty: Type::Void });
            return Ok(Constant::zero());
        }
        let dest = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(dest), func: fref, args, ret_ty: ret.clone() });
        self.val_types.insert(dest.0, ret);
        Ok(Val::Local(dest))
    }

    // ─── sic `dict` (sic.md §"Dict") ─────────────────────────────────────────

    /// Widen a scalar value to a 64-bit slot for the dict runtime.
    fn dict_scalar_to_u64(&mut self, v: Val) -> Val {
        let ty = self.val_type(&v);
        let op = match &ty {
            Type::Int { bits: 64, .. } | Type::Pointer(_) if matches!(ty, Type::Pointer(_)) => CastOp::BitCast,
            Type::Int { bits: 64, .. } => return v,
            Type::Int { signed: true, .. } => CastOp::SExt,
            Type::Int { .. } | Type::Bool => CastOp::ZExt,
            Type::Pointer(_) => CastOp::BitCast,
            _ => return v,
        };
        let d = self.alloc_val();
        self.push_instr(Instr::Cast { dest: d, op, val: v, to_ty: Type::u64() });
        self.val_types.insert(d.0, Type::u64());
        Val::Local(d)
    }

    /// Box a dict key expression into the runtime's `(kind, a, b)` tagged form:
    /// kind 1 = integer (`a` = value), 2 = string (`a` = bytes, `b` = length),
    /// 3 = pointer. String keys (sic `string` or `char*`) hash/compare by bytes.
    fn dict_key_box(&mut self, key: &Expr, _sp: &crate::lexer::Span) -> Result<(Val, Val, Val)> {
        let kty = self.infer_expr_type(key)?;
        let zero = Constant::uint(0);
        // A string key (sic `string` or `char*`) hashes/compares by its bytes.
        let is_str = super::types::is_sic_string(&kty)
            || matches!(&kty, Type::Pointer(inner) if matches!(inner.as_ref(), Type::Int { bits: 8, .. }))
            || matches!(&kty, Type::Array { elem, .. } if matches!(elem.as_ref(), Type::Int { bits: 8, .. }));
        if is_str {
            let (data, size) = self.string_operand_parts(key)?;
            let a = self.dict_scalar_to_u64(data);
            let b = self.dict_scalar_to_u64(size);
            Ok((Constant::int(2), a, b))
        } else {
            let kval = self.lower_expr(key)?;
            let kind = if matches!(self.val_type(&kval), Type::Pointer(_)) { 3 } else { 1 };
            let a = self.dict_scalar_to_u64(kval);
            let _ = zero;
            Ok((Constant::int(kind), a, Constant::uint(0)))
        }
    }

    /// Load the `dict` handle from a base value that is either a dict or a pointer to
    /// one (so both `dict d` and `dict *p` work as subscript bases).
    fn dict_handle(&mut self, base: &Expr) -> Result<Val> {
        let v = self.lower_expr(base)?;
        let ty = self.val_type(&v);
        if super::types::is_dict(&ty) {
            Ok(v)
        } else if matches!(&ty, Type::Pointer(inner) if super::types::is_dict(inner)) {
            let d = self.alloc_val();
            let inner = match ty { Type::Pointer(i) => *i, _ => unreachable!() };
            self.push_instr(Instr::Load { dest: d, ptr: v, ty: inner.clone() });
            self.val_types.insert(d.0, inner);
            Ok(Val::Local(d))
        } else {
            Ok(v)
        }
    }

    /// Resolve a `__sic_dict_*` runtime function, declaring it as an extern if it is
    /// not already present. The definition comes from the prepended dict runtime (when
    /// this unit uses `dict`) or from an imported module's object (e.g. `libstd`,
    /// which now uses `va_dict`) — the weak copies dedupe at link.
    /// Resolve a `__sic_tuple_*` runtime accessor (tuple_runtime.c), declaring it.
    pub(crate) fn tuple_runtime_fn(&mut self, name: &str) -> FuncRef {
        if let Some(fr) = self.lowerer.module.func_ref_by_name(name) { return fr; }
        let u64t = Type::u64();
        let ptr = Type::void_ptr();
        let (params, ret): (Vec<Type>, Type) = match name {
            "__sic_tuple_get_any" => (vec![ptr.clone(), u64t.clone(), ptr.clone(), ptr.clone()], Type::Void),
            "__sic_tuple_expect" => (vec![ptr.clone(), ptr.clone(), u64t.clone()], Type::Void),
            "__sic_tuple_arity" => (vec![ptr.clone(), u64t.clone()], Type::Void),
            "__sic_tuple_check_shape" => (vec![ptr.clone(), ptr.clone()], Type::Void),
            _ => (vec![ptr.clone(), u64t.clone(), ptr.clone()], ptr.clone()), // __sic_tuple_elem
        };
        self.lowerer.module.add_extern(ExternFunc { name: name.to_string(), sig: FunctionType { cc: Default::default(), ret, params, variadic: false } })
    }

    pub(crate) fn dict_runtime_fn(&mut self, name: &str) -> FuncRef {
        if let Some(fr) = self.lowerer.module.func_ref_by_name(name) { return fr; }
        let u64t = Type::u64();
        let ptr = Type::void_ptr();
        let u64p = Type::Pointer(Box::new(u64t.clone()));
        let i32t = Type::i32();
        let (params, ret): (Vec<Type>, Type) = match name {
            "__sic_dict_new" => (vec![], ptr.clone()),
            "__sic_dict_set" => (vec![ptr.clone(), i32t.clone(), u64t.clone(), u64t.clone(), u64t.clone(), u64t.clone(), i32t.clone()], Type::Void),
            "__sic_dict_get" => (vec![ptr.clone(), i32t.clone(), u64t.clone(), u64t.clone(), u64p.clone(), u64p], i32t.clone()),
            "__sic_dict_del" => (vec![ptr.clone(), i32t.clone(), u64t.clone(), u64t.clone()], i32t.clone()),
            "__sic_dict_free" | "__sic_dict_retain"
            | "__sic_dict_weak_retain" | "__sic_dict_weak_release" => (vec![ptr.clone()], Type::Void),
            "__sic_dict_upgrade" => (vec![ptr.clone()], ptr.clone()),
            "__sic_dict_len" => (vec![ptr.clone()], u64t),
            // `.keys`/`.values` (sic.md §"Iterators"): dict → fresh `list` handle.
            "__sic_dict_values" | "__sic_dict_keys_scalar" | "__sic_dict_keys_string"
                => (vec![ptr.clone()], ptr.clone()),
            _ => (vec![], Type::Void),
        };
        let sig = super::build_fn_sig(ret, params, false, self.ptr_size());
        self.lowerer.module.add_extern(sic_ir::ExternFunc { name: name.to_string(), sig })
    }

    // ─── sic `async` / `await` (sic.md §"Async") ─────────────────────────────

    /// Resolve a `__sic_task_*` runtime function, declaring it as an extern if absent
    /// (the definition comes from the prepended task runtime).
    pub(crate) fn task_runtime_fn(&mut self, name: &str) -> FuncRef {
        if let Some(fr) = self.lowerer.module.func_ref_by_name(name) { return fr; }
        let ptr = Type::void_ptr();
        let (params, ret): (Vec<Type>, Type) = match name {
            "__sic_task_spawn" => (vec![ptr.clone(), ptr.clone(), ptr.clone(), Type::u64()], ptr),
            "__sic_task_await_take" => (vec![ptr.clone(), ptr.clone(), Type::Pointer(Box::new(Type::i32()))], ptr),
            _ => (vec![], Type::Void),
        };
        let sig = super::build_fn_sig(ret, params, false, self.ptr_size());
        self.lowerer.module.add_extern(sic_ir::ExternFunc { name: name.to_string(), sig })
    }

    /// The body of an async function's spawner (`lower_async_function`): copy
    /// the arguments into a new frame, start a task running `f$run` on it, and
    /// give its `Task` handle.
    pub(crate) fn lower_async_spawn(&mut self, sp: &crate::lexer::Span) -> Result<Val> {
        let Some(a) = self.async_spawn.clone() else {
            return Err(CompileError::at("`__sic_async_spawn` is the compiler's".to_string(),
                sp.file.clone(), sp.line, sp.col));
        };
        let ps = self.ptr_size();
        let frame = self.emit_calloc(Constant::uint(a.frame_ty.size_of(ps).max(1)))?;
        for (i, (pname, pty)) in a.params.iter().enumerate() {
            let src = self.lower_lvalue(&Expr::new(ExprKind::Ident(pname.clone()), sp.clone()))?.ptr;
            let dst = self.field_ptr_from(LValue::plain(frame.clone(), a.frame_ty.clone()), &format!("p{}", i), false, sp)?.ptr;
            if matches!(pty, Type::Struct(_) | Type::Union(_) | Type::Array { .. }) {
                self.share_counted_at(&src, pty)?;
                self.push_instr(Instr::MemCopy { dst: dst.clone(), src, size: pty.size_of(ps), align: pty.align_of(ps) });
            } else {
                let v = self.alloc_val();
                self.push_instr(Instr::Load { dest: v, ptr: src, ty: pty.clone() });
                self.push_instr(Instr::Store { val: Val::Local(v), ptr: dst.clone() });
            }
            self.retain_managed_at(dst, pty)?;
        }
        let run = self.lowerer.module.func_ref_by_name(&a.runner).ok_or_else(|| CompileError::new(
            format!("no task runner `{}`", a.runner)))?;
        let rdrop = match &a.rdrop {
            Some(n) => Val::Func(self.lowerer.module.func_ref_by_name(n).ok_or_else(|| CompileError::new(
                format!("no task result destructor `{}`", n)))?),
            None => Constant::null(),
        };
        let size = match a.elem { Type::Void => 0, ref t => t.size_of(ps) };
        let f = self.task_runtime_fn("__sic_task_spawn");
        let h = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(h), func: f,
            args: vec![Val::Func(run), frame, rdrop, Constant::uint(size)], ret_ty: Type::void_ptr() });
        // The handle: the task, and no count yet (one owner).
        let tt = self.lowerer.task_of(&a.elem);
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: tt.clone(), align: None });
        let hp = self.field_ptr_from(LValue::plain(Val::Local(slot), tt.clone()), "h", false, sp)?;
        self.store_lvalue(&hp, Val::Local(h))?;
        let rcp = self.field_ptr_from(LValue::plain(Val::Local(slot), tt.clone()), crate::ast::STRUCT_RC_FIELD, false, sp)?;
        self.push_instr(Instr::Store { val: Val::Const(Constant::Null), ptr: rcp.ptr });
        self.val_types.insert(slot.0, tt.clone());
        self.register_struct_temp(&Val::Local(slot), &tt);
        Ok(Val::Local(slot))
    }

    /// The result type of `await t`, `t` of type `tt` (a `Task<T>`): `T` with
    /// its layout (the task's name carries it opaque), or None for a non-task.
    pub(crate) fn awaited_type(&self, tt: &Type) -> Option<Type> {
        if !super::types::is_task(tt) { return None; }
        let e = super::types::task_elem(tt, self.ptr_size());
        Some(match &e {
            // An `Fn<…>` closure is a pointer to its header struct.
            Type::Pointer(inner) => Type::Pointer(Box::new(super::types::resolve_aggregate(inner, &self.lowerer.struct_types))),
            _ => super::types::resolve_aggregate(&e, &self.lowerer.struct_types),
        })
    }

    /// `await task` (`__sic_await(task)`): a call of the generated
    /// `T __sic_await_<T>(handle, count)` (`Lowerer::await_fn`), which runs the
    /// tasks until this one is done and gives its result, owned, as any
    /// function's result is. A task that is a temporary (`await f(x)`) and has
    /// no copies gives its result up (moved); one that is kept gives a copy.
    pub(crate) fn lower_await_call(&mut self, args: &[Expr], sp: &crate::lexer::Span) -> Result<Val> {
        let err = |m: &str| CompileError::at(m.to_string(), sp.file.clone(), sp.line, sp.col);
        let [task] = args else { return Err(err("`await` takes one task")) };
        let tt = self.infer_expr_type(task)?;
        let Some(elem) = self.awaited_type(&tt) else {
            return Err(CompileError::at(
                "`await` expects a `Task<T>` (the result of an async call)".to_string(),
                task.span.file.clone(), task.span.line, task.span.col));
        };
        let fname = self.lowerer.await_fn(&elem)?;
        let tp = self.lower_aggregate_ptr(task)?;
        let h = self.field_ptr_from(LValue::plain(tp.clone(), tt.clone()), "h", false, sp)?;
        let h = self.load_lvalue(&h)?;
        // The count: a kept handle passes a non-null marker (copy), a temporary
        // its own count, null when it has no copies (move).
        let movable = self.is_owned_temporary(task);
        let rc = if movable {
            let rcp = self.field_ptr_from(LValue::plain(tp, tt.clone()), crate::ast::STRUCT_RC_FIELD, false, sp)?;
            let v = self.alloc_val();
            self.push_instr(Instr::Load { dest: v, ptr: rcp.ptr, ty: Type::void_ptr() });
            Val::Local(v)
        } else {
            let v = self.alloc_val();
            self.push_instr(Instr::Cast { dest: v, op: CastOp::IntToPtr, val: Constant::uint(1), to_ty: Type::void_ptr() });
            Val::Local(v)
        };
        // Hidden locals for the two words, so the call is an ordinary one.
        let mut names = Vec::new();
        for (i, v) in [h, rc].into_iter().enumerate() {
            let slot = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: slot, ty: Type::void_ptr(), align: None });
            let v = self.coerce(v, &Type::void_ptr())?;
            self.push_instr(Instr::Store { val: v, ptr: Val::Local(slot) });
            let n = format!("__sic_await{}_{}", slot.0, i);
            self.define_local(n.clone(), Type::void_ptr(), slot);
            names.push(Expr::new(ExprKind::Ident(n), sp.clone()));
        }
        let callee = Expr::new(ExprKind::Ident(fname), sp.clone());
        self.lower_call(&callee, &names, sp)
    }

    // ─── sic `list` (sic.md §"List") ─────────────────────────────────────────

    /// Resolve a `__sic_vec_*` runtime function, declaring it as an extern if absent.
    pub(crate) fn list_runtime_fn(&mut self, name: &str) -> FuncRef {
        if let Some(fr) = self.lowerer.module.func_ref_by_name(name) { return fr; }
        let u64t = Type::u64();
        let ptr = Type::void_ptr();
        let u64p = Type::Pointer(Box::new(u64t.clone()));
        let i32t = Type::i32();
        let _ = (&u64p, &i32t);
        let (params, ret): (Vec<Type>, Type) = match name {
            "__sic_vec_new" => (vec![u64t, ptr.clone()], ptr),
            "__sic_vec_append" | "__sic_vec_upgrade" | "__sic_vec_keys" => (vec![ptr.clone()], ptr),
            "__sic_vec_len" => (vec![ptr], u64t),
            "__sic_vec_free" | "__sic_vec_retain" | "__sic_vec_take_last" | "__sic_vec_drop_last"
            | "__sic_vec_weak_retain" | "__sic_vec_weak_release" => (vec![ptr.clone()], Type::Void),
            "__sic_vec_changed" => (vec![], Type::Void),
            "__sic_any_to_elem" => (vec![ptr.clone(), ptr.clone(), ptr.clone()], Type::Void),
            _ => (vec![], Type::Void),
        };
        let sig = super::build_fn_sig(ret, params, false, self.ptr_size());
        self.lowerer.module.add_extern(sic_ir::ExternFunc { name: name.to_string(), sig })
    }

    /// Whether `e` is a list element, or a part of one (`l[i].f`, `l[i].a[2]`).
    pub(crate) fn is_in_list_elem(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Index { base, .. } => {
                matches!(self.infer_expr_type(base), Ok(t) if super::types::is_list(&t)
                    || matches!(&t, Type::Pointer(i) if super::types::is_list(i)))
                    || self.is_in_list_elem(base)
            }
            ExprKind::Field { base, .. } => self.is_in_list_elem(base),
            _ => false,
        }
    }

    /// The element type of a `list` (or a pointer to one) type.
    fn list_elem_of_ty(&self, t: &Type) -> Type {
        let t = match t { Type::Pointer(i) if super::types::is_list(i) => (**i).clone(), _ => t.clone() };
        super::types::resolve_aggregate(&super::types::list_elem(&t, self.ptr_size()), &self.lowerer.struct_types)
    }

    /// The element type of a `list` subscript/method base.
    fn list_elem_of(&mut self, base: &Expr) -> Type {
        let t = self.infer_expr_type(base).ok();
        let t = t.map(|t| if let Type::Pointer(i) = &t {
            if super::types::is_list(i) { (**i).clone() } else { t.clone() }
        } else { t }).unwrap_or_else(super::types::any_type);
        super::types::resolve_aggregate(&super::types::list_elem(&t, self.ptr_size()), &self.lowerer.struct_types)
    }

    /// The `list` handle from a base that is a list or a pointer to one.
    /// A `list`/`dict`/`set` that no declaration created — a global, a field of
    /// a `new`ed / array-element / brace-initialized struct, zeroed memory — holds
    /// a NULL handle. Reads treat it as empty (the runtime is NULL-safe); a write
    /// creates the container in place first. Writing through it crashed
    /// (`list<i32> g; g.add(1);`, `H a[2]; a[1].xs.add(5);`).
    fn ensure_container_created(&mut self, base: &Expr, sp: &crate::lexer::Span) -> Result<()> {
        if !self.is_sic() || !side_effect_free(base) { return Ok(()); }
        let Ok(lv) = self.lower_lvalue(base) else { return Ok(()) };
        let ty = lv.ty.clone();
        let is_dict = super::types::is_dict(&ty) || super::types::is_set(&ty);
        if !is_dict && !super::types::is_list(&ty) { return Ok(()); }
        let h = self.alloc_val();
        self.push_instr(Instr::Load { dest: h, ptr: lv.ptr.clone(), ty: Type::void_ptr() });
        let is_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: Val::Local(h), rhs: Constant::zero(), ty: Type::void_ptr() });
        let create_bb = self.new_block_after_current();
        let done_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: create_bb, else_bb: done_bb });
        self.switch_to_block(create_bb);
        let fresh = if is_dict { self.lower_dict_new(&ty, sp)? } else { self.lower_list_new(&ty)? };
        let fresh = self.coerce(fresh, &Type::void_ptr())?;
        self.push_instr(Instr::Store { val: fresh, ptr: lv.ptr });
        self.set_terminator(Terminator::Jump(done_bb));
        self.switch_to_block(done_bb);
        Ok(())
    }

    fn list_handle(&mut self, base: &Expr) -> Result<Val> {
        let v = self.lower_expr(base)?;
        let ty = self.val_type(&v);
        if super::types::is_list(&ty) { return Ok(v); }
        if let Type::Pointer(inner) = ty {
            if super::types::is_list(&inner) {
                let d = self.alloc_val();
                self.push_instr(Instr::Load { dest: d, ptr: v, ty: (*inner).clone() });
                self.val_types.insert(d.0, *inner);
                return Ok(Val::Local(d));
            }
        }
        Ok(v)
    }

    /// `l.add(x)` / `l.push(x)` — append `x`.
    /// A tuple stored into a `list<tuple>` / `dict<K, tuple>` (sic.md §"Tuples"):
    /// a plain `tuple` element type of a container local takes the first stored
    /// tuple's shape (so `l[i][j]` is statically typed); a different shape later
    /// makes the local's elements dynamically typed (the function is lowered
    /// again). An explicitly typed `tuple<…>` element only takes that shape.
    fn container_tuple_shape(&mut self, base: &Expr, val: &Expr, is_dict: bool) -> Result<()> {
        let (k, elem) = if is_dict { self.dict_kv_of(base) } else { (Type::Void, self.list_elem_of(base)) };
        if !super::types::is_tuple(&elem) { return Ok(()); }
        let Ok(vt) = self.infer_expr_type(val) else { return Ok(()) };
        if !super::types::is_tuple(&vt) || vt == elem { return Ok(()); }
        let local = match &base.kind {
            ExprKind::Ident(n) => match self.lookup(n) {
                Some(super::func::LookupResult::Local(_, vid)) => Some((n.clone(), vid)),
                _ => None,
            },
            _ => None,
        };
        let Some((name, vid)) = local else {
            return self.check_tuple_shape(&elem, val, "stored as");
        };
        if self.tuple_local_forced_dynamic(&name) { return Ok(()); }
        if super::func::is_dynamic_tuple(&elem) {
            if !super::func::is_dynamic_tuple(&vt) && !self.refined_tuple_containers.contains(&vid) {
                let refined = if is_dict { super::types::dict_type(&k, &vt) } else { super::types::list_type(&vt) };
                self.refine_local_type(&name, refined);
                self.refined_tuple_containers.insert(vid);
            }
            return Ok(());
        }
        if self.refined_tuple_containers.contains(&vid) {
            self.force_tuple_local_dynamic(&name);
            return Ok(());
        }
        self.check_tuple_shape(&elem, val, "stored as")
    }

    pub(crate) fn lower_list_push(&mut self, base: &Expr, val: &Expr, sp: &crate::lexer::Span) -> Result<()> {
        self.check_closure_escape(val, "stored in a container")?;
        self.container_tuple_shape(base, val, false)?;
        let elem = self.list_elem_of(base);
        self.ensure_container_created(base, sp)?;
        let l = self.list_handle(base)?;
        let l = self.coerce(l, &Type::void_ptr())?;
        let a = self.list_append_slot(l, &elem)?;
        self.store_list_elem(a, &elem, base, val, sp, true)
    }

    /// The address of a new last element of list `l` (its handle, not NULL):
    /// inline while there is room (zeroed when the element type owns something:
    /// a value is stored into it as into a place), else `__sic_vec_append`.
    fn list_append_slot(&mut self, l: Val, elem: &Type) -> Result<Val> {
        let u64t = Type::u64();
        let field = |s: &mut Self, off: i64| -> Val {
            let p = s.alloc_val();
            s.push_instr(Instr::GetElemPtr { dest: p, base: l.clone(), index: Constant::int(off), elem_size: 1, result_ty: Type::char_ptr() });
            Val::Local(p)
        };
        let lenp = field(self, 8);
        let capp = field(self, 16);
        let len = self.alloc_val();
        self.push_instr(Instr::Load { dest: len, ptr: lenp.clone(), ty: u64t.clone() });
        self.val_types.insert(len.0, u64t.clone());
        let cap = self.alloc_val();
        self.push_instr(Instr::Load { dest: cap, ptr: capp, ty: u64t.clone() });
        self.val_types.insert(cap.0, u64t.clone());
        let room = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: room, op: CmpOp::IULt, lhs: Val::Local(len), rhs: Val::Local(cap), ty: u64t.clone() });
        let pty = Type::Pointer(Box::new(elem.clone()));
        let out = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: out, ty: pty.clone(), align: None });
        let fast_bb = self.new_block_after_current();
        let slow_bb = self.new_block_after_current();
        let join_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(room), then_bb: fast_bb, else_bb: slow_bb });

        self.switch_to_block(fast_bb);
        let data = self.alloc_val();
        self.push_instr(Instr::Load { dest: data, ptr: l.clone(), ty: Type::char_ptr() });
        self.val_types.insert(data.0, Type::char_ptr());
        let stride = self.list_stride(elem);
        let a = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: a, base: Val::Local(data), index: Val::Local(len), elem_size: stride, result_ty: pty.clone() });
        let len1 = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: len1, op: BinOp::Add, lhs: Val::Local(len), rhs: Constant::uint(1), ty: u64t.clone() });
        self.push_instr(Instr::Store { val: Val::Local(len1), ptr: lenp });
        let plain = matches!(elem, Type::Int { .. } | Type::Bool | Type::Float32 | Type::Float64 | Type::Float80)
            || (matches!(elem, Type::Pointer(_)) && !self.lowerer.managed_value_type(elem)
                && !super::types::is_tuple(elem) && !super::types::is_weak_ref(elem));
        if !plain {
            self.push_instr(Instr::MemSet { dst: Val::Local(a), val: Constant::zero(), size: stride, align: 1 });
        }
        self.push_instr(Instr::Store { val: Val::Local(a), ptr: Val::Local(out) });
        self.set_terminator(Terminator::Jump(join_bb));

        self.switch_to_block(slow_bb);
        let f = self.list_runtime_fn("__sic_vec_append");
        let slot = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(slot), func: f, args: vec![l.clone()], ret_ty: Type::void_ptr() });
        let s = self.coerce(Val::Local(slot), &pty)?;
        self.push_instr(Instr::Store { val: s, ptr: Val::Local(out) });
        self.set_terminator(Terminator::Jump(join_bb));

        self.switch_to_block(join_bb);
        let r = self.alloc_val();
        self.push_instr(Instr::Load { dest: r, ptr: Val::Local(out), ty: pty.clone() });
        self.val_types.insert(r.0, pty);
        Ok(Val::Local(r))
    }

    /// Store `val` into the list element at `addr` (a new, zeroed one for `add`):
    /// as an assignment to a `T` place does, owning what it should. A weak handle
    /// (`list<weak<…>>`) takes a weak count, and lets go of the one it replaces.
    fn store_list_elem(&mut self, addr: Val, elem: &Type, base: &Expr, val: &Expr, sp: &crate::lexer::Span, fresh: bool) -> Result<()> {
        if super::types::is_weak_ref(elem) {
            let inner = super::types::weak_ref_inner(elem, self.ptr_size());
            let handle = self.lower_expr(val)?;
            let handle = self.coerce(handle, &Type::void_ptr())?;
            self.container_weak_op(handle.clone(), &inner, true)?;
            if !fresh {
                let old = self.alloc_val();
                self.push_instr(Instr::Load { dest: old, ptr: addr.clone(), ty: Type::void_ptr() });
                self.container_weak_op(Val::Local(old), &inner, false)?;
            }
            self.push_instr(Instr::Store { val: handle, ptr: addr });
            return Ok(());
        }
        // A new element is zeroed memory, not a value: what releasing a value
        // would do to it (run a destructor, free a number's block) must not run.
        // Those types are initialized; the rest assign (releasing a zero string,
        // handle or `any` does nothing).
        if fresh && self.init_list_elem(addr.clone(), elem, val)? { return Ok(()); }
        // The element as the assignment's target: `l[0]` stands for it in what
        // the assignment reports.
        let lhs = Expr::new(ExprKind::Index { base: Box::new(base.clone()),
            index: Box::new(Expr::new(ExprKind::IntLit(0, false), sp.clone())) }, sp.clone());
        self.assign_lvalue(LValue::plain(addr, elem.clone()), None, &lhs, val)?;
        Ok(())
    }

    /// Initialize the new (zeroed) list element at `addr` with `val`, for the
    /// element types whose assignment would release the zero first: a struct with
    /// a destructor, an enum owning its payload, a `bigint` / `fixed`. The element
    /// owns its copy (a temporary moves in), as a local initialized from `val`
    /// does. False for another type (the caller assigns).
    fn init_list_elem(&mut self, addr: Val, v: &Type, val: &Expr) -> Result<bool> {
        if !self.is_sic() { return Ok(false); }
        // A string element owns its bytes: a copy in a block of its own (the value
        // may be a view of a buffer that changes, as `readdir`'s name does).
        if super::types::is_sic_string(v) {
            let (data, size) = self.string_operand_parts(val)?;
            let owned = self.emit_dict_owned_string(data, size)?;
            let n = self.coerce(Constant::int(v.size_of(self.ptr_size()) as i64), &Type::i64())?;
            let src = self.coerce(owned, &Type::void_ptr())?;
            self.emit_memcpy(addr, src, n)?;
            return Ok(true);
        }
        if super::types::is_bigint(v) || super::types::is_fixed(v) {
            let mut p = self.lower_expr(val)?;
            self.build_bignum_arg(&mut p, v, val)?;
            let clone = if super::types::is_fixed(v) { "__sic_rat_clone" } else { "__sic_bi_clone" };
            let c = self.emit_bigint_call(clone, vec![p], v.clone())?;
            self.push_instr(Instr::Store { val: c, ptr: addr });
            return Ok(true);
        }
        let is_struct = matches!(v, Type::Struct(_) | Type::Union(_))
            && !super::types::is_sic_string(v) && !super::types::is_any(v);
        if !is_struct { return Ok(false); }
        let owned_enum = self.enum_is_managed(v);
        let managed = owned_enum || matches!(v, Type::Struct(st)
            if st.name.as_deref().is_some_and(|n| self.lowerer.struct_dtor.contains_key(n)));
        if !managed { return Ok(false); }
        let src = self.element_value_ptr(val, v)?;
        let n = self.coerce(Constant::int(v.size_of(self.ptr_size()).max(1) as i64), &Type::i64())?;
        if owned_enum {
            // Move an owned temporary in; retain a copy of anything else.
            self.share_counted_at(&src, v)?;
            self.emit_memcpy(addr.clone(), src.clone(), n)?;
            self.acquire_enum_value(addr, v, val)?;
        } else {
            if !super::func::is_fresh_struct_expr(val) { self.share_counted_at(&src, v)?; }
            self.emit_memcpy(addr.clone(), src.clone(), n)?;
            if super::func::is_fresh_struct_expr(val) {
                self.take_struct_temp(&src);
            } else {
                self.retain_struct_owned_fields(addr, v)?;
            }
        }
        Ok(true)
    }

    /// `l[i]` read.
    pub(crate) fn lower_list_get(&mut self, base: &Expr, index: &Expr, _sp: &crate::lexer::Span) -> Result<Val> {
        let (a, elem) = self.list_elem_addr(base, index)?;
        self.list_elem_value(a, &elem)
    }

    /// `l.pop()` of a struct element: moved out of the list into a temporary, as
    /// a function's struct result is, so a destructor runs once, for the new owner.
    pub(crate) fn lower_list_pop_struct(&mut self, base: &Expr, elem: &Type) -> Result<Val> {
        let elem = &super::types::resolve_aggregate(elem, &self.lowerer.struct_types);
        let len = self.list_len_inline(base)?;
        let last = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: last, op: BinOp::Sub, lhs: len, rhs: Constant::int(1), ty: Type::u64() });
        self.val_types.insert(last.0, Type::u64());
        let hdr = self.list_header(base)?;
        let (a, _) = self.list_elem_addr_at(base, hdr, Val::Local(last))?;
        let tmp = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: tmp, ty: elem.clone(), align: None });
        self.val_types.insert(tmp.0, elem.clone());
        let size = elem.size_of(self.ptr_size());
        let n = self.coerce(Constant::int(size as i64), &Type::i64())?;
        let src = self.coerce(a, &Type::void_ptr())?;
        self.emit_memcpy(Val::Local(tmp), src, n)?;
        let l = self.list_handle(base)?;
        let l = self.coerce(l, &Type::void_ptr())?;
        let take = self.list_runtime_fn("__sic_vec_take_last");
        self.push_instr(Instr::Call { dest: None, func: take, args: vec![l], ret_ty: Type::Void });
        self.register_struct_temp(&Val::Local(tmp), elem);
        Ok(Val::Local(tmp))
    }

    /// `l[i] = x` on a `list<weak<…>>` or a `list<string>` (other element types
    /// assign through the element's lvalue): a weak count; a string's own copy of
    /// the bytes (made before the old string goes: `l[i] = l[i]`).
    pub(crate) fn lower_list_set_owned(&mut self, base: &Expr, index: &Expr, val: &Expr, sp: &crate::lexer::Span) -> Result<()> {
        let elem = self.list_elem_of(base);
        if super::types::is_sic_string(&elem) {
            let (data, size) = self.string_operand_parts(val)?;
            let owned = self.emit_dict_owned_string(data, size)?;
            let (a, _) = self.list_elem_addr(base, index)?;
            self.release_string_at(&a)?;
            let n = self.coerce(Constant::int(elem.size_of(self.ptr_size()) as i64), &Type::i64())?;
            let src = self.coerce(owned, &Type::void_ptr())?;
            return self.emit_memcpy(a, src, n);
        }
        let (a, elem) = self.list_elem_addr(base, index)?;
        self.store_list_elem(a, &elem, base, val, sp, false)
    }

    /// sic `.keys` / `.values` on a container (sic.md §"Iterators"): materialize a
    /// fresh `list<T>` of the keys (or values) and register it as a statement temp
    /// (freed at statement end unless a binding takes it over via `take_list_temp`).
    /// dict/set pick the key runtime fn from `K` (string keys are rebuilt as owned
    /// sic strings); a list's keys are the indices `0..len`.
    pub(crate) fn lower_container_projection(&mut self, base: &Expr, want_values: bool) -> Result<Val> {
        let bt = self.infer_expr_type(base)?;
        let is_set = super::types::is_set(&bt)
            || matches!(&bt, Type::Pointer(i) if super::types::is_set(i));
        let is_dict = !is_set && (super::types::is_dict(&bt)
            || matches!(&bt, Type::Pointer(i) if super::types::is_dict(i)));
        let is_list = super::types::is_list(&bt)
            || matches!(&bt, Type::Pointer(i) if super::types::is_list(i));
        let (fname, elem): (&'static str, Type) = if is_set {
            // A `set` stores only elements — there are no separate values, so both
            // `.keys` and `.values` project the ELEMENTS (`dict_kv_of` reports the
            // element type as the key). Without this a set matched the dict branch
            // and `set.values` returned the internal presence-values (garbage).
            let (k, _v) = self.dict_kv_of(base);
            if super::types::is_sic_string(&k) { ("__sic_dict_keys_string", k) }
            else { ("__sic_dict_keys_scalar", k) }
        } else if is_dict {
            let (k, v) = self.dict_kv_of(base);
            if want_values { ("__sic_dict_values", v) }
            else if super::types::is_sic_string(&k) { ("__sic_dict_keys_string", k) }
            else { ("__sic_dict_keys_scalar", k) }
        } else if is_list {
            // A list's `.values` is the list itself (one more owner): a range-`for`
            // over it is a loop over the elements.
            if want_values {
                let h = self.list_handle(base)?;
                let lty = super::types::list_type(&self.list_elem_of(base));
                let hv = self.coerce(h.clone(), &Type::void_ptr())?;
                let rf = self.list_runtime_fn("__sic_vec_retain");
                self.push_instr(Instr::Call { dest: None, func: rf, args: vec![hv], ret_ty: Type::Void });
                let r = self.alloc_val();
                self.push_instr(Instr::Cast { dest: r, op: CastOp::BitCast, val: h, to_ty: lty.clone() });
                self.val_types.insert(r.0, lty);
                self.list_temps.push(Val::Local(r));
                return Ok(Val::Local(r));
            }
            ("__sic_vec_keys", Type::Int { bits: self.ptr_size() * 8, signed: false })
        } else {
            return Err(CompileError::at(
                format!("`.{}` needs a dict, set, or list", if want_values { "values" } else { "keys" }),
                base.span.file.clone(), base.span.line, base.span.col));
        };
        // A set is dict-backed, so it uses the dict handle and the `__sic_dict_*`
        // runtime family (same as the dict branch above).
        let handle = if is_dict || is_set { self.dict_handle(base)? } else { self.list_handle(base)? };
        let lty = super::types::list_type(&elem);
        let relem = super::types::resolve_aggregate(&elem, &self.lowerer.struct_types);
        let esize = self.coerce(Constant::uint(self.list_stride(&relem)), &Type::u64())?;
        // A dict's list is made of its values or keys, taken out of their boxes.
        let (f, args) = match fname {
            "__sic_dict_values" => {
                let how = if super::types::is_any(&relem) { 2 }
                    else if super::types::is_sic_string(&relem) || matches!(relem, Type::Struct(_) | Type::Union(_)) { 1 }
                    else { 0 };
                let how = self.coerce(Constant::int(how), &Type::i32())?;
                let ti = self.list_elem_info(&relem)?;
                let f = self.list_runtime_fn_sig(fname, vec![Type::void_ptr(), Type::u64(), Type::i32(), Type::void_ptr()], Type::void_ptr());
                (f, vec![handle, esize, how, ti])
            }
            "__sic_dict_keys_scalar" => {
                let f = self.list_runtime_fn_sig(fname, vec![Type::void_ptr(), Type::u64()], Type::void_ptr());
                (f, vec![handle, esize])
            }
            "__sic_dict_keys_string" => {
                let ti = self.list_elem_info(&relem)?;
                let f = self.list_runtime_fn_sig(fname, vec![Type::void_ptr(), Type::void_ptr()], Type::void_ptr());
                (f, vec![handle, ti])
            }
            _ => (self.list_runtime_fn(fname), vec![handle]),
        };
        let r = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(r), func: f, args, ret_ty: lty.clone() });
        self.val_types.insert(r.0, lty.clone());
        self.list_temps.push(Val::Local(r));
        Ok(Val::Local(r))
    }

    /// True if `e` is a `.keys`/`.values` projection over a dict/set/list — an
    /// expression that materializes a fresh owned `list` (sic.md §"Iterators").
    pub(crate) fn is_container_projection(&self, e: &Expr) -> bool {
        if let ExprKind::Field { base, name } = &e.kind {
            if name == "keys" || name == "values" {
                if let Ok(t) = self.infer_expr_type(base) {
                    return super::types::is_dict(&t) || super::types::is_list(&t) || super::types::is_set(&t)
                        || matches!(&t, Type::Pointer(i) if super::types::is_dict(i) || super::types::is_list(i) || super::types::is_set(i));
                }
            }
        }
        false
    }

    /// Record a freshly-produced container handle (a `new list/dict/set` or the
    /// return-retained result of a container-returning call) as a statement temp,
    /// so its owned reference is released at statement end unless a binding transfers
    /// it out via `take_container_temp`. A no-op outside sic or for a non-container.
    pub(crate) fn record_container_producer(&mut self, v: &Val) {
        if !self.is_sic() { return; }
        let t = self.val_type(v);
        if super::types::is_list(&t) || super::types::is_dict(&t) || super::types::is_set(&t) {
            self.container_temps.push((v.clone(), t));
        }
    }

    /// A binding is taking ownership of a materialized `.keys`/`.values` list: drop
    /// it from the statement-temp free list so it isn't double-freed.
    pub(crate) fn take_list_temp(&mut self, v: &Val) {
        if let Some(pos) = self.list_temps.iter().position(|t| t == v) {
            self.list_temps.remove(pos);
        }
    }

    /// Create a fresh empty list handle (`list<T> l;` auto-init): its elements'
    /// size, and the element type's info (how the runtime releases and clones
    /// one), or none for a type that owns nothing.
    pub(crate) fn lower_list_new(&mut self, lty: &Type) -> Result<Val> {
        let elem = super::types::resolve_aggregate(&super::types::list_elem(lty, self.ptr_size()), &self.lowerer.struct_types);
        let esize = self.coerce(Constant::uint(self.list_stride(&elem)), &Type::u64())?;
        let ti = self.list_elem_info(&elem)?;
        let f = self.list_runtime_fn("__sic_vec_new");
        let d = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(d), func: f, args: vec![esize, ti], ret_ty: lty.clone() });
        self.val_types.insert(d.0, lty.clone());
        Ok(Val::Local(d))
    }

    /// The bytes one element of a `list<elem>` takes: its size, rounded up to
    /// its alignment (an array's stride).
    pub(crate) fn list_stride(&self, elem: &Type) -> u64 {
        let ps = self.ptr_size();
        let (size, align) = (elem.size_of(ps).max(1), elem.align_of(ps).max(1) as u64);
        size.div_ceil(align) * align
    }

    /// The element type info a list (or a `.values` list) is made with: null for a
    /// type with nothing to own or copy, a weak handle's from the runtime.
    pub(crate) fn list_elem_info(&mut self, elem: &Type) -> Result<Val> {
        if super::types::is_weak_ref(elem) {
            let inner = super::types::weak_ref_inner(elem, self.ptr_size());
            let is_dict = super::types::is_dict(&inner) || super::types::is_set(&inner);
            let f = self.list_runtime_fn_sig("__sic_vec_weak_info", vec![Type::i32()], Type::void_ptr());
            let r = self.alloc_val();
            let k = self.coerce(Constant::int(is_dict as i64), &Type::i32())?;
            self.push_instr(Instr::Call { dest: Some(r), func: f, args: vec![k], ret_ty: Type::void_ptr() });
            self.val_types.insert(r.0, Type::void_ptr());
            return Ok(Val::Local(r));
        }
        let plain = matches!(elem, Type::Int { .. } | Type::Bool | Type::Float32 | Type::Float64 | Type::Float80)
            || (matches!(elem, Type::Pointer(_)) && !self.lowerer.managed_value_type(elem)
                && !super::types::is_tuple(elem) && !super::types::is_closure(elem));
        if plain { return self.coerce(Constant::zero(), &Type::void_ptr()); }
        let ti = self.lower_type_value(elem);
        self.coerce(ti, &Type::void_ptr())
    }

    /// Declare a runtime function with this signature, if absent.
    fn list_runtime_fn_sig(&mut self, name: &str, params: Vec<Type>, ret: Type) -> FuncRef {
        if let Some(fr) = self.lowerer.module.func_ref_by_name(name) { return fr; }
        let sig = super::build_fn_sig(ret, params, false, self.ptr_size());
        self.lowerer.module.add_extern(sic_ir::ExternFunc { name: name.to_string(), sig })
    }

    /// The list handle of `base`, or an empty list's when it is NULL (a container
    /// no declaration created): the list's header to read `data` and `len` from.
    fn list_header(&mut self, base: &Expr) -> Result<Val> {
        let h = self.list_handle(base)?;
        let h = self.coerce(h, &Type::void_ptr())?;
        let empty = self.empty_list_header();
        let is_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: h.clone(), rhs: Constant::zero(), ty: Type::void_ptr() });
        let hdr = self.alloc_val();
        self.push_instr(Instr::Select { dest: hdr, cond: Val::Local(is_null), on_true: empty, on_false: h, ty: Type::void_ptr() });
        self.val_types.insert(hdr.0, Type::void_ptr());
        Ok(Val::Local(hdr))
    }

    /// An empty list's header (a zeroed, unit-local global): what a NULL handle reads as.
    fn empty_list_header(&mut self) -> Val {
        let name = "__sic_vec_empty";
        let g = match self.lowerer.globals_map.get(name) {
            Some((_, g)) => *g,
            None => {
                let ty = Type::Array { elem: Box::new(Type::u64()), len: 8 };
                let g = self.lowerer.module.add_global(sic_ir::Global {
                    name: name.to_string(), ty: ty.clone(), init: None,
                    linkage: sic_ir::Linkage::Internal, constant: false, thread_local: false, align: None,
                });
                self.lowerer.globals_map.insert(name.to_string(), (ty, g));
                g
            }
        };
        let a = self.alloc_val();
        self.push_instr(Instr::Cast { dest: a, op: CastOp::BitCast, val: Val::Global(g), to_ty: Type::void_ptr() });
        self.val_types.insert(a.0, Type::void_ptr());
        Val::Local(a)
    }

    /// A list's length, inline (a NULL handle is empty).
    pub(crate) fn list_len_inline(&mut self, base: &Expr) -> Result<Val> {
        let hdr = self.list_header(base)?;
        let lenp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: lenp, base: hdr, index: Constant::int(8), elem_size: 1, result_ty: Type::char_ptr() });
        let len = self.alloc_val();
        self.push_instr(Instr::Load { dest: len, ptr: Val::Local(lenp), ty: Type::u64() });
        self.val_types.insert(len.0, Type::u64());
        Ok(Val::Local(len))
    }

    /// The address of `l[index]`, after the bounds check every index has (the
    /// array one), and the element type. Inline: no runtime call.
    pub(crate) fn list_elem_addr(&mut self, base: &Expr, index: &Expr) -> Result<(Val, Type)> {
        let hdr = self.list_header(base)?;
        let iv = self.lower_expr(index)?;
        self.list_elem_addr_at(base, hdr, iv)
    }

    /// `list_elem_addr` for an index already computed, `hdr` the list's header.
    fn list_elem_addr_at(&mut self, base: &Expr, hdr: Val, iv: Val) -> Result<(Val, Type)> {
        let elem = self.list_elem_of(base);
        let iv = self.coerce(iv, &Type::u64())?;
        let lenp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: lenp, base: hdr.clone(), index: Constant::int(8), elem_size: 1, result_ty: Type::char_ptr() });
        let len = self.alloc_val();
        self.push_instr(Instr::Load { dest: len, ptr: Val::Local(lenp), ty: Type::u64() });
        self.val_types.insert(len.0, Type::u64());
        self.emit_index_below(iv.clone(), Val::Local(len))?;
        let data = self.alloc_val();
        self.push_instr(Instr::Load { dest: data, ptr: hdr, ty: Type::char_ptr() });
        self.val_types.insert(data.0, Type::char_ptr());
        let stride = self.list_stride(&elem);
        let a = self.alloc_val();
        let pty = Type::Pointer(Box::new(elem.clone()));
        self.push_instr(Instr::GetElemPtr { dest: a, base: Val::Local(data), index: iv, elem_size: stride, result_ty: pty.clone() });
        self.val_types.insert(a.0, pty);
        Ok((Val::Local(a), elem))
    }

    /// A list element's value, read at its address: an aggregate (a string, a
    /// struct, an `any`) by its address, as every container read gives it; any
    /// other type loaded.
    fn list_elem_value(&mut self, addr: Val, elem: &Type) -> Result<Val> {
        if super::types::is_sic_string(elem) || super::types::is_any(elem)
            || matches!(elem, Type::Struct(_) | Type::Union(_) | Type::Array { .. })
        {
            let dest = self.alloc_val();
            self.push_instr(Instr::Cast { dest, op: CastOp::BitCast, val: addr, to_ty: Type::void_ptr() });
            self.val_types.insert(dest.0, elem.clone());
            return Ok(Val::Local(dest));
        }
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: addr, ty: elem.clone() });
        self.val_types.insert(dest.0, elem.clone());
        Ok(Val::Local(dest))
    }

    /// The `(key, value)` types of a dict subscript base (defaults to any/any).
    fn dict_kv_of(&mut self, base: &Expr) -> (Type, Type) {
        let bt = self.infer_expr_type(base).ok();
        let (k, v) = bt.and_then(|t| {
            let t = if let Type::Pointer(i) = &t {
                if super::types::is_dict(i) { (**i).clone() } else { t.clone() }
            } else { t };
            super::types::dict_kv(&t, self.ptr_size())
        }).unwrap_or_else(|| (super::types::any_type(), super::types::any_type()));
        // A named struct/union value decodes opaque; fill its fields from the table.
        let v = super::types::resolve_aggregate(&v, &self.lowerer.struct_types);
        (k, v)
    }

    /// Allocate a zero-width `u64` out-slot for a runtime out-pointer argument.
    fn dict_out_slot(&mut self) -> Val {
        let id = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: id, ty: Type::u64(), align: None });
        self.val_types.insert(id.0, Type::Pointer(Box::new(Type::u64())));
        Val::Local(id)
    }

    /// `dict[key]` read: `__sic_dict_get` → the value typed as V (or zero if absent).
    /// The stored value is a two-word `(type-info, slot)` box; a scalar V reads the
    /// slot, an `any` V reconstructs the `{ ty, slot }` box.
    pub(crate) fn lower_dict_get(&mut self, base: &Expr, key: &Expr, sp: &crate::lexer::Span) -> Result<Val> {
        let (_k, v) = self.dict_kv_of(base);
        let d = self.dict_handle(base)?;
        let (kind, a, b) = self.dict_key_box(key, sp)?;
        let ot = self.dict_out_slot();
        let os = self.dict_out_slot();
        let get = self.dict_runtime_fn("__sic_dict_get");
        let found = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(found), func: get, args: vec![d, kind, a, b, ot.clone(), os.clone()], ret_ty: Type::i32() });
        self.container_read_value(ot, os, &v, Some(Val::Local(found)), sp)
    }

    /// An empty `string` value (`{ data: "", size: 0, rc: null }`).
    fn emit_empty_string(&mut self) -> Result<Val> {
        let data = self.emit_cstring("");
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let zero = self.coerce(Constant::int(0), &usize_ty)?;
        let null_rc = self.coerce(Constant::int(0), &Type::Pointer(Box::new(usize_ty)))?;
        self.make_string_val(data, zero, null_rc)
    }

    /// `dict[key] = val`: `__sic_dict_set`. The value is boxed into `(type-info,
    /// slot)`: the `slot` holds a scalar's bits or an aggregate's address (`box_slot`
    /// handles every value type); the `type-info` word is stored only for an
    /// `any`-valued dict (a concrete V reconstructs from its static type).
    pub(crate) fn lower_dict_set(&mut self, base: &Expr, key: &Expr, val: &Expr, sp: &crate::lexer::Span) -> Result<()> {
        self.check_closure_escape(val, "stored in a container")?;
        self.container_tuple_shape(base, val, true)?;
        let (_k, v) = self.dict_kv_of(base);
        self.ensure_container_created(base, sp)?;
        let d = self.dict_handle(base)?;
        let (kind, a, b) = self.dict_key_box(key, sp)?;
        let (vty_word, vslot_word, vowned) = self.container_box_value(val, &v)?;
        let set = self.dict_runtime_fn("__sic_dict_set");
        self.push_instr(Instr::Call { dest: None, func: set, args: vec![d, kind, a, b, vty_word, vslot_word, vowned], ret_ty: Type::Void });
        Ok(())
    }

    /// Box a value for a dict/list container into `(type-info word, slot word, vowned)`.
    /// The slot holds a scalar's bits or an aggregate's address; strings and structs
    /// are deep-copied into one owned heap block (`vowned = 1`, freed on
    /// overwrite/remove/free); the type word is stored only for an `any` element.
    pub(crate) fn container_box_value(&mut self, val: &Expr, v: &Type) -> Result<(Val, Val, Val)> {
        let ety = self.infer_expr_type(val).unwrap_or_else(|_| Type::i32());
        // A weak container element (`list<weak<T>>`, `dict<K,weak<V>>`, …): store the
        // handle but take only a WEAK count (it never keeps the container alive), and
        // mark it for weak-release when the outer container frees/overwrites it
        // (`vowned` 5 = weak list, 6 = weak dict/set). `elem.get` upgrades it.
        if super::types::is_weak_ref(v) {
            let inner = super::types::weak_ref_inner(v, self.ptr_size());
            let handle = self.lower_expr(val)?;
            self.container_weak_op(handle.clone(), &inner, true)?;
            let w = self.alloc_val();
            self.push_instr(Instr::Cast { dest: w, op: CastOp::BitCast, val: handle, to_ty: Type::u64() });
            self.val_types.insert(w.0, Type::u64());
            let is_dict = super::types::is_dict(&inner) || super::types::is_set(&inner);
            let vowned = Constant::int(if is_dict { 6 } else { 5 });
            return Ok((Constant::uint(0), Val::Local(w), vowned));
        }
        // An `any` element (`list<any>`, `dict<K, any>`): the element owns a copy
        // of the value, made by the value's type (`__sic_any_to_elem`) — an
        // aggregate was stored by its address, borrowed from the source. A
        // `string` keeps its owned string block below.
        if self.is_sic() && super::types::is_any(v) && !super::types::is_sic_string(&ety) {
            let a = self.box_any(val)?;
            let oslot = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: oslot, ty: Type::u64(), align: None });
            let oowned = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: oowned, ty: Type::i32(), align: None });
            let f = self.list_runtime_fn("__sic_any_to_elem");
            let ap = self.any_addr(a.clone());
            self.push_instr(Instr::Call { dest: None, func: f, args: vec![ap, Val::Local(oslot), Val::Local(oowned)], ret_ty: Type::Void });
            let any_ty = super::types::any_type();
            let tlv = self.field_ptr_from(LValue::plain(a, any_ty), "ty", false, &val.span)?;
            let t = self.load_lvalue(&tlv)?;
            let tw = self.alloc_val();
            self.push_instr(Instr::Cast { dest: tw, op: CastOp::PtrToInt, val: t, to_ty: Type::u64() });
            let w = self.alloc_val();
            self.push_instr(Instr::Load { dest: w, ptr: Val::Local(oslot), ty: Type::u64() });
            self.val_types.insert(w.0, Type::u64());
            let o = self.alloc_val();
            self.push_instr(Instr::Load { dest: o, ptr: Val::Local(oowned), ty: Type::i32() });
            return Ok((Val::Local(tw), Val::Local(w), Val::Local(o)));
        }
        // A tuple element (`list<tuple>`, `dict<K,tuple>`): the outer container owns a
        // reference to the shared tuple block — retain it and mark it for release
        // (`vowned` 7) when the outer is freed/overwritten, so the tuple (and the
        // refcounted values it owns) outlives its origin scope.
        if super::types::is_tuple(v) {
            let handle = self.lower_expr(val)?;
            self.emit_rc_retain(handle.clone())?;
            let w = self.alloc_val();
            self.push_instr(Instr::Cast { dest: w, op: CastOp::BitCast, val: handle, to_ty: Type::u64() });
            self.val_types.insert(w.0, Type::u64());
            return Ok((Constant::uint(0), Val::Local(w), Constant::int(7)));
        }
        // A nested container element (`list<list>`, `dict<K,list>`, …) is a shared
        // handle: retain it so the outer container owns a reference, and mark it for
        // release when the outer is freed/overwritten (`vowned` 3 = list, 4 = dict/
        // set). This keeps a nested container alive independent of its origin scope.
        let (is_list_elem, is_dict_elem) = (super::types::is_list(v),
            super::types::is_dict(v) || super::types::is_set(v));
        if is_list_elem || is_dict_elem {
            let handle = self.lower_expr(val)?;
            self.container_retain(handle.clone(), v)?;
            let w = self.alloc_val();
            self.push_instr(Instr::Cast { dest: w, op: CastOp::BitCast, val: handle, to_ty: Type::u64() });
            self.val_types.insert(w.0, Type::u64());
            let vowned = Constant::int(if is_list_elem { 3 } else { 4 });
            return Ok((Constant::uint(0), Val::Local(w), vowned));
        }
        let is_owned_string = super::types::is_sic_string(v) || super::types::is_sic_string(&ety);
        let is_owned_struct = !is_owned_string && !super::types::is_any(v)
            && matches!(v, Type::Struct(_) | Type::Union(_));
        let is_bignum = self.is_sic() && (super::types::is_bigint(v) || super::types::is_fixed(v));
        // An enum owning its payload (`list<Option<string>>`) is boxed as a
        // managed struct is, with a function releasing the payload: it was a
        // plain copy, which shared a local's payload without a reference (freed
        // under the list) and never released a call's.
        let owned_enum = self.is_sic() && is_owned_struct && self.enum_is_managed(v);
        let managed_dtor = match v {
            _ if owned_enum => Some(self.lowerer.value_drop_fn(v)?),
            Type::Struct(st) if self.is_sic() => st.name.as_deref().and_then(|n| self.lowerer.struct_dtor.get(n)).cloned(),
            _ => None,
        };
        let vslot_word = if is_owned_string {
            let (data, size) = self.string_operand_parts(val)?;
            let owned = self.emit_dict_owned_string(data, size)?;
            let w = self.alloc_val();
            self.push_instr(Instr::Cast { dest: w, op: CastOp::BitCast, val: owned, to_ty: Type::u64() });
            self.val_types.insert(w.0, Type::u64());
            Val::Local(w)
        } else if let (true, Some(dtor)) = (is_owned_struct, managed_dtor.clone()) {
            // A managed struct element owns its copy: retain the copied fields
            // (or move a call's temporary in) and box it with its destructor in a
            // header, which the runtime runs before freeing (`vowned` 8). It was a
            // raw copy freed with `free`, left dangling once the source died.
            let src = self.element_value_ptr(val, v)?;
            let bytes = v.size_of(self.ptr_size()).max(1) as i64;
            let total = self.coerce(Constant::int(bytes + 16), &Type::i64())?;
            let block = self.emit_malloc(total)?;
            let fref = match self.lowerer.module.func_ref_by_name(&dtor) {
                Some(f) => f,
                None => {
                    let sig = FunctionType { cc: Default::default(), params: vec![Type::void_ptr()], ret: Type::Void, variadic: false };
                    self.lowerer.module.add_extern(ExternFunc { name: dtor.clone(), sig })
                }
            };
            let hp = self.coerce(block.clone(), &Type::Pointer(Box::new(Type::void_ptr())))?;
            self.push_instr(Instr::Store { val: Val::Func(fref), ptr: hp });
            let data = self.alloc_val();
            self.push_instr(Instr::GetElemPtr { dest: data, base: block, index: Constant::int(16), elem_size: 1,
                result_ty: Type::Pointer(Box::new(v.clone())) });
            let n = self.coerce(Constant::int(bytes), &Type::i64())?;
            if owned_enum {
                // Move an owned temporary in; retain a copy of anything else.
                self.share_counted_at(&src, v)?;
                self.emit_memcpy(Val::Local(data), src.clone(), n)?;
                self.acquire_enum_value(Val::Local(data), v, val)?;
            } else {
                if !super::func::is_fresh_struct_expr(val) { self.share_counted_at(&src, v)?; }
                self.emit_memcpy(Val::Local(data), src.clone(), n)?;
                if super::func::is_place_expr(val) {
                    self.retain_struct_owned_fields(Val::Local(data), v)?;
                } else if super::func::is_fresh_struct_expr(val) {
                    self.take_struct_temp(&src);
                } else {
                    self.retain_struct_owned_fields(Val::Local(data), v)?;
                }
            }
            let w = self.alloc_val();
            self.push_instr(Instr::Cast { dest: w, op: CastOp::BitCast, val: Val::Local(data), to_ty: Type::u64() });
            self.val_types.insert(w.0, Type::u64());
            Val::Local(w)
        } else if is_owned_struct {
            let src = self.element_value_ptr(val, v)?;
            let sz = self.coerce(Constant::int(v.size_of(self.ptr_size()).max(1) as i64), &Type::i64())?;
            let heap = self.emit_malloc(sz.clone())?;
            self.emit_memcpy(heap.clone(), src, sz)?;
            let w = self.alloc_val();
            self.push_instr(Instr::Cast { dest: w, op: CastOp::BitCast, val: heap, to_ty: Type::u64() });
            self.val_types.insert(w.0, Type::u64());
            Val::Local(w)
        } else if is_bignum {
            // A `bigint` / `fixed` element is the container's own copy (it was
            // the source's block, freed under the container): the value built
            // as the element type (`d[k] = 2.5` stored the double's bits), then
            // cloned.
            let mut p = self.lower_expr(val)?;
            self.build_bignum_arg(&mut p, v, val)?;
            let clone = if super::types::is_fixed(v) { "__sic_rat_clone" } else { "__sic_bi_clone" };
            let c = self.emit_bigint_call(clone, vec![p], v.clone())?;
            let w = self.alloc_val();
            self.push_instr(Instr::Cast { dest: w, op: CastOp::BitCast, val: c, to_ty: Type::u64() });
            self.val_types.insert(w.0, Type::u64());
            Val::Local(w)
        } else if self.is_sic() && is_number(v) && is_number(&ety) && *v != ety {
            // A number stored into a numeric element converts to the element's
            // type first (as an assignment does, the float → integer rule
            // included): its bits were stored as they were, so `3` in a
            // `list<double>` read back as 1.5e-323.
            let x = self.lower_expr(val)?;
            let x = self.coerce(x, v)?;
            self.number_slot(x, v)?
        } else {
            self.box_slot(val, &ety)?
        };
        let vty_word = if super::types::is_any(v) {
            let store_ty = if is_owned_string { super::types::sic_string_type(self.ptr_size()) } else { ety.clone() };
            let tyval = self.lower_type_value(&store_ty);
            let tyw = self.alloc_val();
            self.push_instr(Instr::Cast { dest: tyw, op: CastOp::BitCast, val: tyval, to_ty: Type::u64() });
            self.val_types.insert(tyw.0, Type::u64());
            Val::Local(tyw)
        } else {
            Constant::uint(0)
        };
        // `vowned`: 0 = borrowed (nothing to free), 1 = a plain owned heap block
        // (a deep-copied struct — raw `free`), 2 = a refcounted `string` block
        // (release: decrement its rc, free only at 0 — so a reader that copied the
        // descriptor and retained keeps it alive past an overwrite/remove).
        let vowned = if is_owned_string { Constant::int(2) }
            else if is_bignum { Constant::int(if super::types::is_fixed(v) { 10 } else { 9 }) }
            else if is_owned_struct && managed_dtor.is_some() { Constant::int(8) }
            else if is_owned_struct { Constant::int(1) }
            else { Constant::int(0) };
        Ok((vty_word, vslot_word, vowned))
    }

    /// Reconstruct a container element from its `(type-info, slot)` out-slots: an
    /// `any` element rebuilds the `{ ty, slot }` box; a concrete element reinterprets
    /// the slot. `found` (a bool ValId) guards a missing `string` → empty string.
    pub(crate) fn container_read_value(&mut self, oty: Val, oslot: Val, v: &Type, found: Option<Val>, sp: &crate::lexer::Span) -> Result<Val> {
        let slot = self.alloc_val();
        self.push_instr(Instr::Load { dest: slot, ptr: oslot, ty: Type::u64() });
        self.val_types.insert(slot.0, Type::u64());
        if super::types::is_any(v) {
            let tyw = self.alloc_val();
            self.push_instr(Instr::Load { dest: tyw, ptr: oty, ty: Type::u64() });
            self.val_types.insert(tyw.0, Type::u64());
            let tinfo = super::types::type_info_type();
            let typ = self.alloc_val();
            self.push_instr(Instr::Cast { dest: typ, op: CastOp::BitCast, val: Val::Local(tyw), to_ty: tinfo.clone() });
            self.val_types.insert(typ.0, tinfo);
            let any_ty = super::types::any_type();
            let p = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: p, ty: any_ty.clone(), align: None });
            self.val_types.insert(p.0, any_ty.clone());
            let ty_lv = self.field_ptr_from(LValue::plain(Val::Local(p), any_ty.clone()), "ty", false, sp)?;
            self.store_lvalue(&ty_lv, Val::Local(typ))?;
            let slot_lv = self.field_ptr_from(LValue::plain(Val::Local(p), any_ty), "slot", false, sp)?;
            self.store_lvalue(&slot_lv, Val::Local(slot))?;
            // The container keeps an aggregate by address: held in the words.
            self.any_from_word_at(Val::Local(p))?;
            return Ok(Val::Local(p));
        }
        let val = self.reinterpret_slot(Val::Local(slot), v)?;
        if super::types::is_sic_string(v) {
            if let Some(found) = found {
                let empty = self.emit_empty_string()?;
                let sel = self.alloc_val();
                self.push_instr(Instr::Select { dest: sel, cond: found, on_true: val, on_false: empty, ty: Type::void_ptr() });
                self.val_types.insert(sel.0, v.clone());
                return Ok(Val::Local(sel));
            }
        }
        // A struct element is boxed by pointer: a missing key / out-of-range
        // index reads as a zeroed value (as a missing int reads 0), and an
        // enum's as its variant without a value (`None`) — it dereferenced the
        // NULL slot.
        if matches!(v, Type::Struct(_) | Type::Union(_)) {
            if let Some(found) = found {
                let z = self.alloc_val();
                self.push_instr(Instr::Alloca { dest: z, ty: v.clone(), align: None });
                let size = v.size_of(self.ptr_size());
                if size > 0 {
                    self.push_instr(Instr::MemSet { dst: Val::Local(z), val: Constant::zero(), size, align: v.align_of(self.ptr_size()) });
                }
                if self.is_tagged_enum_struct(v) {
                    let Type::Struct(st) = v else { unreachable!() };
                    let none = st.name.as_ref().and_then(|n| self.lowerer.enum_defs.get(n))
                        .and_then(|i| i.variants.iter().find(|x| x.payload.is_none()).map(|x| x.tag));
                    if let Some(tag) = none {
                        self.build_enum_from_tag(&Val::Local(z), v, Constant::int(tag), sp)?;
                    }
                }
                let sel = self.alloc_val();
                self.push_instr(Instr::Select { dest: sel, cond: found, on_true: val, on_false: Val::Local(z), ty: Type::void_ptr() });
                self.val_types.insert(sel.0, v.clone());
                return Ok(Val::Local(sel));
            }
        }
        Ok(val)
    }

    /// The address of `val` stored as an element of type `v`. A bare variant
    /// (`l.add(None)`) is its tag: the enum value is built from it (the tag
    /// was taken for an address).
    fn element_value_ptr(&mut self, val: &Expr, v: &Type) -> Result<Val> {
        if self.is_sic() && self.is_tagged_enum_struct(v) {
            let vt = self.infer_expr_type(val).map(|t| super::types::resolve_aggregate(&t, &self.lowerer.struct_types));
            if !matches!(&vt, Ok(t) if t == v) {
                let tag = self.lower_expr(val)?;
                let slot = self.alloc_val();
                self.push_instr(Instr::Alloca { dest: slot, ty: v.clone(), align: None });
                self.val_types.insert(slot.0, v.clone());
                self.build_enum_from_tag(&Val::Local(slot), v, tag, &val.span)?;
                return Ok(Val::Local(slot));
            }
        }
        self.lower_aggregate_ptr(val)
    }

    /// `del dict[key]`: `__sic_dict_del` (frees the entry's resources).
    pub(crate) fn lower_dict_del(&mut self, base: &Expr, key: &Expr, sp: &crate::lexer::Span) -> Result<()> {
        let d = self.dict_handle(base)?;
        let (kind, a, b) = self.dict_key_box(key, sp)?;
        let del = self.dict_runtime_fn("__sic_dict_del");
        self.push_instr(Instr::Call { dest: None, func: del, args: vec![d, kind, a, b], ret_ty: Type::i32() });
        Ok(())
    }

    /// Create a fresh empty dict handle (`dict d;` auto-init and `new dict<…>`).
    pub(crate) fn lower_dict_new(&mut self, dty: &Type, _sp: &crate::lexer::Span) -> Result<Val> {
        let new = self.dict_runtime_fn("__sic_dict_new");
        let d = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(d), func: new, args: vec![], ret_ty: dty.clone() });
        self.val_types.insert(d.0, dty.clone());
        Ok(Val::Local(d))
    }

    /// Format a type as its sic source name for `typestr` (sic.md §"Built-in fixed
    /// point"). `expr`/`ty` are the operand and its inferred type; a fixed uses its
    /// declared/inferred `<I,F>`, a bare decimal literal reports its natural fixed
    /// dims, and other types get their canonical sic spelling.
    fn type_name_string(&self, expr: &Expr, ty: &Type) -> String {
        // A bare decimal literal is a fixed of its own digit widths.
        if let ExprKind::DecimalLit(text) = &expr.kind {
            let (_, i, f) = Self::decimal_lit_parts(text);
            return format!("fixed<{},{}>", i, f);
        }
        self.type_name_of(ty)
    }

    /// Canonical sic spelling of a type (no operand context) — used by RTTI
    /// `type(x).str` and `typeid` records (sic.md §"RTTI").
    /// A type as written in sic source, with a tuple's element types
    /// (`tuple<i32, string>`) — for diagnostics.
    pub(crate) fn type_display(&self, ty: &Type) -> String {
        match super::types::tuple_layout_of(ty) {
            Some(Type::Struct(st)) if !st.fields.is_empty() => format!("tuple<{}>",
                st.fields.iter().map(|(_, t)| self.type_display(t)).collect::<Vec<_>>().join(", ")),
            _ => self.type_name_of(ty),
        }
    }

    pub(crate) fn type_name_of(&self, ty: &Type) -> String {
        if let Some((i, f)) = super::types::fixed_dims(ty) {
            return format!("fixed<{},{}>", i, f);
        }
        if super::types::is_bigint(ty) { return "bigint".to_string(); }
        if super::types::is_sic_string(ty) { return "string".to_string(); }
        if super::types::is_type_info(ty) { return "type".to_string(); }
        // Every tuple has the RTTI type `tuple` (its shape is the block's own).
        if super::types::is_tuple(ty) { return "tuple".to_string(); }
        match ty {
            Type::Void => "void".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Int { bits, signed } => format!("{}{}", if *signed { 'i' } else { 'u' }, bits),
            Type::Float32 => "f32".to_string(),
            Type::Float64 => "f64".to_string(),
            Type::Float80 => "f80".to_string(),
            Type::Pointer(inner) => format!("{}*", self.type_name_of(inner)),
            Type::Struct(st) => format!("struct {}", st.name.clone().unwrap_or_default()),
            Type::Union(u) => format!("union {}", u.name.clone().unwrap_or_default()),
            _ => "?".to_string(),
        }
    }

    /// The fixed value's decimal string (`b.str`): resolve the EXACT rational to
    /// its declared display precision `F` (rounded half-away-from-zero) via
    /// `__sic_rat_to_str`. A bare/open `fixed` (F unspecified) uses the default F.
    fn fixed_to_str(&mut self, base: &Expr) -> Result<Val> {
        let f = self.fixed_expr_full_dims(base).map(Self::fixed_display_f)
            .unwrap_or(Self::FIXED_DEFAULT_F);
        let (r, _, _) = self.fixed_operand(base)?;
        let scale = self.coerce(Constant::int(f as i64), &Type::i32())?;
        let s = self.emit_bigint_call("__sic_rat_to_str", vec![r, scale], Type::char_ptr())?;
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: Type::char_ptr(), align: None });
        self.push_instr(Instr::Store { val: s.clone(), ptr: Val::Local(slot) });
        self.register_scope_exit(super::func::Cleanup::FreePtr { slot: Val::Local(slot) });
        Ok(s)
    }

    /// sic tuple pack (sic.md §"Tuples"): allocate a refcounted heap block
    /// (`[ size | refcount=1 | fields ]`), store the elements, and return a
    /// pointer to it — the tuple value. Immutable and shared by pointer; the
    /// temporary registers a scope-exit release so a discarded tuple is freed.
    fn construct_tuple(&mut self, elems: &[Expr], sp: &crate::lexer::Span) -> Result<Val> {
        // The context's expected type is the tuple's, not an element's: a
        // pointer-typed one (a tuple argument) lowered a string-literal element
        // as a raw `char*`, then copied it as a `string` descriptor (SIGSEGV).
        let prev = self.expected_ty.take();
        let r = self.construct_tuple_inner(elems, sp);
        self.expected_ty = prev;
        r
    }

    fn construct_tuple_inner(&mut self, elems: &[Expr], sp: &crate::lexer::Span) -> Result<Val> {
        // Lower every element first, recording each value and its type.
        let mut vals: Vec<(Val, Type)> = Vec::with_capacity(elems.len());
        for e in elems {
            let ety = self.infer_expr_type(e).unwrap_or_else(|_| Type::i32());
            // Low-severity suggestion (below a warning): a raw container stored in a
            // tuple is shared by reference (the tuple retains it), so it can take part
            // in an ownership cycle. Point the user at `weak<T>` as the cycle breaker.
            let kind = if super::types::is_list(&ety) { Some("list") }
                else if super::types::is_dict(&ety) { Some("dict") }
                else if super::types::is_set(&ety) { Some("set") } else { None };
            if let Some(kind) = kind {
                let s = &e.span;
                let note = format!("{}:{}:{}: note: a `{}` stored in a tuple is shared by reference \
                    (the tuple keeps it alive); if this closes an ownership cycle, break it with `weak<T>`",
                    s.file.as_deref().unwrap_or("<input>"), s.line, s.col, kind);
                if !self.lowerer.notes.contains(&note) { self.lowerer.notes.push(note); }
            }
            if matches!(ety, Type::Struct(_) | Type::Union(_)) {
                let p = self.lower_aggregate_ptr(e)?;
                vals.push((p, ety));
            } else {
                let v = self.lower_expr(e)?;
                let vt = self.val_type(&v);
                vals.push((v, vt));
            }
        }
        let layout = super::types::tuple_layout(vals.iter().map(|(_, t)| t.clone()).collect());
        // Heap-allocate the block with a 3-word header (rc = 1 + a per-layout
        // element destructor); `data` points at the fields. The tuple *owns* its
        // refcounted elements — the thin handle/descriptor is copied by value and
        // its shared payload is retained, so the element outlives the source binding
        // and is released when the tuple's refcount reaches zero (sic.md §"Tuples").
        let dtor = self.lowerer.ensure_tuple_dtor(&layout);
        let data = self.emit_tuple_alloc(&layout, dtor)?;

        for (i, (v, vt)) in vals.into_iter().enumerate() {
            let fld = self.field_ptr_from(LValue::plain(data.clone(), layout.clone()), &i.to_string(), false, sp)?;
            if matches!(vt, Type::Struct(_) | Type::Union(_)) {
                let size = vt.size_of(self.ptr_size());
                let align = vt.align_of(self.ptr_size());
                self.push_instr(Instr::MemCopy { dst: fld.ptr.clone(), src: v, size, align });
                // A by-value refcounted aggregate (`string`) shares a payload — retain it.
                if super::types::is_sic_string(&vt) { self.retain_string_at(&fld.ptr)?; }
            } else {
                self.store_lvalue(&fld, v.clone())?;
                // A refcounted handle element is retained so the tuple owns it.
                if super::types::is_list(&vt) || super::types::is_dict(&vt) || super::types::is_set(&vt) {
                    self.container_retain(v, &vt)?;
                } else if super::types::is_tuple(&vt) || super::types::is_closure(&vt) {
                    self.emit_rc_retain(v)?;
                }
            }
        }
        // Register a scope-exit release for the freshly-created temporary.
        self.register_tuple_release(data.clone())?;
        Ok(data)
    }

    /// Allocate a refcounted heap block `[ size | refcount=1 | payload ]` sized for
    /// `layout` and return a pointer to the payload, typed `*layout`. Reuses the
    /// fat-pointer header shared with `new`/`del` so `emit_rc_retain`/`release`
    /// apply directly.
    fn emit_rc_alloc(&mut self, layout: &Type) -> Result<Val> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let header = (2 * self.ptr_size()) as i64;
        let size = layout.size_of(self.ptr_size()).max(1);
        let total = self.coerce(Constant::uint(size + header as u64), &usize_ty)?;
        let block = self.emit_malloc(total)?; // char*
        // header[0] = element COUNT (a tuple's runtime `.length`; the byte size is
        // recoverable from malloc and never read) ; header[1] (at +ptr_size) = rc = 1.
        let nelem = match layout { Type::Struct(st) => st.fields.len(), _ => 0 };
        let cnt = self.coerce(Constant::uint(nelem as u64), &usize_ty)?;
        self.push_instr(Instr::Store { val: cnt, ptr: block.clone() });
        let rc_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: rc_ptr, base: block.clone(), index: Constant::int(self.ptr_size() as i64), elem_size: 1, result_ty: Type::char_ptr() });
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        self.push_instr(Instr::Store { val: one, ptr: Val::Local(rc_ptr) });
        let ptr_ty = Type::Pointer(Box::new(layout.clone()));
        let data = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: data, base: block, index: Constant::int(header), elem_size: 1, result_ty: ptr_ty.clone() });
        self.val_types.insert(data.0, ptr_ty);
        Ok(Val::Local(data))
    }

    /// Allocate a tuple heap block with a 3-word header `[__dtor | count | rc=1]`
    /// (sic.md §"Tuples"). The data pointer is past the header, so `rc` sits at
    /// `data - ptr_size` (the generic `emit_rc_retain` still applies) and `count`
    /// at `data - 2*ptr_size` (`tuple_len_val` still applies); the per-layout
    /// element destructor sits at `data - 3*ptr_size` and runs at refcount zero
    /// (`emit_tuple_release`), releasing the tuple's refcounted elements. A tuple
    /// with no refcounted element stores a null destructor.
    fn emit_tuple_alloc(&mut self, layout: &Type, dtor: Option<FuncRef>) -> Result<Val> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let ps = self.ptr_size() as i64;
        let header = 4 * ps;
        let size = layout.size_of(self.ptr_size());
        let total = self.coerce(Constant::uint(size + header as u64), &usize_ty)?;
        let block = self.emit_malloc(total)?; // char*
        // block[0] = the layout's shape descriptor (element types + offsets): what
        // a dynamically typed `tuple` checks at run time.
        let shape = self.tuple_shape(layout);
        let shape = self.coerce(shape, &Type::void_ptr())?;
        self.push_instr(Instr::Store { val: shape, ptr: block.clone() });
        // block[1] = __dtor (element destructor pointer, or null).
        let dtor_val = match dtor { Some(fr) => Val::Func(fr), None => Constant::zero() };
        let dtor_val = self.coerce(dtor_val, &Type::void_ptr())?;
        let dtor_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: dtor_ptr, base: block.clone(), index: Constant::int(ps), elem_size: 1, result_ty: Type::char_ptr() });
        self.push_instr(Instr::Store { val: dtor_val, ptr: Val::Local(dtor_ptr) });
        // block[2] = element COUNT (a tuple's runtime `.length`).
        let nelem = match layout { Type::Struct(st) => st.fields.len(), _ => 0 };
        let cnt_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: cnt_ptr, base: block.clone(), index: Constant::int(2 * ps), elem_size: 1, result_ty: Type::char_ptr() });
        let cnt = self.coerce(Constant::uint(nelem as u64), &usize_ty)?;
        self.push_instr(Instr::Store { val: cnt, ptr: Val::Local(cnt_ptr) });
        // block[3] = rc = 1.
        let rc_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: rc_ptr, base: block.clone(), index: Constant::int(3 * ps), elem_size: 1, result_ty: Type::char_ptr() });
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        self.push_instr(Instr::Store { val: one, ptr: Val::Local(rc_ptr) });
        let ptr_ty = Type::Pointer(Box::new(layout.clone()));
        let data = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: data, base: block, index: Constant::int(header), elem_size: 1, result_ty: ptr_ty.clone() });
        self.val_types.insert(data.0, ptr_ty);
        Ok(Val::Local(data))
    }

    /// The address of `layout`'s shape descriptor `{ count; { typeinfo*, offset }[count] }`.
    pub(crate) fn tuple_shape(&mut self, layout: &Type) -> Val {
        let fields = match layout { Type::Struct(st) => st.fields.clone(), _ => vec![] };
        let (offs, _, _) = match layout { Type::Struct(st) => st.layout_full(self.ptr_size()), _ => (vec![], vec![], 0) };
        let elems: Vec<(String, u32, u32, u64, super::func::TypeFns)> = fields.iter().enumerate().map(|(i, (_, t))| {
            (self.type_name_of(t), super::types::type_kind(t), t.size_of(self.ptr_size()) as u32, offs.get(i).copied().unwrap_or(0),
             self.lowerer.type_fns(t))
        }).collect();
        let g = self.lowerer.tuple_shape_global(&elems);
        let ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: ptr, base: Val::Global(g), index: Constant::zero(), elem_size: 1, result_ty: Type::void_ptr() });
        self.val_types.insert(ptr.0, Type::void_ptr());
        Val::Local(ptr)
    }

    /// Build an empty tuple value (`tuple t;`): a refcounted block with element
    /// count 0 and no payload. `.length` reads 0; there are no valid indices.
    pub(crate) fn build_empty_tuple(&mut self) -> Result<Val> {
        let layout = super::types::tuple_layout(vec![]);
        self.emit_tuple_alloc(&layout, None)
    }

    /// Load a tuple's runtime element count from its header (`data - 2*ptr_size`);
    /// this is what `t.length` reports (sic.md §"Tuples").
    fn tuple_len_val(&mut self, tuple_ptr: Val) -> Result<Val> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let pc = self.coerce(tuple_ptr, &Type::char_ptr())?;
        let hp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: hp, base: pc, index: Constant::int(-(2 * self.ptr_size() as i64)), elem_size: 1, result_ty: Type::Pointer(Box::new(usize_ty.clone())) });
        let n = self.alloc_val();
        self.push_instr(Instr::Load { dest: n, ptr: Val::Local(hp), ty: usize_ty.clone() });
        self.val_types.insert(n.0, usize_ty);
        Ok(Val::Local(n))
    }

    /// Overwrite a tuple's runtime element count (e.g. `split` records 1 when the
    /// separator was absent, 2 when it split — while still allocating both slots).
    fn set_tuple_len(&mut self, tuple_ptr: Val, count: Val) -> Result<()> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let pc = self.coerce(tuple_ptr, &Type::char_ptr())?;
        let hp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: hp, base: pc, index: Constant::int(-(2 * self.ptr_size() as i64)), elem_size: 1, result_ty: Type::Pointer(Box::new(usize_ty.clone())) });
        let c = self.coerce(count, &usize_ty)?;
        self.push_instr(Instr::Store { val: c, ptr: Val::Local(hp) });
        Ok(())
    }

    /// Retain a `list`/`dict`/`set` handle (sic.md §"List"/§"Dict"): share the
    /// container so it outlives the scope that created it (a return, a binding, a
    /// closure capture). A no-op for a non-container type.
    pub(crate) fn container_retain(&mut self, handle: Val, ty: &Type) -> Result<()> {
        let f = if super::types::is_dict(ty) || super::types::is_set(ty) {
            self.dict_runtime_fn("__sic_dict_retain")
        } else if super::types::is_list(ty) {
            self.list_runtime_fn("__sic_vec_retain")
        } else {
            return Ok(());
        };
        let h = self.coerce(handle, &Type::void_ptr())?;
        self.push_instr(Instr::Call { dest: None, func: f, args: vec![h], ret_ty: Type::Void });
        Ok(())
    }

    /// Release one reference to a `list`/`dict`/`set` handle (sic.md §"List"/
    /// §"Dict"): decrement its refcount, freeing at zero. A no-op for a
    /// non-container type.
    pub(crate) fn container_release(&mut self, handle: Val, ty: &Type) -> Result<()> {
        let f = if super::types::is_dict(ty) || super::types::is_set(ty) {
            self.dict_runtime_fn("__sic_dict_free")
        } else if super::types::is_list(ty) {
            self.list_runtime_fn("__sic_vec_free")
        } else {
            return Ok(());
        };
        let h = self.coerce(handle, &Type::void_ptr())?;
        self.push_instr(Instr::Call { dest: None, func: f, args: vec![h], ret_ty: Type::Void });
        Ok(())
    }

    /// Register a scope-exit strong release for a freshly-produced container handle
    /// (e.g. a weak `.get` upgrade): spill it to a slot and free it at scope exit.
    pub(crate) fn register_container_release(&mut self, handle: Val, ty: &Type) -> Result<()> {
        let is_dict = super::types::is_dict(ty) || super::types::is_set(ty);
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: Type::void_ptr(), align: None });
        let h = self.coerce(handle, &Type::void_ptr())?;
        self.push_instr(Instr::Store { val: h, ptr: Val::Local(slot) });
        if is_dict {
            self.register_scope_exit(super::func::Cleanup::DictFree { slot: Val::Local(slot) });
        } else {
            self.register_scope_exit(super::func::Cleanup::ListFree { slot: Val::Local(slot) });
        }
        Ok(())
    }

    /// Weak-retain or weak-release a `list`/`dict`/`set` handle (sic.md §"Weak"): a
    /// weak reference does not keep the container alive.
    pub(crate) fn container_weak_op(&mut self, handle: Val, ty: &Type, retain: bool) -> Result<()> {
        let is_dict = super::types::is_dict(ty) || super::types::is_set(ty);
        let name = match (is_dict, retain) {
            (true, true) => "__sic_dict_weak_retain",
            (true, false) => "__sic_dict_weak_release",
            (false, true) => "__sic_vec_weak_retain",
            (false, false) => "__sic_vec_weak_release",
        };
        let f = if is_dict { self.dict_runtime_fn(name) } else { self.list_runtime_fn(name) };
        let h = self.coerce(handle, &Type::void_ptr())?;
        self.push_instr(Instr::Call { dest: None, func: f, args: vec![h], ret_ty: Type::Void });
        Ok(())
    }

    /// If `e` denotes a weak reference (a `weak<T>` local or a `weak<T>` struct
    /// field), its strong container type (sic.md §"Weak").
    pub(crate) fn weak_ref_container_type(&self, e: &Expr) -> Option<Type> {
        // A container element/value declared `weak<T>` reads back as a weak-reference
        // type (`list<weak<T>>[i]`, `dict<K,weak<V>>[k]`); `.get` upgrades it.
        if let Ok(t) = self.infer_expr_type(e) {
            if super::types::is_weak_ref(&t) {
                return Some(super::types::weak_ref_inner(&t, self.ptr_size()));
            }
        }
        match &e.kind {
            ExprKind::Ident(id) => self.weak_locals.get(id).cloned(),
            ExprKind::Field { base, name } | ExprKind::Arrow { base, name } => {
                let bt = self.infer_expr_type(base).ok()?;
                let sname = match super::types::resolve_aggregate(&bt, &self.lowerer.struct_types) {
                    Type::Struct(st) => st.name?,
                    _ => match &bt {
                        Type::Pointer(inner) => match super::types::resolve_aggregate(inner, &self.lowerer.struct_types) {
                            Type::Struct(st) => st.name?,
                            _ => return None,
                        },
                        _ => return None,
                    },
                };
                self.lowerer.struct_weak_fields.get(&sname)?
                    .iter().find(|(fname, _)| fname == name).map(|(_, t)| t.clone())
            }
            _ => None,
        }
    }

    /// Register a scope-exit release for a closure environment (spills it to a
    /// slot so the cleanup can reach it). Unlike a tuple, this runs the closure's
    /// `__dtor` (releasing retained captures) when its refcount reaches zero.
    fn register_closure_release(&mut self, ptr: Val) -> Result<()> {
        let pc = self.coerce(ptr, &Type::char_ptr())?;
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: Type::char_ptr(), align: None });
        self.push_instr(Instr::Store { val: pc, ptr: Val::Local(slot) });
        self.register_scope_exit(super::func::Cleanup::ClosureRelease { slot: Val::Local(slot) });
        Ok(())
    }

    /// Register a scope-exit release for a tuple pointer value (spills it to a
    /// slot so the cleanup can reach it).
    fn register_tuple_release(&mut self, ptr: Val) -> Result<()> {
        let pc = self.coerce(ptr, &Type::char_ptr())?;
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: Type::char_ptr(), align: None });
        self.push_instr(Instr::Store { val: pc, ptr: Val::Local(slot) });
        self.register_scope_exit(super::func::Cleanup::TupleRelease { slot: Val::Local(slot) });
        Ok(())
    }

    /// sic tuple field pointer + type (sic.md §"Tuples"): `t[i]` addresses field
    /// `i` of the tuple. `i` must be an in-range constant.
    fn tuple_field_lvalue(&mut self, base: &Expr, index: &Expr, sp: &crate::lexer::Span) -> Result<LValue> {
        let layout = super::types::tuple_layout_of(&self.infer_expr_type(base)?)
            .ok_or_else(|| CompileError::at("not a tuple".to_string(), sp.file.clone(), sp.line, sp.col))?;
        let nfields = match &layout { Type::Struct(st) => st.fields.len(), _ => 0 };
        // A dynamically typed tuple: box element `index` (checked against the
        // tuple's recorded shape, so the index may be a run-time value) as an
        // `any` whose conversion to a concrete type is exact-type checked.
        if nfields == 0 {
            let data = self.lower_expr(base)?;
            let data = self.coerce(data, &Type::void_ptr())?;
            let iv = self.lower_expr(index)?;
            let iv = self.coerce(iv, &Type::u64())?;
            let any_ty = super::types::any_type();
            let tmp = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: tmp, ty: any_ty.clone(), align: None });
            self.val_types.insert(tmp.0, any_ty.clone());
            let tyf = self.field_ptr_from(LValue::plain(Val::Local(tmp), any_ty.clone()), "ty", false, sp)?;
            let slotf = self.field_ptr_from(LValue::plain(Val::Local(tmp), any_ty.clone()), "slot", false, sp)?;
            let f = self.tuple_runtime_fn("__sic_tuple_get_any");
            let typ = self.coerce(tyf.ptr, &Type::void_ptr())?;
            let slp = self.coerce(slotf.ptr, &Type::void_ptr())?;
            self.push_instr(Instr::Call { dest: None, func: f, args: vec![data, iv.clone(), typ, slp], ret_ty: Type::Void });
            // The element's address for an aggregate: held in the words.
            self.any_from_word_at(Val::Local(tmp))?;
            self.strict_anys.insert(tmp.0, iv);
            return Ok(LValue::plain(Val::Local(tmp), any_ty));
        }
        let idx = self.const_index(index).ok_or_else(|| CompileError::at(
            "a tuple index must be a constant".to_string(), sp.file.clone(), sp.line, sp.col))?;
        if idx < 0 || idx as usize >= nfields {
            return Err(CompileError::at(
                format!("tuple index {} out of range (0..{})", idx, nfields),
                sp.file.clone(), sp.line, sp.col));
        }
        // A tuple value is a pointer to its heap block; index off that pointer.
        let ptr = self.lower_expr(base)?;
        // A bare `tuple t;` typed by a later assignment may still be the empty
        // tuple here (a path that skipped the assignment): check the length.
        if let ExprKind::Ident(n) = &base.kind {
            if let Some(super::func::LookupResult::Local(_, vid)) = self.lookup(n) {
                if self.refined_bare_tuples.contains(&vid) {
                    let data = self.coerce(ptr.clone(), &Type::void_ptr())?;
                    let iv = self.coerce(Constant::uint(idx as u64), &Type::u64())?;
                    let nul = self.coerce(Constant::zero(), &Type::void_ptr())?;
                    let f = self.tuple_runtime_fn("__sic_tuple_elem");
                    let d = self.alloc_val();
                    self.push_instr(Instr::Call { dest: Some(d), func: f, args: vec![data, iv, nul], ret_ty: Type::void_ptr() });
                }
            }
        }
        self.field_ptr_from(LValue::plain(ptr, layout), &idx.to_string(), false, sp)
    }

    /// Evaluate an expression that must be a compile-time integer index.
    fn const_index(&self, e: &Expr) -> Option<i64> {
        crate::lower::eval_const_expr(e, &self.lowerer.enum_consts).ok()
    }

    /// sic tuple unpack `tuple(t0, t1, …) = rhs` (sic.md §"Tuples"): assign each
    /// tuple field into the corresponding target lvalue. Arity and per-element
    /// assignability are checked.
    fn lower_tuple_unpack(&mut self, targets: &[Expr], rhs: &Expr, sp: &crate::lexer::Span) -> Result<Val> {
        let rty = self.infer_expr_type(rhs)?;
        let layout = super::types::tuple_layout_of(&rty).ok_or_else(|| CompileError::at(
            "tuple unpack requires a tuple on the right-hand side".to_string(),
            sp.file.clone(), sp.line, sp.col))?;
        let fields = match &layout { Type::Struct(st) => st.fields.clone(), _ => vec![] };
        // A dynamically typed tuple: check the arity at run time, then assign each
        // `t[i]` — an exact-type-checked element — to its target.
        if fields.is_empty() {
            let base = match &rhs.kind {
                ExprKind::Ident(_) => rhs.clone(),
                _ => {
                    // Bind the tuple to a hidden local for the element reads.
                    let v = self.lower_expr(rhs)?;
                    let name = format!("__sic_unpack_{}", self.unpack_counter);
                    self.unpack_counter += 1;
                    let slot = self.alloc_val();
                    self.push_instr(Instr::Alloca { dest: slot, ty: rty.clone(), align: None });
                    self.push_instr(Instr::Store { val: v, ptr: Val::Local(slot) });
                    self.define_local(name.clone(), rty.clone(), slot);
                    Expr::new(ExprKind::Ident(name), rhs.span.clone())
                }
            };
            let data = self.lower_expr(&base)?;
            let data = self.coerce(data, &Type::void_ptr())?;
            let f = self.tuple_runtime_fn("__sic_tuple_arity");
            let n = self.coerce(Constant::uint(targets.len() as u64), &Type::u64())?;
            self.push_instr(Instr::Call { dest: None, func: f, args: vec![data.clone(), n], ret_ty: Type::Void });
            for (i, tgt) in targets.iter().enumerate() {
                let elem = Expr::new(ExprKind::Index { base: Box::new(base.clone()),
                    index: Box::new(Expr::new(ExprKind::IntLit(i as i64, false), sp.clone())) }, sp.clone());
                self.lower_assign(None, tgt, &elem)?;
            }
            return Ok(data);
        }
        if fields.len() != targets.len() {
            return Err(CompileError::at(
                format!("tuple unpack expects {} values, got {} targets", fields.len(), targets.len()),
                sp.file.clone(), sp.line, sp.col));
        }
        // A tuple value is a pointer to its heap block; read fields off it.
        let src = self.lower_expr(rhs)?;
        for (i, tgt) in targets.iter().enumerate() {
            let dst_lv = self.lower_lvalue(tgt)?;
            let (_, fty) = &fields[i];
            // Type check: the field must be assignable to the target (same type,
            // or a trivial scalar conversion via `coerce`).
            let fld = self.field_ptr_from(LValue::plain(src.clone(), layout.clone()), &i.to_string(), false, sp)?;
            if matches!(fty, Type::Struct(_) | Type::Union(_)) {
                if dst_lv.ty != *fty {
                    return Err(CompileError::at(
                        format!("tuple element {} type mismatch on unpack", i),
                        sp.file.clone(), sp.line, sp.col));
                }
                let size = fty.size_of(self.ptr_size());
                let align = fty.align_of(self.ptr_size());
                // Receiver-retain a `string` element (the tuple owns it): drop the
                // target's previous value, copy the descriptor, then retain the shared
                // payload so it outlives the tuple. A borrowed split view (rc 0) is a
                // no-op either way.
                if super::types::is_sic_string(fty) { self.release_string_at(&dst_lv.ptr)?; }
                self.push_instr(Instr::MemCopy { dst: dst_lv.ptr.clone(), src: fld.ptr, size, align });
                if super::types::is_sic_string(fty) { self.retain_string_at(&dst_lv.ptr)?; }
            } else {
                let v = self.load_lvalue(&fld)?;
                // Receiver-retain a container element: the target takes its own
                // reference and releases its previous handle (so neither the tuple's
                // drop nor the target's leaves the other dangling).
                if super::types::is_list(fty) || super::types::is_dict(fty) || super::types::is_set(fty) {
                    self.container_retain(v.clone(), fty)?;
                    let old = self.alloc_val();
                    self.push_instr(Instr::Load { dest: old, ptr: dst_lv.ptr.clone(), ty: Type::void_ptr() });
                    self.container_release(Val::Local(old), fty)?;
                } else if super::types::is_tuple(fty) || super::types::is_closure(fty) {
                    let npc = self.coerce(v.clone(), &Type::char_ptr())?;
                    self.emit_rc_retain(npc)?;
                }
                self.store_lvalue(&dst_lv, v)?;
            }
        }
        Ok(src)
    }

    /// Materialize a deferred `tuple t;` local on its first assignment: allocate
    /// a pointer slot, bind it to the RHS tuple pointer, and retain the shared
    /// heap block (released at scope exit).
    fn materialize_deferred_tuple(&mut self, name: &str, rhs: &Expr) -> Result<Val> {
        let ty = self.infer_expr_type(rhs)?;
        if !super::types::is_tuple(&ty) {
            return Err(CompileError::at(
                format!("tuple '{}' must be assigned a tuple value", name),
                rhs.span.file.clone(), rhs.span.line, rhs.span.col));
        }
        let vid = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: vid, ty: ty.clone(), align: None });
        self.define_local(name.to_string(), ty.clone(), vid);
        self.deferred_tuples.remove(name);
        let ptr = self.lower_expr(rhs)?;
        let pc = self.coerce(ptr.clone(), &Type::char_ptr())?;
        self.emit_rc_retain(pc)?;
        self.push_instr(Instr::Store { val: ptr, ptr: Val::Local(vid) });
        self.register_scope_exit(super::func::Cleanup::TupleRelease { slot: Val::Local(vid) });
        Ok(Val::Local(vid))
    }

    /// sic array concatenation `a + b` (sic.md §"Arrays and lists"): allocate a
    /// fresh array of the combined length and copy `a`'s then `b`'s elements into
    /// it. Returns a pointer to the temporary (decays like any array value). Both
    /// operands must share an element type.
    fn lower_array_concat(&mut self, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        let (le, la) = match self.infer_expr_type(lhs)? {
            Type::Array { elem, len } => (*elem, len),
            _ => unreachable!("caller checked array operands"),
        };
        let (re, lb) = match self.infer_expr_type(rhs)? {
            Type::Array { elem, len } => (*elem, len),
            _ => unreachable!(),
        };
        if le != re {
            return Err(CompileError::at(
                "array concatenation requires matching element types".to_string(),
                lhs.span.file.clone(), lhs.span.line, lhs.span.col));
        }
        let elem_size = le.size_of(self.ptr_size());
        let result_ty = Type::Array { elem: Box::new(le.clone()), len: la + lb };
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: result_ty.clone(), align: None });
        self.val_types.insert(slot.0, result_ty.clone());

        // Copy `a` at offset 0, then `b` right after it. Array operands decay to a
        // pointer to their first element.
        let a_ptr = self.lower_aggregate_ptr(lhs)?;
        self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: a_ptr, size: la as u64 * elem_size, align: le.align_of(self.ptr_size()) });
        if lb > 0 {
            let b_ptr = self.lower_aggregate_ptr(rhs)?;
            let dst_b = self.alloc_val();
            let bc = self.coerce(Val::Local(slot), &Type::char_ptr())?;
            self.push_instr(Instr::GetElemPtr { dest: dst_b, base: bc, index: Constant::int(la as i64 * elem_size as i64), elem_size: 1, result_ty: Type::char_ptr() });
            self.push_instr(Instr::MemCopy { dst: Val::Local(dst_b), src: b_ptr, size: lb as u64 * elem_size, align: le.align_of(self.ptr_size()) });
        }
        Ok(Val::Local(slot))
    }

    /// Whether `e` is an actual `string`-typed expression. Used to decide that a
    /// `+` is string concatenation. A bare string literal does NOT count here (so
    /// `"abc" + 1` stays pointer arithmetic); the literal is still accepted as the
    /// *other* operand once concatenation is triggered by a real string.
    pub(crate) fn is_string_operand(&self, e: &Expr) -> bool {
        matches!(self.infer_expr_type(e), Ok(t) if super::types::is_sic_string(&t))
    }

    /// Load a `string`/literal operand of `+` as a `(data, size)` pair (size as
    /// i64). A `string` reads its slice fields; a literal uses a fresh cstring
    /// global and its compile-time byte length.
    fn string_operand_parts(&mut self, e: &Expr) -> Result<(Val, Val)> {
        let (data, size, _) = self.string_operand_parts_rc(e)?;
        Ok((data, size))
    }

    /// [`string_operand_parts`] plus, for a native `string` operand, its `rc`
    /// (the owner a VIEW of it must retain — `s.trim()`, `s.split(..)`), read from
    /// the same descriptor so `e` is evaluated once. `None` for a literal/`char*`.
    fn string_operand_parts_rc(&mut self, e: &Expr) -> Result<(Val, Val, Option<Val>)> {
        if let ExprKind::StringLit(s) = &e.kind {
            let data = self.emit_cstring(s);
            return Ok((data, Constant::int(s.len() as i64), None));
        }
        let ty = self.infer_expr_type(e)?;
        // A `char*` / `char[]` operand is a NUL-terminated C string: its parts are
        // the pointer and `strlen` (so `str + argv[1]` / `str + buf` work, not only
        // `str + "literal"`).
        let is_cstr = matches!(&ty, Type::Pointer(inner) if matches!(inner.as_ref(), Type::Int { bits: 8, .. }))
            || matches!(&ty, Type::Array { elem, .. } if matches!(elem.as_ref(), Type::Int { bits: 8, .. }));
        if !super::types::is_sic_string(&ty) && is_cstr {
            let v = self.lower_expr(e)?;
            let cp = self.coerce(v, &Type::char_ptr())?;
            let len = self.emit_strlen(cp.clone())?;
            let len = self.coerce(len, &Type::i64())?;
            return Ok((cp, len, None));
        }
        if !super::types::is_sic_string(&ty) {
            return Err(CompileError::at(
                "operand of string `+` is neither a string nor a string literal".to_string(),
                e.span.file.clone(), e.span.line, e.span.col,
            ));
        }
        // Force the known string layout. When `e` is a string reached THROUGH a
        // pointer (`(*sp)`, a `string*` parameter), its pointee is stored opaque
        // (name only, no fields — see [[sic-opaque-aggregates]]), so resolving
        // `.data`/`.size` off the inferred type fails. The string descriptor's
        // layout is fixed, so take `e`'s address and read the fields against
        // `sic_string_type` directly.
        let sty = super::types::sic_string_type(self.ptr_size());
        let ptr = match self.lower_lvalue(e) { Ok(lv) => lv.ptr, Err(_) => self.lower_aggregate_ptr(e)? };
        let data_lv = self.field_ptr_from(LValue::plain(ptr.clone(), sty.clone()), "data", false, &e.span)?;
        let data = self.load_lvalue(&data_lv)?;
        let size_lv = self.field_ptr_from(LValue::plain(ptr.clone(), sty.clone()), "size", false, &e.span)?;
        let size = self.load_lvalue(&size_lv)?;
        let size = self.coerce(size, &Type::i64())?;
        let rc_lv = self.field_ptr_from(LValue::plain(ptr, sty), "rc", false, &e.span)?;
        let rc = self.load_lvalue(&rc_lv)?;
        Ok((data, size, Some(rc)))
    }

    /// sic native string comparison `a == b` / `a != b` (sic.md §"Built-in
    /// string"): equal iff the byte lengths match and the bytes are identical —
    /// `size_a == size_b && memcmp(data_a, data_b, size) == 0`. No NUL-termination,
    /// no `.str`, no copy; slices compare their view of the shared buffer. `memcmp`
    /// is called over `min(size_a, size_b)` so it never reads past either buffer
    /// (a length mismatch already makes the result unequal).
    fn lower_string_compare(&mut self, op: BinOpKind, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        let (d1, s1) = self.string_operand_parts(lhs)?;
        let (d2, s2) = self.string_operand_parts(rhs)?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let s1u = self.coerce(s1, &usize_ty)?;
        let s2u = self.coerce(s2, &usize_ty)?;

        // min(s1, s2) — the safe memcmp length.
        let lt = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: lt, op: CmpOp::IULt, lhs: s1u.clone(), rhs: s2u.clone(), ty: usize_ty.clone() });
        let minsz = self.alloc_val();
        self.push_instr(Instr::Select { dest: minsz, cond: Val::Local(lt), on_true: s1u.clone(), on_false: s2u.clone(), ty: usize_ty.clone() });

        let voidp = Type::void_ptr();
        let memcmp = self.lowerer.module.func_ref_by_name("memcmp").unwrap_or_else(|| {
            self.lowerer.module.add_extern(ExternFunc {
                name: "memcmp".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::i32(), params: vec![voidp.clone(), voidp.clone(), usize_ty.clone()], variadic: false },
            })
        });
        let d1v = self.coerce(d1, &voidp)?;
        let d2v = self.coerce(d2, &voidp)?;
        let cmp = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(cmp), func: memcmp, args: vec![d1v, d2v, Val::Local(minsz)], ret_ty: Type::i32() });

        let content_eq = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: content_eq, op: CmpOp::IEq, lhs: Val::Local(cmp), rhs: Constant::zero(), ty: Type::i32() });
        let size_eq = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: size_eq, op: CmpOp::IEq, lhs: s1u, rhs: s2u, ty: usize_ty });
        let equal = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: equal, op: BinOp::And, lhs: Val::Local(size_eq), rhs: Val::Local(content_eq), ty: Type::Bool });

        let bool_result = if op == BinOpKind::Ne {
            let ne = self.alloc_val();
            self.push_instr(Instr::UnaryOp { dest: ne, op: UnOp::BoolNot, val: Val::Local(equal), ty: Type::Bool });
            Val::Local(ne)
        } else {
            Val::Local(equal)
        };
        // Comparisons yield i32 0/1 (C convention).
        let ext = self.alloc_val();
        self.push_instr(Instr::Cast { dest: ext, op: CastOp::ZExt, val: bool_result, to_ty: Type::i32() });
        Ok(Val::Local(ext))
    }

    /// sic `a + b` on strings: allocate an owned refcount block
    /// `[ rc(usize) | data...(total) | NUL ]`, copy both halves, and return the
    /// joined `string` with `rc` = 1. Released (freed) at scope exit.
    /// sic `s.dup` (sic.md §"Strings"): an OWNED heap copy of a string / C string.
    /// Unlike `string s = <char*>` (a non-owning VIEW), the result owns its bytes in
    /// a `[rc=1 | text | NUL]` block — so it can safely outlive a local buffer it
    /// was formatted into (e.g. `char b[32]; snprintf(b,…); return b.dup;`), where
    /// returning the view would dangle.
    /// Build an OWNED string (`[rc=1 | text | NUL]`) copying `size` bytes from
    /// `data`. Returns a descriptor pointer with a real heap `rc`. Does NOT register
    /// a scope-exit release — the caller decides ownership (a temp registers one; a
    /// returned value is moved out).
    pub(crate) fn owned_string_from_parts(&mut self, data: Val, size: Val) -> Result<Val> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let word = self.ptr_size() as i64; // sizeof(usize) — the rc cell
        let bufsize = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: bufsize, op: BinOp::Add, lhs: size.clone(), rhs: Constant::int(word + 1), ty: Type::i64() });
        let block = self.emit_malloc(Val::Local(bufsize))?; // char*
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        self.push_instr(Instr::Store { val: one, ptr: block.clone() }); // rc = 1
        let dptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: dptr, base: block.clone(), index: Constant::int(word), elem_size: 1, result_ty: Type::char_ptr() });
        self.emit_memcpy(Val::Local(dptr), data, size.clone())?;
        let endp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: endp, base: Val::Local(dptr), index: size.clone(), elem_size: 1, result_ty: Type::char_ptr() });
        self.push_instr(Instr::MemSet { dst: Val::Local(endp), val: Constant::zero(), size: 1, align: 1 });
        self.make_string_val(Val::Local(dptr), size, block)
    }

    /// Build a refcounted `string` in a SINGLE heap block — `[ rc | descriptor |
    /// bytes | NUL ]` — and return the DESCRIPTOR pointer (`block + wordsize`). The
    /// rc cell sits at the block base, so `descriptor.rc == block`: a
    /// `__sic_str_release(rc)` frees the whole block, exactly like a normal owned
    /// string. This lets a container value be SHARED (refcounted) with any local
    /// that reads it — an overwrite/remove/free releases (decrements) the block
    /// instead of raw-freeing it out from under an outstanding reader
    /// (sic.md §"Dict"/§"List"; must stay in sync with the runtime's
    /// `__sic_str_owned`). Stored with `vowned = 2` (refcounted).
    fn emit_dict_owned_string(&mut self, data: Val, size: Val) -> Result<Val> {
        let ps = self.ptr_size() as i64;
        let sty = super::types::sic_string_type(self.ptr_size());
        let hdr = sty.size_of(self.ptr_size()) as i64; // 24: the descriptor
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let size_i = self.coerce(size.clone(), &Type::i64())?;
        let total = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: total, op: BinOp::Add, lhs: size_i.clone(), rhs: Constant::int(hdr + ps + 1), ty: Type::i64() });
        let block = self.emit_malloc(Val::Local(total))?; // char* — the rc cell base
        // rc cell at block+0.
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        let rcslot = self.coerce(block.clone(), &Type::Pointer(Box::new(usize_ty.clone())))?;
        self.push_instr(Instr::Store { val: one, ptr: rcslot });
        // descriptor pointer = block + wordsize.
        let desc = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: desc, base: block.clone(), index: Constant::int(ps), elem_size: 1, result_ty: Type::char_ptr() });
        // bytes at block + word + hdr; copy `size` bytes and NUL-terminate.
        let bytes = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: bytes, base: block.clone(), index: Constant::int(ps + hdr), elem_size: 1, result_ty: Type::char_ptr() });
        self.emit_memcpy(Val::Local(bytes), data, size.clone())?;
        let endp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: endp, base: Val::Local(bytes), index: size_i, elem_size: 1, result_ty: Type::char_ptr() });
        self.push_instr(Instr::MemSet { dst: Val::Local(endp), val: Constant::zero(), size: 1, align: 1 });
        // Descriptor at block+word: { data = bytes, size, rc = block }.
        let desc_str = self.coerce(Val::Local(desc), &Type::Pointer(Box::new(sty.clone())))?;
        if let Some((dptr, dty, _)) = self.member_at(&desc_str, &sty, 0) { let v = self.coerce(Val::Local(bytes), &dty)?; self.push_instr(Instr::Store { val: v, ptr: dptr }); }
        if let Some((sptr, sfty, _)) = self.member_at(&desc_str, &sty, 1) { let v = self.coerce(size, &sfty)?; self.push_instr(Instr::Store { val: v, ptr: sptr }); }
        if let Some((rptr, rfty, _)) = self.member_at(&desc_str, &sty, 2) { let v = self.coerce(block.clone(), &rfty)?; self.push_instr(Instr::Store { val: v, ptr: rptr }); }
        Ok(Val::Local(desc))
    }

    fn emit_string_dup(&mut self, base: &Expr) -> Result<Val> {
        let (data, size) = self.string_operand_parts(base)?;
        let sv = self.owned_string_from_parts(data, size)?;
        self.register_scope_exit(super::func::Cleanup::StringRelease { addr: sv.clone() });
        Ok(sv)
    }

    /// Move a `string` into the sret slot on `return`: if `src` is a copy-on-escape
    /// view of a LOCAL stack buffer (`rc == 1` sentinel), materialize an OWNED copy
    /// (the buffer dies with the frame); otherwise move the descriptor and retain
    /// (a real refcount is shared with the caller; a static/borrowed view is
    /// rc<=0-safe). Contents are copied ONLY for the escaping local-buffer case.
    pub(crate) fn emit_string_return_into(&mut self, sret: &Val, src: &Val) -> Result<()> {
        let sty = super::types::sic_string_type(self.ptr_size());
        let size_bytes = sty.size_of(self.ptr_size());
        let align = sty.align_of(self.ptr_size()) as u64;
        let rcty = self.rc_ptr_ty();
        // rc = src->rc
        let (rcptr, rfty, _) = self.member_at(src, &sty, 2).expect("string has rc field");
        let rc = self.alloc_val();
        self.push_instr(Instr::Load { dest: rc, ptr: rcptr, ty: rfty });
        let sentinel = self.coerce(Constant::int(Self::RC_LOCAL_SENTINEL), &rcty)?;
        let is_sent = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_sent, op: CmpOp::IEq, lhs: Val::Local(rc), rhs: sentinel, ty: rcty });
        let dup_bb = self.new_block_after_current();
        let move_bb = self.new_block_after_current();
        let join = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_sent), then_bb: dup_bb, else_bb: move_bb });
        // dup: owned copy of the local buffer's bytes
        self.switch_to_block(dup_bb);
        let (dptr, dty, _) = self.member_at(src, &sty, 0).unwrap();
        let data = self.alloc_val();
        self.push_instr(Instr::Load { dest: data, ptr: dptr, ty: dty });
        let (sptr, s2ty, _) = self.member_at(src, &sty, 1).unwrap();
        let size = self.alloc_val();
        self.push_instr(Instr::Load { dest: size, ptr: sptr, ty: s2ty });
        let owned = self.owned_string_from_parts(Val::Local(data), Val::Local(size))?;
        self.push_instr(Instr::MemCopy { dst: sret.clone(), src: owned, size: size_bytes, align });
        self.set_terminator(Terminator::Jump(join));
        // move: copy descriptor + retain (noop for a non-owning view)
        self.switch_to_block(move_bb);
        self.push_instr(Instr::MemCopy { dst: sret.clone(), src: src.clone(), size: size_bytes, align });
        self.retain_string_at(sret)?;
        self.set_terminator(Terminator::Jump(join));
        self.switch_to_block(join);
        Ok(())
    }

    /// Store string `src` into `dst`, a place that may outlive this frame (a
    /// field, a global): an owned copy of a copy-on-escape view, else `src`
    /// shared. The previous value is released after the new one is taken.
    pub(crate) fn store_string_owning(&mut self, dst: &Val, src: &Val) -> Result<()> {
        let sty = super::types::sic_string_type(self.ptr_size());
        let tmp = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: tmp, ty: sty.clone(), align: None });
        self.emit_string_return_into(&Val::Local(tmp), src)?;
        self.release_string_at(dst)?;
        let size = sty.size_of(self.ptr_size());
        let align = sty.align_of(self.ptr_size()) as u64;
        self.push_instr(Instr::MemCopy { dst: dst.clone(), src: Val::Local(tmp), size, align });
        Ok(())
    }

    /// Whether `e` names a local variable (a parameter too): not a field, an
    /// element, a dereference or a global.
    pub(crate) fn is_local_var_expr(&self, e: &Expr) -> bool {
        matches!(&e.kind, ExprKind::Ident(n) if matches!(self.lookup(n), Some(super::func::LookupResult::Local(..))))
    }

    fn lower_string_concat(&mut self, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        let (d1, s1) = self.string_operand_parts(lhs)?;
        let (d2, s2) = self.string_operand_parts(rhs)?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let word = self.ptr_size() as i64; // sizeof(usize) — the rc cell

        // total = s1 + s2 ; block = malloc(word + total + 1)
        let total = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: total, op: BinOp::Add, lhs: s1.clone(), rhs: s2.clone(), ty: Type::i64() });
        let bufsize = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: bufsize, op: BinOp::Add, lhs: Val::Local(total), rhs: Constant::int(word + 1), ty: Type::i64() });
        let block = self.emit_malloc(Val::Local(bufsize))?; // char*

        // rc cell at block[0] = 1
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        self.push_instr(Instr::Store { val: one, ptr: block.clone() });
        // data = block + word
        let data = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: data, base: block.clone(), index: Constant::int(word), elem_size: 1, result_ty: Type::char_ptr() });

        // memcpy(data, d1, s1); memcpy(data + s1, d2, s2); data[total] = 0
        self.emit_memcpy(Val::Local(data), d1, s1.clone())?;
        let mid = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: mid, base: Val::Local(data), index: s1, elem_size: 1, result_ty: Type::char_ptr() });
        self.emit_memcpy(Val::Local(mid), d2, s2)?;
        let endp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: endp, base: Val::Local(data), index: Val::Local(total), elem_size: 1, result_ty: Type::char_ptr() });
        self.push_instr(Instr::MemSet { dst: Val::Local(endp), val: Constant::zero(), size: 1, align: 1 });

        // rc = block (the refcount cell address). Register the temp for release
        // so an intermediate that is never bound to a variable is still freed.
        let sv = self.make_string_val(Val::Local(data), Val::Local(total), block)?;
        self.register_scope_exit(super::func::Cleanup::StringRelease { addr: sv.clone() });
        Ok(sv)
    }

    pub fn emit_binop(&mut self, op: BinOpKind, l: Val, r: Val) -> Result<Val> {
        let lt = self.val_type(&l);
        let rt = self.val_type(&r);

        // Handle pointer arithmetic: ptr + int, int + ptr, ptr - int
        if matches!(op, BinOpKind::Add | BinOpKind::Sub) {
            match (&lt, &rt) {
                (Type::Pointer(elem), _) if !matches!(rt, Type::Pointer(_)) => {
                    let inner = match elem.as_ref() { Type::Array { elem: e, .. } => *e.clone(), t => t.clone() };
                    // Resolve an opaque pointee aggregate so the element stride is
                    // its real size, not 0/1 (pointer pointees are stored opaque).
                    let inner = super::types::resolve_aggregate(&inner, &self.lowerer.struct_types);
                    let elem_size = inner.size_of(self.ptr_size()) as i64;
                    let idx = self.coerce(r, &Type::i64())?;
                    let idx = if op == BinOpKind::Sub {
                        let neg = self.alloc_val();
                        self.push_instr(Instr::UnaryOp { dest: neg, op: UnOp::Neg, val: idx, ty: Type::i64() });
                        Val::Local(neg)
                    } else { idx };
                    let dest = self.alloc_val();
                    self.push_instr(Instr::GetElemPtr { dest, base: l, index: idx, elem_size: elem_size.unsigned_abs(), result_ty: Type::Pointer(Box::new(inner.clone())) });
                    self.val_types.insert(dest.0, Type::Pointer(Box::new(inner)));
                    return Ok(Val::Local(dest));
                }
                (_, Type::Pointer(elem)) if op == BinOpKind::Add => {
                    let inner = match elem.as_ref() { Type::Array { elem: e, .. } => *e.clone(), t => t.clone() };
                    let inner = super::types::resolve_aggregate(&inner, &self.lowerer.struct_types);
                    let elem_size = inner.size_of(self.ptr_size());
                    let idx = self.coerce(l, &Type::i64())?;
                    let dest = self.alloc_val();
                    self.push_instr(Instr::GetElemPtr { dest, base: r, index: idx, elem_size, result_ty: Type::Pointer(Box::new(inner.clone())) });
                    self.val_types.insert(dest.0, Type::Pointer(Box::new(inner)));
                    return Ok(Val::Local(dest));
                }
                (Type::Pointer(elem), Type::Pointer(_)) if op == BinOpKind::Sub => {
                    // ptr - ptr → (ptr - ptr) / elem_size
                    let inner = match elem.as_ref() { Type::Array { elem: e, .. } => (**e).clone(), t => t.clone() };
                    let inner = super::types::resolve_aggregate(&inner, &self.lowerer.struct_types);
                    let elem_size = inner.size_of(self.ptr_size()) as i64;
                    let pd = self.ptrdiff_ty();
                    let lp = self.coerce(l, &pd)?;
                    let rp = self.coerce(r, &pd)?;
                    let diff = self.alloc_val();
                    self.push_instr(Instr::BinOp { dest: diff, op: BinOp::Sub, lhs: lp, rhs: rp, ty: pd.clone() });
                    if elem_size > 1 {
                        let elem_size_val = Constant::int(elem_size);
                        let quot = self.alloc_val();
                        self.push_instr(Instr::BinOp { dest: quot, op: BinOp::SDiv, lhs: Val::Local(diff), rhs: elem_size_val, ty: pd });
                        return Ok(Val::Local(quot));
                    }
                    return Ok(Val::Local(diff));
                }
                _ => {}
            }
        }

        let common = usual_arith_conv(&lt, &rt);
        // A shift's type is its promoted LEFT operand's (C 6.5.7p3) — the count
        // does not take part in the usual conversions: `(short)1 << 1L` is an
        // int, and `-8 >> 1u` is an arithmetic (signed) shift, not logical.
        let is_int = |t: &Type| matches!(t, Type::Int { .. } | Type::Bool);
        let shift = matches!(op, BinOpKind::Shl | BinOpKind::Shr) && is_int(&lt) && is_int(&rt);
        let common = if shift { lt.integer_promote() } else { common };
        // sic defines any shift count (sic.md §"Rotate and shift"): a count wider
        // than the shifted type is clamped to `width` before narrowing, so a huge
        // count still shifts everything out instead of wrapping to a small one.
        let r = if shift && self.is_sic()
            && rt.integer_promote().size_of(self.ptr_size()) > common.size_of(self.ptr_size())
        {
            let wty = rt.integer_promote();
            let width = Constant::int((common.size_of(self.ptr_size()) * 8) as i64);
            let over = self.alloc_val();
            let cmp = if wty.is_signed() { CmpOp::ISGt } else { CmpOp::IUGt };
            self.push_instr(Instr::Cmp { dest: over, op: cmp, lhs: r.clone(), rhs: width.clone(), ty: wty.clone() });
            let clamped = self.alloc_val();
            self.push_instr(Instr::Select { dest: clamped, cond: Val::Local(over), on_true: width, on_false: r, ty: wty.clone() });
            self.val_types.insert(clamped.0, wty);
            Val::Local(clamped)
        } else { r };

        let lc = self.coerce(l, &common)?;
        let rc = self.coerce(r, &common)?;

        let is_float = common.is_float();
        let is_signed = common.is_signed();

        let (ir_op, result_ty) = match op {
            BinOpKind::Add => (if is_float { BinOp::FAdd } else { BinOp::Add }, common.clone()),
            BinOpKind::Sub => (if is_float { BinOp::FSub } else { BinOp::Sub }, common.clone()),
            BinOpKind::Mul => (if is_float { BinOp::FMul } else { BinOp::Mul }, common.clone()),
            BinOpKind::Div => {
                let op = if is_float { BinOp::FDiv } else if is_signed { BinOp::SDiv } else { BinOp::UDiv };
                (op, common.clone())
            }
            BinOpKind::Rem => {
                let op = if is_float { BinOp::FRem } else if is_signed { BinOp::SRem } else { BinOp::URem };
                (op, common.clone())
            }
            BinOpKind::BitAnd => (BinOp::And, common.clone()),
            BinOpKind::BitOr  => (BinOp::Or,  common.clone()),
            BinOpKind::BitXor => (BinOp::Xor, common.clone()),
            BinOpKind::Shl    => (BinOp::Shl,  common.clone()),
            BinOpKind::Shr    => (if is_signed { BinOp::AShr } else { BinOp::LShr }, common.clone()),
            BinOpKind::RotL   => (BinOp::Rotl, common.clone()),
            BinOpKind::RotR   => (BinOp::Rotr, common.clone()),
            // Comparisons return i32 (C convention: 0 or 1)
            BinOpKind::Eq | BinOpKind::Ne | BinOpKind::Lt | BinOpKind::Le |
            BinOpKind::Gt | BinOpKind::Ge => {
                let cmp_op = if is_float {
                    match op {
                        BinOpKind::Eq => CmpOp::FOEq, BinOpKind::Ne => CmpOp::FONe,
                        BinOpKind::Lt => CmpOp::FOLt, BinOpKind::Le => CmpOp::FOLe,
                        BinOpKind::Gt => CmpOp::FOGt, BinOpKind::Ge => CmpOp::FOGe,
                        _ => unreachable!()
                    }
                } else if is_signed {
                    match op {
                        BinOpKind::Eq => CmpOp::IEq,  BinOpKind::Ne => CmpOp::INe,
                        BinOpKind::Lt => CmpOp::ISLt, BinOpKind::Le => CmpOp::ISLe,
                        BinOpKind::Gt => CmpOp::ISGt, BinOpKind::Ge => CmpOp::ISGe,
                        _ => unreachable!()
                    }
                } else {
                    // Unsigned ints AND pointers: pointer relational comparisons
                    // are unsigned (addresses like 0xffff... must compare above
                    // real heap/stack addresses, not as a negative number).
                    match op {
                        BinOpKind::Eq => CmpOp::IEq,  BinOpKind::Ne => CmpOp::INe,
                        BinOpKind::Lt => CmpOp::IULt, BinOpKind::Le => CmpOp::IULe,
                        BinOpKind::Gt => CmpOp::IUGt, BinOpKind::Ge => CmpOp::IUGe,
                        _ => unreachable!()
                    }
                };
                let cmp_dest = self.alloc_val();
                self.push_instr(Instr::Cmp { dest: cmp_dest, op: cmp_op, lhs: lc, rhs: rc, ty: common.clone() });
                // Extend bool to i32
                let ext_dest = self.alloc_val();
                self.push_instr(Instr::Cast { dest: ext_dest, op: CastOp::ZExt, val: Val::Local(cmp_dest), to_ty: Type::i32() });
                return Ok(Val::Local(ext_dest));
            }
            BinOpKind::LogAnd | BinOpKind::LogOr => unreachable!(),
        };

        // SIC defines integer `÷0` and `%0` as 0 (sic.md §"Integer overflow"),
        // rather than C's undefined behavior / hardware trap.
        if self.is_sic()
            && matches!(ir_op, BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem)
        {
            // In `unsafe` / a `divide_by_zero` guard, `÷0` is an exception instead
            // (sic.md §"Errors and exceptions"): trap or jump to the guard.
            if self.divzero_active() {
                let (safe_rhs, is_zero, is_ovf) = self.div_fault_guards(ir_op, &lc, &rc, &result_ty);
                let tgt = self.divzero_target();
                self.branch_on_exception(is_zero, tgt);
                // Signed division overflow (`INT_MIN / -1`) also faults the hardware
                // divide (#DE). When an overflow guard is active (`unsafe` /
                // `overflow{}`) trap it like any other overflow; otherwise it wraps
                // on the fall-through (the fault-safe divisor keeps it from crashing).
                if self.overflow_active() {
                    let otgt = self.overflow_target();
                    self.branch_on_exception(is_ovf, otgt);
                }
                // Fall-through: divide by the fault-safe divisor (== the real
                // divisor once the fault cases above are excluded).
                if let Some(v) = self.emit_div_rem_libcall(ir_op, lc.clone(), safe_rhs.clone(), &result_ty) {
                    return Ok(v);
                }
                let dest = self.alloc_val();
                self.push_instr(Instr::BinOp { dest, op: ir_op, lhs: lc, rhs: safe_rhs, ty: result_ty });
                return Ok(Val::Local(dest));
            }
            return Ok(self.guarded_div_rem(ir_op, lc, rc, result_ty));
        }
        // SIC defines out-of-range shifts (sic.md §"Rotate and shift"): count ≥
        // width → 0 (signed `>>` → sign-fill); count ≤ 0 → value unchanged.
        if self.is_sic() && matches!(ir_op, BinOp::Shl | BinOp::AShr | BinOp::LShr) {
            return Ok(self.guarded_shift(ir_op, lc, rc, result_ty));
        }
        // sic `unsafe` / `overflow` guard: integer `+ - *` traps on overflow
        // (sic.md §"Integer overflow") instead of wrapping. The wrapping result is
        // computed but committed only on the no-overflow path (so a caught op
        // "changes no values").
        if self.is_sic() && matches!(ir_op, BinOp::Add | BinOp::Sub | BinOp::Mul)
            && self.overflow_active()
        {
            let dest = self.alloc_val();
            self.push_instr(Instr::BinOp { dest, op: ir_op, lhs: lc.clone(), rhs: rc.clone(), ty: result_ty.clone() });
            let res = Val::Local(dest);
            let ovf = self.emit_overflow_flag(ir_op, &lc, &rc, &res, &result_ty);
            let tgt = self.overflow_target();
            self.branch_on_exception(ovf, tgt);
            return Ok(res);
        }
        if let Some(v) = self.emit_div_rem_libcall(ir_op, lc.clone(), rc.clone(), &result_ty) {
            return Ok(v);
        }
        let dest = self.alloc_val();
        self.push_instr(Instr::BinOp { dest, op: ir_op, lhs: lc, rhs: rc, ty: result_ty });
        Ok(Val::Local(dest))
    }

    /// Compute the `÷0` flag, the signed-overflow (`INT_MIN / -1`) flag, and a
    /// divisor that never faults the hardware divide (`1` in either bad case, else
    /// the real divisor). On x86 `idiv`/`div` raises `#DE` (→ SIGFPE) on BOTH a
    /// zero divisor and the signed `INT_MIN / -1` overflow, so a bare divide of
    /// those crashes uncontrolledly. Dividing by `1` instead yields exactly SIC's
    /// defined results — `x/1 == x` (so `INT_MIN / -1` wraps to `INT_MIN`) and
    /// `x%1 == 0` — leaving the caller to override only the `÷0` case (→ 0) when it
    /// wants `÷0 → 0`. The overflow flag is set only for 8/16/32/64-bit signed
    /// types (the hardware divide widths — narrower/odd widths can't reach the
    /// register minimum, and the 128-bit path is a non-faulting software libcall).
    fn div_fault_guards(&mut self, op: BinOp, lc: &Val, rc: &Val, ty: &Type) -> (Val, Val, Val) {
        let is_zero = self.alloc_val();
        self.push_instr(Instr::Cmp {
            dest: is_zero, op: CmpOp::IEq, lhs: rc.clone(), rhs: Constant::int(0), ty: ty.clone(),
        });
        let mut bad = Val::Local(is_zero);
        let mut is_ovf = Val::Const(Constant::Bool(false));
        if matches!(op, BinOp::SDiv | BinOp::SRem) {
            if let Some(bits) = ty.int_bits() {
                if matches!(bits, 8 | 16 | 32 | 64) {
                    let min = i64::MIN >> (64 - bits); // sign-extended INT_MIN for `bits`
                    let is_min = self.alloc_val();
                    self.push_instr(Instr::Cmp {
                        dest: is_min, op: CmpOp::IEq, lhs: lc.clone(), rhs: Constant::int(min), ty: ty.clone(),
                    });
                    let is_neg1 = self.alloc_val();
                    self.push_instr(Instr::Cmp {
                        dest: is_neg1, op: CmpOp::IEq, lhs: rc.clone(), rhs: Constant::int(-1), ty: ty.clone(),
                    });
                    let ovf = self.alloc_val();
                    self.push_instr(Instr::BinOp {
                        dest: ovf, op: BinOp::And, lhs: Val::Local(is_min), rhs: Val::Local(is_neg1), ty: Type::Bool,
                    });
                    is_ovf = Val::Local(ovf);
                    let both = self.alloc_val();
                    self.push_instr(Instr::BinOp {
                        dest: both, op: BinOp::Or, lhs: Val::Local(is_zero), rhs: is_ovf.clone(), ty: Type::Bool,
                    });
                    bad = Val::Local(both);
                }
            }
        }
        let safe = self.alloc_val();
        self.push_instr(Instr::Select {
            dest: safe, cond: bad, on_true: Constant::int(1), on_false: rc.clone(), ty: ty.clone(),
        });
        (Val::Local(safe), Val::Local(is_zero), is_ovf)
    }

    /// SIC integer `÷0`/`%0` → 0, and the signed `INT_MIN / -1` overflow → the
    /// wrapping result (`INT_MIN` for `/`, `0` for `%`). Divide by a fault-safe
    /// divisor so the hardware divide never `#DE`s, then select 0 for `÷0`.
    fn guarded_div_rem(&mut self, op: BinOp, lc: Val, rc: Val, ty: Type) -> Val {
        let (safe_rhs, is_zero, _is_ovf) = self.div_fault_guards(op, &lc, &rc, &ty);
        let q = if let Some(v) =
            self.emit_div_rem_libcall(op, lc.clone(), safe_rhs.clone(), &ty)
        {
            v
        } else {
            let d = self.alloc_val();
            self.push_instr(Instr::BinOp {
                dest: d, op, lhs: lc, rhs: safe_rhs, ty: ty.clone(),
            });
            Val::Local(d)
        };
        // ÷0 → 0 (both div and rem). The signed-overflow case already produced the
        // correct wrap via `x/1`/`x%1`, so it is not overridden here.
        let result = self.alloc_val();
        self.push_instr(Instr::Select {
            dest: result, cond: is_zero,
            on_true: Constant::int(0), on_false: q, ty,
        });
        Val::Local(result)
    }

    /// SIC out-of-range shift semantics (sic.md §"Rotate and shift"). Cranelift
    /// masks the shift count to the operand width; SIC instead defines count ≥
    /// width → 0 (arithmetic `>>` → sign fill) and count ≤ 0 → value unchanged.
    /// The in-range shift is only *used* for 0<count<width (where masking is a
    /// no-op); the out-of-range cases are picked with `select`.
    fn guarded_shift(&mut self, op: BinOp, lc: Val, rc: Val, ty: Type) -> Val {
        let bits = ty.int_bits().unwrap_or(32) as i64;

        let normal = self.alloc_val();
        self.push_instr(Instr::BinOp {
            dest: normal, op, lhs: lc.clone(), rhs: rc.clone(), ty: ty.clone(),
        });
        // Value when count ≥ width: 0, except signed `>>` fills the sign bit
        // (= arithmetic-shift the value by width-1).
        let overflow_val = if matches!(op, BinOp::AShr) {
            let d = self.alloc_val();
            self.push_instr(Instr::BinOp {
                dest: d, op: BinOp::AShr, lhs: lc.clone(),
                rhs: Constant::int(bits - 1), ty: ty.clone(),
            });
            Val::Local(d)
        } else {
            Constant::int(0)
        };
        // The count is compared as signed: a shift amount is conceptually signed
        // ("zero or negative → unchanged"), and realistic counts are tiny, so a
        // high-bit-set count means "negative", not "> 2 billion".
        let ge_w = self.alloc_val();
        self.push_instr(Instr::Cmp {
            dest: ge_w, op: CmpOp::ISGe, lhs: rc.clone(), rhs: Constant::int(bits), ty: ty.clone(),
        });
        let inner = self.alloc_val();
        self.push_instr(Instr::Select {
            dest: inner, cond: Val::Local(ge_w),
            on_true: overflow_val, on_false: Val::Local(normal), ty: ty.clone(),
        });
        // count ≤ 0 → value unchanged.
        let le0 = self.alloc_val();
        self.push_instr(Instr::Cmp {
            dest: le0, op: CmpOp::ISLe, lhs: rc, rhs: Constant::int(0), ty: ty.clone(),
        });
        let result = self.alloc_val();
        self.push_instr(Instr::Select {
            dest: result, cond: Val::Local(le0),
            on_true: lc, on_false: Val::Local(inner), ty,
        });
        Val::Local(result)
    }

    /// If `op` is an integer divide/remainder on a 128-bit type, emit a call to
    /// the compiler-rt helper (`__divti3`/`__udivti3`/`__modti3`/`__umodti3`) and
    /// return its result — Cranelift's x64 backend can't lower `udiv.i128` etc.
    /// natively. Otherwise return None so the caller emits a plain `BinOp`.
    fn emit_div_rem_libcall(&mut self, op: BinOp, lhs: Val, rhs: Val, ty: &Type) -> Option<Val> {
        if !matches!(ty, Type::Int { bits: 128, .. }) { return None; }
        let name = match op {
            BinOp::SDiv => "__divti3",
            BinOp::UDiv => "__udivti3",
            BinOp::SRem => "__modti3",
            BinOp::URem => "__umodti3",
            _ => return None,
        };
        let fref = self.lowerer.module.func_ref_by_name(name).unwrap_or_else(|| {
            self.lowerer.module.add_extern(sic_ir::ExternFunc {
                name: name.to_string(),
                sig: sic_ir::FunctionType { cc: Default::default(),
                    ret: ty.clone(),
                    params: vec![ty.clone(), ty.clone()],
                    variadic: false,
                },
            })
        });
        let dest = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(dest), func: fref, args: vec![lhs, rhs], ret_ty: ty.clone() });
        Some(Val::Local(dest))
    }

    /// Emit `malloc(n)` and return the result typed as `char*`. Used by the
    /// native-string ops (`.ptr` copy, concat); the block is not freed yet —
    /// reclamation waits on the ownership/refcount milestone.
    pub(crate) fn emit_malloc(&mut self, n: Val) -> Result<Val> {
        let voidp = Type::void_ptr();
        let fref = self.lowerer.module.func_ref_by_name("malloc").unwrap_or_else(|| {
            self.lowerer.module.add_extern(ExternFunc {
                name: "malloc".to_string(),
                sig: FunctionType { cc: Default::default(), ret: voidp.clone(), params: vec![Type::u64()], variadic: false },
            })
        });
        let sz = self.coerce(n, &Type::u64())?;
        let dest = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(dest), func: fref, args: vec![sz], ret_ty: voidp });
        self.val_types.insert(dest.0, Type::char_ptr());
        Ok(Val::Local(dest))
    }

    /// Emit `calloc(1, n)` → `char*` (zeroed storage).
    pub(crate) fn emit_calloc(&mut self, n: Val) -> Result<Val> {
        let voidp = Type::void_ptr();
        let fref = self.lowerer.module.func_ref_by_name("calloc").unwrap_or_else(|| {
            self.lowerer.module.add_extern(ExternFunc {
                name: "calloc".to_string(),
                sig: FunctionType { cc: Default::default(), ret: voidp.clone(), params: vec![Type::u64(), Type::u64()], variadic: false },
            })
        });
        let sz = self.coerce(n, &Type::u64())?;
        let one = self.coerce(Constant::int(1), &Type::u64())?;
        let dest = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(dest), func: fref, args: vec![one, sz], ret_ty: voidp });
        self.val_types.insert(dest.0, Type::char_ptr());
        Ok(Val::Local(dest))
    }

    /// Emit `strlen(s)` → `usize`.
    fn emit_strlen(&mut self, s: Val) -> Result<Val> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let fref = self.lowerer.module.func_ref_by_name("strlen").unwrap_or_else(|| {
            self.lowerer.module.add_extern(ExternFunc {
                name: "strlen".to_string(),
                sig: FunctionType { cc: Default::default(), ret: usize_ty.clone(), params: vec![Type::char_ptr()], variadic: false },
            })
        });
        let s = self.coerce(s, &Type::char_ptr())?;
        let dest = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(dest), func: fref, args: vec![s], ret_ty: usize_ty });
        Ok(Val::Local(dest))
    }

    /// Build a non-owning `string` (rc = NULL) from a `char*` value, computing its
    /// length with `strlen`. Used to pass a C string / literal to a `string`
    /// parameter.
    /// Wrap a C string as a NON-owning `string` view (`rc = NULL`) — safe for
    /// static/borrowed data (a literal, a caller's buffer) that outlives the view.
    pub(crate) fn cstr_to_string(&mut self, data: Val) -> Result<Val> {
        self.cstr_to_string_rc(data, 0)
    }

    /// Wrap a C string as a view with an explicit `rc` sentinel. `rc = 1` marks a
    /// view of a LOCAL stack buffer (`string s = local_char_array;`): it is not
    /// refcounted or freed (sentinel <= 1 in retain/release), but the return path
    /// materializes an owned copy so it never escapes as a dangling pointer.
    pub(crate) fn cstr_to_string_rc(&mut self, data: Val, rc: i64) -> Result<Val> {
        let data = self.coerce(data, &Type::char_ptr())?;
        let len = self.emit_strlen(data.clone())?;
        let rcv = self.coerce(Constant::int(rc), &self.rc_ptr_ty())?;
        self.make_string_val(data, len, rcv)
    }

    /// The sentinel `rc` value for a view of a local stack buffer (copy-on-escape).
    pub(crate) const RC_LOCAL_SENTINEL: i64 = 1;

    /// Whether `e` names a LOCAL stack array (`char b[10]`) — a buffer whose
    /// lifetime ends with this frame, so a `string` view of it must be copied
    /// before it escapes. A `char*`/array PARAMETER decays to a pointer (points at
    /// caller memory) and a global array is static, so neither counts.
    pub(crate) fn is_local_stack_buffer(&self, e: &Expr) -> bool {
        let ExprKind::Ident(name) = &e.kind else { return false };
        let is_local = self.locals.iter().any(|s| s.contains_key(name));
        is_local && matches!(self.infer_expr_type(e), Ok(Type::Array { .. }))
    }

    /// Whether a `string` view built from `e` must be COPIED before it escapes the
    /// current scope — its `char*` points at a buffer that dies at this frame's
    /// exit: a local stack array, or a bigint/fixed `.str` (a heap buffer freed by a
    /// scope-exit cleanup). A literal or a caller's `char*` outlives the frame, so
    /// it stays a zero-copy view.
    pub(crate) fn needs_copy_on_escape(&self, e: &Expr) -> bool {
        if self.is_local_stack_buffer(e) { return true; }
        // Any other `char*` but a literal, a parameter or a global: its buffer's
        // lifetime is unknown (`de->d_name`, a local `char *p`, a call's result).
        if self.is_sic() {
            let mut b = e;
            while let ExprKind::Cast { expr, .. } = &b.kind { b = expr.as_ref(); }
            match &b.kind {
                ExprKind::StringLit(_) => return false,
                ExprKind::Ident(n) => {
                    // The parameters' scope is the function's first (`locals[1]`).
                    let scope = self.locals.iter().rposition(|s| s.contains_key(n));
                    if self.param_names.contains(n) && scope == Some(1) { return false; }
                    if !matches!(self.lookup(n), Some(super::func::LookupResult::Local(..))) { return false; }
                    return true;
                }
                _ => {}
            }
            if !matches!(&b.kind, ExprKind::Field { name, .. } if name == "str") {
                return true;
            }
        }
        // `((bigint)x).str` / `f.str` — a fresh heap string auto-freed at scope exit.
        if let ExprKind::Field { base, name } = &e.kind {
            if name == "str" {
                if let Ok(bt) = self.infer_expr_type(base) {
                    return super::types::is_bigint(&bt) || super::types::is_fixed(&bt);
                }
            }
        }
        false
    }

    // ─── enum `.str` helpers (sic.md §"Match") ───────────────────────────────

    /// A native `string` view over the static literal `s` (rc = NULL; safe to
    /// return — the bytes are static).
    pub(crate) fn enum_str_literal(&mut self, s: &str) -> Result<Val> {
        // `s` is "Enum::Variant"; a namespaced enum's internal name is flattened
        // as `ns__Enum` — show it as written (`ns::Enum::Variant`).
        let shown = match s.rfind("::") {
            Some(p) => format!("{}{}", s[..p].replace("__", "::"), &s[p..]),
            None => s.to_string(),
        };
        let data = self.emit_cstring(&shown);
        self.cstr_to_string(data)
    }

    /// `enumvalue.str` for a payload-less enum variable: map its runtime value to
    /// `"EnumName::Variant"`, defaulting to `"EnumName::?"` for an unlisted value.
    pub(crate) fn emit_enum_str(&mut self, base: &Expr, ename: &str, variants: &[(String, i64)]) -> Result<Val> {
        let v = self.lower_expr(base)?;
        let v = self.coerce(v, &Type::i64())?;
        let sty = super::types::sic_string_type(self.ptr_size());
        let size = sty.size_of(self.ptr_size());
        let align = sty.align_of(self.ptr_size()) as u64;
        let result = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: result, ty: sty.clone(), align: None });
        self.val_types.insert(result.0, sty);
        // Default fallback, then overwrite if the value matches a variant.
        let deflt = self.enum_str_literal(&format!("{}::?", ename))?;
        self.push_instr(Instr::MemCopy { dst: Val::Local(result), src: deflt, size, align });
        for (name, val) in variants {
            let eq = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: eq, op: CmpOp::IEq, lhs: v.clone(), rhs: Constant::int(*val), ty: Type::i64() });
            let then_bb = self.new_block_after_current();
            let cont_bb = self.new_block_after_current();
            self.set_terminator(Terminator::CondJump { cond: Val::Local(eq), then_bb, else_bb: cont_bb });
            self.switch_to_block(then_bb);
            let s = self.enum_str_literal(&format!("{}::{}", ename, name))?;
            self.push_instr(Instr::MemCopy { dst: Val::Local(result), src: s, size, align });
            self.set_terminator(Terminator::Jump(cont_bb));
            self.switch_to_block(cont_bb);
        }
        Ok(Val::Local(result))
    }

    /// The discriminant tag of an operand in a tagged-enum comparison (sic.md
    /// §"Match"): a tagged-enum value yields its loaded `tag`; anything else (a bare
    /// discriminant / int) is taken as the tag directly.
    /// The discriminant of a bare tagged-enum variant name (`E::V`, `mod::E::V`)
    /// used as a comparison operand, without constructing a value. A generic
    /// enum's variant (`Option::Some`) is resolved through the other operand's
    /// concrete type (`Option<int>`). `None` if `e` is not such a name.
    fn bare_variant_tag(&self, e: &Expr, other: Option<&Type>) -> Option<i64> {
        if !self.is_sic() { return None; }
        let ExprKind::EnumVariant { enum_name, variant } = &e.kind else { return None };
        let mut names: Vec<String> = vec![enum_name.clone()];
        let key = self.lowerer.type_key(enum_name);
        names.push(key.clone());
        if let Some(Type::Struct(st)) = other {
            if let Some(n) = &st.name {
                let base = key.as_str();
                if n == base || n.starts_with(&format!("{}<", base)) { names.push(n.clone()); }
            }
        }
        for n in names {
            if let Some(info) = self.lowerer.enum_defs.get(&n) {
                if let Some(v) = info.variant(variant) { return Some(v.tag); }
            }
        }
        None
    }

    fn enum_operand_tag(&mut self, e: &Expr) -> Result<Val> {
        if matches!(self.infer_expr_type(e), Ok(t) if self.is_tagged_enum_struct(&t)) {
            let ty = self.infer_expr_type(e)?;
            let ptr = self.lower_aggregate_ptr(e)?;
            let tag = self.load_enum_tag(ptr, &ty, &e.span)?;
            return self.coerce(tag, &Type::i32());
        }
        let v = self.lower_expr(e)?;
        self.coerce(v, &Type::i32())
    }

    /// `enumvalue.str` for a TAGGED enum value (sic.md §"Match"): map its runtime
    /// tag to `"EnumName::Variant"`, defaulting to `"EnumName::?"`. Mirrors
    /// `emit_enum_str` but compares the loaded tag against each variant's tag.
    pub(crate) fn emit_tagged_enum_str(&mut self, base: &Expr, struct_ty: &Type, sp: &crate::lexer::Span) -> Result<Val> {
        let ename = match struct_ty { Type::Struct(st) => st.name.clone().unwrap_or_default(), _ => String::new() };
        let variants: Vec<(String, i64)> = self.lowerer.enum_defs.get(&ename)
            .map(|i| i.variants.iter().map(|v| (v.name.clone(), v.tag)).collect())
            .unwrap_or_default();
        let ptr = self.lower_aggregate_ptr(base)?;
        let tag = self.load_enum_tag(ptr, struct_ty, sp)?;
        let tag = self.coerce(tag, &Type::i64())?;
        let sty = super::types::sic_string_type(self.ptr_size());
        let size = sty.size_of(self.ptr_size());
        let align = sty.align_of(self.ptr_size()) as u64;
        let result = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: result, ty: sty.clone(), align: None });
        self.val_types.insert(result.0, sty);
        let deflt = self.enum_str_literal(&format!("{}::?", ename))?;
        self.push_instr(Instr::MemCopy { dst: Val::Local(result), src: deflt, size, align });
        for (name, val) in variants {
            let eq = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: eq, op: CmpOp::IEq, lhs: tag.clone(), rhs: Constant::int(val), ty: Type::i64() });
            let then_bb = self.new_block_after_current();
            let cont_bb = self.new_block_after_current();
            self.set_terminator(Terminator::CondJump { cond: Val::Local(eq), then_bb, else_bb: cont_bb });
            self.switch_to_block(then_bb);
            let s = self.enum_str_literal(&format!("{}::{}", ename, name))?;
            self.push_instr(Instr::MemCopy { dst: Val::Local(result), src: s, size, align });
            self.set_terminator(Terminator::Jump(cont_bb));
            self.switch_to_block(cont_bb);
        }
        Ok(Val::Local(result))
    }

    // ─── `u8char` code-point helpers (sic.md §"Integer sizes") ────────────────

    /// The u32 type used for a `u8char`'s `cp` field.
    fn u32_ty() -> Type { Type::Int { bits: 32, signed: false } }

    /// Load the code point (`cp`, u32) out of a `u8char` value.
    pub(crate) fn u8char_cp(&mut self, e: &Expr) -> Result<Val> {
        let p = self.lower_aggregate_ptr(e)?;             // &{ cp }
        let cptr = self.coerce(p, &Type::Pointer(Box::new(Self::u32_ty())))?;
        let cp = self.alloc_val();
        self.push_instr(Instr::Load { dest: cp, ptr: cptr, ty: Self::u32_ty() });
        Ok(Val::Local(cp))
    }

    /// Materialize a `u8char` value (a `{ cp }` struct temp) holding code point `cp`.
    pub(crate) fn make_u8char(&mut self, cp: Val) -> Result<Val> {
        let ty = super::types::u8char_type();
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: ty.clone(), align: None });
        self.val_types.insert(slot.0, ty);
        let cp = self.coerce(cp, &Self::u32_ty())?;
        let cptr = self.coerce(Val::Local(slot), &Type::Pointer(Box::new(Self::u32_ty())))?;
        self.push_instr(Instr::Store { val: cp, ptr: cptr });
        Ok(Val::Local(slot))
    }

    /// sic `string.utf8` — decode a string's UTF-8 bytes into a `u8char[]` slice
    /// `{ data, length, size }`. Calls the prepended `__sic_utf8_decode`, then
    /// wraps the result: `length` = code-point count, `size` = the original byte
    /// count (== sum of each code point's `.size`).
    pub(crate) fn lower_string_utf8(&mut self, base: &Expr) -> Result<Val> {
        let (data, size) = self.string_operand_parts(base)?; // data: char*, size: i64
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let u8c_ptr = Type::Pointer(Box::new(super::types::u8char_type()));

        // out_count slot, then decode(data, size, &out_count) -> u32*/u8char*.
        let count_slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: count_slot, ty: usize_ty.clone(), align: None });
        let data_c = self.coerce(data, &Type::char_ptr())?;
        let size_u = self.coerce(size.clone(), &usize_ty)?;
        let count_ptr = self.coerce(Val::Local(count_slot), &Type::Pointer(Box::new(usize_ty.clone())))?;
        let ret_ty = Type::void_ptr();
        let fref = self.lowerer.module.func_ref_by_name("__sic_utf8_decode").unwrap_or_else(|| {
            self.lowerer.module.add_extern(ExternFunc {
                name: "__sic_utf8_decode".to_string(),
                sig: FunctionType { cc: Default::default(),
                    ret: Type::void_ptr(),
                    params: vec![Type::char_ptr(), usize_ty.clone(), Type::Pointer(Box::new(usize_ty.clone()))],
                    variadic: false,
                },
            })
        });
        let decoded = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(decoded), func: fref, args: vec![data_c, size_u, count_ptr], ret_ty });
        let count = self.alloc_val();
        self.push_instr(Instr::Load { dest: count, ptr: Val::Local(count_slot), ty: usize_ty.clone() });
        // The decoded code-point buffer is malloc'd; free it at scope exit.
        let free_slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: free_slot, ty: Type::char_ptr(), align: None });
        let dfree = self.coerce(Val::Local(decoded), &Type::char_ptr())?;
        self.push_instr(Instr::Store { val: dfree, ptr: Val::Local(free_slot) });
        self.register_scope_exit(super::func::Cleanup::FreePtr { slot: Val::Local(free_slot) });

        // Build the { data, length, size } slice.
        let arr_ty = super::types::u8char_arr_type(self.ptr_size());
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: arr_ty.clone(), align: None });
        self.val_types.insert(slot.0, arr_ty.clone());
        let dptr = self.coerce(Val::Local(decoded), &u8c_ptr)?;
        let data_lv = self.field_ptr_from(LValue::plain(Val::Local(slot), arr_ty.clone()), "data", false, &base.span)?;
        self.store_lvalue(&data_lv, dptr)?;
        let len_lv = self.field_ptr_from(LValue::plain(Val::Local(slot), arr_ty.clone()), "length", false, &base.span)?;
        self.store_lvalue(&len_lv, Val::Local(count))?;
        let siz_lv = self.field_ptr_from(LValue::plain(Val::Local(slot), arr_ty.clone()), "size", false, &base.span)?;
        let siz = self.coerce(size, &usize_ty)?;
        self.store_lvalue(&siz_lv, siz)?;
        Ok(Val::Local(slot))
    }

    /// The UTF-8 encoded byte length (1..4) of a code point `cp`, branchless:
    /// `1 + (cp>=0x80) + (cp>=0x800) + (cp>=0x10000)`. Returned as `usize`.
    pub(crate) fn u8char_encoded_len(&mut self, cp: Val) -> Result<Val> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let cp = self.coerce(cp, &Self::u32_ty())?;
        let mut acc = self.coerce(Constant::int(1), &usize_ty)?;
        for bound in [0x80i64, 0x800, 0x10000] {
            let ge = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: ge, op: CmpOp::IUGe, lhs: cp.clone(), rhs: Constant::int(bound), ty: Self::u32_ty() });
            let geu = self.coerce(Val::Local(ge), &usize_ty)?;
            let sum = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: sum, op: BinOp::Add, lhs: acc, rhs: geu, ty: usize_ty.clone() });
            acc = Val::Local(sum);
        }
        Ok(acc)
    }

    /// Emit `free(p)`.
    pub(crate) fn emit_free(&mut self, p: Val) -> Result<()> {
        let voidp = Type::void_ptr();
        let fref = self.lowerer.module.func_ref_by_name("free").unwrap_or_else(|| {
            self.lowerer.module.add_extern(ExternFunc {
                name: "free".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::Void, params: vec![voidp.clone()], variadic: false },
            })
        });
        let p = self.coerce(p, &voidp)?;
        self.push_instr(Instr::Call { dest: None, func: fref, args: vec![p], ret_ty: Type::Void });
        Ok(())
    }

    /// sic `new T` / `new T(count)` (sic.md §"Scopes and automatic release"):
    /// allocate a block with a `{ usize size; usize refcount }` header before the
    /// data, `refcount = 1`, and return the data pointer typed `T*`. `del` frees
    /// via the header; the header also carries the size for future bounds checks.
    pub(crate) fn lower_new(&mut self, ty: &crate::ast::QualType, args: &[Expr], array: bool) -> Result<Val> {
        let elem_ty = self.lower_type(ty)?;
        // sic `new dict<K,V>` / `new set<T>` (sic.md §"Dict"/§"Set"): allocate a
        // fresh hash map, returning the handle directly (it is itself a heap pointer).
        if self.is_sic() && super::types::is_dict(&elem_ty) {
            let sp = args.first().map(|e| e.span.clone()).unwrap_or_default();
            return self.lower_dict_new(&elem_ty, &sp);
        }
        // sic `new list<T>` (sic.md §"List"): a fresh growable array handle.
        if self.is_sic() && super::types::is_list(&elem_ty) {
            return self.lower_list_new(&elem_ty);
        }
        let elem_size = elem_ty.size_of(self.ptr_size()).max(1);
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let header = (2 * self.ptr_size()) as i64;

        // sic constructor via `new` (sic.md §"Memory safety"): if `T` is a struct
        // with a constructor, `new T(args)` allocates ONE object and runs the
        // constructor on it; otherwise the parens hold an element count. The array
        // form `new T[count]` is always a count, so it never runs a constructor.
        let ctor = if self.is_sic() && !array {
            match &elem_ty {
                Type::Struct(st) => st.name.as_ref().and_then(|n| self.lowerer.struct_ctor.get(n).cloned()),
                _ => None,
            }
        } else { None };

        // A struct constructor gets one object; otherwise the first (only) argument
        // is the element count, defaulting to 1.
        let count_val = match (&ctor, args.first()) {
            (Some(_), _) | (None, None) => self.coerce(Constant::int(1), &usize_ty)?,
            (None, Some(e)) => { let v = self.lower_expr(e)?; self.coerce(v, &usize_ty)? }
        };
        let esz = self.coerce(Constant::uint(elem_size), &usize_ty)?;
        let data_size = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: data_size, op: BinOp::Mul, lhs: count_val.clone(), rhs: esz, ty: usize_ty.clone() });
        let header_c = self.coerce(Constant::int(header), &usize_ty)?;
        let total = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: total, op: BinOp::Add, lhs: Val::Local(data_size), rhs: header_c, ty: usize_ty.clone() });
        // Zeroed: like every SIC variable, a `new` object starts as 0 (sic.md
        // §"Initialized variables") — pointers NULL, counts 0, managed fields
        // empty. It was zeroed only for types with managed fields, so `new P`
        // held garbage. `calloc` costs nothing for large blocks (fresh pages).
        let block = self.emit_calloc(Val::Local(total))?; // char*

        // header[0] = data_size ; header[1] (at +ptr_size) = refcount = 1
        self.push_instr(Instr::Store { val: Val::Local(data_size), ptr: block.clone() });
        let rc_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: rc_ptr, base: block.clone(), index: Constant::int(self.ptr_size() as i64), elem_size: 1, result_ty: Type::char_ptr() });
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        self.push_instr(Instr::Store { val: one, ptr: Val::Local(rc_ptr) });

        let ptr_ty = Type::Pointer(Box::new(elem_ty.clone()));
        let data = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: data, base: block, index: Constant::int(header), elem_size: 1, result_ty: ptr_ty.clone() });
        self.val_types.insert(data.0, ptr_ty);

        // Each element's `list`/`dict`/`set` fields start as fresh containers, as
        // a declared struct's do (released by the element's destructor on `del`).
        if self.is_sic() && self.holds_container(&elem_ty) {
            let et = elem_ty.clone();
            self.emit_elem_loop(&Val::Local(data), &et, count_val.clone(), |fc, ep, t| fc.init_containers_at(ep, t, true, false))?;
        }
        // Each element is constructed, its members first. With arguments the one
        // object takes them, after its members.
        if args.is_empty() || array {
            if self.is_sic() && self.has_constructor(&elem_ty) {
                let et = elem_ty.clone();
                self.emit_elem_loop(&Val::Local(data), &et, count_val.clone(), |fc, ep, t| fc.construct_at(ep, t))?;
            }
        } else if let Some(ctor) = ctor {
            if self.is_sic() { self.construct_members(&Val::Local(data), &elem_ty)?; }
            let fref = self.lowerer.module.func_ref_by_name(&ctor).ok_or_else(|| CompileError::new(
                format!("internal: constructor '{}' not lowered", ctor)))?;
            let params = self.lowerer.module.func_sig(fref).params.clone();
            let mut cargs = vec![Val::Local(data)];
            for (i, a) in args.iter().enumerate() {
                let v = self.lower_expr(a)?;
                let v = match params.get(i + 1) {
                    Some(pt) if !matches!(pt, Type::Struct(_) | Type::Union(_)) => self.coerce(v, pt)?,
                    _ => v,
                };
                cargs.push(v);
            }
            self.push_instr(Instr::Call { dest: None, func: fref, args: cargs, ret_ty: Type::Void });
        }
        Ok(Val::Local(data))
    }

    /// sic `del p;` — decrement the header refcount of a `new`-allocated pointer
    /// and `free` the block when it reaches 0. A NULL pointer is a no-op.
    pub(crate) fn lower_delete(&mut self, e: &Expr) -> Result<()> {
        // sic `del dict[key]` (sic.md §"Dict"): remove the entry and free its
        // resources. (`del wholeDict` is not a delete-entry — falls through.)
        if self.is_sic() {
            if let ExprKind::Index { base, index } = &e.kind {
                if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_dict(&t)
                    || matches!(&t, Type::Pointer(i) if super::types::is_dict(i))) {
                    self.check_mutable(e)?;
                    return self.lower_dict_del(base, index, &e.span);
                }
            }
        }
        // sic `del s` on a `string`: drop THIS reference (decrement the refcount,
        // freeing the buffer at zero) and invalidate the descriptor in place. Other
        // copies keep their own reference and stay valid until their scope ends.
        // Zeroing also makes the variable's scope-exit release a no-op, so there is
        // no double free; the variable reads as an empty string afterward.
        if self.is_sic() && matches!(self.infer_expr_type(e), Ok(t) if super::types::is_sic_string(&t)) {
            let ptr = self.lower_aggregate_ptr(e)?;
            self.release_string_at(&ptr)?;
            let sty = super::types::sic_string_type(self.ptr_size());
            let size = sty.size_of(self.ptr_size());
            let align = sty.align_of(self.ptr_size());
            self.push_instr(Instr::MemSet { dst: ptr, val: Constant::zero(), size, align });
            return Ok(());
        }
        // sic `del list/dict/set`: release one reference to the container handle
        // (freeing its contents at zero) and invalidate the variable, so its
        // scope-exit release is a no-op. A weak reference then observes it as dead.
        if self.is_sic() {
            if matches!(self.infer_expr_type(e), Ok(t)
                if super::types::is_list(&t) || super::types::is_dict(&t) || super::types::is_set(&t))
            {
                let ty = self.infer_expr_type(e)?;
                let h = self.lower_expr(e)?;
                self.container_release(h, &ty)?;
                if let Ok(lv) = self.lower_lvalue(e) {
                    let z = self.coerce(Constant::zero(), &Type::void_ptr())?;
                    self.store_lvalue(&lv, z)?;
                }
                return Ok(());
            }
        }
        // sic `del p` on a pointer to a struct with a destructor (sic.md §"Memory
        // safety"): run `~S()` when the block is actually freed (refcount hits 0).
        let dtor = if self.is_sic() {
            match self.infer_expr_type(e) {
                Ok(Type::Pointer(inner)) => match inner.as_ref() {
                    Type::Struct(st) => st.name.as_ref().and_then(|n| self.lowerer.struct_dtor.get(n).cloned())
                        // (the pointee is stored opaque: resolve it for its size)
                        .map(|d| (d, super::types::resolve_aggregate(&inner, &self.lowerer.struct_types)
                            .size_of(self.ptr_size()).max(1))),
                    _ => None,
                },
                _ => None,
            }
        } else { None };
        let p = self.lower_expr(e)?;
        self.emit_rc_release_dtor_n(p, dtor)?;
        // The deleted reference becomes NULL (like `del` on a string or container
        // above), so a second `del p` — or a `defer del p` after an early `del` —
        // is a no-op. It stayed dangling: the second `del` read the freed block's
        // header and freed it again. Only a side-effect-free lvalue (`p`,
        // `n->left`, `a[i]`) is cleared, so the operand is not evaluated twice.
        if self.is_sic() && side_effect_free(e) {
            if let Ok(lv) = self.lower_lvalue(e) {
                if matches!(lv.ty, Type::Pointer(_)) {
                    let z = self.coerce(Constant::zero(), &lv.ty)?;
                    self.store_lvalue(&lv, z)?;
                }
            }
        }
        Ok(())
    }

    /// Decrement the fat-pointer header refcount at `p - ptr_size` and `free` the
    /// block (`p - 2*ptr_size`) at 0. NULL is a no-op. Shared by `del` and by a
    /// `@` reference's scope-exit release.
    pub(crate) fn emit_rc_release(&mut self, p: Val) -> Result<()> {
        self.emit_rc_release_dtor(p, None)
    }

    /// As `emit_rc_release`, but if `dtor` is set, call it on the object right
    /// before the block is freed (only when the refcount reaches 0).
    /// Release a closure environment (sic.md §"Lambdas"): decrement its refcount
    /// and, at zero, run its stored `__dtor` (field 1 — which releases the retained
    /// captures) before freeing the block. Reading the destructor from the object
    /// keeps this correct even when the static type is only `Fn<…>` or the closure
    /// crossed a module boundary.
    pub(crate) fn emit_closure_release(&mut self, env: Val) -> Result<()> {
        let pc = self.coerce(env, &Type::char_ptr())?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let ps = self.ptr_size() as i64;
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        let zero = self.coerce(Constant::int(0), &usize_ty)?;

        let is_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: pc.clone(), rhs: Constant::zero(), ty: Type::char_ptr() });
        let body_bb = self.new_block_after_current();
        let free_bb = self.new_block_after_current();
        let call_bb = self.new_block_after_current();
        let freeblk_bb = self.new_block_after_current();
        let done_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: done_bb, else_bb: body_bb });

        // body: rc (at p - ptr_size) -= 1; if != 0 goto done.
        self.switch_to_block(body_bb);
        let rc_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: rc_ptr, base: pc.clone(), index: Constant::int(-ps), elem_size: 1, result_ty: Type::char_ptr() });
        let rc = self.alloc_val();
        let newrc = self.alloc_val();
        // Atomic: the count may be shared with another thread (a closure handed
        // to std::Thread); deciding "last reference" from the value this RMW
        // replaced means exactly one thread frees.
        self.push_instr(Instr::AtomicRmw { dest: rc, op: AtomicOp::Sub, ptr: Val::Local(rc_ptr), val: one.clone(), ty: usize_ty.clone() });
        self.push_instr(Instr::BinOp { dest: newrc, op: BinOp::Sub, lhs: Val::Local(rc), rhs: one, ty: usize_ty.clone() });
        let is_zero = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_zero, op: CmpOp::IEq, lhs: Val::Local(newrc), rhs: zero, ty: usize_ty });
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_zero), then_bb: free_bb, else_bb: done_bb });

        // free: dtor = *(void**)(p + ptr_size) (field 1); if non-null, call dtor(p).
        self.switch_to_block(free_bb);
        let voidpp = Type::Pointer(Box::new(Type::void_ptr()));
        let dtor_pp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: dtor_pp, base: pc.clone(), index: Constant::int(ps), elem_size: 1, result_ty: voidpp });
        let dtor = self.alloc_val();
        self.push_instr(Instr::Load { dest: dtor, ptr: Val::Local(dtor_pp), ty: Type::void_ptr() });
        let dtor_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: dtor_null, op: CmpOp::IEq, lhs: Val::Local(dtor), rhs: Constant::zero(), ty: Type::void_ptr() });
        self.set_terminator(Terminator::CondJump { cond: Val::Local(dtor_null), then_bb: freeblk_bb, else_bb: call_bb });
        self.switch_to_block(call_bb);
        let dsig = super::build_fn_sig(Type::Void, vec![Type::void_ptr()], false, self.ptr_size());
        self.push_instr(Instr::CallIndirect { dest: None, fptr: Val::Local(dtor), args: vec![pc.clone()], ret_ty: Type::Void, func_ty: Box::new(dsig) });
        self.set_terminator(Terminator::Jump(freeblk_bb));

        // freeblk: free the block at p - 2*ptr_size.
        self.switch_to_block(freeblk_bb);
        let block = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: block, base: pc, index: Constant::int(-2 * ps), elem_size: 1, result_ty: Type::char_ptr() });
        self.emit_free(Val::Local(block))?;
        self.set_terminator(Terminator::Jump(done_bb));

        self.switch_to_block(done_bb);
        Ok(())
    }

    /// Release a tuple (sic.md §"Tuples"): decrement its refcount and, at zero, run
    /// its element destructor (the header word at `data - 3*ptr_size`, which
    /// releases the tuple's refcounted elements) before freeing the block. Reading
    /// the destructor from the object keeps this correct for an opaque `(tuple)`
    /// binding whose element types are not known at the release site.
    pub(crate) fn emit_tuple_release(&mut self, tup: Val) -> Result<()> {
        let pc = self.coerce(tup, &Type::char_ptr())?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let ps = self.ptr_size() as i64;
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        let zero = self.coerce(Constant::int(0), &usize_ty)?;

        let is_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: pc.clone(), rhs: Constant::zero(), ty: Type::char_ptr() });
        let body_bb = self.new_block_after_current();
        let free_bb = self.new_block_after_current();
        let call_bb = self.new_block_after_current();
        let freeblk_bb = self.new_block_after_current();
        let done_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: done_bb, else_bb: body_bb });

        // body: rc (at data - ptr_size) -= 1; if != 0 goto done.
        self.switch_to_block(body_bb);
        let rc_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: rc_ptr, base: pc.clone(), index: Constant::int(-ps), elem_size: 1, result_ty: Type::char_ptr() });
        let rc = self.alloc_val();
        let newrc = self.alloc_val();
        // Atomic: the count may be shared with another thread (a closure handed
        // to std::Thread); deciding "last reference" from the value this RMW
        // replaced means exactly one thread frees.
        self.push_instr(Instr::AtomicRmw { dest: rc, op: AtomicOp::Sub, ptr: Val::Local(rc_ptr), val: one.clone(), ty: usize_ty.clone() });
        self.push_instr(Instr::BinOp { dest: newrc, op: BinOp::Sub, lhs: Val::Local(rc), rhs: one, ty: usize_ty.clone() });
        let is_zero = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_zero, op: CmpOp::IEq, lhs: Val::Local(newrc), rhs: zero, ty: usize_ty });
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_zero), then_bb: free_bb, else_bb: done_bb });

        // free: dtor = *(void**)(data - 3*ptr_size); if non-null, call dtor(data).
        self.switch_to_block(free_bb);
        let voidpp = Type::Pointer(Box::new(Type::void_ptr()));
        let dtor_pp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: dtor_pp, base: pc.clone(), index: Constant::int(-3 * ps), elem_size: 1, result_ty: voidpp });
        let dtor = self.alloc_val();
        self.push_instr(Instr::Load { dest: dtor, ptr: Val::Local(dtor_pp), ty: Type::void_ptr() });
        let dtor_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: dtor_null, op: CmpOp::IEq, lhs: Val::Local(dtor), rhs: Constant::zero(), ty: Type::void_ptr() });
        self.set_terminator(Terminator::CondJump { cond: Val::Local(dtor_null), then_bb: freeblk_bb, else_bb: call_bb });
        self.switch_to_block(call_bb);
        let dsig = super::build_fn_sig(Type::Void, vec![Type::void_ptr()], false, self.ptr_size());
        self.push_instr(Instr::CallIndirect { dest: None, fptr: Val::Local(dtor), args: vec![pc.clone()], ret_ty: Type::Void, func_ty: Box::new(dsig) });
        self.set_terminator(Terminator::Jump(freeblk_bb));

        // freeblk: free the block at data - 3*ptr_size.
        self.switch_to_block(freeblk_bb);
        let block = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: block, base: pc, index: Constant::int(-4 * ps), elem_size: 1, result_ty: Type::char_ptr() });
        self.emit_free(Val::Local(block))?;
        self.set_terminator(Terminator::Jump(done_bb));

        self.switch_to_block(done_bb);
        Ok(())
    }

    pub(crate) fn emit_rc_release_dtor(&mut self, p: Val, dtor: Option<String>) -> Result<()> {
        self.emit_rc_release_dtor_n(p, dtor.map(|d| (d, 0)))
    }

    /// As `emit_rc_release_dtor`; with an element size, the destructor runs on
    /// EVERY element of the block (`del` of a `new S[n]`: the count is the
    /// header's byte size / the element size — it ran on element 0 only). An
    /// element size of 0 means one object.
    pub(crate) fn emit_rc_release_dtor_n(&mut self, p: Val, dtor: Option<(String, u64)>) -> Result<()> {
        let pc = self.coerce(p, &Type::char_ptr())?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };

        let is_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: pc.clone(), rhs: Constant::zero(), ty: Type::char_ptr() });
        let body_bb = self.new_block_after_current();
        let free_bb = self.new_block_after_current();
        let done_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: done_bb, else_bb: body_bb });

        // body: refcount field is at p - ptr_size (block + ptr_size). Decrement.
        self.switch_to_block(body_bb);
        let rc_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: rc_ptr, base: pc.clone(), index: Constant::int(-(self.ptr_size() as i64)), elem_size: 1, result_ty: Type::char_ptr() });
        let rc = self.alloc_val();
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        let newrc = self.alloc_val();
        // Atomic: the count may be shared with another thread (a closure handed
        // to std::Thread); deciding "last reference" from the value this RMW
        // replaced means exactly one thread frees.
        self.push_instr(Instr::AtomicRmw { dest: rc, op: AtomicOp::Sub, ptr: Val::Local(rc_ptr), val: one.clone(), ty: usize_ty.clone() });
        self.push_instr(Instr::BinOp { dest: newrc, op: BinOp::Sub, lhs: Val::Local(rc), rhs: one, ty: usize_ty.clone() });
        let zero = self.coerce(Constant::int(0), &usize_ty)?;
        let is_zero = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_zero, op: CmpOp::IEq, lhs: Val::Local(newrc), rhs: zero, ty: usize_ty });
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_zero), then_bb: free_bb, else_bb: done_bb });

        // free: run the destructor (if any) on the object, then free the block at
        // `p - 2*ptr_size`.
        self.switch_to_block(free_bb);
        match dtor {
            Some((dtor, 0)) => self.emit_cleanup_call(pc.clone(), &dtor),
            Some((dtor, esz)) => {
                // for (q = p; q < p + size; q += esz) dtor(q)
                let i64t = Type::i64();
                let szp = self.alloc_val();
                self.push_instr(Instr::GetElemPtr { dest: szp, base: pc.clone(), index: Constant::int(-(2 * self.ptr_size() as i64)), elem_size: 1, result_ty: Type::Pointer(Box::new(i64t.clone())) });
                let size = self.alloc_val();
                self.push_instr(Instr::Load { dest: size, ptr: Val::Local(szp), ty: i64t.clone() });
                // One object (`new S`, the common case): a direct call.
                let one = self.alloc_val();
                self.push_instr(Instr::Cmp { dest: one, op: CmpOp::IEq, lhs: Val::Local(size), rhs: Constant::int(esz as i64), ty: i64t.clone() });
                let single = self.new_block_after_current();
                let multi = self.new_block_after_current();
                let head = self.new_block_after_current();
                let body = self.new_block_after_current();
                let out = self.new_block_after_current();
                self.set_terminator(Terminator::CondJump { cond: Val::Local(one), then_bb: single, else_bb: multi });
                self.switch_to_block(single);
                self.emit_cleanup_call(pc.clone(), &dtor);
                self.set_terminator(Terminator::Jump(out));
                self.switch_to_block(multi);
                let off = self.alloc_val();
                self.push_instr(Instr::Alloca { dest: off, ty: i64t.clone(), align: None });
                let z = self.coerce(Constant::int(0), &i64t)?;
                self.push_instr(Instr::Store { val: z, ptr: Val::Local(off) });
                self.set_terminator(Terminator::Jump(head));
                self.switch_to_block(head);
                let o = self.alloc_val();
                self.push_instr(Instr::Load { dest: o, ptr: Val::Local(off), ty: i64t.clone() });
                let lt = self.alloc_val();
                self.push_instr(Instr::Cmp { dest: lt, op: CmpOp::ISLt, lhs: Val::Local(o), rhs: Val::Local(size), ty: i64t.clone() });
                self.set_terminator(Terminator::CondJump { cond: Val::Local(lt), then_bb: body, else_bb: out });
                self.switch_to_block(body);
                let q = self.alloc_val();
                self.push_instr(Instr::GetElemPtr { dest: q, base: pc.clone(), index: Val::Local(o), elem_size: 1, result_ty: Type::char_ptr() });
                self.emit_cleanup_call(Val::Local(q), &dtor);
                let nx = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: nx, op: BinOp::Add, lhs: Val::Local(o), rhs: Constant::int(esz as i64), ty: i64t.clone() });
                self.push_instr(Instr::Store { val: Val::Local(nx), ptr: Val::Local(off) });
                self.set_terminator(Terminator::Jump(head));
                self.switch_to_block(out);
            }
            None => {}
        }
        let block = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: block, base: pc, index: Constant::int(-(2 * self.ptr_size() as i64)), elem_size: 1, result_ty: Type::char_ptr() });
        self.emit_free(Val::Local(block))?;
        self.set_terminator(Terminator::Jump(done_bb));

        self.switch_to_block(done_bb);
        Ok(())
    }

    /// Increment the fat-pointer header refcount at `p - ptr_size`. NULL is a
    /// no-op. Used when a `@` reference retains its referent.
    /// Retain the owned, refcounted resources a managed struct value holds
    /// (sic.md §"Memory safety"), so a shared copy (`v = other`) balances the two
    /// destructors. For each field: a fat-pointer (owned) field increments its
    /// block's refcount; a `string` field retains its buffer; a nested managed
    /// struct recurses. A managed struct owns its pointer fields by convention (its
    /// `~S()` `del`s them), so retaining them mirrors that release.
    pub(crate) fn retain_struct_owned_fields(&mut self, ptr: Val, struct_ty: &Type) -> Result<()> {
        let resolved = super::types::resolve_aggregate(struct_ty, &self.lowerer.struct_types);
        let sname = match &resolved { Type::Struct(st) => st.name.clone(), _ => return Ok(()) };
        let fieldtys = match &resolved { Type::Struct(st) => st.fields.clone(), _ => return Ok(()) };
        let counted = Self::struct_counted(&resolved);
        if counted { self.struct_count_retain(&ptr, &resolved)?; }
        // Retain exactly the fields this struct's destructor `del`s — its owned,
        // refcounted resources. A borrowed pointer field (one the dtor leaves alone)
        // is never touched, so its (non-refcount) memory is not corrupted.
        let owned: Vec<String> = sname.as_ref()
            .and_then(|n| self.lowerer.struct_owned_fields.get(n).cloned())
            .unwrap_or_default();
        // Plus every managed by-value field (string, closure, container, nested
        // managed struct): the member destructor releases those for each copy.
        let weak: Vec<(String, Type)> = sname.as_ref()
            .and_then(|n| self.lowerer.struct_weak_fields.get(n).cloned())
            .unwrap_or_default();
        for (fname, fty) in fieldtys {
            if fname.is_empty() { continue; }
            if weak.iter().any(|(w, _)| w == &fname) {
                // A copied weak field holds its own weak reference.
                let flv = self.field_ptr_from(LValue::plain(ptr.clone(), resolved.clone()), &fname, false, &crate::lexer::Span::default())?;
                let h = self.load_lvalue(&flv)?;
                self.container_weak_op(h, &fty, true)?;
                continue;
            }
            let managed = self.lowerer.managed_value_type(&fty);
            // A counted struct's `del`s run once, for the last owner.
            let owned_ptr = !counted && matches!(&fty, Type::Pointer(_)) && !managed && owned.iter().any(|o| o == &fname);
            if !managed && !owned_ptr { continue; }
            let flv = self.field_ptr_from(LValue::plain(ptr.clone(), resolved.clone()), &fname, false, &crate::lexer::Span::default())?;
            if managed {
                self.retain_managed_at(flv.ptr, &fty)?;
            } else {
                let v = self.load_lvalue(&flv)?;
                self.emit_rc_retain(v)?;
            }
        }
        Ok(())
    }

    /// Release the managed value (`Lowerer::managed_value_type`) stored at `ptr`.
    pub(crate) fn release_managed_at(&mut self, ptr: Val, ty: &Type) -> Result<()> {
        self.managed_op_at(ptr, ty, false)
    }

    /// Retain the managed value stored at `ptr` (it was just copied).
    pub(crate) fn retain_managed_at(&mut self, ptr: Val, ty: &Type) -> Result<()> {
        self.managed_op_at(ptr, ty, true)
    }

    fn managed_op_at(&mut self, ptr: Val, ty: &Type, retain: bool) -> Result<()> {
        use super::types as ty_;
        let rt = ty_::resolve_aggregate(ty, &self.lowerer.struct_types);
        if ty_::is_sic_string(&rt) {
            return if retain { self.retain_string_at(&ptr) } else { self.release_string_at(&ptr) };
        }
        if ty_::is_closure(&rt) {
            let h = self.alloc_val();
            self.push_instr(Instr::Load { dest: h, ptr, ty: Type::void_ptr() });
            return if retain { self.emit_rc_retain(Val::Local(h)) } else { self.emit_closure_release(Val::Local(h)) };
        }
        if ty_::is_list(&rt) || ty_::is_dict(&rt) || ty_::is_set(&rt) {
            let h = self.alloc_val();
            self.push_instr(Instr::Load { dest: h, ptr, ty: Type::void_ptr() });
            return if retain { self.container_retain(Val::Local(h), &rt) } else { self.container_release(Val::Local(h), &rt) };
        }
        if ty_::is_tuple(&rt) {
            let h = self.alloc_val();
            self.push_instr(Instr::Load { dest: h, ptr, ty: Type::void_ptr() });
            return if retain { self.emit_rc_retain(Val::Local(h)) } else { self.emit_tuple_release(Val::Local(h)) };
        }
        if ty_::is_any(&rt) { return self.any_refcount_at(ptr, retain); }
        // `fixed`/`bigint` have value semantics: a copy gets its own clone (in
        // place — retains always run on the copy), destruction frees it.
        if ty_::is_fixed(&rt) || ty_::is_bigint(&rt) {
            let fixed = ty_::is_fixed(&rt);
            let h = self.alloc_val();
            self.push_instr(Instr::Load { dest: h, ptr: ptr.clone(), ty: rt.clone() });
            let (clone, free) = if fixed { ("__sic_rat_clone", "__sic_rat_free") } else { ("__sic_bi_clone", "__sic_bi_free") };
            if retain {
                let c = self.emit_bigint_call(clone, vec![Val::Local(h)], rt.clone())?;
                self.push_instr(Instr::Store { val: c, ptr });
            } else {
                self.emit_bigint_call(free, vec![Val::Local(h)], Type::Void)?;
            }
            return Ok(());
        }
        if self.lowerer.enum_has_managed_payload(&rt) { return self.enum_payload_op(ptr, &rt, retain, false); }
        match &rt {
            Type::Struct(st) => {
                if retain { return self.retain_struct_owned_fields(ptr, &rt); }
                if let Some(d) = st.name.as_deref().and_then(|n| self.lowerer.struct_dtor.get(n)).cloned() {
                    self.emit_cleanup_call(ptr, &d);
                }
                Ok(())
            }
            Type::Array { elem, len } if *len <= super::MANAGED_ARRAY_UNROLL => {
                let esz = elem.size_of(self.ptr_size());
                for i in 0..*len {
                    let ep = self.alloc_val();
                    self.push_instr(Instr::GetElemPtr { dest: ep, base: ptr.clone(), index: Constant::int(i as i64),
                        elem_size: esz, result_ty: Type::Pointer(elem.clone()) });
                    self.managed_op_at(Val::Local(ep), elem, retain)?;
                }
                Ok(())
            }
            Type::Array { elem, len } => {
                // for (i = 0; i < len; i++) op(&ptr[i])
                let esz = elem.size_of(self.ptr_size());
                let i64t = Type::i64();
                let ctr = self.alloc_val();
                self.push_instr(Instr::Alloca { dest: ctr, ty: i64t.clone(), align: None });
                let zero = self.coerce(Constant::int(0), &i64t)?;
                self.push_instr(Instr::Store { val: zero, ptr: Val::Local(ctr) });
                let head = self.new_block_after_current();
                let body = self.new_block_after_current();
                let done = self.new_block_after_current();
                self.set_terminator(Terminator::Jump(head));
                self.switch_to_block(head);
                let iv = self.alloc_val();
                self.push_instr(Instr::Load { dest: iv, ptr: Val::Local(ctr), ty: i64t.clone() });
                let lt = self.alloc_val();
                self.push_instr(Instr::Cmp { dest: lt, op: CmpOp::ISLt, lhs: Val::Local(iv), rhs: Constant::int(*len as i64), ty: i64t.clone() });
                self.set_terminator(Terminator::CondJump { cond: Val::Local(lt), then_bb: body, else_bb: done });
                self.switch_to_block(body);
                let ep = self.alloc_val();
                self.push_instr(Instr::GetElemPtr { dest: ep, base: ptr.clone(), index: Val::Local(iv),
                    elem_size: esz, result_ty: Type::Pointer(elem.clone()) });
                self.managed_op_at(Val::Local(ep), elem, retain)?;
                let nx = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: nx, op: BinOp::Add, lhs: Val::Local(iv), rhs: Constant::int(1), ty: i64t.clone() });
                self.push_instr(Instr::Store { val: Val::Local(nx), ptr: Val::Local(ctr) });
                self.set_terminator(Terminator::Jump(head));
                self.switch_to_block(done);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn emit_rc_retain(&mut self, p: Val) -> Result<()> {
        let pc = self.coerce(p, &Type::char_ptr())?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let is_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: pc.clone(), rhs: Constant::zero(), ty: Type::char_ptr() });
        let body_bb = self.new_block_after_current();
        let done_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: done_bb, else_bb: body_bb });
        self.switch_to_block(body_bb);
        let rc_ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: rc_ptr, base: pc, index: Constant::int(-(self.ptr_size() as i64)), elem_size: 1, result_ty: Type::char_ptr() });
        let rc = self.alloc_val();
        let one = self.coerce(Constant::int(1), &usize_ty)?;
        let newrc = self.alloc_val();
        // Atomic, like the releases (a reference may live on another thread).
        self.push_instr(Instr::AtomicRmw { dest: rc, op: AtomicOp::Add, ptr: Val::Local(rc_ptr), val: one.clone(), ty: usize_ty.clone() });
        self.push_instr(Instr::BinOp { dest: newrc, op: BinOp::Add, lhs: Val::Local(rc), rhs: one, ty: usize_ty });
        self.set_terminator(Terminator::Jump(done_bb));
        self.switch_to_block(done_bb);
        Ok(())
    }

    /// sic fat-pointer bounds check: abort if `idx * elem_size >= header.size`,
    /// where the header `size` sits at `base - 2*ptr_size` (sic.md §"Scopes and
    /// automatic release"). `base` must point at the allocation start.
    // TODO (loop bounds-check elimination): when an index access sits in a counting
    // loop whose maximum index is statically known and safe, hoist a SINGLE max-index
    // check before the loop and skip the per-iteration checks entirely. This is the
    // real win for hot loops (the per-iteration size load + compare is what makes
    // `new[]` code ~1.7x slower than raw pointers on a bounds-bound kernel like
    // matmul; see benchmarks/). It applies when ALL hold:
    //   - the loop is a counting `for`/safe iterator over `i` with a fixed bound
    //     (`i < a.length`, or `i < n` where `n <= a.length`), step +1;
    //   - the index expression is monotonic in `i` and bounded by the array length;
    //   - `i` is not reassigned in the body, and the array is not mutated in a way
    //     that could shrink it (no re-`new`, no removal, no reassignment of the base);
    //   - the base pointer does not escape / alias in a size-changing way.
    // Then one check `max_index < a.length` before the loop proves every access safe,
    // so `emit_bounds_check` is suppressed inside. Needs loop-shape recognition +
    // a small monotonicity/no-mutation analysis in the frontend; complements the
    // register-promotion (mem2reg) work that would hoist the invariant size load.
    pub(crate) fn emit_bounds_check(&mut self, base: Val, idx: Val, elem_size: u64) -> Result<()> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let idx_u = self.coerce(idx, &usize_ty)?;

        // size = *(usize*)(base - 2*ptr_size). The fat-pointer size header (in bytes)
        // is written once at allocation and never changes, so read it with a
        // `readonly` load — the mid-end can then hoist this loop-invariant load (and
        // the `count` derived from it) out of a hot loop, leaving only the
        // compare+branch per access.
        let bc = self.coerce(base, &Type::char_ptr())?;
        let szp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: szp, base: bc, index: Constant::int(-(2 * self.ptr_size() as i64)), elem_size: 1, result_ty: Type::char_ptr() });
        let size = self.alloc_val();
        self.push_instr(Instr::LoadReadonly { dest: size, ptr: Val::Local(szp), ty: usize_ty.clone() });

        // Compare the INDEX against the element COUNT (`size / elem_size`), not the
        // byte offset against the byte size. `count` depends only on the loop-
        // invariant size, so it hoists/CSEs, whereas `idx * elem_size` is per-access
        // (and could overflow for a huge index); the per-access work is just the
        // compare + branch. `elem_size` is a compile-time constant, so the divide is
        // a shift for the common power-of-two sizes (and a no-op when it is 1).
        let count = if elem_size <= 1 {
            Val::Local(size)
        } else if elem_size.is_power_of_two() {
            let sh = self.coerce(Constant::uint(elem_size.trailing_zeros() as u64), &usize_ty)?;
            let c = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: c, op: BinOp::LShr, lhs: Val::Local(size), rhs: sh, ty: usize_ty.clone() });
            Val::Local(c)
        } else {
            let esz = self.coerce(Constant::uint(elem_size), &usize_ty)?;
            let c = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: c, op: BinOp::UDiv, lhs: Val::Local(size), rhs: esz, ty: usize_ty.clone() });
            Val::Local(c)
        };

        // if idx >= count → __sic_bounds_fail()  (a negative index wraps to a huge
        // unsigned value, so the single unsigned compare catches it too).
        self.emit_index_below(idx_u, count)
    }

    /// Stop the program unless the index `idx` (any integer) is below `count`
    /// (a `usize`).
    pub(crate) fn emit_index_below(&mut self, idx: Val, count: Val) -> Result<()> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let idx_u = self.coerce(idx, &usize_ty)?;
        let oob = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: oob, op: CmpOp::IUGe, lhs: idx_u, rhs: count, ty: usize_ty });
        self.emit_bounds_fail_if(Val::Local(oob))
    }

    /// Branch to `__sic_bounds_fail()` when `oob` is true.
    pub(crate) fn emit_bounds_fail_if(&mut self, oob: Val) -> Result<()> {
        let fail_bb = self.new_block_after_current();
        let ok_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: oob, then_bb: fail_bb, else_bb: ok_bb });
        self.switch_to_block(fail_bb);
        let fref = self.lowerer.ensure_bounds_fail_fn();
        self.push_instr(Instr::Call { dest: None, func: fref, args: vec![], ret_ty: Type::Void });
        // The failure call never returns (it aborts). Ending the block with
        // `Unreachable` instead of a jump back keeps every loop value from being
        // live across the call — which made the register allocator spill the
        // loop's variables around it (lz: `p`, `bestlen`, `buf` on the stack).
        self.set_terminator(Terminator::Unreachable);
        self.switch_to_block(ok_bb);
        Ok(())
    }

    /// `name` is, in this scope, a local whose slot is a checkable fat pointer.
    pub(crate) fn is_fat_local(&self, name: &str) -> bool {
        matches!(self.lookup(name), Some(LookupResult::Local(_, vid)) if self.fat_locals.contains(&vid))
    }

    /// sic: indexing the variable `name` is bounds-checked (sic.md §"Bounds"), but
    /// not by a fat pointer's header: an array, or a pointer local that remembers
    /// its object. Code that replaces the per-access checks must check it itself.
    pub(crate) fn checked_without_header(&self, name: &str) -> bool {
        if !self.is_sic() { return false; }
        match self.lookup(name) {
            Some(LookupResult::Local(ty, vid)) => !self.fat_locals.contains(&vid)
                && (self.ptr_bounds.contains_key(&vid) || self.vla_sizes.contains_key(&vid)
                    || matches!(ty, Type::Array { .. })),
            Some(LookupResult::Global(ty, _)) => matches!(ty, Type::Array { .. }),
            _ => false,
        }
    }

    /// sic: the length `N` of `e` when `e` is an array object `T a[N]` whose
    /// index is checked against it (sic.md §"Bounds").
    pub(crate) fn array_len(&self, e: &Expr) -> Option<u64> {
        if !self.is_sic() { return None; }
        match self.infer_expr_type(e) {
            Ok(Type::Array { len, .. }) if len > 0 && !self.is_trailing_array_member(e) => Some(len as u64),
            _ => None,
        }
    }

    /// Whether a SIC pointer local of type `ty` tracks the object it points into:
    /// a plain data pointer, not one of the built-in handles (string, tuple, any,
    /// containers, …), which are never indexed as memory.
    pub(crate) fn tracks_bounds(&self, ty: &Type) -> bool {
        use super::types as t;
        matches!(ty, Type::Pointer(inner) if !matches!(inner.as_ref(), Type::Function(_)))
            && !(t::is_sic_string(ty) || t::is_tuple(ty) || t::is_fixed(ty) || t::is_bigint(ty)
                || t::is_dict(ty) || t::is_list(ty) || t::is_set(ty) || t::is_va_array(ty)
                || t::is_any(ty) || t::is_u8char(ty) || t::is_type_info(ty) || self.is_builtin_handle(ty))
    }

    /// Give the pointer local in `slot` its object slots (start, byte size),
    /// starting as "not known".
    pub(crate) fn new_ptr_bounds(&mut self, slot: ValId) {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let lo = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: lo, ty: Type::char_ptr(), align: None });
        let null = self.coerce(Constant::zero(), &Type::char_ptr()).unwrap_or(Constant::zero());
        self.push_instr(Instr::Store { val: null, ptr: Val::Local(lo) });
        let size = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: size, ty: usize_ty.clone(), align: None });
        let zero = self.coerce(Constant::uint(0), &usize_ty).unwrap_or(Constant::uint(0));
        self.push_instr(Instr::Store { val: zero, ptr: Val::Local(size) });
        self.ptr_bounds.insert(slot, (lo, size));
    }

    /// The pointer local in `slot` (of type `ty`) was just set to the value of `e`:
    /// record the object that value points into. True when `e` says the object
    /// (it may still be one not known at run time, for `p = q`).
    pub(crate) fn set_ptr_bounds(&mut self, slot: ValId, ty: &Type, e: &Expr) -> Result<bool> {
        let Some(&(lo_slot, size_slot)) = self.ptr_bounds.get(&slot) else { return Ok(false) };
        let v = self.alloc_val();
        self.push_instr(Instr::Load { dest: v, ptr: Val::Local(slot), ty: ty.clone() });
        self.val_types.insert(v.0, ty.clone());
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let b = self.expr_bounds(e, Some(Val::Local(v)))?;
        let known = b.is_some();
        let (lo, size) = match b {
            Some(b) => (b.lo, b.size),
            None => (self.coerce(Constant::zero(), &Type::char_ptr())?, self.coerce(Constant::uint(0), &usize_ty)?),
        };
        self.push_instr(Instr::Store { val: lo, ptr: Val::Local(lo_slot) });
        self.push_instr(Instr::Store { val: size, ptr: Val::Local(size_slot) });
        Ok(known)
    }

    /// The object (start, byte size) the pointer value of `e` points into, when
    /// the program says (sic.md §"Bounds"): a `new` allocation, an array, `&x`,
    /// or a pointer local that remembers one — through casts and `p ± n`.
    /// `val` is `e`'s value when the caller already has it; otherwise only a
    /// side-effect-free `e` is evaluated again. `None`: not known (a raw pointer).
    pub(crate) fn expr_bounds(&mut self, e: &Expr, val: Option<Val>) -> Result<Option<ObjBounds>> {
        use ExprKind as E;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        match &e.kind {
            E::Ident(n) => {
                if let Some(LookupResult::Local(_, vid)) = self.lookup(n) {
                    if self.fat_locals.contains(&vid) {
                        let v = match val { Some(v) => v, None => self.lower_expr(e)? };
                        return self.header_bounds(v).map(Some);
                    }
                    if let Some(&(lo_slot, size_slot)) = self.ptr_bounds.get(&vid) {
                        let lo = self.alloc_val();
                        self.push_instr(Instr::Load { dest: lo, ptr: Val::Local(lo_slot), ty: Type::char_ptr() });
                        let size = self.alloc_val();
                        self.push_instr(Instr::Load { dest: size, ptr: Val::Local(size_slot), ty: usize_ty.clone() });
                        return Ok(Some(ObjBounds { lo: Val::Local(lo), size: Val::Local(size), known: false }));
                    }
                    if let Some(&size_slot) = self.vla_sizes.get(&vid) {
                        let v = match val { Some(v) => v, None => self.lower_expr(e)? };
                        let lo = self.coerce(v, &Type::char_ptr())?;
                        let size = self.alloc_val();
                        self.push_instr(Instr::Load { dest: size, ptr: Val::Local(size_slot), ty: Type::i64() });
                        let size = self.coerce(Val::Local(size), &usize_ty)?;
                        return Ok(Some(ObjBounds { lo, size, known: true }));
                    }
                }
            }
            // A fresh allocation: its header has the size.
            E::New { .. } => {
                let ty = self.infer_expr_type(e).ok();
                let container = ty.as_ref().is_some_and(|t| super::types::is_list(t)
                    || super::types::is_dict(t) || super::types::is_set(t));
                return match val {
                    Some(v) if !container => self.header_bounds(v).map(Some),
                    _ => Ok(None),
                };
            }
            E::Cast { expr, .. } => {
                if matches!(self.infer_expr_type(e), Ok(Type::Pointer(_)))
                    && matches!(self.infer_expr_type(expr), Ok(Type::Pointer(_) | Type::Array { .. }))
                {
                    return self.expr_bounds(expr, val);
                }
                return Ok(None);
            }
            E::BinOp { op: BinOpKind::Add | BinOpKind::Sub, lhs, rhs } => {
                let is_ptr = |s: &mut Self, x: &Expr| matches!(s.infer_expr_type(x), Ok(Type::Pointer(_) | Type::Array { .. }));
                if is_ptr(self, lhs) && !is_ptr(self, rhs) { return self.expr_bounds(lhs, None); }
                if is_ptr(self, rhs) && !is_ptr(self, lhs) { return self.expr_bounds(rhs, None); }
                return Ok(None);
            }
            E::Unary { op: UnOpKind::Addr, expr } => return self.addr_bounds(expr, val),
            E::Comma(_, r) => return self.expr_bounds(r, val),
            // `p++`, `--p`, `p = q`, `p += n`: the variable's own object, as it is
            // after the update.
            E::PreInc { expr, .. } | E::PostInc { expr, .. } | E::Assign { lhs: expr, .. }
                if matches!(expr.kind, E::Ident(_)) => return self.expr_bounds(expr, None),
            _ => {}
        }
        // An array object (decaying to a pointer to its first element).
        if let Ok(Type::Array { elem, len }) = self.infer_expr_type(e) {
            if len > 0 && !self.is_trailing_array_member(e) && (val.is_some() || pure_place(e)) {
                let v = match val { Some(v) => v, None => self.lower_expr(e)? };
                let lo = self.coerce(v, &Type::char_ptr())?;
                let esz = super::types::resolve_aggregate(&elem, &self.lowerer.struct_types).size_of(self.ptr_size());
                let size = self.coerce(Constant::uint(len as u64 * esz), &usize_ty)?;
                return Ok(Some(ObjBounds { lo, size, known: true }));
            }
        }
        Ok(None)
    }

    /// The object `&x` points into.
    fn addr_bounds(&mut self, x: &Expr, val: Option<Val>) -> Result<Option<ObjBounds>> {
        use ExprKind as E;
        match &x.kind {
            // `&a[i]` / `&*p`: the object `a` / `p` points into.
            E::Index { base, index } => {
                let base = if self.index_operands_reversed(base, index) { index } else { base };
                self.expr_bounds(base, None)
            }
            E::Unary { op: UnOpKind::Deref, expr } => self.expr_bounds(expr, None),
            // `&x`, `&s.f`, `&p->f`: that object alone.
            E::Ident(_) | E::Field { .. } | E::Arrow { .. } => {
                if matches!(x.kind, E::Ident(_)) && !matches!(self.lookup_ident_kind(x), Some(true)) {
                    return Ok(None);
                }
                if self.is_trailing_array_member(x) { return Ok(None); }
                let Ok(ty) = self.infer_expr_type(x) else { return Ok(None) };
                let ty = super::types::resolve_aggregate(&ty, &self.lowerer.struct_types);
                let size = ty.size_of(self.ptr_size());
                if size == 0 || matches!(ty, Type::Function(_)) { return Ok(None); }
                let v = match val {
                    Some(v) => v,
                    None if pure_place(x) => self.lvalue_addr(x)?,
                    None => return Ok(None),
                };
                let lo = self.coerce(v, &Type::char_ptr())?;
                let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
                let size = self.coerce(Constant::uint(size), &usize_ty)?;
                Ok(Some(ObjBounds { lo, size, known: true }))
            }
            _ => Ok(None),
        }
    }

    /// The address of the place `x`, as `&x` computes it (not an access).
    fn lvalue_addr(&mut self, x: &Expr) -> Result<Val> {
        let prev = std::mem::replace(&mut self.addr_only, true);
        let lv = self.lower_lvalue(x);
        self.addr_only = prev;
        Ok(lv?.ptr)
    }

    /// `Some(true)` when the identifier `x` names a variable (local or global),
    /// not a function or enum constant.
    fn lookup_ident_kind(&self, x: &Expr) -> Option<bool> {
        let ExprKind::Ident(n) = &x.kind else { return None };
        Some(matches!(self.lookup(n), Some(LookupResult::Local(..) | LookupResult::Global(..))))
    }

    /// The bounds of a `new` allocation whose data starts at `v`: the size is
    /// in the header at `v - 2*ptr` (see `emit_bounds_check`).
    fn header_bounds(&mut self, v: Val) -> Result<ObjBounds> {
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let lo = self.coerce(v, &Type::char_ptr())?;
        let szp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: szp, base: lo.clone(), index: Constant::int(-(2 * self.ptr_size() as i64)), elem_size: 1, result_ty: Type::char_ptr() });
        let size = self.alloc_val();
        self.push_instr(Instr::LoadReadonly { dest: size, ptr: Val::Local(szp), ty: usize_ty });
        Ok(ObjBounds { lo, size: Val::Local(size), known: true })
    }

    /// A struct's last member declared as an array of 0 or 1 elements: the C
    /// idiom for data that continues past the struct (a flexible array), so its
    /// declared length is not its bound.
    pub(crate) fn is_trailing_array_member(&self, e: &Expr) -> bool {
        let (base, name, arrow) = match &e.kind {
            ExprKind::Field { base, name } => (base, name, self.field_auto_derefs(base)),
            ExprKind::Arrow { base, name } => (base, name, true),
            _ => return false,
        };
        let Ok(mut t) = self.infer_expr_type(base) else { return false };
        if arrow {
            match t {
                Type::Pointer(p) => t = *p,
                Type::Array { elem, .. } => t = *elem,
                _ => return false,
            }
        }
        let Type::Struct(st) = super::types::resolve_aggregate(&t, &self.lowerer.struct_types) else { return false };
        matches!(st.fields.last(), Some((n, Type::Array { len, .. })) if n == name && *len <= 1)
    }

    /// sic (sic.md §"Bounds"): the `*p` access of a `ty` at `ptr` (the value of
    /// `p`) lies in the object `p` points into. A function or an array is not
    /// read (it decays), and nothing is read through a built-in handle.
    pub(crate) fn check_deref(&mut self, p: &Expr, ptr: &Val, ty: &Type) -> Result<()> {
        if !self.is_sic() || matches!(ty, Type::Function(_) | Type::Array { .. } | Type::Void) { return Ok(()); }
        if !self.tracks_bounds(&self.val_type(ptr)) && !matches!(self.infer_expr_type(p), Ok(Type::Array { .. })) {
            return Ok(());
        }
        let at_start = matches!(&p.kind, ExprKind::Ident(n) if self.is_fat_local(n));
        if let Some(b) = self.expr_bounds(p, Some(ptr.clone()))? {
            let size = ty.size_of(self.ptr_size());
            if at_start && size > 0 {
                // A `new` allocation's own variable: its first `size` bytes.
                let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
                let end = self.coerce(Constant::uint(size), &usize_ty)?;
                let short = self.alloc_val();
                self.push_instr(Instr::Cmp { dest: short, op: CmpOp::IULt, lhs: b.size, rhs: end, ty: usize_ty });
                self.emit_bounds_fail_if(Val::Local(short))?;
            } else {
                self.emit_range_check(ptr.clone(), size, b)?;
            }
        }
        Ok(())
    }

    /// Stop the program unless the `size`-byte access at `addr` lies inside `b`.
    /// An object that is not known at run time (start 0) is not checked.
    pub(crate) fn emit_range_check(&mut self, addr: Val, size: u64, b: ObjBounds) -> Result<()> {
        if size == 0 { return Ok(()); }
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let to_int = |s: &mut Self, v: Val| -> Result<Val> {
            let p = s.coerce(v, &Type::char_ptr())?;
            let d = s.alloc_val();
            s.push_instr(Instr::Cast { dest: d, op: CastOp::PtrToInt, val: p, to_ty: usize_ty.clone() });
            s.val_types.insert(d.0, usize_ty.clone());
            Ok(Val::Local(d))
        };
        let a = to_int(self, addr)?;
        let lo = to_int(self, b.lo)?;
        // off = addr - lo; out of bounds when off > size or size - off < access.
        let bin = |s: &mut Self, op: BinOp, l: Val, r: Val, ty: &Type| -> Val {
            let d = s.alloc_val();
            s.push_instr(Instr::BinOp { dest: d, op, lhs: l, rhs: r, ty: ty.clone() });
            Val::Local(d)
        };
        let cmp = |s: &mut Self, op: CmpOp, l: Val, r: Val| -> Val {
            let d = s.alloc_val();
            s.push_instr(Instr::Cmp { dest: d, op, lhs: l, rhs: r, ty: usize_ty.clone() });
            Val::Local(d)
        };
        let off = bin(self, BinOp::Sub, a, lo.clone(), &usize_ty);
        let past = cmp(self, CmpOp::IUGt, off.clone(), b.size.clone());
        let room = bin(self, BinOp::Sub, b.size, off, &usize_ty);
        let asz = self.coerce(Constant::uint(size), &usize_ty)?;
        let short = cmp(self, CmpOp::IULt, room, asz);
        let mut oob = bin(self, BinOp::Or, past, short, &Type::Bool);
        if !b.known {
            let zero = self.coerce(Constant::uint(0), &usize_ty)?;
            let tracked = cmp(self, CmpOp::INe, lo, zero);
            oob = bin(self, BinOp::And, oob, tracked, &Type::Bool);
        }
        self.emit_bounds_fail_if(oob)
    }

    /// sic `@expr` / `@mut expr` (sic.md §"References"): retain the referent's
    /// allocation and register a scope-exit release, so it stays alive for the
    /// enclosing scope. The reference value is the referent pointer.
    fn lower_ref(&mut self, expr: &Expr) -> Result<Val> {
        // A reference counts its referent through the `new` header in front of
        // it; any other pointer (a string literal, a stack array, `malloc`
        // memory) has no header — the count would be written into whatever lies
        // there, and the last release would `free` memory never allocated.
        let fat = match &expr.kind {
            ExprKind::Ident(n) => self.is_fat_local(n),
            ExprKind::New { .. } => true,
            _ => false,
        };
        if self.is_sic() && !fat {
            let what = match &expr.kind { ExprKind::Ident(n) => format!("`{}`", n), _ => "this".to_string() };
            return Err(CompileError::at(format!(
                "a reference (`@`) needs a `new` allocation or another reference, and {} is not known to be one \
                 (declare it with `= new …`)", what),
                expr.span.file.clone(), expr.span.line, expr.span.col));
        }
        let p = self.lower_expr(expr)?;
        let pc = self.coerce(p.clone(), &Type::char_ptr())?;
        self.emit_rc_retain(pc.clone())?;
        // Stash the (char*) pointer so the scope-exit release can reach it.
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: Type::char_ptr(), align: None });
        self.push_instr(Instr::Store { val: pc, ptr: Val::Local(slot) });
        self.register_scope_exit(super::func::Cleanup::RefRelease { slot: Val::Local(slot) });
        // The reference's value is the referent pointer, with its own type.
        Ok(p)
    }

    /// `cur op rhs` for `lhs op= rhs` or `++lhs`: a pointer to an array steps by it
    /// (see `lower_pointer_to_array_arith`).
    fn emit_lvalue_step(&mut self, op: BinOpKind, lhs: &Expr, cur: Val, rhs: Val) -> Result<Val> {
        if !self.is_sic() && matches!(op, BinOpKind::Add | BinOpKind::Sub) {
            if let Ok(Type::Pointer(p)) = self.infer_expr_type(lhs) {
                let a = super::types::resolve_aggregate(&p, &self.lowerer.struct_types);
                if matches!(a, Type::Array { .. }) {
                    let i64t = Type::i64();
                    let idx = self.coerce(rhs, &i64t)?;
                    let idx = if op == BinOpKind::Sub {
                        let d = self.alloc_val();
                        self.push_instr(Instr::UnaryOp { dest: d, op: UnOp::Neg, val: idx, ty: i64t });
                        Val::Local(d)
                    } else { idx };
                    let dest = self.alloc_val();
                    let result_ty = Type::Pointer(Box::new(a.clone()));
                    let elem_size = a.size_of(self.ptr_size());
                    self.push_instr(Instr::GetElemPtr { dest, base: cur, index: idx, elem_size, result_ty: result_ty.clone() });
                    self.val_types.insert(dest.0, result_ty);
                    return Ok(Val::Local(dest));
                }
            }
        }
        self.emit_binop(op, cur, rhs)
    }

    fn is_stringbuilder_append(&mut self, lhs: &Expr, rhs: &Expr) -> bool {
        let is_sb = |t: &Type| matches!(t, Type::Struct(s) if s.name.as_deref() == Some("stringbuilder"));
        let Ok(lt) = self.infer_expr_type(lhs) else { return false };
        let lt = match &lt { Type::Pointer(p) => (**p).clone(), t => t.clone() };
        is_sb(&super::types::resolve_aggregate(&lt, &self.lowerer.struct_types))
            && matches!(self.infer_expr_type(rhs), Ok(t) if super::types::is_sic_string(&t) || matches!(&t, Type::Pointer(_)))
    }

    /// Arithmetic on a pointer whose element is itself an array: `int (*p)[5]`, or
    /// a `int m[4][5]` decayed. In IR a decayed array and a pointer to an array are
    /// both `Pointer(Array)`, and `emit_binop` steps by the array's element; only
    /// the operand's C type tells that here the step is the whole array (Linux's
    /// `target - __x86_indirect_thunk_array`, of `u8[32]` elements).
    fn lower_pointer_to_array_arith(&mut self, op: BinOpKind, lhs: &Expr, rhs: &Expr) -> Result<Option<Val>> {
        let (Ok(lt), Ok(rt)) = (self.infer_expr_type(lhs), self.infer_expr_type(rhs)) else { return Ok(None) };
        let named = &self.lowerer.struct_types;
        let stride = |t: &Type| match t {
            Type::Pointer(p) => match super::types::resolve_aggregate(p, named) {
                a @ Type::Array { .. } => Some(a),
                _ => None,
            },
            Type::Array { elem, .. } => match super::types::resolve_aggregate(elem, named) {
                a @ Type::Array { .. } => Some(a),
                _ => None,
            },
            _ => None,
        };
        let is_int = |t: &Type| matches!(t, Type::Int { .. } | Type::Bool);
        let pointerish = |t: &Type| matches!(t, Type::Pointer(_) | Type::Array { .. });
        let ps = self.ptr_size();
        let i64t = Type::i64();
        let step = |me: &mut Self, base: Val, idx: Val, neg: bool, a: Type| -> Result<Option<Val>> {
            let idx = me.coerce(idx, &i64t)?;
            let idx = if neg {
                let d = me.alloc_val();
                me.push_instr(Instr::UnaryOp { dest: d, op: UnOp::Neg, val: idx, ty: i64t.clone() });
                Val::Local(d)
            } else { idx };
            let dest = me.alloc_val();
            let result_ty = Type::Pointer(Box::new(a.clone()));
            me.push_instr(Instr::GetElemPtr { dest, base, index: idx, elem_size: a.size_of(ps), result_ty: result_ty.clone() });
            me.val_types.insert(dest.0, result_ty);
            Ok(Some(Val::Local(dest)))
        };
        if let (Some(a), true) = (stride(&lt), is_int(&rt)) {
            let (l, r) = (self.lower_expr(lhs)?, self.lower_expr(rhs)?);
            return step(self, l, r, op == BinOpKind::Sub, a);
        }
        if let (Some(a), true, BinOpKind::Add) = (stride(&rt), is_int(&lt), op) {
            let (l, r) = (self.lower_expr(lhs)?, self.lower_expr(rhs)?);
            return step(self, r, l, false, a);
        }
        if op == BinOpKind::Sub && pointerish(&lt) && pointerish(&rt) {
            let Some(a) = stride(&lt).or_else(|| stride(&rt)) else { return Ok(None) };
            let size = a.size_of(ps) as i64;
            let (l, r) = (self.lower_expr(lhs)?, self.lower_expr(rhs)?);
            let (lp, rp) = (self.coerce(l, &i64t)?, self.coerce(r, &i64t)?);
            let diff = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: diff, op: BinOp::Sub, lhs: lp, rhs: rp, ty: i64t.clone() });
            if size <= 1 { return Ok(Some(Val::Local(diff))); }
            let quot = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: quot, op: BinOp::SDiv, lhs: Val::Local(diff), rhs: Constant::int(size), ty: i64t.clone() });
            self.val_types.insert(quot.0, i64t.clone());
            return Ok(Some(Val::Local(quot)));
        }
        Ok(None)
    }

    /// `e` is a C array object (declared with `[…]`, not a `vector_size` vector)
    /// or a string literal: it decays where an operator or cast uses it. Vectors
    /// and arrays share the IR type, so the declaration decides.
    fn is_c_array_object(&self, e: &Expr) -> bool {
        use crate::ast::AstType;
        let declared = |q: Option<crate::ast::QualType>| match q.map(|q| q.ty) {
            Some(AstType::Array { vector, .. }) => !vector,
            Some(AstType::Named(n)) => !self.lowerer.vector_typedefs.contains(&n),
            _ => false,
        };
        match &e.kind {
            ExprKind::StringLit(_) | ExprKind::WideStringLit(..) => true,
            ExprKind::Ident(_) => declared(self.lvalue_qt(e)),
            // An element of an array of arrays, reached by a variable or a member.
            ExprKind::Index { base, .. } | ExprKind::Unary { op: UnOpKind::Deref, expr: base } =>
                declared(self.lvalue_qt(e)) || (self.lvalue_qt(e).is_none() && self.is_c_array_object(base)),
            // A member declared as an array of the struct's own definition.
            ExprKind::Field { name, .. } | ExprKind::Arrow { name, .. } =>
                !self.lowerer.vector_fields.contains(name),
            _ => false,
        }
    }

    /// Emit `memcpy(dst, src, n)`.
    pub(crate) fn emit_memcpy(&mut self, dst: Val, src: Val, n: Val) -> Result<()> {
        let voidp = Type::void_ptr();
        let fref = self.lowerer.module.func_ref_by_name("memcpy").unwrap_or_else(|| {
            self.lowerer.module.add_extern(ExternFunc {
                name: "memcpy".to_string(),
                sig: FunctionType { cc: Default::default(), ret: voidp.clone(), params: vec![voidp.clone(), voidp.clone(), Type::u64()], variadic: false },
            })
        });
        let dstp = self.coerce(dst, &voidp)?;
        let srcp = self.coerce(src, &voidp)?;
        let n = self.coerce(n, &Type::u64())?;
        self.push_instr(Instr::Call { dest: None, func: fref, args: vec![dstp, srcp, n], ret_ty: voidp });
        Ok(())
    }

    /// Materialize a `string` slice descriptor `{ data, size, rc }` in a fresh
    /// temp and return the pointer to it (the aggregate-by-pointer convention used
    /// for struct rvalues). `rc` is the refcount cell pointer (NULL for
    /// non-owning strings).
    pub(crate) fn make_string_val(&mut self, data: Val, size: Val, rc: Val) -> Result<Val> {
        let sty = super::types::sic_string_type(self.ptr_size());
        let slot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: slot, ty: sty.clone(), align: None });
        let base = Val::Local(slot);
        if let Some((dptr, dty, _)) = self.member_at(&base, &sty, 0) {
            let v = self.coerce(data, &dty)?;
            self.push_instr(Instr::Store { val: v, ptr: dptr });
        }
        if let Some((sptr, sfty, _)) = self.member_at(&base, &sty, 1) {
            let v = self.coerce(size, &sfty)?;
            self.push_instr(Instr::Store { val: v, ptr: sptr });
        }
        if let Some((rptr, rfty, _)) = self.member_at(&base, &sty, 2) {
            let v = self.coerce(rc, &rfty)?;
            self.push_instr(Instr::Store { val: v, ptr: rptr });
        }
        Ok(base)
    }

    /// Whether the current expected/target type is a *pointer* (`char*`, `void*`,
    /// `const char*`, …) — the signal to keep a string literal as a raw C pointer
    /// instead of promoting it to a `string`. A `string` target is a struct, not a
    /// pointer, so it correctly does not match.
    fn expected_is_char_ptr(&self) -> bool {
        matches!(&self.expected_ty, Some(Type::Pointer(_)))
    }

    /// sic `string[i]` (sic.md §"Strings"): the byte at index `i`. A literal base
    /// with a constant index is bounds-checked at compile time; otherwise a runtime
    /// check against the string's `size` traps on out-of-range access.
    fn lower_string_index(&mut self, base: &Expr, index: &Expr, sp: &crate::lexer::Span) -> Result<Val> {
        if let ExprKind::StringLit(s) = &base.kind {
            if let Ok(i) = crate::lower::eval_const_expr(index, &self.lowerer.enum_consts) {
                if i < 0 || i as usize >= s.len() {
                    return Err(CompileError::at(
                        format!("index {} is out of bounds for a string of length {}", i, s.len()),
                        sp.file.clone(), sp.line, sp.col));
                }
            }
        }
        let data_lv = self.lower_lvalue_field(base, "data")?;
        let data = self.load_lvalue(&data_lv)?;              // char*
        let size_lv = self.lower_lvalue_field(base, "size")?;
        let size = self.load_lvalue(&size_lv)?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let size = self.coerce(size, &usize_ty)?;
        let idx = self.lower_expr(index)?;
        let idx = self.coerce(idx, &usize_ty)?;
        // Runtime bounds: i >= size (unsigned, so negatives are huge) → trap.
        let oob = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: oob, op: CmpOp::IUGe, lhs: idx.clone(), rhs: size, ty: usize_ty });
        let fail_bb = self.new_block_after_current();
        let ok_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(oob), then_bb: fail_bb, else_bb: ok_bb });
        self.switch_to_block(fail_bb);
        let fref = self.lowerer.ensure_bounds_fail_fn();
        self.push_instr(Instr::Call { dest: None, func: fref, args: vec![], ret_ty: Type::Void });
        self.set_terminator(Terminator::Unreachable); // never returns (see emit_bounds_check)
        self.switch_to_block(ok_bb);
        // byte = data[i]
        let ptr = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: ptr, base: data, index: idx, elem_size: 1, result_ty: Type::char_ptr() });
        let byte = self.alloc_val();
        self.push_instr(Instr::Load { dest: byte, ptr: Val::Local(ptr), ty: Type::i8() });
        self.val_types.insert(byte.0, Type::i8());
        Ok(Val::Local(byte))
    }

    /// `char*`-context `string + int`: the bytes pointer offset by `int` — plain C
    /// pointer arithmetic (`"abcdef" + 2` → a `char*` at 'c'). For a literal the
    /// pointer is into the static (NUL-terminated) bytes; for a string it is `.data`.
    fn lower_string_offset_cptr(&mut self, base: &Expr, off: &Expr) -> Result<Val> {
        let data = if let ExprKind::StringLit(s) = &base.kind {
            self.emit_cstring(s)
        } else {
            let lv = self.lower_lvalue_field(base, "data")?;
            self.load_lvalue(&lv)?
        };
        let o = self.lower_expr(off)?;
        let o = self.coerce(o, &Type::i64())?;
        let dest = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest, base: data, index: o, elem_size: 1, result_ty: Type::char_ptr() });
        self.val_types.insert(dest.0, Type::char_ptr());
        Ok(Val::Local(dest))
    }

    /// Decay a `string` descriptor value to its `char*` (`data` field) — for passing
    /// a string to a C variadic function (`printf`). A literal/full string's `data`
    /// is NUL-terminated; a bare slice may not be, so prefer `.ptr`/`.str` there.
    fn string_to_cptr_val(&mut self, s: Val) -> Result<Val> {
        let sty = super::types::sic_string_type(self.ptr_size());
        if let Some((dptr, dty, _)) = self.member_at(&s, &sty, 0) {
            let d = self.alloc_val();
            self.push_instr(Instr::Load { dest: d, ptr: dptr, ty: dty.clone() });
            self.val_types.insert(d.0, dty);
            return Ok(Val::Local(d));
        }
        Ok(s)
    }

    /// Pointer type of the `rc` refcount cell (`usize*`).
    fn rc_ptr_ty(&self) -> Type {
        Type::Pointer(Box::new(Type::Int { bits: self.ptr_size() * 8, signed: false }))
    }

    /// Emit `__sic_str_retain(rc)` — incref the refcount cell (NULL is a no-op).
    fn emit_string_retain(&mut self, rc: Val) {
        let fref = self.lowerer.ensure_str_retain_fn();
        let rcty = self.rc_ptr_ty();
        let rc = self.coerce(rc.clone(), &rcty).unwrap_or(rc);
        self.push_instr(Instr::Call { dest: None, func: fref, args: vec![rc], ret_ty: Type::Void });
    }

    /// Emit `__sic_str_release(rc)` — decref and free the block at 0 (NULL no-op).
    pub(crate) fn emit_string_release(&mut self, rc: Val) {
        let fref = self.lowerer.ensure_str_release_fn();
        let rcty = self.rc_ptr_ty();
        let rc = self.coerce(rc.clone(), &rcty).unwrap_or(rc);
        self.push_instr(Instr::Call { dest: None, func: fref, args: vec![rc], ret_ty: Type::Void });
    }

    /// Load and release the `rc` of the `string` stored at `base` (a pointer to
    /// the descriptor) — used for scope-exit release and before overwriting.
    pub(crate) fn release_string_at(&mut self, base: &Val) -> Result<()> {
        let sty = super::types::sic_string_type(self.ptr_size());
        if let Some((rptr, rfty, _)) = self.member_at(base, &sty, 2) {
            let rc = self.alloc_val();
            self.push_instr(Instr::Load { dest: rc, ptr: rptr, ty: rfty });
            self.emit_string_release(Val::Local(rc));
        }
        Ok(())
    }

    /// Retain the `rc` of the `string` stored at `base`.
    pub(crate) fn retain_string_at(&mut self, base: &Val) -> Result<()> {
        let sty = super::types::sic_string_type(self.ptr_size());
        if let Some((rptr, rfty, _)) = self.member_at(base, &sty, 2) {
            let rc = self.alloc_val();
            self.push_instr(Instr::Load { dest: rc, ptr: rptr, ty: rfty });
            self.emit_string_retain(Val::Local(rc));
        }
        Ok(())
    }

    /// Retain (`retain=true`) or release the value an `any` at `addr` holds
    /// (sic.md std), by its runtime type (`__sic_any_{retain,release}`): a copy
    /// of an `any` that a variable, field or container keeps owns its value.
    pub(crate) fn any_refcount_at(&mut self, addr: Val, retain: bool) -> Result<()> {
        let fref = if retain { self.lowerer.ensure_any_retain_fn() } else { self.lowerer.ensure_any_release_fn() };
        let a = self.any_addr(addr);
        self.push_instr(Instr::Call { dest: None, func: fref, args: vec![a], ret_ty: Type::Void });
        Ok(())
    }

    /// `any` at `addr` whose `slot` holds a value as a container or tuple
    /// stores it (an aggregate by address): made into the form an `any` holds
    /// it in (`Lowerer::ensure_any_from_word_fn`).
    pub(crate) fn any_from_word_at(&mut self, addr: Val) -> Result<()> {
        let fref = self.lowerer.ensure_any_from_word_fn();
        let a = self.any_addr(addr);
        self.push_instr(Instr::Call { dest: None, func: fref, args: vec![a], ret_ty: Type::Void });
        Ok(())
    }

    /// The address of the `any` at `addr`, as a `void*` (a `coerce` would
    /// convert the `any` to its value).
    pub(crate) fn any_addr(&mut self, addr: Val) -> Val {
        let d = self.alloc_val();
        self.push_instr(Instr::Cast { dest: d, op: CastOp::BitCast, val: addr, to_ty: Type::void_ptr() });
        self.val_types.insert(d.0, Type::void_ptr());
        Val::Local(d)
    }

    /// sic substring slice `s[lo:hi]` (sic.md §"Built-in string"): a half-open,
    /// byte-offset **view** into `s` — no copy. `{ s.data + lo, hi - lo }`.
    /// Omitted bounds default to `lo=0`, `hi=s.size`.
    /// Resolve a possibly-negative slice bound relative to `size`, Python-style
    /// (sic.md §"Built-in string"): a negative `v` counts from the end —
    /// `v < 0 → size + v` (so `-1` is the last byte, `-2` the one before). A
    /// non-negative bound is unchanged. (Bounds are clamped into range afterwards.)
    fn resolve_slice_index(&mut self, v: Val, size: &Val) -> Val {
        let i64t = Type::i64();
        let is_neg = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_neg, op: CmpOp::ISLt, lhs: v.clone(), rhs: Constant::int(0), ty: i64t.clone() });
        let from_end = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: from_end, op: BinOp::Add, lhs: size.clone(), rhs: v.clone(), ty: i64t.clone() });
        let out = self.alloc_val();
        self.push_instr(Instr::Select { dest: out, cond: Val::Local(is_neg), on_true: Val::Local(from_end), on_false: v, ty: i64t });
        Val::Local(out)
    }

    /// Clamp a signed i64 `v` into `[lo, hi]` (assumes `lo ≤ hi`): `max(lo,
    /// min(v, hi))`. Used to keep string-slice bounds in range.
    fn clamp_signed(&mut self, v: Val, lo: Val, hi: Val) -> Val {
        let i64t = Type::i64();
        // t = min(v, hi)
        let lt_hi = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: lt_hi, op: CmpOp::ISLt, lhs: v.clone(), rhs: hi.clone(), ty: i64t.clone() });
        let t = self.alloc_val();
        self.push_instr(Instr::Select { dest: t, cond: Val::Local(lt_hi), on_true: v, on_false: hi, ty: i64t.clone() });
        // r = max(t, lo)
        let gt_lo = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: gt_lo, op: CmpOp::ISGt, lhs: Val::Local(t), rhs: lo.clone(), ty: i64t.clone() });
        let r = self.alloc_val();
        self.push_instr(Instr::Select { dest: r, cond: Val::Local(gt_lo), on_true: Val::Local(t), on_false: lo, ty: i64t });
        Val::Local(r)
    }

    fn lower_slice(&mut self, base: &Expr, lo: Option<&Expr>, hi: Option<&Expr>) -> Result<Val> {
        let bt = self.infer_expr_type(base)?;
        if !super::types::is_sic_string(&bt) {
            return Err(CompileError::at(
                "slice `[a:b]` applies only to a `string`".to_string(),
                base.span.file.clone(), base.span.line, base.span.col,
            ));
        }
        let data_lv = self.lower_lvalue_field(base, "data")?;
        let data = self.load_lvalue(&data_lv)?;                 // char*
        let size_lv = self.lower_lvalue_field(base, "size")?;
        let size = self.load_lvalue(&size_lv)?;
        let size = self.coerce(size, &Type::i64())?;

        let lo_v = match lo {
            Some(e) => { let v = self.lower_expr(e)?; self.coerce(v, &Type::i64())? }
            None => Constant::int(0),
        };
        let hi_v = match hi {
            Some(e) => { let v = self.lower_expr(e)?; self.coerce(v, &Type::i64())? }
            None => size.clone(),
        };

        // Python-style negative indices count from the end (`-1` = last byte), then
        // clamp to a valid, defined range (sic.md §"Built-in string"): out-of-range
        // or reversed slices (`s[5:3]`, `s[3:20]`) never read past the buffer — they
        // yield a truncated or empty view instead of crashing. After resolving and
        // clamping, `lo ∈ [0, size]`, `hi ∈ [lo, size]`, so `hi - lo ≥ 0`.
        let lo_r = self.resolve_slice_index(lo_v, &size);
        let hi_r = self.resolve_slice_index(hi_v, &size);
        let lo_c = self.clamp_signed(lo_r, Constant::int(0), size.clone());
        let hi_c = self.clamp_signed(hi_r, lo_c.clone(), size.clone());

        // A slice shares the parent's owned buffer: copy its `rc` and retain it,
        // so the parent's storage outlives the view.
        let rc_lv = self.lower_lvalue_field(base, "rc")?;
        let rc = self.load_lvalue(&rc_lv)?;
        self.emit_string_retain(rc.clone());

        // new data = base data + lo
        let new_data = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: new_data, base: data, index: lo_c.clone(), elem_size: 1, result_ty: Type::char_ptr() });
        // new size = hi - lo (≥ 0 after clamping)
        let new_size = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: new_size, op: BinOp::Sub, lhs: hi_c, rhs: lo_c, ty: Type::i64() });
        // The slice temp holds a reference (it retained the parent above);
        // register it for release so it balances even if never bound.
        let sv = self.make_string_val(Val::Local(new_data), Val::Local(new_size), rc)?;
        self.register_scope_exit(super::func::Cleanup::StringRelease { addr: sv.clone() });
        Ok(sv)
    }

    /// Byte index of the first (or, with `reverse`, last) occurrence of `sub` in
    /// `base`, or -1 (sic.md §"Built-in string"). Both are length-counted strings;
    /// a single-character `sub` gives an efficient character search.
    fn lower_string_find(&mut self, base: &Expr, sub: &Expr, reverse: bool) -> Result<(Val, Val, Val, Val, Option<Val>)> {
        let (hd, hs, hrc) = self.string_operand_parts_rc(base)?;
        let (nd, ns) = self.string_operand_parts(sub)?;
        let hd = self.coerce(hd, &Type::char_ptr())?;
        let nd = self.coerce(nd, &Type::char_ptr())?;
        let hs = self.coerce(hs, &Type::i64())?;
        let ns = self.coerce(ns, &Type::i64())?;
        let f = self.lowerer.ensure_str_find_fn(reverse);
        let idx = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(idx), func: f, args: vec![hd.clone(), hs.clone(), nd, ns.clone()], ret_ty: Type::i64() });
        self.val_types.insert(idx.0, Type::i64());
        Ok((Val::Local(idx), hd, hs, ns, hrc))
    }

    /// `s.contains(sub)` (sic.md §"Built-in string") → `bool`: `find(sub) >= 0`.
    pub(crate) fn lower_string_contains(&mut self, base: &Expr, sub: &Expr) -> Result<Val> {
        let (idx, _, _, _, _) = self.lower_string_find(base, sub, false)?;
        let r = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: r, op: CmpOp::ISGe, lhs: idx, rhs: Constant::int(0), ty: Type::i64() });
        self.val_types.insert(r.0, Type::Bool);
        Ok(Val::Local(r))
    }

    /// `s.starts_with(p)` (`from_end = false`) / `s.ends_with(p)` (`true`)
    /// (sic.md §"Built-in string") → `bool`: whether `p`'s bytes match the prefix
    /// (suffix) of `s`. `memcmp` runs over `min(|p|, |s|)` bytes so it never reads
    /// past either buffer, and the result is AND-ed with `|p| <= |s|`.
    pub(crate) fn lower_string_starts_with(&mut self, base: &Expr, sub: &Expr, from_end: bool) -> Result<Val> {
        let (hd, hs) = self.string_operand_parts(base)?;
        let (nd, ns) = self.string_operand_parts(sub)?;
        let i64t = Type::i64();
        let hd = self.coerce(hd, &Type::char_ptr())?;
        let nd = self.coerce(nd, &Type::char_ptr())?;
        let hs = self.coerce(hs, &i64t)?;
        let ns = self.coerce(ns, &i64t)?;
        let fits = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: fits, op: CmpOp::ISLe, lhs: ns.clone(), rhs: hs.clone(), ty: i64t.clone() });
        self.val_types.insert(fits.0, Type::Bool);
        let minlen = self.alloc_val();
        self.push_instr(Instr::Select { dest: minlen, cond: Val::Local(fits), on_true: ns.clone(), on_false: hs.clone(), ty: i64t.clone() });
        let off = if from_end {
            let diff = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: diff, op: BinOp::Sub, lhs: hs.clone(), rhs: ns.clone(), ty: i64t.clone() });
            let o = self.alloc_val();
            self.push_instr(Instr::Select { dest: o, cond: Val::Local(fits), on_true: Val::Local(diff), on_false: Constant::int(0), ty: i64t.clone() });
            Val::Local(o)
        } else { Constant::int(0) };
        let bp = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: bp, base: hd, index: off, elem_size: 1, result_ty: Type::char_ptr() });
        let voidp = Type::void_ptr();
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let memcmp = self.lowerer.module.func_ref_by_name("memcmp").unwrap_or_else(|| {
            self.lowerer.module.add_extern(ExternFunc { name: "memcmp".to_string(),
                sig: FunctionType { cc: Default::default(), ret: Type::i32(), params: vec![voidp.clone(), voidp.clone(), usize_ty.clone()], variadic: false } })
        });
        let bpv = self.coerce(Val::Local(bp), &voidp)?;
        let ndv = self.coerce(nd, &voidp)?;
        let mlv = self.coerce(Val::Local(minlen), &usize_ty)?;
        let cmp = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(cmp), func: memcmp, args: vec![bpv, ndv, mlv], ret_ty: Type::i32() });
        let eq = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: eq, op: CmpOp::IEq, lhs: Val::Local(cmp), rhs: Constant::zero(), ty: Type::i32() });
        self.val_types.insert(eq.0, Type::Bool);
        let res = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: res, op: BinOp::And, lhs: Val::Local(fits), rhs: Val::Local(eq), ty: Type::Bool });
        self.val_types.insert(res.0, Type::Bool);
        Ok(Val::Local(res))
    }

    /// `s.trim()` / `.ltrim()` / `.rtrim()` (sic.md §"Built-in string") → a borrowed
    /// VIEW of `s` with leading and/or trailing ASCII whitespace removed (no copy).
    pub(crate) fn lower_string_trim(&mut self, base: &Expr, left: bool, right: bool) -> Result<Val> {
        let (d, s, rc) = self.string_operand_parts_rc(base)?;
        let i64t = Type::i64();
        let d = self.coerce(d, &Type::char_ptr())?;
        let s = self.coerce(s, &i64t)?;
        let start = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: start, ty: i64t.clone(), align: None });
        self.push_instr(Instr::Store { val: Constant::int(0), ptr: Val::Local(start) });
        let end = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: end, ty: i64t.clone(), align: None });
        self.push_instr(Instr::Store { val: s, ptr: Val::Local(end) });
        if left  { self.emit_trim_loop(&d, start, end, false)?; }
        if right { self.emit_trim_loop(&d, start, end, true)?; }
        let st = self.alloc_val();
        self.push_instr(Instr::Load { dest: st, ptr: Val::Local(start), ty: i64t.clone() });
        let en = self.alloc_val();
        self.push_instr(Instr::Load { dest: en, ptr: Val::Local(end), ty: i64t.clone() });
        let len = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: len, op: BinOp::Sub, lhs: Val::Local(en), rhs: Val::Local(st), ty: i64t.clone() });
        let nd = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: nd, base: d, index: Val::Local(st), elem_size: 1, result_ty: Type::char_ptr() });
        // Like a slice, the trimmed view shares the parent's buffer: it retains the
        // parent's `rc` (the temp's reference is released at scope exit), so a
        // stored `x = s.trim()` keeps the bytes alive (it used to dangle).
        let Some(rc) = rc else {
            return self.make_string_val(Val::Local(nd), Val::Local(len), Constant::int(0));
        };
        self.emit_string_retain(rc.clone());
        let sv = self.make_string_val(Val::Local(nd), Val::Local(len), rc)?;
        self.register_scope_exit(super::func::Cleanup::StringRelease { addr: sv.clone() });
        Ok(sv)
    }

    /// One side of `trim`: while the edge byte of `d[start..end]` is ASCII
    /// whitespace, advance `start` (`from_right=false`) or retreat `end` (`true`).
    fn emit_trim_loop(&mut self, d: &Val, start: ValId, end: ValId, from_right: bool) -> Result<()> {
        let i64t = Type::i64();
        let cond_bb = self.new_block_after_current();
        let body_bb = self.new_block_after_current();
        let done_bb = self.new_block_after_current();
        self.set_terminator(Terminator::Jump(cond_bb));
        self.switch_to_block(cond_bb);
        let st = self.alloc_val();
        self.push_instr(Instr::Load { dest: st, ptr: Val::Local(start), ty: i64t.clone() });
        let en = self.alloc_val();
        self.push_instr(Instr::Load { dest: en, ptr: Val::Local(end), ty: i64t.clone() });
        // non-empty guard + index of the edge byte
        let (nonempty, idx) = if from_right {
            let ne = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: ne, op: CmpOp::ISGt, lhs: Val::Local(en), rhs: Val::Local(st), ty: i64t.clone() });
            let i = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: i, op: BinOp::Sub, lhs: Val::Local(en), rhs: Constant::int(1), ty: i64t.clone() });
            (ne, i)
        } else {
            let ne = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: ne, op: CmpOp::ISLt, lhs: Val::Local(st), rhs: Val::Local(en), ty: i64t.clone() });
            (ne, st)
        };
        let cont_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(nonempty), then_bb: cont_bb, else_bb: done_bb });
        self.switch_to_block(cont_bb);
        let ep = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: ep, base: d.clone(), index: Val::Local(idx), elem_size: 1, result_ty: Type::char_ptr() });
        let c = self.alloc_val();
        self.push_instr(Instr::Load { dest: c, ptr: Val::Local(ep), ty: Type::Int { bits: 8, signed: false } });
        let ci = self.coerce(Val::Local(c), &Type::i32())?;
        let sp = self.emit_is_space(ci)?;
        self.set_terminator(Terminator::CondJump { cond: sp, then_bb: body_bb, else_bb: done_bb });
        self.switch_to_block(body_bb);
        if from_right {
            let e2 = self.alloc_val();
            self.push_instr(Instr::Load { dest: e2, ptr: Val::Local(end), ty: i64t.clone() });
            let ne = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: ne, op: BinOp::Sub, lhs: Val::Local(e2), rhs: Constant::int(1), ty: i64t.clone() });
            self.push_instr(Instr::Store { val: Val::Local(ne), ptr: Val::Local(end) });
        } else {
            let s2 = self.alloc_val();
            self.push_instr(Instr::Load { dest: s2, ptr: Val::Local(start), ty: i64t.clone() });
            let ns = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: ns, op: BinOp::Add, lhs: Val::Local(s2), rhs: Constant::int(1), ty: i64t.clone() });
            self.push_instr(Instr::Store { val: Val::Local(ns), ptr: Val::Local(start) });
        }
        self.set_terminator(Terminator::Jump(cond_bb));
        self.switch_to_block(done_bb);
        Ok(())
    }

    /// `c == ' ' | '\t' | '\n' | '\r' | '\v' | '\f'` for a byte in `i32` `c`.
    fn emit_is_space(&mut self, c: Val) -> Result<Val> {
        let i32t = Type::i32();
        let mut acc: Option<Val> = None;
        for ch in [32, 9, 10, 13, 11, 12] {
            let e = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: e, op: CmpOp::IEq, lhs: c.clone(), rhs: Constant::int(ch), ty: i32t.clone() });
            self.val_types.insert(e.0, Type::Bool);
            acc = Some(match acc {
                None => Val::Local(e),
                Some(a) => {
                    let o = self.alloc_val();
                    self.push_instr(Instr::BinOp { dest: o, op: BinOp::Or, lhs: a, rhs: Val::Local(e), ty: Type::Bool });
                    self.val_types.insert(o.0, Type::Bool);
                    Val::Local(o)
                }
            });
        }
        Ok(acc.unwrap())
    }

    /// `s.split(sep)` / `s.rsplit(sep)` (sic.md §"Built-in string") → a
    /// `tuple(before, after)` split at the first (last) occurrence of `sep`; when
    /// `sep` is absent the whole string is the first element and the second is empty.
    /// The two parts are borrowed VIEWS into `s` (valid while `s` is), like a slice.
    pub(crate) fn lower_string_split(&mut self, base: &Expr, sub: &Expr, reverse: bool, sp: &crate::lexer::Span) -> Result<Val> {
        let (idx, hd, hs, ns, hrc) = self.lower_string_find(base, sub, reverse)?;
        // found = idx >= 0
        let found = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: found, op: CmpOp::ISGe, lhs: idx.clone(), rhs: Constant::int(0), ty: Type::i64() });
        // before_len = found ? idx : hs
        let before_len = self.alloc_val();
        self.push_instr(Instr::Select { dest: before_len, cond: Val::Local(found), on_true: idx.clone(), on_false: hs.clone(), ty: Type::i64() });
        // after_start = found ? idx + ns : hs   (skip the separator)
        let ipn = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: ipn, op: BinOp::Add, lhs: idx, rhs: ns, ty: Type::i64() });
        let after_start = self.alloc_val();
        self.push_instr(Instr::Select { dest: after_start, cond: Val::Local(found), on_true: Val::Local(ipn), on_false: hs.clone(), ty: Type::i64() });
        // after_len = hs - after_start
        let after_len = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: after_len, op: BinOp::Sub, lhs: hs, rhs: Val::Local(after_start), ty: Type::i64() });
        // before = view(hd, before_len); after = view(hd + after_start, after_len),
        // both sharing `s`'s buffer: the tuple retains `s`'s rc for each part (see
        // build_string_pair), so the parts stay valid as long as the tuple does.
        let rc = hrc.unwrap_or_else(|| Constant::int(0));
        let before = self.make_string_val(hd.clone(), Val::Local(before_len), rc.clone())?;
        let ap = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: ap, base: hd, index: Val::Local(after_start), elem_size: 1, result_ty: Type::char_ptr() });
        let after = self.make_string_val(Val::Local(ap), Val::Local(after_len), rc)?;
        let tup = self.build_string_pair(before, after, sp)?;
        // `.length` is 2 when the separator was found, 1 when absent (`(whole,)`),
        // so `res.length > 1` distinguishes a real split. Both slots are always
        // allocated, so indexing `res[0]`/`res[1]` stays valid either way.
        let n = self.alloc_val();
        self.push_instr(Instr::Select { dest: n, cond: Val::Local(found), on_true: Constant::int(2), on_false: Constant::int(1), ty: Type::i64() });
        self.set_tuple_len(tup.clone(), Val::Local(n))?;
        Ok(tup)
    }

    /// Build a `tuple(string, string)` from two already-lowered string descriptor
    /// values (each an aggregate-by-pointer). Used by `.split`/`.rsplit`.
    fn build_string_pair(&mut self, a: Val, b: Val, sp: &crate::lexer::Span) -> Result<Val> {
        let sty = super::types::sic_string_type(self.ptr_size());
        let layout = super::types::tuple_layout(vec![sty.clone(), sty.clone()]);
        // The two parts are views sharing the source string's buffer: the tuple
        // owns a reference for each (retained here, released by its element
        // destructor), as for any tuple holding strings.
        let dtor = self.lowerer.ensure_tuple_dtor(&layout);
        let data = self.emit_tuple_alloc(&layout, dtor)?;
        let size = sty.size_of(self.ptr_size());
        let align = sty.align_of(self.ptr_size());
        for (i, v) in [a, b].into_iter().enumerate() {
            let fld = self.field_ptr_from(LValue::plain(data.clone(), layout.clone()), &i.to_string(), false, sp)?;
            self.push_instr(Instr::MemCopy { dst: fld.ptr.clone(), src: v, size, align });
            self.retain_string_at(&fld.ptr)?;
        }
        self.register_tuple_release(data.clone())?;
        Ok(data)
    }

    /// sic `s.length`: number of UTF-8 code points in the slice (sic.md
    /// §"Built-in string"). Delegates to a synthesized once-per-module helper
    /// `__sic_str_length(data, size)` — keeping the counting loop in its own
    /// function avoids emitting multiple expression-level loops into one caller
    /// (which the -O0 backend miscompiles) and keeps call sites small.
    fn emit_string_length(&mut self, base: &Expr) -> Result<Val> {
        let data_lv = self.lower_lvalue_field(base, "data")?;
        let data = self.load_lvalue(&data_lv)?;
        let size_lv = self.lower_lvalue_field(base, "size")?;
        let size = self.load_lvalue(&size_lv)?;
        let usize_ty = Type::Int { bits: self.ptr_size() * 8, signed: false };
        let size = self.coerce(size, &usize_ty)?;
        let fref = self.lowerer.ensure_str_length_fn();
        let dest = self.alloc_val();
        self.push_instr(Instr::Call { dest: Some(dest), func: fref, args: vec![data, size], ret_ty: usize_ty });
        Ok(Val::Local(dest))
    }

    /// sic `s.ptr`: yield a `const char*` usable as a C string, copying only when
    /// necessary (sic.md §"Built-in string"). If the byte just past the slice
    /// (`data[size]`) is already NUL, the slice is a valid C string and `data` is
    /// returned as-is; otherwise a NUL-terminated `malloc` copy is made.
    fn emit_string_cptr(&mut self, base: &Expr) -> Result<Val> {
        let data_lv = self.lower_lvalue_field(base, "data")?;
        let data = self.load_lvalue(&data_lv)?;                 // char*
        let size_lv = self.lower_lvalue_field(base, "size")?;
        let size = self.load_lvalue(&size_lv)?;
        let size = self.coerce(size, &Type::i64())?;

        let result_ptr = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: result_ptr, ty: Type::char_ptr(), align: None });
        // `owned` holds the malloc'd copy (or NULL when none) so it can be freed
        // at scope exit — the transient C-string must not leak.
        let owned = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: owned, ty: Type::char_ptr(), align: None });
        let nullp = self.coerce(Constant::zero(), &Type::char_ptr())?;
        self.push_instr(Instr::Store { val: nullp.clone(), ptr: Val::Local(owned) });

        // A zero-initialized `string` (data NULL) is the empty C string: the probe
        // below read `NULL[0]` (`string s; printf("%s", s.ptr)` / printing it
        // through std crashed).
        let empty_bb = self.new_block_after_current();
        let probe_bb = self.new_block_after_current();
        let end_bb = self.new_block_after_current();
        let is_null = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_null, op: CmpOp::IEq, lhs: data.clone(), rhs: nullp, ty: Type::char_ptr() });
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_null), then_bb: empty_bb, else_bb: probe_bb });
        self.switch_to_block(empty_bb);
        let empty = self.emit_cstring("");
        self.push_instr(Instr::Store { val: empty, ptr: Val::Local(result_ptr) });
        self.set_terminator(Terminator::Jump(end_bb));
        self.switch_to_block(probe_bb);

        // Probe data[size]; in-bounds because backing buffers are NUL-terminated.
        let last = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: last, base: data.clone(), index: size.clone(), elem_size: 1, result_ty: Type::char_ptr() });
        let byte = self.alloc_val();
        self.push_instr(Instr::Load { dest: byte, ptr: Val::Local(last), ty: Type::i8() });
        let is_term = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: is_term, op: CmpOp::IEq, lhs: Val::Local(byte), rhs: Constant::zero(), ty: Type::i8() });

        let copy_bb = self.new_block_after_current();
        let term_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(is_term), then_bb: term_bb, else_bb: copy_bb });

        // Already NUL-terminated: use data directly.
        self.switch_to_block(term_bb);
        self.push_instr(Instr::Store { val: data.clone(), ptr: Val::Local(result_ptr) });
        self.set_terminator(Terminator::Jump(end_bb));

        // Not terminated: malloc(size+1), copy, append NUL.
        self.switch_to_block(copy_bb);
        let n = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: n, op: BinOp::Add, lhs: size.clone(), rhs: Constant::int(1), ty: Type::i64() });
        let buf = self.emit_malloc(Val::Local(n))?;
        self.emit_memcpy(buf.clone(), data.clone(), size.clone())?;
        let bend = self.alloc_val();
        self.push_instr(Instr::GetElemPtr { dest: bend, base: buf.clone(), index: size.clone(), elem_size: 1, result_ty: Type::char_ptr() });
        self.push_instr(Instr::MemSet { dst: Val::Local(bend), val: Constant::zero(), size: 1, align: 1 });
        self.push_instr(Instr::Store { val: buf.clone(), ptr: Val::Local(result_ptr) });
        self.push_instr(Instr::Store { val: buf, ptr: Val::Local(owned) });
        self.set_terminator(Terminator::Jump(end_bb));

        self.switch_to_block(end_bb);
        // Free the copy (if any) when the enclosing scope exits.
        self.register_scope_exit(super::func::Cleanup::FreePtr { slot: Val::Local(owned) });
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(result_ptr), ty: Type::char_ptr() });
        self.val_types.insert(dest.0, Type::char_ptr());
        Ok(Val::Local(dest))
    }

    /// "undefined name 'X'" — or, when `X` is a type exported by an imported
    /// module, a hint to spell it with the module path: a consumer must write
    /// `std::SplitMix64`, and the bare name otherwise surfaced as an undefined
    /// name, a non-lvalue (`SplitMix64 *p = …` parses as a multiplication) or a
    /// silent `sizeof` of 4.
    /// A bare name that is a module global imported by name (`import m::g;`,
    /// `import m::*;`) and not otherwise defined: the `m.g` it stands for.
    pub(crate) fn imported_global_expr(&self, name: &str, sp: &crate::lexer::Span) -> Option<Expr> {
        if self.lookup(name).is_some() { return None; }
        let (m, g) = self.lowerer.imported_globals.get(name)?;
        Some(Expr {
            kind: ExprKind::Field {
                base: Box::new(Expr { kind: ExprKind::Ident(m.clone()), span: sp.clone() }),
                name: g.clone(),
            },
            span: sp.clone(),
        })
    }

    pub(crate) fn undefined_name_error(&self, name: &str, sp: &crate::lexer::Span) -> CompileError {
        let msg = match self.lowerer.imported_type_paths.get(name) {
            Some(paths) => format!(
                "unknown name '{}' — it is a type of an imported module; write {} \
                 (a module's types are named with their module path)", name,
                paths.iter().map(|p| format!("'{}'", p)).collect::<Vec<_>>().join(" or ")),
            None => format!("undefined name '{}'", name),
        };
        CompileError::at(msg, sp.file.clone(), sp.line, sp.col)
    }

    /// Fold a constant expression that names this scope's variables through
    /// `sizeof`/`_Alignof`/`__builtin_types_compatible_p` — an array dimension
    /// like QEMU's `ARRAY_SIZE(local_array)`. Those operands become literals and
    /// the plain constant folder does the rest. None: not a constant (a VLA).
    pub(crate) fn eval_scoped_const(&self, e: &Expr) -> Option<i64> {
        let folded = self.subst_scoped_consts(e)?;
        super::eval_const_expr(&folded, &self.lowerer.enum_consts).ok()
    }

    /// [`Self::subst_scoped_consts`] over an initializer; what is no constant stays.
    pub(crate) fn subst_scoped_init(&self, init: &mut crate::ast::Initializer) {
        match init {
            crate::ast::Initializer::Expr(e) => { if let Some(x) = self.subst_scoped_consts(e) { *e = x; } }
            crate::ast::Initializer::List(items) => {
                for item in items { self.subst_scoped_init(&mut item.init); }
            }
        }
    }

    pub(crate) fn subst_scoped_consts(&self, e: &Expr) -> Option<Expr> {
        use ExprKind::*;
        let ps = self.ptr_size();
        let lit = |v: u64| Some(Expr::new(UIntLit(v, true), e.span.clone()));
        let sized = |t: &Type| if FuncCtx::has_runtime_dim(t) { None } else { Some(super::types::c_size_of(t, ps)) };
        let kind = match &e.kind {
            SizeofExpr(inner) | AlignofExpr(inner) => {
                if let Ident(n) = &inner.kind {
                    if let Some(LookupResult::Local(_, vid)) = self.lookup(n) {
                        if self.vla_sizes.contains_key(&vid) { return None; }
                    }
                }
                let t = self.sizeof_operand_type(inner).ok()?;
                let sz = sized(&t)?;
                return lit(if matches!(e.kind, SizeofExpr(_)) { sz } else { t.align_of(ps) });
            }
            SizeofType(qt) | AlignofType(qt) => {
                let t = self.lower_type(qt).ok()?;
                let sz = sized(&t)?;
                return lit(if matches!(e.kind, SizeofType(_)) { sz } else { t.align_of(ps) });
            }
            TypesCompatible(t1, t2) => return lit(self.types_compatible(t1, t2) as u64),
            BinOp { op, lhs, rhs } => BinOp {
                op: op.clone(), lhs: Box::new(self.subst_scoped_consts(lhs)?), rhs: Box::new(self.subst_scoped_consts(rhs)?),
            },
            Unary { op, expr } => Unary { op: op.clone(), expr: Box::new(self.subst_scoped_consts(expr)?) },
            Cast { ty, expr } => Cast { ty: ty.clone(), expr: Box::new(self.subst_scoped_consts(expr)?) },
            Ternary { cond, then, else_ } => Ternary {
                cond: Box::new(self.subst_scoped_consts(cond)?),
                then: Box::new(self.subst_scoped_consts(then)?),
                else_: Box::new(self.subst_scoped_consts(else_)?),
            },
            ChooseExpr { cond, then, else_ } => ChooseExpr {
                cond: Box::new(self.subst_scoped_consts(cond)?),
                then: Box::new(self.subst_scoped_consts(then)?),
                else_: Box::new(self.subst_scoped_consts(else_)?),
            },
            _ => return Some(e.clone()),
        };
        Some(Expr::new(kind, e.span.clone()))
    }

    /// The type of `c ? then : else_` with two pointer arms: a null pointer constant
    /// takes the other arm's type, and a `void *` and another pointer make `void *`
    /// (C11 6.5.15p6). Linux's `__is_constexpr` is built on this.
    pub(crate) fn ternary_pointer_result(&self, then: &Expr, else_: &Expr, tty: &Type, ety: &Type) -> Option<Type> {
        if self.is_sic() || !matches!(tty, Type::Pointer(_)) || !matches!(ety, Type::Pointer(_)) { return None; }
        if self.is_null_pointer_constant(then) { return Some(ety.clone()); }
        if self.is_null_pointer_constant(else_) { return Some(tty.clone()); }
        matches!(ety, Type::Pointer(p) if matches!(**p, Type::Void)).then(|| ety.clone())
    }

    /// The type of `c ? then : else_` with two arithmetic arms: the usual
    /// arithmetic conversions (C11 6.5.15p5), whichever arm runs.
    pub(crate) fn ternary_arith_result(&self, tty: &Type, ety: &Type) -> Option<Type> {
        let arith = |t: &Type| matches!(t, Type::Int { .. } | Type::Bool | Type::Float32 | Type::Float64 | Type::Float80);
        (!self.is_sic() && arith(tty) && arith(ety)).then(|| usual_arith_conv(tty, ety))
    }

    /// `e` is a null pointer constant: an integer constant 0, as such or cast to
    /// `void *` (C11 6.3.2.3p3).
    pub(crate) fn is_null_pointer_constant(&self, e: &Expr) -> bool {
        let inner = match &e.kind {
            ExprKind::Cast { ty, expr } => match self.lower_type(ty) {
                Ok(Type::Pointer(p)) if matches!(*p, Type::Void) => expr,
                _ => return false,
            },
            _ => e,
        };
        self.eval_scoped_const(inner) == Some(0)
    }

    /// The type of a `sizeof`/`_Alignof` operand. An identifier that names nothing
    /// is a struct type registered under that bare name (a type spelled as an
    /// expression), else an error.
    /// The value of `__alignof__(expr)`, if `e` is one.
    pub(crate) fn alignof_operand(&self, e: &Expr) -> Option<u64> {
        let ExprKind::AlignofExpr(x) = &e.kind else { return None };
        self.object_align(x).or_else(|| Some(self.sizeof_operand_type(x).ok()?.align_of(self.ptr_size())))
    }

    /// The alignment of the object `e` names, where it can differ from its type's:
    /// a variable's own, or a member's.
    fn object_align(&self, e: &Expr) -> Option<u64> {
        match &e.kind {
            ExprKind::Ident(name) => match self.lookup(name)? {
                LookupResult::Local(_, v) => self.local_aligns.get(&v.0).map(|a| *a as u64),
                LookupResult::Global(_, g) =>
                    super::types::global_align(&self.lowerer.module.globals[g.0 as usize].name).map(|a| a as u64),
                _ => None,
            },
            ExprKind::Field { base, name } | ExprKind::Arrow { base, name } => {
                let mut t = self.sizeof_operand_type(base).ok()?;
                if let (ExprKind::Arrow { .. }, Type::Pointer(p)) = (&e.kind, &t) { t = (**p).clone(); }
                match super::types::resolve_aggregate(&t, &self.lowerer.struct_types) {
                    Type::Struct(s) => Some(s.member_align(s.fields.iter().position(|(n, _)| n == name)?, self.ptr_size())),
                    Type::Union(u) => Some(u.member_align(u.fields.iter().position(|(n, _)| n == name)?, self.ptr_size())),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn sizeof_operand_type(&self, e: &Expr) -> Result<Type> {
        if let ExprKind::Ident(name) = &e.kind {
            if self.lookup(name).is_none()
                && !matches!(name.as_str(), "__func__" | "__FUNCTION__" | "__PRETTY_FUNCTION__")
            {
                if let Some(t) = self.lowerer.struct_types.get(name) {
                    if !self.lowerer.imported_type_paths.contains_key(name) { return Ok(t.clone()); }
                }
                // A namespace type named bare where it is unambiguous.
                if let Some(k) = super::types::unique_ns_type(&self.lowerer.struct_types, name) {
                    if !self.lowerer.imported_type_paths.contains_key(name) {
                        return Ok(self.lowerer.struct_types[&k].clone());
                    }
                }
                return Err(self.undefined_name_error(name, &e.span));
            }
        }
        // `sizeof(ns::T)` / `sizeof(mod::ns::T)`: a qualified TYPE parses as a
        // scope path (it could be `ns::var`); a path naming a type is that type.
        if let ExprKind::EnumVariant { enum_name, variant } = &e.kind {
            let path = format!("{}::{}", enum_name, variant);
            let key = self.lowerer.type_key(&path);
            if key.contains("__") {
                if let Some(t) = self.lowerer.struct_types.get(&key) { return Ok(t.clone()); }
            }
        }
        // C: a string literal is a `char[N]` until it decays (it was 8).
        if let ExprKind::StringLit(s) = &e.kind {
            if !self.is_sic() { return Ok(Type::Array { elem: Box::new(Type::i8()), len: s.len() + 1 }); }
        }
        self.infer_expr_type(e)
    }

    fn lower_logical(&mut self, is_and: bool, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        self.ctrl_depth += 1;
        let r = self.lower_logical_inner(is_and, lhs, rhs);
        self.ctrl_depth -= 1;
        r
    }

    /// The largest value of a constant, or of `x & constant`.
    pub(crate) fn alloca_bound(&self, e: &Expr) -> Option<u64> {
        if let Some(v) = self.eval_scoped_const(e) { return u64::try_from(v).ok(); }
        match &e.kind {
            ExprKind::Cast { expr, .. } => self.alloca_bound(expr),
            ExprKind::BinOp { op: BinOpKind::BitAnd, lhs, rhs } => self.eval_scoped_const(lhs)
                .or_else(|| self.eval_scoped_const(rhs)).and_then(|v| u64::try_from(v).ok()),
            _ => None,
        }
    }

    /// `x & 0` with `x` free of side effects: 0 for any `x`, which the constant
    /// evaluator cannot know (Linux's `IS_DAX()` with S_DAX 0 makes the DAX code
    /// disappear).
    fn masked_to_zero(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::BinOp { op: BinOpKind::BitAnd, lhs, rhs } => {
                (self.eval_scoped_const(rhs) == Some(0) && side_effect_free(lhs))
                    || (self.eval_scoped_const(lhs) == Some(0) && side_effect_free(rhs))
            }
            ExprKind::Cast { expr, .. } => self.masked_to_zero(expr),
            _ => false,
        }
    }

    fn lower_logical_inner(&mut self, is_and: bool, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        if is_and && self.masked_to_zero(rhs) {
            if !side_effect_free(lhs) { self.lower_expr(lhs)?; }
            return Ok(Constant::zero());
        }
        let result_ptr = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: result_ptr, ty: Type::i32(), align: None });
        let zero = Constant::zero();
        let one = Constant::int(1);

        let lhs_bool = self.lower_truth(lhs)?;

        let rhs_bb = self.new_block_after_current();
        let end_bb  = self.new_block_after_current();

        if is_and {
            // if lhs is false → result=0, else evaluate rhs
            let false_bb = self.new_block_after_current();
            self.set_terminator(Terminator::CondJump { cond: lhs_bool, then_bb: rhs_bb, else_bb: false_bb });

            self.switch_to_block(false_bb);
            self.push_instr(Instr::Store { val: zero.clone(), ptr: Val::Local(result_ptr) });
            self.set_terminator(Terminator::Jump(end_bb));
        } else {
            // if lhs is true → result=1, else evaluate rhs
            let true_bb = self.new_block_after_current();
            self.set_terminator(Terminator::CondJump { cond: lhs_bool, then_bb: true_bb, else_bb: rhs_bb });

            self.switch_to_block(true_bb);
            self.push_instr(Instr::Store { val: one.clone(), ptr: Val::Local(result_ptr) });
            self.set_terminator(Terminator::Jump(end_bb));
        }

        self.switch_to_block(rhs_bb);
        // The rhs is only evaluated on one path (short-circuit), so any temporaries
        // it creates live in this conditional block and must be freed here — the
        // statement-end flush runs from a block they don't dominate. A `scope`
        // brackets refcounted `string` temporaries (e.g. a slice `e[a:b]` in
        // `lhs && e[a:b] == "..."`): their scope-exit release is otherwise registered
        // at function scope and fires even when the rhs was short-circuited, freeing
        // an uninitialized descriptor. `flush_temps_from` covers bigint/fixed/
        // container temps the same way.
        self.enter_scope();
        let rhs_mark = self.temp_mark();
        let rhs_bool = self.lower_truth(rhs)?;
        self.flush_temps_from(rhs_mark);
        self.exit_scope();
        // Store 0 or 1 based on rhs bool
        let rhs_ext = self.alloc_val();
        self.push_instr(Instr::Cast { dest: rhs_ext, op: CastOp::ZExt, val: rhs_bool, to_ty: Type::i32() });
        self.push_instr(Instr::Store { val: Val::Local(rhs_ext), ptr: Val::Local(result_ptr) });
        self.set_terminator(Terminator::Jump(end_bb));

        self.switch_to_block(end_bb);
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(result_ptr), ty: Type::i32() });
        Ok(Val::Local(dest))
    }

    /// A write through `lhs` modifies the structs on its way, and a counted struct
    /// with a `clone()` that is shared takes its own copy first (sic.md §"Copying").
    /// Without a `clone()` it stays shared.
    fn own_before_write(&mut self, lhs: &Expr) -> Result<()> {
        if !self.is_sic() { return Ok(()); }
        fn pure(e: &Expr) -> bool {
            match &e.kind {
                ExprKind::Ident(_) | ExprKind::IntLit { .. } => true,
                ExprKind::Field { base, .. } | ExprKind::Arrow { base, .. } => pure(base),
                ExprKind::Unary { op: UnOpKind::Deref, expr } => pure(expr),
                ExprKind::Index { base, index } => pure(base) && pure(index),
                _ => false,
            }
        }
        let mut owners = Vec::new();
        let mut cur = lhs;
        loop {
            cur = match &cur.kind {
                ExprKind::Field { base, .. } => { owners.push((**base).clone()); base }
                ExprKind::Arrow { base, .. } => {
                    owners.push(Expr::new(ExprKind::Unary { op: UnOpKind::Deref, expr: base.clone() }, base.span.clone()));
                    base
                }
                ExprKind::Index { base, .. } => base,
                ExprKind::Unary { op: UnOpKind::Deref, expr } => expr,
                _ => break,
            };
        }
        for pl in owners.into_iter().rev() {
            let Ok(t) = self.infer_expr_type(&pl) else { continue };
            let rt = super::types::resolve_aggregate(&t, &self.lowerer.struct_types);
            if !Self::struct_counted(&rt) || !pure(&pl) { continue; }
            let Type::Struct(st) = &rt else { continue };
            let Some(sname) = st.name.clone() else { continue };
            // A `clone()` builds the copy: its own writes are to that.
            let this_fn = unsafe { (*self.func).name.clone() };
            if self.lowerer.struct_methods.get(&(sname.clone(), "clone".to_string())) == Some(&this_fn) { continue; }
            if !self.lowerer.struct_methods.contains_key(&(sname.clone(), "clone".to_string())) {
                self.own_replaced_field(lhs, &pl, &sname, &rt)?;
                continue;
            }
            let lv = self.lower_lvalue(&pl)?;
            let (_, rc) = self.struct_count_at(&lv.ptr, &rt)?;
            let nn = self.is_nonnull(rc.clone());
            let done = self.branch_if(nn);
            let n = self.alloc_val();
            self.push_instr(Instr::Load { dest: n, ptr: rc, ty: Type::u64() });
            let shared = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: shared, op: CmpOp::IUGt, lhs: Val::Local(n), rhs: Val::Const(Constant::UInt(1)), ty: Type::u64() });
            let not_shared = self.branch_if(Val::Local(shared));
            let span = pl.span.clone();
            let call = Expr::new(ExprKind::Call { func: Box::new(Expr::new(
                ExprKind::Field { base: Box::new(pl.clone()), name: "clone".to_string() }, span.clone())), args: vec![] }, span);
            self.lower_assign(None, &pl, &call)?;
            self.set_terminator(Terminator::Jump(not_shared));
            self.switch_to_block(not_shared);
            self.set_terminator(Terminator::Jump(done));
            self.switch_to_block(done);
        }
        Ok(())
    }

    /// No `clone()`, but `lhs` replaces a pointer the destructor `del`s: this copy
    /// leaves the shared object. `del`'d memory is counted by itself, so the two
    /// objects can hold what they still have in common, and each runs its `~S()`.
    fn own_replaced_field(&mut self, lhs: &Expr, owner: &Expr, sname: &str, rt: &Type) -> Result<()> {
        let (ExprKind::Field { name, .. } | ExprKind::Arrow { name, .. }) = &lhs.kind else { return Ok(()) };
        let owned = self.lowerer.struct_owned_fields.get(sname).cloned().unwrap_or_default();
        if !owned.contains(name) { return Ok(()); }
        let lv = self.lower_lvalue(owner)?;
        let (at, rc) = self.struct_count_at(&lv.ptr, rt)?;
        let nn = self.is_nonnull(rc.clone());
        let done = self.branch_if(nn);
        let n = self.alloc_val();
        self.push_instr(Instr::Load { dest: n, ptr: rc.clone(), ty: Type::u64() });
        let shared = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: shared, op: CmpOp::IUGt, lhs: Val::Local(n), rhs: Val::Const(Constant::UInt(1)), ty: Type::u64() });
        let not_shared = self.branch_if(Val::Local(shared));
        let left = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: left, op: sic_ir::BinOp::Sub, lhs: Val::Local(n), rhs: Val::Const(Constant::UInt(1)), ty: Type::u64() });
        self.push_instr(Instr::Store { ptr: rc, val: Val::Local(left) });
        // Now the one owner of its object: no count.
        self.push_instr(Instr::Store { ptr: at, val: Val::Const(Constant::Null) });
        for f in owned.iter().filter(|f| *f != name) {
            let flv = self.field_ptr_from(LValue::plain(lv.ptr.clone(), rt.clone()), f, false, &crate::lexer::Span::default())?;
            let v = self.load_lvalue(&flv)?;
            self.emit_rc_retain(v)?;
        }
        self.set_terminator(Terminator::Jump(not_shared));
        self.switch_to_block(not_shared);
        self.set_terminator(Terminator::Jump(done));
        self.switch_to_block(done);
        Ok(())
    }

    fn lower_assign(&mut self, op: Option<BinOpKind>, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        self.check_writable(lhs)?;
        self.own_before_write(lhs)?;
        // A borrowing closure may be assigned to a local closure variable (which
        // is then tracked), never to a field, global, `*p` or element.
        if op.is_none() {
            if let Some(n) = self.closure_borrow(rhs) {
                match &lhs.kind {
                    ExprKind::Ident(name) if matches!(self.lookup(name), Some(super::func::LookupResult::Local(..))) => {
                        if let Some(super::func::LookupResult::Local(_, vid)) = self.lookup(name) {
                            self.borrowing_closures.insert(vid, n);
                        }
                    }
                    _ => self.check_closure_escape(rhs, "stored outside the function's locals")?,
                }
            }
        }
        // A tagged-enum target is the expected type, as in an initializer, so a
        // generic constructor on the right resolves (`a = Option::Some(4)`,
        // `x.o = Option::Some(3)` — "cannot infer type arguments" before).
        if op.is_none() && self.is_sic() {
            if let Ok(lt) = self.infer_expr_type(lhs) {
                if self.is_tagged_enum_struct(&lt) {
                    let prev = self.expected_ty.replace(lt);
                    let r = self.lower_assign_inner(op, lhs, rhs);
                    self.expected_ty = prev;
                    return r;
                }
            }
        }
        let r = self.lower_assign_inner(op, lhs, rhs)?;
        // `p = e` moves a pointer local to the object `e` points into; `p += n`
        // stays in its object (sic.md §"Bounds").
        if op.is_none() && self.is_sic() {
            if let ExprKind::Ident(n) = &lhs.kind {
                if let Some(LookupResult::Local(ty, vid)) = self.lookup(n) {
                    if self.ptr_bounds.contains_key(&vid) {
                        let ty = ty.clone();
                        self.set_ptr_bounds(vid, &ty, rhs)?;
                    }
                }
            }
        }
        Ok(r)
    }

    fn lower_assign_inner(&mut self, op: Option<BinOpKind>, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        // `sb += text` on a `stringbuilder`, or through a pointer to one, is
        // `sb.append(text)` (sic.md §"Stringbuilder").
        if op == Some(BinOpKind::Add) && self.is_sic() && self.is_stringbuilder_append(lhs, rhs) {
            let f = Expr::new(ExprKind::Field { base: Box::new(lhs.clone()), name: "append".to_string() }, lhs.span.clone());
            let call = Expr::new(ExprKind::Call { func: Box::new(f), args: vec![rhs.clone()] }, lhs.span.clone());
            return self.lower_expr(&call);
        }
        // GCC vector extension `v op= w` on two vectors: the element-wise op, its
        // result copied back into `v` (the left side evaluated once). It used to
        // take the scalar path and `or` the operands' ADDRESSES (QEMU's
        // buffer_zero_sse2 `v |= e[-1]`: a Cranelift verifier error).
        if let Some(bop) = op {
            if let (Ok(lt @ Type::Array { .. }), Ok(Type::Array { .. })) =
                (self.infer_expr_type(lhs), self.infer_expr_type(rhs))
            {
                let lv = self.lower_lvalue(lhs)?;
                let rp = self.lower_aggregate_ptr(rhs)?;
                let res = self.lower_vector_binop_ptrs(bop, lv.ptr.clone(), rp, lt.clone())?;
                let size = lt.size_of(self.ptr_size());
                let align = lt.align_of(self.ptr_size());
                self.push_instr(Instr::MemCopy { dst: lv.ptr.clone(), src: res, size, align });
                return Ok(lv.ptr);
            }
        }
        // sic weak reference assignment (sic.md §"Weak"): writing a `weak<T>` local
        // or struct field takes a NON-owning reference — weak-release the old target
        // and weak-retain the new one, without keeping the container alive. A weak
        // *container element* (`l[i] = c`, `d[k] = c`) is NOT this case: it routes
        // through list/dict set, which boxes the element as weak — so exclude `Index`.
        if self.is_sic() && op.is_none() && !matches!(&lhs.kind, ExprKind::Index { .. }) {
            if let Some(cty) = self.weak_ref_container_type(lhs) {
                let lv = self.lower_lvalue(lhs)?;
                let old = self.alloc_val();
                self.push_instr(Instr::Load { dest: old, ptr: lv.ptr.clone(), ty: Type::void_ptr() });
                self.container_weak_op(Val::Local(old), &cty, false)?;
                let newh = self.lower_expr(rhs)?;
                self.container_weak_op(newh.clone(), &cty, true)?;
                self.store_lvalue(&lv, newh.clone())?;
                return Ok(newh);
            }
        }
        // sic type safety (sic.md §"Memory safety"): reject a pointer/value aggregate
        // mismatch on a plain assignment, e.g. `f = new File()` into a `File` value.
        if self.is_sic() && op.is_none() {
            if let Ok(dest_ty) = self.infer_expr_type(lhs) {
                self.check_ptr_value_mismatch(&dest_ty, rhs)?;
            }
        }
        // sic strict enum typing (sic.md §"Enums"): a write to a payload-less
        // enum-typed local must carry the same enum (or an explicit cast); a
        // compound assignment `e += …` is enum arithmetic and is rejected outright.
        if self.is_sic() {
            if let ExprKind::Ident(name) = &lhs.kind {
                if let Some(dest) = self.enum_locals.get(name).cloned() {
                    match op {
                        None => self.check_enum_dest(&dest, rhs, "assigned to")?,
                        Some(_) => return Err(CompileError::at(
                            format!("enum `{}` has no arithmetic — compute with `(int){}` and cast back, \
                                     e.g. `{} = (enum {})((int){} + …)`", dest, name, name, dest, name),
                            lhs.span.file.clone(), lhs.span.line, lhs.span.col)),
                    }
                }
            }
        }
        // sic bitfield typing (sic.md §"Bitfields"): a write to a bitfield-typed
        // local must carry the same set (or an explicit cast); only the flag
        // compound ops `&= |= ^=` are allowed — arithmetic/shift ones are rejected.
        if self.is_sic() {
            if let ExprKind::Ident(name) = &lhs.kind {
                if let Some(dest) = self.bitfield_locals.get(name).cloned() {
                    match op {
                        None | Some(BinOpKind::BitAnd) | Some(BinOpKind::BitOr) | Some(BinOpKind::BitXor) =>
                            self.check_bitfield_dest(&dest, rhs, "assigned to")?,
                        Some(bad) => return Err(CompileError::at(
                            format!("bitfield `{}` supports only `& | ^ ~` (and `&= |= ^=`), not `{}=`",
                                dest, super::func::op_symbol(bad)),
                            lhs.span.file.clone(), lhs.span.line, lhs.span.col)),
                    }
                }
            }
        }
        // sic `base?.field = value` (sic.md §"Match"): a null-guarded store — assign
        // only when `base` is present (a non-null pointer / a Some/Ok payload);
        // otherwise the write is a no-op. `.` and `?.` both auto-deref a pointer.
        if self.is_sic() {
            if let ExprKind::OptField { base, name } = &lhs.kind {
                return self.lower_opt_field_assign(base, name, op, rhs, &lhs.span);
            }
        }
        // `list[i] op= v` / `dict[k] op= v`: a get, the op, a set.
        if let Some(bop) = op {
            if self.container_elem(lhs).is_some() {
                self.container_rmw(lhs, bop, rhs.clone())?;
                return Ok(Constant::zero());
            }
        }
        // sic `list[i] = value` (sic.md §"List") / `dict[key] = value` (sic.md §"Dict").
        if op.is_none() && self.is_sic() {
            if let ExprKind::Index { base, index } = &lhs.kind {
                if matches!(self.infer_expr_type(base), Ok(t) if (super::types::is_list(&t)
                    || matches!(&t, Type::Pointer(i) if super::types::is_list(i)))
                    && { let e = self.list_elem_of_ty(&t); super::types::is_weak_ref(&e) || super::types::is_sic_string(&e) }) {
                    self.lower_list_set_owned(base, index, rhs, &lhs.span)?;
                    return Ok(Constant::zero());
                }
                if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_dict(&t)
                    || matches!(&t, Type::Pointer(i) if super::types::is_dict(i))) {
                    self.lower_dict_set(base, index, rhs, &lhs.span)?;
                    return Ok(Constant::zero());
                }
            }
        }
        // sic tuple unpack `tuple(a, b, …) = e` (sic.md §"Tuples"): assign each of
        // the tuple's fields into the corresponding lvalue.
        if op.is_none() {
            if let ExprKind::TupleExpr(targets) = &lhs.kind {
                return self.lower_tuple_unpack(targets, rhs, &lhs.span);
            }
            // sic deferred tuple local `tuple t; … t = tuple(…)`: the first
            // assignment fixes the concrete type and materializes the slot.
            if let ExprKind::Ident(name) = &lhs.kind {
                if self.is_sic() && self.deferred_tuples.contains(name) {
                    return self.materialize_deferred_tuple(name, rhs);
                }
            }
            // sic tuples are immutable after creation (sic.md §"Tuples"): reject
            // writing to a tuple element `t[i] = x`.
            if self.is_sic() {
                if let ExprKind::Index { base, .. } = &lhs.kind {
                    if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_tuple(&t)) {
                        return Err(CompileError::at(
                            "tuples are immutable: cannot assign to a tuple element".to_string(),
                            lhs.span.file.clone(), lhs.span.line, lhs.span.col));
                    }
                }
            }
        }

        let lv = self.lower_lvalue(lhs)?;
        self.assign_lvalue(lv, op, lhs, rhs)
    }

    /// The assignment `lhs op= rhs` into `lv`, the place `lhs` names (a list's
    /// `add` stores into a new element through it: there `lhs` only stands for
    /// the element). Every type's ownership is here: what the place held is
    /// released, the value is retained or moved in.
    pub(crate) fn assign_lvalue(&mut self, lv: LValue, op: Option<BinOpKind>, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        // sic `u8char` from an integer (`d = c + 1;`, `d = 'x';`) or a compound
        // assignment (`d += 1;`): compute the code point and store it into `cp`.
        if self.is_sic() && super::types::is_u8char(&lv.ty)
            && (op.is_some() || !matches!(self.infer_expr_type(rhs), Ok(t) if super::types::is_u8char(&t)))
        {
            let cptr = self.coerce(lv.ptr.clone(), &Type::Pointer(Box::new(Self::u32_ty())))?;
            let r = if matches!(self.infer_expr_type(rhs), Ok(t) if super::types::is_u8char(&t)) {
                self.u8char_cp(rhs)?
            } else {
                self.lower_expr(rhs)?
            };
            let v = match op {
                Some(bop) => {
                    let old = self.alloc_val();
                    self.push_instr(Instr::Load { dest: old, ptr: cptr.clone(), ty: Self::u32_ty() });
                    self.emit_binop(bop, Val::Local(old), r)?
                }
                None => r,
            };
            let v = self.coerce(v, &Self::u32_ty())?;
            self.push_instr(Instr::Store { val: v, ptr: cptr });
            return Ok(lv.ptr);
        }

        // sic `atomic` (sic.md §"Atomics"): a compound assignment on an atomic
        // lvalue is a single atomic read-modify-write. Plain `a = v` falls through
        // to the normal store path (store_lvalue emits an atomic store). Only
        // `+= -= &= |= ^=` are allowed, and none on an atomic pointer.
        if self.is_sic() && lv.atomic {
            if let Some(bin) = op {
                let aop = match bin {
                    BinOpKind::Add => AtomicOp::Add,
                    BinOpKind::Sub => AtomicOp::Sub,
                    BinOpKind::BitAnd => AtomicOp::And,
                    BinOpKind::BitOr => AtomicOp::Or,
                    BinOpKind::BitXor => AtomicOp::Xor,
                    _ => return Err(CompileError::at(
                        format!("`{}=` is not an atomic operation — atomics allow only \
                                 `= += -= &= |= ^=` (use an explicit `.cas()` loop otherwise)",
                                super::func::op_symbol(bin)),
                        lhs.span.file.clone(), lhs.span.line, lhs.span.col)),
                };
                if matches!(lv.ty, Type::Pointer(_)) {
                    return Err(CompileError::at(
                        "no arithmetic on an atomic pointer — only load, store, `.swap`, `.cas`".to_string(),
                        lhs.span.file.clone(), lhs.span.line, lhs.span.col));
                }
                let rv = self.lower_expr(rhs)?;
                let rv = self.coerce(rv, &lv.ty)?;
                let old = self.alloc_val();
                self.push_instr(Instr::AtomicRmw { dest: old, op: aop, ptr: lv.ptr.clone(), val: rv.clone(), ty: lv.ty.clone() });
                // The expression value of `a op= v` is the new value; recompute it
                // from the atomically-read old value (the atomic effect is done).
                return self.emit_binop(bin, Val::Local(old), rv);
            }
        }

        // sic tuple variable reassignment `u = <tuple>` (sic.md §"Tuples"): rebind
        // the pointer — retain the new shared block, release the old one (a tuple
        // is immutable, but the *variable* may be re-pointed). Retain-before-
        // release keeps a self-assign balanced.
        if self.is_sic() && op.is_none() && super::types::is_tuple(&lv.ty) {
            // A typed `tuple<…>` target (not a plain `tuple` local) keeps its shape.
            let plain = matches!(&lhs.kind, ExprKind::Ident(n)
                if matches!(self.lookup(n), Some(super::func::LookupResult::Local(_, vid)) if self.plain_tuple_locals.contains(&vid)));
            if !plain { let t = lv.ty.clone(); self.check_tuple_shape(&t, rhs, "assigned to")?; }
            let newp = self.lower_expr(rhs)?;
            let npc = self.coerce(newp.clone(), &Type::char_ptr())?;
            self.emit_rc_retain(npc)?;
            let old = self.alloc_val();
            self.push_instr(Instr::Load { dest: old, ptr: lv.ptr.clone(), ty: lv.ty.clone() });
            self.emit_tuple_release(Val::Local(old))?;
            self.push_instr(Instr::Store { val: newp, ptr: lv.ptr.clone() });
            // Refine an empty/looser `tuple t;` to the assigned tuple's element types
            // (sic.md §"Tuples"), so a later `t[i]` in the same scope is typed. The
            // stored value is a pointer either way, so the slot is unchanged.
            // A plain `tuple` local takes ONE static shape: the first assigned to a
            // bare `tuple t;`. Another shape makes it dynamically typed in the
            // whole function (the function is lowered again).
            if let ExprKind::Ident(name) = &lhs.kind {
                let plain = match self.lookup(name) {
                    Some(super::func::LookupResult::Local(_, vid)) if self.plain_tuple_locals.contains(&vid) => Some(vid),
                    _ => None,
                };
                if let (Some(vid), Ok(nt)) = (plain, self.infer_expr_type(rhs)) {
                    if super::types::is_tuple(&nt) && nt != lv.ty && !self.tuple_local_forced_dynamic(name) {
                        let dominates = self.tuple_reshape_dominates(vid);
                        if super::func::is_dynamic_tuple(&lv.ty) && !super::func::is_dynamic_tuple(&nt) {
                            // A bare `tuple t;` typed by this assignment: reads it
                            // does not dominate check the length.
                            self.refine_local_type(name, nt);
                            if !dominates { self.refined_bare_tuples.insert(vid); }
                        } else if dominates && !super::func::is_dynamic_tuple(&nt) {
                            self.refine_local_type(name, nt);     // flow-sensitive: later uses see it
                        } else {
                            self.force_tuple_local_dynamic(name);
                        }
                    }
                }
            }
            return Ok(lv.ptr);
        }

        // sic `bigint` (re)assignment `b = <expr>` / `b += <expr>` (sic.md
        // §"Integer sizes"): free the old block, store a freshly-owned one (value
        // semantics). A compound op computes `b <op> rhs` first.
        if self.is_sic() && super::types::is_bigint(&lv.ty) {
            // Compute the new value as a borrowed/temp bigint, then clone it into
            // an owned block for this slot. `b op= rhs` ≡ `b = b op rhs`.
            let computed = match op {
                None => self.to_bigint(rhs)?,
                Some(bin) => self.lower_bigint_binop(bin, lhs, rhs)?,
            };
            let newv = self.emit_bigint_call("__sic_bi_clone", vec![computed], super::types::bigint_type())?;
            // Free the previous block, then store the freshly-owned one (the slot's
            // scope-exit `BigintFree` will free this in turn).
            let old = self.alloc_val();
            self.push_instr(Instr::Load { dest: old, ptr: lv.ptr.clone(), ty: lv.ty.clone() });
            self.emit_bigint_call("__sic_bi_free", vec![Val::Local(old)], Type::Void)?;
            self.push_instr(Instr::Store { val: newv, ptr: lv.ptr.clone() });
            return Ok(lv.ptr);
        }

        // sic `fixed` (re)assignment `f = <expr>` / `f += <expr>` (sic.md §"Built-in
        // fixed point"): value-semantics like bigint. The value is an EXACT rational
        // (`__sic_rat*`); the variable's declared `<I,F>` is display-only, so nothing
        // is rounded or rescaled on store.
        if self.is_sic() && super::types::is_fixed(&lv.ty) {
            let target = lv.ty.clone();
            let newv = match op {
                None => self.eval_fixed_into(rhs, &target)?,
                Some(bin) => {
                    // `f op= rhs` ≡ `f = f op rhs`; the result has at least the
                    // digits of `rhs`, so a too-wide `rhs` is reported as itself.
                    self.check_fixed_fit(&target, &Self::promote_numeric_literals(rhs))?;
                    let e = Expr::new(ExprKind::BinOp { op: bin, lhs: Box::new(lhs.clone()), rhs: Box::new(rhs.clone()) },
                        rhs.span.clone());
                    self.eval_fixed_into(&e, &target)?
                }
            };
            let old = self.alloc_val();
            self.push_instr(Instr::Load { dest: old, ptr: lv.ptr.clone(), ty: lv.ty.clone() });
            self.emit_bigint_call("__sic_rat_free", vec![Val::Local(old)], Type::Void)?;
            self.push_instr(Instr::Store { val: newv, ptr: lv.ptr.clone() });
            return Ok(lv.ptr);
        }

        // sic owning enum variable (`Option<string> o; o = …`): release the payload
        // it held, acquire the new one (retain a copy, move a same-scope struct,
        // take a call's result). Acquire before release keeps `o = o2` balanced.
        // Any lvalue owns its payload except a borrowed by-value parameter: a
        // struct field (released by member destruction), a global, `*p`, an
        // array element. A field assignment was a plain copy: the old payload
        // leaked, and a copied one (`y.o = x.o`) was freed twice.
        let owning_enum = match &lhs.kind {
            ExprKind::Ident(n) => self.is_owned_enum_lvalue(lhs)
                || !matches!(self.lookup(n), Some(super::func::LookupResult::Local(..))),
            _ => true,
        };
        if self.is_sic() && op.is_none() && owning_enum && self.enum_is_managed(&lv.ty) {
            let same = matches!(self.infer_expr_type(rhs), Ok(t) if t == lv.ty);
            if !same {
                let tag = self.lower_expr(rhs)?;
                self.enum_payload_op(lv.ptr.clone(), &lv.ty, false, false)?;
                self.build_enum_from_tag(&lv.ptr, &lv.ty, tag, &rhs.span)?;
                return Ok(lv.ptr);
            }
            let src = self.lower_aggregate_ptr(rhs)?;
            if src == lv.ptr { return Ok(lv.ptr); }               // `o = o`
            if super::func::is_place_expr(rhs) { self.share_counted_at(&src, &lv.ty)?; }
            // Acquire on a copy (a `fixed`/`bigint` payload's acquire clones it in
            // place — on the source it would leave both sharing one block), then
            // release the old value and install the copy.
            let src = self.aggregate_copy(&src, &lv.ty);
            self.acquire_enum_value(src.clone(), &lv.ty, rhs)?;
            self.enum_payload_op(lv.ptr.clone(), &lv.ty, false, false)?;
            let size = lv.ty.size_of(self.ptr_size());
            let align = lv.ty.align_of(self.ptr_size());
            self.push_instr(Instr::MemCopy { dst: lv.ptr.clone(), src, size, align });
            return Ok(lv.ptr);
        }

        // sic: `a = None;` — assign a bare (payload-less) variant by building the
        // `{tag,union}` value from its discriminant. A same-enum RHS copies below.
        if self.is_sic() && op.is_none() && self.is_tagged_enum_struct(&lv.ty) {
            let same = matches!(self.infer_expr_type(rhs), Ok(t) if t == lv.ty);
            if !same {
                let tag = self.lower_expr(rhs)?;
                self.build_enum_from_tag(&lv.ptr, &lv.ty, tag, &rhs.span)?;
                return Ok(lv.ptr);
            }
        }

        // Aggregate (struct/union) assignment is a byte copy, not a scalar
        // load/store — the latter would truncate anything wider than a register.
        // For an array-typed lvalue this only applies to a genuine aggregate RHS
        // (a vector produced by an operator/intrinsic); a scalar RHS to an
        // array-typed lvalue is a deref like `*arr = 1` (an array decayed to a
        // sic `string s = <char*>` reassignment (`v = argv[1];`, `v = "lit";`):
        // wrap a C string (char*/char[]/literal) into a non-owning
        // `{data,size,rc=NULL}` descriptor via strlen, rather than byte-copying the
        // pointer as if it were a descriptor. A real `string` RHS falls through to
        // the aggregate copy + retain/release below.
        if self.is_sic() && op.is_none() && super::types::is_sic_string(&lv.ty) {
            let rt = self.infer_expr_type(rhs).unwrap_or_else(|_| Type::i32());
            let is_str = super::types::is_sic_string(&rt)
                || matches!(&rt, Type::Pointer(inner) if super::types::is_sic_string(inner));
            // An `any` holding a string: unbox it to the descriptor (checked when
            // it is a dynamic tuple element) and assign it like a string — the
            // C-string path converted the `any` to a `char*` instead.
            if super::types::is_any(&rt) {
                let a = self.lower_aggregate_ptr(rhs)?;
                let src = self.unbox_any_val(a, &lv.ty)?;
                let size = lv.ty.size_of(self.ptr_size());
                let align = lv.ty.align_of(self.ptr_size());
                self.retain_string_at(&src)?;
                self.release_string_at(&lv.ptr)?;
                self.push_instr(Instr::MemCopy { dst: lv.ptr.clone(), src, size, align });
                return Ok(lv.ptr);
            }
            if !is_str {
                // A view (rc NULL), marked when its buffer may not outlive the
                // frame; stored anywhere but a local variable, an owned copy.
                let escaping = !self.is_local_var_expr(lhs);
                let rc = if escaping || self.needs_copy_on_escape(rhs) { Self::RC_LOCAL_SENTINEL } else { 0 };
                let v = self.lower_expr(rhs)?;
                let cp = self.coerce(v, &Type::char_ptr())?;
                let src = self.cstr_to_string_rc(cp, rc)?;
                if escaping {
                    self.store_string_owning(&lv.ptr, &src)?;
                    return Ok(lv.ptr);
                }
                let size = lv.ty.size_of(self.ptr_size());
                let align = lv.ty.align_of(self.ptr_size());
                self.retain_string_at(&src)?;       // rc=NULL → no-op
                self.release_string_at(&lv.ptr)?;   // drop the previous value
                self.push_instr(Instr::MemCopy { dst: lv.ptr.clone(), src, size, align });
                return Ok(lv.ptr);
            }
        }

        // sic `any` (re)assignment (`v = 5;`, `obj.v = s;`): box a non-`any` value
        // like `any v = 5;` does — it was copied as if it were an `any`, reading
        // the value as an address — and keep a wrapped string's refcount balanced
        // (retain the new value before releasing the old: self-assign safe).
        if self.is_sic() && op.is_none() && super::types::is_any(&lv.ty) {
            let src = self.box_any(rhs)?;
            self.any_refcount_at(src.clone(), true)?;
            self.any_refcount_at(lv.ptr.clone(), false)?;
            let size = lv.ty.size_of(self.ptr_size());
            let align = lv.ty.align_of(self.ptr_size());
            self.push_instr(Instr::MemCopy { dst: lv.ptr.clone(), src, size, align });
            return Ok(lv.ptr);
        }

        // sic closure (re)assignment (`obj->f = [x]() {…}`, `g = h`; sic.md
        // §"Lambdas"): the slot takes its OWN reference — retain the new
        // environment, release the previous one (retain first: a self-assign stays
        // balanced). It was a plain pointer store, so a closure kept in a struct
        // field died with the scope that created it: a thread wrapper running
        // `t->func()` after `Create()` returned read a freed environment. The
        // `Fn<…>` target type also boxes a captureless lambda into a closure.
        // A LOCAL closure variable is excluded: its scope-exit release targets
        // the value it was initialised with (a spilled copy), which a plain store
        // keeps balanced.
        let local_var = matches!(&lhs.kind, ExprKind::Ident(n) if matches!(self.lookup(n), Some(super::func::LookupResult::Local(..))));
        if self.is_sic() && op.is_none() && super::types::is_closure(&lv.ty) && !local_var {
            let prev = self.expected_ty.replace(lv.ty.clone());
            let newv = self.lower_expr(rhs);
            self.expected_ty = prev;
            let newv = self.coerce(newv?, &lv.ty)?;
            self.emit_rc_retain(newv.clone())?;
            let old = self.alloc_val();
            self.push_instr(Instr::Load { dest: old, ptr: lv.ptr.clone(), ty: Type::void_ptr() });
            self.emit_closure_release(Val::Local(old))?;
            self.push_instr(Instr::Store { val: newv, ptr: lv.ptr.clone() });
            return Ok(lv.ptr);
        }

        // sic refcounted container reassignment (`c = <expr>`, sic.md §"List"/
        // §"Dict"/§"Weak"): release the old handle and install the new one. The new
        // handle is RETAINED when the RHS shares an existing container — an alias
        // (`c = b`), a tuple extraction (`c = t[i]`), or a weak `.get` upgrade (which
        // self-registers a release, so retaining keeps it balanced) — and transferred
        // as-is when the RHS is a fresh producer (`new`, or a call that already
        // return-retained). Retain-before-release keeps a self-assign balanced.
        if self.is_sic() && op.is_none()
            && (super::types::is_list(&lv.ty) || super::types::is_dict(&lv.ty) || super::types::is_set(&lv.ty)) {
            let transfers = matches!(&rhs.kind, ExprKind::New { .. } | ExprKind::Call { .. });
            let newv = self.lower_expr(rhs)?;
            if !transfers {
                self.container_retain(newv.clone(), &lv.ty)?;
            } else {
                // A fresh producer transfers its owned reference into this slot: take
                // it out of the statement temps so it isn't also released at statement
                // end (a no-op for a method result that was never recorded).
                self.take_container_temp(&newv);
            }
            let old = self.alloc_val();
            self.push_instr(Instr::Load { dest: old, ptr: lv.ptr.clone(), ty: Type::void_ptr() });
            self.container_release(Val::Local(old), &lv.ty)?;
            let stored = self.coerce(newv, &Type::void_ptr())?;
            self.push_instr(Instr::Store { val: stored, ptr: lv.ptr.clone() });
            return Ok(lv.ptr);
        }

        // pointer whose element type sic surfaces as the array), a scalar store.
        let aggregate_assign = op.is_none() && match &lv.ty {
            Type::Struct(_) | Type::Union(_) => true,
            Type::Array { .. } => matches!(
                self.infer_expr_type(rhs),
                Ok(Type::Array { .. } | Type::Struct(_) | Type::Union(_))
            ),
            _ => false,
        };
        if aggregate_assign {
            // A 128-bit SIMD-vector store (`*(v4si*)p = a + b`): move the whole
            // vector with one load + store rather than a `memcpy`. The load reads
            // the operator's result slot and the store writes the destination; both
            // are full-vector, so mem2reg promotes the intermediates to XMM
            // registers and the round-trip collapses to a single `movdqu` (a
            // `memcpy` call per store otherwise wrecks SIMD-loop throughput).
            if lv.ty.simd128().is_some() {
                let src = self.lower_aggregate_ptr(rhs)?;
                let v = self.alloc_val();
                self.push_instr(Instr::Load { dest: v, ptr: src, ty: lv.ty.clone() });
                self.push_instr(Instr::Store { val: Val::Local(v), ptr: lv.ptr.clone() });
                return Ok(lv.ptr);
            }
            // Copy the whole object, whether the RHS is an lvalue or an aggregate
            // rvalue (e.g. a compound literal `(T){...}`, a struct return, or a
            // vector produced by an element-wise operator/intrinsic).
            self.check_struct_copy(&lv.ty, rhs)?;
            let src = self.lower_aggregate_ptr(rhs)?;
            let size = lv.ty.size_of(self.ptr_size());
            let align = lv.ty.align_of(self.ptr_size());
            // sic `string` reassignment: retain the new value, release the old
            // one, then overwrite. Retain-before-release keeps a self-assign /
            // alias balanced.
            if self.is_sic() && super::types::is_sic_string(&lv.ty) {
                // A field, a global, an element: a view of a buffer that may not
                // outlive the frame is copied, as a returned one is.
                if !self.is_local_var_expr(lhs) {
                    self.store_string_owning(&lv.ptr, &src)?;
                    return Ok(lv.ptr);
                }
                self.retain_string_at(&src)?;
                self.release_string_at(&lv.ptr)?;
            }
            // sic managed-struct reassignment `v = other` (sic.md §"Memory safety"):
            // a struct with a `~S()` shares by refcount. Run v's destructor (release
            // its old resources), copy other's bytes, then retain the copied owned
            // resources so both v and other are valid and the block is freed once
            // (when the last of them is destroyed). Self-assign stays balanced
            // (retain-after-destroy on the same resource nets zero only if distinct;
            // a self-assign `v = v` first destroys then retains the same block — see
            // the guard).
            let managed_dtor = if self.is_sic() {
                match &lv.ty { Type::Struct(st) => st.name.as_ref()
                    .and_then(|n| self.lowerer.struct_dtor.get(n).cloned()), _ => None }
            } else { None };
            if let Some(dtor) = managed_dtor {
                // Skip a genuine self-assign (`v = v`): destroying then re-retaining
                // the same live block would run the user dtor on it prematurely.
                let same = matches!(&src, s if *s == lv.ptr);
                if !same {
                    self.emit_cleanup_call(lv.ptr.clone(), &dtor);
                    if super::func::is_place_expr(rhs) { self.share_counted_at(&src, &lv.ty)?; }
                    let src_v = src.clone();
                    self.push_instr(Instr::MemCopy { dst: lv.ptr.clone(), src, size, align });
                    // A copy of an existing object shares its resources; a call's
                    // result is fresh — its reference moves in (retaining it leaked).
                    if super::func::is_place_expr(rhs) {
                        self.retain_struct_owned_fields(lv.ptr.clone(), &lv.ty)?;
                    } else if super::func::is_fresh_struct_expr(rhs) {
                        self.take_struct_temp(&src_v);
                    }
                }
                return Ok(lv.ptr);
            }
            self.push_instr(Instr::MemCopy { dst: lv.ptr.clone(), src, size, align });
            return Ok(lv.ptr);
        }

        // sic shorthand context (sic.md §"Bitfields", §"Enums"): assigning to an
        // enum/bitfield-typed lvalue lets a bare member on the right resolve
        // (`val = Two;`, `flags |= Two;`); a *definitely* plain-scalar lvalue forbids
        // one. An lvalue whose nominal type we can't see (e.g. an enum-typed struct
        // field, which lowers to a plain int) stays neutral so `field = Blue` works.
        self.bf_ctx = match self.definite_nominal(lhs) {
            Some(b) => super::func::BfCtx::Expect(b),
            None if self.is_definite_plain_scalar(lhs) => super::func::BfCtx::Forbid,
            None => super::func::BfCtx::Any,
        };
        // A pointer target is the expected type, as in an initializer, so a string
        // literal assigned to a `char*` (`p = "x";`) stays the raw pointer instead
        // of becoming a `string` descriptor whose address is stored.
        let ptr_target = self.is_sic() && op.is_none() && matches!(lv.ty, Type::Pointer(_));
        let prev = if ptr_target { self.expected_ty.replace(lv.ty.clone()) } else { None };
        let rhs_val = self.lower_expr(rhs);
        if ptr_target { self.expected_ty = prev; }
        let rhs_val = rhs_val?;

        let store_val = if let Some(bin_op) = op {
            // Load current value (bit-field aware), apply op, store result.
            let cur = self.load_lvalue(&lv)?;
            self.emit_lvalue_step(bin_op, lhs, cur, rhs_val)?
        } else {
            rhs_val
        };

        self.store_lvalue(&lv, store_val)
    }

    /// SIC swap `a <> b` (sic.md §"Swap"): exchange the contents of two lvalues.
    /// Both operands must denote storage of the same size — swap exchanges bytes,
    /// it never converts. Scalars go through a crossed load/store; aggregates are
    /// exchanged byte-wise via a temporary.
    fn lower_swap(&mut self, lhs: &Expr, rhs: &Expr) -> Result<Val> {
        self.check_writable(lhs)?;
        self.check_writable(rhs)?;
        let lv_a = self.lower_lvalue(lhs)?;
        let lv_b = self.lower_lvalue(rhs)?;

        let size = lv_a.ty.size_of(self.ptr_size());
        if size != lv_b.ty.size_of(self.ptr_size()) {
            return Err(CompileError::at(
                "`<>` swap requires both operands to have the same type".to_string(),
                lhs.span.file.clone(), lhs.span.line, lhs.span.col,
            ));
        }

        match &lv_a.ty {
            Type::Struct(_) | Type::Union(_) | Type::Array { .. } => {
                // Aggregate swap: exchange the bytes through a temporary buffer.
                let align = lv_a.ty.align_of(self.ptr_size());
                let tmp_slot = self.alloc_val();
                self.push_instr(Instr::Alloca { dest: tmp_slot, ty: lv_a.ty.clone(), align: None });
                let tmp = Val::Local(tmp_slot);
                self.push_instr(Instr::MemCopy { dst: tmp.clone(), src: lv_a.ptr.clone(), size, align });
                self.push_instr(Instr::MemCopy { dst: lv_a.ptr.clone(), src: lv_b.ptr.clone(), size, align });
                self.push_instr(Instr::MemCopy { dst: lv_b.ptr.clone(), src: tmp, size, align });
            }
            _ => {
                // Scalar (including bit-field) swap: load both, store crossed.
                let va = self.load_lvalue(&lv_a)?;
                let vb = self.load_lvalue(&lv_b)?;
                self.store_lvalue(&lv_a, vb)?;
                self.store_lvalue(&lv_b, va)?;
            }
        }
        Ok(Constant::zero())
    }

    fn lower_unary(&mut self, op: UnOpKind, inner: &Expr) -> Result<Val> {
        match op {
            UnOpKind::Addr => {
                // `&func` yields a function pointer — functions aren't lvalues
                // but are addressable, and `&func` is equivalent to `func`.
                if let ExprKind::Ident(name) = &inner.kind {
                    if let Some(LookupResult::Func(fref)) = self.lookup(name) {
                        return Ok(Val::Func(fref));
                    }
                }
                // `&container` ≡ the container handle. A `dict`/`list`/`set` value is
                // already a heap handle and `dict* ≡ dict` (see `lower_type`), so the
                // address-of is a no-op yielding the handle — NOT the address of the
                // variable holding it (passing `&d` to a `dict*` param must pass the
                // handle the callee subscripts, not a pointer to it).
                if self.is_sic() {
                    if let Ok(t) = self.infer_expr_type(inner) {
                        if super::types::is_dict(&t) || super::types::is_list(&t) || super::types::is_set(&t) {
                            return self.lower_expr(inner);
                        }
                    }
                }
                // A list element moves when the list grows: its address can't be
                // kept (sic.md §"List"). In-place use (`l[i].f = 3`) needs none.
                if self.is_sic() && self.is_in_list_elem(inner) {
                    return Err(CompileError::at(
                        "cannot take the address of a list element: it moves when the list grows \
                         (use it in place, `l[i].f = …`, or copy it out)".to_string(),
                        inner.span.file.clone(), inner.span.line, inner.span.col));
                }
                // Remember the escape: a call may now change this variable.
                if let ExprKind::Ident(n) = &inner.kind { self.addr_taken.insert(n.clone()); }
                let lv = self.lvalue_addr(inner)?;
                Ok(lv)
            }
            UnOpKind::Deref => {
                let mut ptr = self.lower_expr(inner)?;
                // `*arr` on an array object: the array decays to a pointer to its
                // first element, so this reads `arr[0]` (it yielded the address).
                if let Ok(Type::Array { elem, .. }) = self.infer_expr_type(inner) {
                    ptr = self.coerce(ptr, &Type::Pointer(elem))?;
                }
                // Determine pointee type
                let ptr_ty = self.val_type(&ptr);
                // `*container` ≡ the container handle (the `dict* ≡ dict` collapse):
                // dereferencing a handle yields the same handle, not a load.
                if self.is_sic() && (super::types::is_dict(&ptr_ty)
                    || super::types::is_list(&ptr_ty) || super::types::is_set(&ptr_ty)) {
                    return Ok(ptr);
                }
                let inner_ty = self.pointee_of(&ptr_ty);
                // Dereferencing a function pointer yields a function designator
                // that immediately decays back to the pointer — emit no load
                // (so `(*fp)(args)` calls `fp` directly rather than a garbage
                // value loaded from the function's code). The same holds for an
                // array: `*(T(*)[N])p` is an array lvalue that decays to its own
                // address (== `p`), so emit no load — else a scalar is read from
                // the first element. QEMU's coroutine trampoline relies on this:
                // `siglongjmp(*(sigjmp_buf *)co->entry_arg, 1)` where sigjmp_buf is
                // `struct __jmp_buf_tag[1]` — a stray load passed the saved rbx as
                // the jmp_buf and crashed __longjmp.
                if matches!(inner_ty, Type::Function(_) | Type::Array { .. }) {
                    return Ok(ptr);
                }
                self.check_deref(inner, &ptr, &inner_ty)?;
                if let Some(p) = self.any_by_address(&ptr, &inner_ty) { return Ok(p); }
                let dest = self.alloc_val();
                self.push_instr(Instr::Load { dest, ptr, ty: inner_ty });
                Ok(Val::Local(dest))
            }
            UnOpKind::Neg => {
                // sic bigint negation `-a` via the runtime.
                if self.is_sic() && self.is_bigint_operand(inner) {
                    let a = self.to_bigint(inner)?;
                    return self.call_bigint_new("__sic_bi_neg", vec![a]);
                }
                // sic `fixed` negation, exactly (it negated the rational's pointer).
                if self.is_sic() && self.is_fixed_typed(inner) {
                    let neg = Expr::new(ExprKind::Unary { op: UnOpKind::Neg, expr: Box::new(inner.clone()) }, inner.span.clone());
                    let (r, _, _) = self.fixed_operand(&neg)?;
                    if let (Val::Local(id), Ok(t)) = (&r, self.infer_expr_type(inner)) { self.val_types.insert(id.0, t); }
                    return Ok(r);
                }
                if let Ok(vt @ Type::Array { .. }) = self.infer_expr_type(inner) {
                    return self.lower_vector_unary(true, inner, &vt);
                }
                let v = self.lower_expr(inner)?;
                // C integer promotions apply to unary `-`: `-(unsigned char)1` is
                // computed in `int` (== -1), not wrapped in 8 bits (== 255).
                let ty0 = self.val_type(&v);
                let ty = ty0.integer_promote();
                let v = if ty != ty0 { self.coerce(v, &ty)? } else { v };
                let dest = self.alloc_val();
                let un_op = if ty.is_float() { UnOp::FNeg } else { UnOp::Neg };
                self.push_instr(Instr::UnaryOp { dest, op: un_op, val: v, ty: ty.clone() });
                Ok(Val::Local(dest))
            }
            UnOpKind::Not => {
                let v = self.lower_expr(inner)?;
                let b = self.to_bool(v)?;
                // Flip the bool
                let dest = self.alloc_val();
                self.push_instr(Instr::UnaryOp { dest, op: UnOp::BoolNot, val: b, ty: Type::Bool });
                // Extend to i32
                let ext = self.alloc_val();
                self.push_instr(Instr::Cast { dest: ext, op: CastOp::ZExt, val: Val::Local(dest), to_ty: Type::i32() });
                Ok(Val::Local(ext))
            }
            UnOpKind::BitNot => {
                if let Ok(vt @ Type::Array { .. }) = self.infer_expr_type(inner) {
                    return self.lower_vector_unary(false, inner, &vt);
                }
                // sic bigint bitwise-not `~a` (= -a - 1) via the runtime.
                if self.is_sic() && self.is_bigint_operand(inner) {
                    let a = self.to_bigint(inner)?;
                    return self.call_bigint_new("__sic_bi_not", vec![a]);
                }
                // sic bitfield complement `~flags` (sic.md §"Bitfields"): every
                // OTHER defined flag — mask the raw complement to the defined bits
                // so the result stays a valid flag set (holes never appear).
                if self.is_sic() {
                    if let super::func::BitfieldClass::Bitfield(bf) = self.bitfield_class(inner) {
                        let mask = self.bitfield_defined_mask(&bf);
                        let members = self.lowerer.bitfield_defs.get(&bf).map(|m| m.len()).unwrap_or(0);
                        let ty = super::types::bitfield_storage_type(members)?;
                        let v = self.lower_expr(inner)?;
                        let notted = self.alloc_val();
                        self.push_instr(Instr::UnaryOp { dest: notted, op: UnOp::Not, val: v, ty: ty.clone() });
                        let masked = self.alloc_val();
                        self.push_instr(Instr::BinOp { dest: masked, op: BinOp::And,
                            lhs: Val::Local(notted), rhs: Constant::int(mask as i64), ty });
                        return Ok(Val::Local(masked));
                    }
                }
                let v = self.lower_expr(inner)?;
                // C integer promotions apply to `~`: `~(unsigned char)0` is `int`
                // -1 (== ~0), not an 8-bit 0xFF.
                let ty0 = self.val_type(&v);
                let ty = ty0.integer_promote();
                let v = if ty != ty0 { self.coerce(v, &ty)? } else { v };
                let dest = self.alloc_val();
                self.push_instr(Instr::UnaryOp { dest, op: UnOp::Not, val: v, ty: ty.clone() });
                Ok(Val::Local(dest))
            }
        }
    }

    /// Read an lvalue's value, extracting a bit-field with shifts/masking.
    /// An `any` read at `ptr` is the box's address typed `any` (see `load_lvalue`).
    fn any_by_address(&mut self, ptr: &Val, ty: &Type) -> Option<Val> {
        if !self.is_sic() || !super::types::is_any(ty) { return None; }
        let Val::Local(id) = ptr else { return None };
        self.val_types.insert(id.0, ty.clone());
        Some(ptr.clone())
    }

    pub(crate) fn load_lvalue(&mut self, lv: &LValue) -> Result<Val> {
        if let Some(bf) = lv.bitfield {
            let ty = lv.ty.clone();
            // The extraction shifts operate on the loaded STORAGE unit's width,
            // not the field type's semantic value width. These differ for a
            // `_Bool` bitfield: `int_bits(_Bool)` is 1, but the field is loaded
            // as a byte (8 bits). Using 1 made the shift/mask a no-op, so a
            // `_Bool:1` read its neighbour's bit too (QEMU's decode_insn loops on
            // `while (e->is_decode)` where is_decode is a `_Bool:1` — an infinite
            // loop that stalled guest translation).
            let bits = ty.size_of(self.ptr_size()).max(1) as u32 * 8;
            if let Some(n) = bf.straddle_bytes(bits) {
                let acc = self.load_bytes_u64(&lv.ptr, n)?;
                let left = 64 - (bf.bit_offset + bf.width);
                let d = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: d, op: BinOp::Shl, lhs: acc, rhs: Constant::int(left as i64), ty: Type::u64() });
                let res = self.alloc_val();
                let (op, rty) = if bf.signed { (BinOp::AShr, Type::i64()) } else { (BinOp::LShr, Type::u64()) };
                self.push_instr(Instr::BinOp { dest: res, op, lhs: Val::Local(d), rhs: Constant::int(64 - bf.width as i64), ty: rty });
                return self.coerce(Val::Local(res), &ty);
            }
            let raw = self.alloc_val();
            if lv.volatile {
                self.push_instr(Instr::VolatileLoad { dest: raw, ptr: lv.ptr.clone(), ty: ty.clone() });
            } else {
                self.push_instr(Instr::Load { dest: raw, ptr: lv.ptr.clone(), ty: ty.clone() });
            }
            // Shift the field to the top, then back down: masks and (for signed
            // fields) sign-extends in one pair of shifts.
            let left = bits.saturating_sub(bf.bit_offset + bf.width);
            let right = bits.saturating_sub(bf.width);
            let hi = if left > 0 {
                let d = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: d, op: BinOp::Shl, lhs: Val::Local(raw), rhs: Constant::int(left as i64), ty: ty.clone() });
                Val::Local(d)
            } else { Val::Local(raw) };
            let op = if bf.signed { BinOp::AShr } else { BinOp::LShr };
            let res = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: res, op, lhs: hi, rhs: Constant::int(right as i64), ty });
            return Ok(Val::Local(res));
        }
        // An `any` value flows by address typed `any` (as an `any` local does), so
        // its implicit unbox applies to a field/element/`*p` read too: a loaded
        // struct value carried no type, and `int c = obj.v;` converted the box's
        // address instead.
        if !lv.atomic {
            if let Some(p) = self.any_by_address(&lv.ptr, &lv.ty) { return Ok(p); }
        }
        let dest = self.alloc_val();
        if lv.atomic {
            self.push_instr(Instr::AtomicLoad { dest, ptr: lv.ptr.clone(), ty: lv.ty.clone() });
        } else if lv.volatile {
            self.push_instr(Instr::VolatileLoad { dest, ptr: lv.ptr.clone(), ty: lv.ty.clone() });
        } else {
            self.push_instr(Instr::Load { dest, ptr: lv.ptr.clone(), ty: lv.ty.clone() });
        }
        Ok(Val::Local(dest))
    }

    /// Store `val` into an lvalue, performing a read-modify-write for bit-fields.
    /// Returns the value actually stored (for use as the assignment's value).
    fn store_lvalue(&mut self, lv: &LValue, val: Val) -> Result<Val> {
        if let Some(bf) = lv.bitfield {
            let from = self.current_block_mut().instrs.len();
            let v = self.store_bitfield(&lv.ptr, &lv.ty, bf, val)?;
            if lv.volatile {
                // Its read-modify-write, in one block.
                for i in &mut self.current_block_mut().instrs[from..] {
                    *i = match std::mem::replace(i, Instr::Fence) {
                        Instr::Load { dest, ptr, ty } => Instr::VolatileLoad { dest, ptr, ty },
                        Instr::Store { val, ptr } => Instr::VolatileStore { val, ptr },
                        other => other,
                    };
                }
            }
            return Ok(v);
        }
        let coerced = self.coerce(val, &lv.ty)?;
        if lv.atomic {
            self.push_instr(Instr::AtomicStore { ptr: lv.ptr.clone(), val: coerced.clone(), ty: lv.ty.clone() });
        } else if lv.volatile {
            self.push_instr(Instr::VolatileStore { val: coerced.clone(), ptr: lv.ptr.clone() });
        } else {
            self.push_instr(Instr::Store { val: coerced.clone(), ptr: lv.ptr.clone() });
        }
        Ok(coerced)
    }

    /// Store `val` into a bit-field via read-modify-write: `*ptr = (*ptr & ~mask)
    /// | ((val & field_mask) << bit_offset)`. Needed both for `s.bf = v` and for
    /// a designated initializer of a bit-field, so adjacent bit-fields sharing
    /// the storage unit are preserved (QEMU's `PhysPageEntry{ .ptr=NIL, .skip=1 }`
    /// where `ptr:26`/`skip:6` share one word).
    pub(crate) fn store_bitfield(&mut self, ptr: &Val, ty: &Type, bf: BitField, val: Val) -> Result<Val> {
        let ty = ty.clone();
        let val = self.coerce(val, &ty)?;
        let mask: i64 = if bf.width >= 64 { -1 } else { ((1u64 << bf.width) - 1) as i64 };
        let bits = ty.size_of(self.ptr_size()).max(1) as u32 * 8;
        if let Some(n) = bf.straddle_bytes(bits) {
            // A straddling packed bit-field: read-modify-write its bytes.
            let u64t = Type::u64();
            let acc = self.load_bytes_u64(ptr, n)?;
            let wide = self.coerce(val.clone(), &u64t)?;
            let vm = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: vm, op: BinOp::And, lhs: wide, rhs: Constant::int(mask), ty: u64t.clone() });
            let vs = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: vs, op: BinOp::Shl, lhs: Val::Local(vm), rhs: Constant::int(bf.bit_offset as i64), ty: u64t.clone() });
            let cleared = self.alloc_val();
            let clear_mask = !(mask as u64).wrapping_shl(bf.bit_offset) as i64;
            self.push_instr(Instr::BinOp { dest: cleared, op: BinOp::And, lhs: acc, rhs: Constant::int(clear_mask), ty: u64t.clone() });
            let newv = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: newv, op: BinOp::Or, lhs: Val::Local(cleared), rhs: Val::Local(vs), ty: u64t.clone() });
            for k in 0..n {
                let sh = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: sh, op: BinOp::LShr, lhs: Val::Local(newv), rhs: Constant::int(8 * k as i64), ty: u64t.clone() });
                let b = self.coerce(Val::Local(sh), &Type::u8())?;
                let p = self.alloc_val();
                self.push_instr(Instr::PtrOffset { dest: p, base: ptr.clone(), offset: Constant::int(k as i64) });
                self.push_instr(Instr::Store { val: b, ptr: Val::Local(p) });
            }
            return Ok(val);
        }
        let vm = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: vm, op: BinOp::And, lhs: val.clone(), rhs: Constant::int(mask), ty: ty.clone() });
        let vs = if bf.bit_offset > 0 {
            let d = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: d, op: BinOp::Shl, lhs: Val::Local(vm), rhs: Constant::int(bf.bit_offset as i64), ty: ty.clone() });
            Val::Local(d)
        } else { Val::Local(vm) };
        let raw = self.alloc_val();
        self.push_instr(Instr::Load { dest: raw, ptr: ptr.clone(), ty: ty.clone() });
        let clear_mask = !(mask as u64).wrapping_shl(bf.bit_offset) as i64;
        let cleared = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: cleared, op: BinOp::And, lhs: Val::Local(raw), rhs: Constant::int(clear_mask), ty: ty.clone() });
        let newv = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: newv, op: BinOp::Or, lhs: Val::Local(cleared), rhs: vs, ty: ty.clone() });
        self.push_instr(Instr::Store { val: Val::Local(newv), ptr: ptr.clone() });
        Ok(val)
    }

    /// The `n` (≤ 8) bytes at `ptr` as a little-endian u64, one byte at a time.
    fn load_bytes_u64(&mut self, ptr: &Val, n: u32) -> Result<Val> {
        if n > 8 {
            return Err(crate::CompileError::new("a packed bit-field spanning more than 64 bits is not supported".to_string()));
        }
        let u64t = Type::u64();
        let mut acc = Constant::int(0);
        for k in 0..n {
            let p = self.alloc_val();
            self.push_instr(Instr::PtrOffset { dest: p, base: ptr.clone(), offset: Constant::int(k as i64) });
            let b = self.alloc_val();
            self.push_instr(Instr::Load { dest: b, ptr: Val::Local(p), ty: Type::u8() });
            let w = self.coerce(Val::Local(b), &u64t)?;
            let sh = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: sh, op: BinOp::Shl, lhs: w, rhs: Constant::int(8 * k as i64), ty: u64t.clone() });
            let o = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: o, op: BinOp::Or, lhs: acc, rhs: Val::Local(sh), ty: u64t.clone() });
            acc = Val::Local(o);
        }
        Ok(acc)
    }

    /// `Some(is_dict)` when `e` is `c[k]` on a sic `list` or `dict`.
    fn container_elem(&self, e: &Expr) -> Option<bool> {
        if !self.is_sic() { return None; }
        let ExprKind::Index { base, .. } = &e.kind else { return None };
        let t = self.infer_expr_type(base).ok()?;
        let inner = match &t { Type::Pointer(i) => i.as_ref().clone(), _ => t.clone() };
        if super::types::is_dict(&t) || super::types::is_dict(&inner) { return Some(true); }
        // A list element is a place (its address): `l[i] op= v` is the lvalue's,
        // except a weak handle's.
        if (super::types::is_list(&t) || super::types::is_list(&inner)) && super::types::is_weak_ref(&self.list_elem_of_ty(&t)) {
            return Some(false);
        }
        None
    }

    /// `c[k] op= v` / `c[k]++` on a list or dict element, as `c[k] = c[k] op v`
    /// (an element is reached through get/set, not a stable address — the plain
    /// lvalue path wrote through a bogus pointer and crashed or hung). `c` and
    /// `k` are evaluated twice, so they must be side-effect-free.
    fn container_rmw(&mut self, lhs: &Expr, op: BinOpKind, rhs: Expr) -> Result<()> {
        let ExprKind::Index { base, index } = &lhs.kind else { unreachable!() };
        if !side_effect_free(base) || !side_effect_free(index) {
            return Err(CompileError::at(
                "compound assignment to a list/dict element needs a side-effect-free container and key \
                 — store the key in a local first".to_string(),
                lhs.span.file.clone(), lhs.span.line, lhs.span.col));
        }
        let combined = Expr::new(ExprKind::BinOp { op, lhs: Box::new(lhs.clone()), rhs: Box::new(rhs) }, lhs.span.clone());
        if self.container_elem(lhs) == Some(true) {
            self.lower_dict_set(base, index, &combined, &lhs.span)
        } else {
            self.lower_list_set_owned(base, index, &combined, &lhs.span)
        }
    }

    fn lower_pre_inc(&mut self, inc: bool, inner: &Expr) -> Result<Val> {
        self.check_writable(inner)?;
        if self.container_elem(inner).is_some() {
            let op = if inc { BinOpKind::Add } else { BinOpKind::Sub };
            self.container_rmw(inner, op, Expr::new(ExprKind::IntLit(1, false), inner.span.clone()))?;
            return self.lower_expr(inner);
        }
        let lv = self.lower_lvalue(inner)?;
        let op = if inc { BinOpKind::Add } else { BinOpKind::Sub };
        // sic atomic `++a`/`--a` (sic.md §"Atomics"): one atomic RMW; yields the
        // new value. Rejected on an atomic pointer (no arithmetic).
        if self.is_sic() && lv.atomic {
            let old = self.atomic_incdec(&lv, inc, &inner.span)?;
            return self.emit_binop(op, Val::Local(old), Constant::int(1));
        }
        let cur = self.load_lvalue(&lv)?;
        let result = self.emit_lvalue_step(op, inner, cur, Constant::int(1))?;
        self.store_lvalue(&lv, result)
    }

    fn lower_post_inc(&mut self, inc: bool, inner: &Expr) -> Result<Val> {
        self.check_writable(inner)?;
        if self.container_elem(inner).is_some() {
            let old = self.lower_expr(inner)?;
            let op = if inc { BinOpKind::Add } else { BinOpKind::Sub };
            self.container_rmw(inner, op, Expr::new(ExprKind::IntLit(1, false), inner.span.clone()))?;
            return Ok(old);
        }
        let lv = self.lower_lvalue(inner)?;
        let op = if inc { BinOpKind::Add } else { BinOpKind::Sub };
        // sic atomic `a++`/`a--`: one atomic RMW; yields the old value.
        if self.is_sic() && lv.atomic {
            let old = self.atomic_incdec(&lv, inc, &inner.span)?;
            return Ok(Val::Local(old));
        }
        let old = self.load_lvalue(&lv)?;
        let result = self.emit_lvalue_step(op, inner, old.clone(), Constant::int(1))?;
        self.store_lvalue(&lv, result)?;
        Ok(old)
    }

    /// Atomic `++`/`--`: emit a single `AtomicRmw` of ±1, returning the ValId of
    /// the old value. Errors on an atomic pointer (arithmetic is disallowed).
    fn atomic_incdec(&mut self, lv: &LValue, inc: bool, sp: &crate::lexer::Span) -> Result<ValId> {
        if matches!(lv.ty, Type::Pointer(_)) {
            return Err(CompileError::at(
                "no arithmetic on an atomic pointer — only load, store, `.swap`, `.cas`".to_string(),
                sp.file.clone(), sp.line, sp.col));
        }
        let aop = if inc { AtomicOp::Add } else { AtomicOp::Sub };
        let old = self.alloc_val();
        self.push_instr(Instr::AtomicRmw {
            dest: old, op: aop, ptr: lv.ptr.clone(), val: Constant::int(1), ty: lv.ty.clone(),
        });
        Ok(old)
    }

    /// Is `e` safe to evaluate *speculatively* as one arm of a branchless `Select`?
    /// True only for pure, side-effect-free expressions that cannot trap **in the
    /// current context**, so evaluating both arms of a `?:` is observationally
    /// identical to evaluating just the taken one.
    ///
    /// Always safe: names, literals, casts, comparisons, bitwise/shift, `!`/`~`.
    /// Integer `+`/`-`/`*`/unary `-` don't trap unless overflow-checking is active
    /// (`unsafe`, or an `overflow`/`exception` guard). Division/remainder can fault
    /// (`÷0`, `INT_MIN/-1`), so it is admitted only by a nonzero, non-`-1` constant
    /// divisor, or in SIC where those cases are defined and no trap is active.
    /// Always excluded: memory reads (`*p`, `a[i]`, `s.f`) — could fault on the
    /// untaken arm — and calls, assignments, `++`/`--`, `new`.
    fn simple_select_arm(&self, e: &Expr) -> bool {
        use crate::ast::{ExprKind as E, BinOpKind as B, UnOpKind as U};
        match &e.kind {
            E::IntLit(..) | E::UIntLit(..) | E::CharLit(_) | E::FloatLit(_)
            | E::BoolLit(_) | E::Ident(_) | E::Nullptr => true,
            E::Cast { expr, .. } => self.simple_select_arm(expr),
            E::Unary { op: U::Not, expr } | E::Unary { op: U::BitNot, expr } =>
                self.simple_select_arm(expr),
            // Negation can overflow (`-INT_MIN`) only where overflow traps.
            E::Unary { op: U::Neg, expr } =>
                !self.overflow_active() && self.simple_select_arm(expr),
            E::BinOp { op, lhs, rhs } => match op {
                B::BitAnd | B::BitOr | B::BitXor | B::Shl | B::Shr
                | B::Eq | B::Ne | B::Lt | B::Le | B::Gt | B::Ge =>
                    self.simple_select_arm(lhs) && self.simple_select_arm(rhs),
                B::Add | B::Sub | B::Mul =>
                    !self.overflow_active()
                        && self.simple_select_arm(lhs) && self.simple_select_arm(rhs),
                B::Div | B::Rem => {
                    let const_safe = matches!(&rhs.kind,
                        E::IntLit(v, _) if *v != 0 && *v != -1);
                    let sic_safe = self.is_sic() && !self.divzero_active() && !self.overflow_active();
                    (const_safe || sic_safe)
                        && self.simple_select_arm(lhs) && self.simple_select_arm(rhs)
                }
                _ => false,
            },
            _ => false,
        }
    }

    fn lower_ternary(&mut self, cond: &Expr, then: &Expr, else_: &Expr) -> Result<Val> {
        self.ctrl_depth += 1;
        let r = self.lower_ternary_inner(cond, then, else_);
        self.ctrl_depth -= 1;
        r
    }

    fn lower_ternary_inner(&mut self, cond: &Expr, then: &Expr, else_: &Expr) -> Result<Val> {
        // Constant-fold a compile-time-constant condition to just the taken arm,
        // like gcc/clang. QEMU's `dup_const`/tcg macros nest
        // `__builtin_constant_p(x) ? <fold> : <runtime>`; for a variable `x`
        // `__builtin_constant_p` is 0, so the dead `<fold>` arm (which ends in an
        // exhaustiveness `qemu_build_not_reached_always()`) must not be lowered —
        // else it emits a call to that deliberately-undefined symbol.
        if let Ok(v) = crate::lower::eval_const_expr(cond, &self.lowerer.enum_consts) {
            let taken = if v != 0 { then } else { else_ };
            // An aggregate-valued arm flows as a pointer, so return its aggregate
            // pointer rather than a (truncated) scalar load. Matches the runtime
            // path below and the non-folded aggregate case.
            if matches!(self.infer_expr_type(taken), Ok(Type::Struct(_) | Type::Union(_) | Type::Array { .. })) {
                // A managed struct still yields an owned temporary, as the runtime
                // path does: a consumer treats any ternary as fresh (moved in, not
                // retained), so returning the taken arm's own address shared its
                // fields without a reference — released twice later.
                if let Ok(aty) = self.infer_expr_type(taken) {
                    if self.is_sic() && self.struct_has_dtor(&aty) {
                        let slot = self.alloc_val();
                        self.push_instr(Instr::Alloca { dest: slot, ty: aty.clone(), align: None });
                        self.enter_scope(); let m = self.temp_mark();
                        let tp = self.lower_aggregate_ptr(taken)?;
                        let size = aty.size_of(self.ptr_size());
                        let align = aty.align_of(self.ptr_size());
                        self.share_counted_at(&tp, &aty)?;
                        self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: tp, size, align });
                        self.retain_struct_owned_fields(Val::Local(slot), &aty)?;
                        self.flush_temps_from(m); self.exit_scope();
                        self.register_struct_temp(&Val::Local(slot), &aty);
                        return Ok(Val::Local(slot));
                    }
                    // An owning enum: an owned copy, as the runtime path makes.
                    if self.is_sic() && self.enum_is_managed(&aty) {
                        let slot = self.alloc_val();
                        self.push_instr(Instr::Alloca { dest: slot, ty: aty.clone(), align: None });
                        let tp = self.lower_aggregate_ptr(taken)?;
                        let size = aty.size_of(self.ptr_size());
                        let align = aty.align_of(self.ptr_size());
                        self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: tp, size, align });
                        self.acquire_enum_value(Val::Local(slot), &aty, taken)?;
                        self.val_types.insert(slot.0, aty.clone());
                        return Ok(Val::Local(slot));
                    }
                }
                return self.lower_aggregate_ptr(taken);
            }
            // The arm not taken still has its say in the type.
            let rty = match (self.infer_expr_type(then), self.infer_expr_type(else_)) {
                (Ok(t), Ok(e)) => self.ternary_arith_result(&t, &e),
                _ => None,
            };
            let v = self.lower_expr(taken)?;
            return match rty { Some(t) => self.coerce(v, &t), None => Ok(v) };
        }
        // The expected type is for the arms, not the condition (a literal in
        // `s == "x"` must stay a `string`).
        let expected = self.expected_ty.take();
        let cond_bool = self.lower_truth(cond);
        self.expected_ty = expected;
        let cond_bool = cond_bool?;

        // Result type of `a ? b : c`: prefer a pointer/float/wider branch so the
        // value (and its type — needed for a following `->`, `*`, arithmetic)
        // survives. Both branches are coerced to it.
        let tty = self.infer_expr_type(then).unwrap_or_else(|_| Type::i32());
        let ety = self.infer_expr_type(else_).unwrap_or_else(|_| Type::i32());
        // sic: where a `char*` is expected, a string-literal arm lowers to the raw
        // pointer (see `ExprKind::StringLit`), so it is a `char*` arm, not a
        // `string` aggregate.
        let lit_ptr = self.is_sic() && self.expected_is_char_ptr();
        let tty = if lit_ptr && is_string_lit_arm(then) { Type::char_ptr() } else { tty };
        let ety = if lit_ptr && is_string_lit_arm(else_) { Type::char_ptr() } else { ety };

        // Aggregate result (`cond ? struct_a : struct_b`): each arm yields a
        // pointer to a struct/union/array; copy the selected one into a result
        // slot and yield that slot's pointer (how aggregate values flow in the
        // IR). A scalar Store/Load would truncate the aggregate to a register.
        // QEMU's decoder does `*entry = repz ? pause : nop;` (X86OpEntry copy).
        // An ARRAY arm (`info ? hmp_info_cmds : hmp_cmds`) decays to a pointer to
        // its first element: select the arms' ADDRESSES, never a copy. Copying
        // into a stack slot returned a pointer to that temporary — QEMU's HMP
        // command lookup then walked a dead stack frame and crashed `screendump`.
        // A GCC vector is an Array here too; it flows as the address of its
        // storage, so its consumers copy from the selected arm — also correct.
        if let Some(rty) = ternary_array_result(&tty, &ety) {
            let slot = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: slot, ty: Type::void_ptr(), align: None });
            let then_bb  = self.new_block_after_current();
            let else_bb  = self.new_block_after_current();
            let merge_bb = self.new_block_after_current();
            self.set_terminator(Terminator::CondJump { cond: cond_bool, then_bb, else_bb });
            for (bb, arm, aty) in [(then_bb, then, &tty), (else_bb, else_, &ety)] {
                self.switch_to_block(bb);
                let p = if matches!(aty, Type::Array { .. }) {
                    self.lower_aggregate_ptr(arm)?
                } else {
                    let v = self.lower_expr(arm)?;
                    self.coerce(v, &Type::void_ptr())?
                };
                self.push_instr(Instr::Store { val: p, ptr: Val::Local(slot) });
                self.set_terminator(Terminator::Jump(merge_bb));
            }
            self.switch_to_block(merge_bb);
            let dest = self.alloc_val();
            self.push_instr(Instr::Load { dest, ptr: Val::Local(slot), ty: Type::void_ptr() });
            self.val_types.insert(dest.0, rty);
            return Ok(Val::Local(dest));
        }
        let agg_ty = match (&tty, &ety) {
            (Type::Struct(_) | Type::Union(_) | Type::Array { .. }, _) => Some(tty.clone()),
            (_, Type::Struct(_) | Type::Union(_) | Type::Array { .. }) => Some(ety.clone()),
            _ => None,
        };
        if let Some(aty) = agg_ty {
            let slot = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: slot, ty: aty.clone(), align: None });
            let size = aty.size_of(self.ptr_size());
            let align = aty.align_of(self.ptr_size());
            // A refcounted `string` result needs per-arm ownership handling: each
            // arm's value (e.g. a `s[a:b]` slice) is a temporary that registers a
            // scope-exit release. Copying its descriptor into the result and letting
            // BOTH arms' releases run at function scope frees the untaken arm's
            // uninitialized temp — a crash. Instead, scope each arm so its temps are
            // released *in that arm* (conditionally), retain the copied result so it
            // survives that release, and register the result for release at the
            // enclosing scope. (Plain/aggregate structs keep the simple copy.)
            let is_str = self.is_sic() && super::types::is_sic_string(&aty);
            // A managed struct likewise: each arm's temporary (a call result) is
            // destroyed in that arm, so the copy retains its fields and the result
            // is a temporary of its own (moved into a binding, else destroyed).
            let is_managed = self.is_sic() && self.struct_has_dtor(&aty);
            // An enum owning its payload (`c ? os(1) : o`): the result is an
            // owned temporary, as a call's is — each arm moves a call's value
            // in and retains a copy of anything else (they were plain copies:
            // a call's payload leaked, nobody owning it).
            let is_owned_enum = self.is_sic() && self.enum_is_managed(&aty);
            let then_bb  = self.new_block_after_current();
            let else_bb  = self.new_block_after_current();
            let merge_bb = self.new_block_after_current();
            self.set_terminator(Terminator::CondJump { cond: cond_bool, then_bb, else_bb });

            self.switch_to_block(then_bb);
            if is_str { self.enter_scope(); let m = self.temp_mark();
                let tp = self.lower_aggregate_ptr(then)?;
                self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: tp, size, align });
                self.retain_string_at(&Val::Local(slot))?;
                self.flush_temps_from(m); self.exit_scope();
            } else if is_managed { self.enter_scope(); let m = self.temp_mark();
                let tp = self.lower_aggregate_ptr(then)?;
                self.share_counted_at(&tp, &aty)?;
                self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: tp, size, align });
                self.retain_struct_owned_fields(Val::Local(slot), &aty)?;
                self.flush_temps_from(m); self.exit_scope();
            } else if is_owned_enum { self.enter_scope(); let m = self.temp_mark();
                let tp = self.lower_aggregate_ptr(then)?;
                self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: tp, size, align });
                self.acquire_enum_value(Val::Local(slot), &aty, then)?;
                self.flush_temps_from(m); self.exit_scope();
            } else {
                let tp = self.lower_aggregate_ptr(then)?;
                self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: tp, size, align });
            }
            self.set_terminator(Terminator::Jump(merge_bb));

            self.switch_to_block(else_bb);
            if is_str { self.enter_scope(); let m = self.temp_mark();
                let ep = self.lower_aggregate_ptr(else_)?;
                self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: ep, size, align });
                self.retain_string_at(&Val::Local(slot))?;
                self.flush_temps_from(m); self.exit_scope();
            } else if is_managed { self.enter_scope(); let m = self.temp_mark();
                let ep = self.lower_aggregate_ptr(else_)?;
                self.share_counted_at(&ep, &aty)?;
                self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: ep, size, align });
                self.retain_struct_owned_fields(Val::Local(slot), &aty)?;
                self.flush_temps_from(m); self.exit_scope();
            } else if is_owned_enum { self.enter_scope(); let m = self.temp_mark();
                let ep = self.lower_aggregate_ptr(else_)?;
                self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: ep, size, align });
                self.acquire_enum_value(Val::Local(slot), &aty, else_)?;
                self.flush_temps_from(m); self.exit_scope();
            } else {
                let ep = self.lower_aggregate_ptr(else_)?;
                self.push_instr(Instr::MemCopy { dst: Val::Local(slot), src: ep, size, align });
            }
            self.set_terminator(Terminator::Jump(merge_bb));

            self.switch_to_block(merge_bb);
            if is_str {
                self.register_scope_exit(super::func::Cleanup::StringRelease { addr: Val::Local(slot) });
            }
            if is_managed { self.register_struct_temp(&Val::Local(slot), &aty); }
            return Ok(Val::Local(slot));
        }
        let c_rule = self.ternary_pointer_result(then, else_, &tty, &ety).or_else(|| self.ternary_arith_result(&tty, &ety));
        let ty = if let Some(t) = c_rule { t } else { match (&tty, &ety) {
            (Type::Pointer(_), _) | (Type::Void, _) => tty.clone(),
            (_, Type::Pointer(_)) => ety.clone(),
            _ if tty.is_float() => tty.clone(),
            _ if ety.is_float() => ety.clone(),
            _ if ety.size_of(self.ptr_size()) > tty.size_of(self.ptr_size()) => ety.clone(),
            _ => tty.clone(),
        } };

        // Branchless fast path: when both arms are speculation-safe scalars — pure,
        // side-effect-free, and non-trapping (so evaluating BOTH is observationally
        // identical to evaluating only the taken one, in every mode including
        // `unsafe`) — emit a single `Select` instead of a branch diamond. The back
        // end lowers `Select` to a `cmov`, removing a data-dependent branch that
        // would otherwise mispredict in a hot loop (e.g. the `a<b?a:b` in an
        // edit-distance `min3`, which gcc/clang also make branchless). Scalars only:
        // no bigint/fixed/container/aggregate refcount or temp handling is involved.
        if matches!(&ty, Type::Int { .. } | Type::Float32 | Type::Float64 | Type::Bool)
            && self.simple_select_arm(then) && self.simple_select_arm(else_)
        {
            let tv = self.lower_expr(then)?;
            let tv = self.coerce(tv, &ty)?;
            let ev = self.lower_expr(else_)?;
            let ev = self.coerce(ev, &ty)?;
            let dest = self.alloc_val();
            self.push_instr(Instr::Select { dest, cond: cond_bool, on_true: tv, on_false: ev, ty: ty.clone() });
            return Ok(Val::Local(dest));
        }

        let result_ptr = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: result_ptr, ty: ty.clone(), align: None });

        let then_bb  = self.new_block_after_current();
        let else_bb  = self.new_block_after_current();
        let merge_bb = self.new_block_after_current();

        self.set_terminator(Terminator::CondJump { cond: cond_bool, then_bb, else_bb });

        // Each arm is conditionally evaluated: free any bigint/fixed temporaries it
        // creates within its own block (unless the result itself is a bigint/fixed
        // — then the arm's value IS the result and must survive to the merge).
        let free_arm_temps = !(super::types::is_bigint(&ty) || super::types::is_fixed(&ty));
        // sic container result (sic.md §"List"/§"Dict"): each arm's value escapes the
        // arm as the ternary's value, so RETAIN the selected handle before the arm
        // flush releases any producer created there — the net is one owned reference
        // whichever arm ran (a producer keeps its `+1`, an alias gains one). The
        // merged result is then a producer temp itself: released at statement end
        // unless a binding takes it (the local-init / reassignment retain paths).
        let is_container = self.is_sic() && (super::types::is_list(&ty)
            || super::types::is_dict(&ty) || super::types::is_set(&ty));

        // A `string` or managed-struct temporary of an arm (`c ? len(mk()) : 0`)
        // registers its release in the arm's own scope, as `&&`'s right operand
        // does: at the enclosing scope's exit the arm not taken left it
        // uninitialized.
        self.switch_to_block(then_bb);
        self.enter_scope();
        let tmark = self.temp_mark();
        let tv = self.lower_expr(then)?;
        let tv = self.coerce(tv, &ty)?;
        if is_container { self.container_retain(tv.clone(), &ty)?; }
        if free_arm_temps { self.flush_temps_from(tmark); }
        self.push_instr(Instr::Store { val: tv, ptr: Val::Local(result_ptr) });
        self.exit_scope();
        self.set_terminator(Terminator::Jump(merge_bb));

        self.switch_to_block(else_bb);
        self.enter_scope();
        let emark = self.temp_mark();
        let ev = self.lower_expr(else_)?;
        let ev = self.coerce(ev, &ty)?;
        if is_container { self.container_retain(ev.clone(), &ty)?; }
        if free_arm_temps { self.flush_temps_from(emark); }
        self.push_instr(Instr::Store { val: ev, ptr: Val::Local(result_ptr) });
        self.exit_scope();
        self.set_terminator(Terminator::Jump(merge_bb));

        self.switch_to_block(merge_bb);
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(result_ptr), ty: ty.clone() });
        if is_container {
            self.val_types.insert(dest.0, ty.clone());
            self.container_temps.push((Val::Local(dest), ty.clone()));
        }
        Ok(Val::Local(dest))
    }

    /// Lower GNU `a ?: b`. `a` is evaluated exactly once (its SSA value is reused
    /// both as the condition and as the "then" result).
    fn lower_elvis(&mut self, cond: &Expr, else_: &Expr) -> Result<Val> {
        // sic Option/Result unwrap-or-default (sic.md §"Match"): `opt ?: default`
        // yields the payload of the present variant (Some/Ok — the first
        // payload-carrying variant), else `default`. No unwrap, no panic.
        if self.is_sic() {
            if let Ok(t) = self.infer_expr_type(cond) {
                if self.is_tagged_enum_struct(&t) {
                    return self.lower_option_elvis(cond, else_, &t);
                }
            }
        }
        let cond_val = self.lower_expr(cond)?;
        let cty = self.infer_expr_type(cond).unwrap_or_else(|_| Type::i32());
        let ety = self.infer_expr_type(else_).unwrap_or_else(|_| Type::i32());
        let c_rule = self.ternary_pointer_result(cond, else_, &cty, &ety).or_else(|| self.ternary_arith_result(&cty, &ety));
        let ty = if let Some(t) = c_rule { t } else { match (&cty, &ety) {
            (Type::Pointer(_), _) | (Type::Void, _) => cty.clone(),
            (_, Type::Pointer(_)) => ety.clone(),
            _ if cty.is_float() => cty.clone(),
            _ if ety.is_float() => ety.clone(),
            _ if ety.size_of(self.ptr_size()) > cty.size_of(self.ptr_size()) => ety.clone(),
            _ => cty.clone(),
        } };
        let cond_bool = self.to_bool(cond_val.clone())?;

        let result_ptr = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: result_ptr, ty: ty.clone(), align: None });

        let then_bb  = self.new_block_after_current();
        let else_bb  = self.new_block_after_current();
        let merge_bb = self.new_block_after_current();

        self.set_terminator(Terminator::CondJump { cond: cond_bool, then_bb, else_bb });

        // sic container result (sic.md §"List"/§"Dict"): as with the ternary, retain
        // the selected handle so the ternary yields one owned reference, and free any
        // producer created in the conditionally-evaluated `else` arm where it dominates.
        let is_container = self.is_sic() && (super::types::is_list(&ty)
            || super::types::is_dict(&ty) || super::types::is_set(&ty));

        self.switch_to_block(then_bb);
        let tv = self.coerce(cond_val, &ty)?;
        if is_container { self.container_retain(tv.clone(), &ty)?; }
        self.push_instr(Instr::Store { val: tv, ptr: Val::Local(result_ptr) });
        self.set_terminator(Terminator::Jump(merge_bb));

        // The right side runs on one path only: its temporaries are released
        // there (see the ternary).
        self.switch_to_block(else_bb);
        self.enter_scope();
        let emark = self.temp_mark();
        let ev = self.lower_expr(else_)?;
        let ev = self.coerce(ev, &ty)?;
        if is_container { self.container_retain(ev.clone(), &ty)?; }
        if is_container { self.flush_temps_from(emark); }
        self.push_instr(Instr::Store { val: ev, ptr: Val::Local(result_ptr) });
        self.exit_scope();
        self.set_terminator(Terminator::Jump(merge_bb));

        self.switch_to_block(merge_bb);
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(result_ptr), ty: ty.clone() });
        if is_container {
            self.val_types.insert(dest.0, ty.clone());
            self.container_temps.push((Val::Local(dest), ty.clone()));
        }
        Ok(Val::Local(dest))
    }

    /// The "present" variant of an Option/Result-like enum for `?:`/`?.`/guard-bind
    /// (sic.md §"Match"): the first payload-carrying variant (`Some`/`Ok`).
    pub(crate) fn enum_present_variant(&self, sty: &Type) -> Option<(String, super::TaggedVariant)> {
        let ename = match sty { Type::Struct(st) => st.name.clone()?, _ => return None };
        let info = self.lowerer.enum_defs.get(&ename)?;
        let v = info.variants.iter().find(|v| v.payload.is_some())?.clone();
        Some((ename, v))
    }

    /// Lower `opt ?: default` (sic.md §"Match"): the present variant's payload, or
    /// `default`. The result type is the payload type.
    fn lower_option_elvis(&mut self, cond: &Expr, else_: &Expr, sty: &Type) -> Result<Val> {
        let sp = cond.span.clone();
        let (ename, present) = self.enum_present_variant(sty).ok_or_else(|| CompileError::at(
            format!("`?:` needs an enum with a payload variant (Some/Ok)"),
            sp.file.clone(), sp.line, sp.col))?;
        let _ = ename;
        let pty = present.payload.clone().unwrap();
        let ptr = self.lower_aggregate_ptr(cond)?;
        // A call's Option owns its payload, and the result is a copy: release
        // it (`os() ?: "none"` leaked the string).
        if self.is_owned_temporary(cond) {
            self.register_scope_exit(super::func::Cleanup::EnumRelease { addr: ptr.clone(), ty: sty.clone() });
        }
        let tag = self.load_enum_tag(ptr.clone(), sty, &sp)?;
        let present_bool = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: present_bool, op: CmpOp::IEq, lhs: tag, rhs: Constant::int(present.tag), ty: Type::i32() });

        let result_ptr = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: result_ptr, ty: pty.clone(), align: None });
        let then_bb = self.new_block_after_current();
        let else_bb = self.new_block_after_current();
        let merge_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: Val::Local(present_bool), then_bb, else_bb });

        // A `string` or managed-struct result is a temporary of its own, as a
        // ternary's: each path retains what it copies in (the default may be a
        // temporary released in its arm, `o ?: mk()`), and the result is
        // released at scope exit unless a binding takes it.
        let is_str = self.is_sic() && super::types::is_sic_string(&pty);
        let is_managed = self.is_sic() && !is_str && self.struct_has_dtor(&pty);

        // Present: copy out the payload (scalars loaded, aggregates / strings
        // memcopied).
        self.switch_to_block(then_bb);
        let data = self.enum_data_ptr(ptr.clone(), sty, &sp)?;
        if is_str || matches!(pty, Type::Struct(_) | Type::Union(_)) {
            let size = pty.size_of(self.ptr_size());
            let align = pty.align_of(self.ptr_size());
            if is_managed { self.share_counted_at(&data, &pty)?; }
            self.push_instr(Instr::MemCopy { dst: Val::Local(result_ptr), src: data, size, align });
            if is_str { self.retain_string_at(&Val::Local(result_ptr))?; }
            if is_managed { self.retain_struct_owned_fields(Val::Local(result_ptr), &pty)?; }
        } else {
            let d = self.alloc_val();
            self.push_instr(Instr::Load { dest: d, ptr: data, ty: pty.clone() });
            self.push_instr(Instr::Store { val: Val::Local(d), ptr: Val::Local(result_ptr) });
        }
        self.set_terminator(Terminator::Jump(merge_bb));

        // Absent: the default expression, whose temporaries are released here,
        // on the one path that made them. A `string` payload wraps a bare
        // `char*`/literal default into a `{data,size,rc}` descriptor.
        self.switch_to_block(else_bb);
        self.enter_scope();
        let emark = self.temp_mark();
        if is_str {
            let ev = self.lower_expr(else_)?;
            let vt = self.val_type(&ev);
            let is_str = super::types::is_sic_string(&vt)
                || matches!(&vt, Type::Pointer(inner) if super::types::is_sic_string(inner));
            let src = if is_str { ev } else { self.cstr_to_string(ev)? };
            let size = pty.size_of(self.ptr_size());
            let align = pty.align_of(self.ptr_size());
            self.push_instr(Instr::MemCopy { dst: Val::Local(result_ptr), src, size, align });
            self.retain_string_at(&Val::Local(result_ptr))?;
        } else if is_managed {
            let ep = self.lower_aggregate_ptr(else_)?;
            let size = pty.size_of(self.ptr_size());
            let align = pty.align_of(self.ptr_size());
            self.share_counted_at(&ep, &pty)?;
            self.push_instr(Instr::MemCopy { dst: Val::Local(result_ptr), src: ep, size, align });
            self.retain_struct_owned_fields(Val::Local(result_ptr), &pty)?;
        } else {
            let ev = self.lower_expr(else_)?;
            let ev = self.coerce(ev, &pty)?;
            self.push_instr(Instr::Store { val: ev, ptr: Val::Local(result_ptr) });
        }
        self.flush_temps_from(emark);
        self.exit_scope();
        self.set_terminator(Terminator::Jump(merge_bb));

        self.switch_to_block(merge_bb);
        if is_str {
            self.register_scope_exit(super::func::Cleanup::StringRelease { addr: Val::Local(result_ptr) });
        }
        if is_managed { self.register_struct_temp(&Val::Local(result_ptr), &pty); }
        // A `string`/aggregate rvalue is the POINTER to its storage (like a compound
        // literal); a scalar is the loaded value.
        if super::types::is_sic_string(&pty) || matches!(pty, Type::Struct(_) | Type::Union(_)) {
            self.val_types.insert(result_ptr.0, pty.clone());
            return Ok(Val::Local(result_ptr));
        }
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(result_ptr), ty: pty.clone() });
        self.val_types.insert(dest.0, pty.clone());
        Ok(Val::Local(dest))
    }

    /// The type of `field` within a struct/union (sic.md §"Match") — for `?.` /
    /// result sizing. Resolves through anonymous members.
    fn opt_field_type(&self, struct_ty: &Type, field: &str) -> Option<Type> {
        resolve_field_access(struct_ty, field, self.ptr_size(), &self.lowerer.struct_types)
            .map(|(_, ty, _)| ty)
    }

    /// Lower none/null-safe access `base?.field` (sic.md §"Match"): if `base` is a
    /// present Option/Result or a non-null pointer, the field; else a zero value of
    /// the field's type. The result type is the field type, so chains
    /// (`a?.b?.c`) propagate the zero and pair with `?:`.
    /// The `?.` target: `(present-flag, pointer to the struct holding the field,
    /// that struct's type)`. A pointer base is present when non-null (and its
    /// pointee is the struct); a tagged-enum base is present on its Some/Ok variant.
    fn opt_field_target(&mut self, base: &Expr, sp: &crate::lexer::Span) -> Result<(Val, Val, Type)> {
        let bty = self.infer_expr_type(base)?;
        if let Type::Pointer(pointee) = &bty {
            let bv = self.lower_expr(base)?;
            let nn = self.to_bool(bv.clone())?;
            Ok((nn, bv, (**pointee).clone()))
        } else if self.is_tagged_enum_struct(&bty) {
            let (_, pres) = self.enum_present_variant(&bty).ok_or_else(|| CompileError::at(
                "`?.` needs an enum with a payload variant (Some/Ok)".to_string(),
                sp.file.clone(), sp.line, sp.col))?;
            let pty = pres.payload.clone().unwrap();
            let ptr = self.lower_aggregate_ptr(base)?;
            // A call's Option is a temporary that owns its payload (see the elvis).
            if self.is_owned_temporary(base) {
                self.register_scope_exit(super::func::Cleanup::EnumRelease { addr: ptr.clone(), ty: bty.clone() });
            }
            let tag = self.load_enum_tag(ptr.clone(), &bty, sp)?;
            let pb = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: pb, op: CmpOp::IEq, lhs: tag, rhs: Constant::int(pres.tag), ty: Type::i32() });
            let data = self.enum_data_ptr(ptr, &bty, sp)?;
            Ok((Val::Local(pb), data, pty))
        } else {
            Err(CompileError::at(
                "`?.` requires an Option/Result or a pointer on the left".to_string(),
                sp.file.clone(), sp.line, sp.col))
        }
    }

    /// sic `base?.field = value` (sic.md §"Match"): store into `base`'s field only
    /// when `base` is present; the write is a no-op otherwise. Supports compound
    /// assignment (`?.f += x`) by loading the current field in the present branch.
    fn lower_opt_field_assign(&mut self, base: &Expr, field: &str, op: Option<BinOpKind>, rhs: &Expr, sp: &crate::lexer::Span) -> Result<Val> {
        let (present, struct_ptr, struct_ty) = self.opt_field_target(base, sp)?;
        let rhs_val = self.lower_expr(rhs)?;
        let then_bb = self.new_block_after_current();
        let merge_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: present, then_bb, else_bb: merge_bb });
        self.switch_to_block(then_bb);
        let flv = self.field_ptr_from(LValue::plain(struct_ptr, struct_ty), field, false, sp)?;
        let store_val = if let Some(binop) = op {
            let cur = self.load_lvalue(&flv)?;
            let r = self.emit_binop(binop, cur, rhs_val.clone())?;
            self.coerce(r, &flv.ty)?
        } else {
            self.coerce(rhs_val.clone(), &flv.ty)?
        };
        self.store_lvalue(&flv, store_val)?;
        self.set_terminator(Terminator::Jump(merge_bb));
        self.switch_to_block(merge_bb);
        Ok(rhs_val)
    }

    /// The struct method `base?.name(…)` calls (sic.md §"Safe access"): its
    /// mangled function and the receiver's struct type. `base` is a pointer to
    /// a struct or an Option/Result whose present payload is one.
    pub(crate) fn opt_call_method(&self, base: &Expr, name: &str, sp: &crate::lexer::Span) -> Result<(String, Type)> {
        let bty = self.infer_expr_type(base)?;
        let recv = match &bty {
            Type::Pointer(p) => Some(super::types::resolve_aggregate(p, &self.lowerer.struct_types)),
            t if self.is_tagged_enum_struct(t) => self.enum_present_variant(t).and_then(|(_, v)| v.payload),
            _ => None,
        };
        let Some(recv) = recv else {
            return Err(CompileError::at(
                "`?.` requires an Option/Result or a pointer on the left".to_string(),
                sp.file.clone(), sp.line, sp.col));
        };
        let sname = match &recv { Type::Struct(st) => st.name.clone(), _ => None };
        match sname.as_ref().and_then(|s| self.lowerer.struct_methods.get(&(s.clone(), name.to_string()))) {
            Some(m) => Ok((m.clone(), recv)),
            None => Err(CompileError::at(match sname {
                Some(s) => format!("`?.{}()`: struct `{}` has no method `{}`", name, s, name),
                None => format!("`?.{}()` calls a struct's method; the value here is not a struct", name),
            }, sp.file.clone(), sp.line, sp.col)),
        }
    }

    /// The type `base?.name(…)` has: the method's result type.
    pub(crate) fn opt_call_type(&self, base: &Expr, name: &str, sp: &crate::lexer::Span) -> Result<Type> {
        let (mangled, _) = self.opt_call_method(base, name, sp)?;
        match self.lowerer.module.func_ref_by_name(&mangled) {
            Some(f) => Ok(self.lowerer.module.func_sig(f).ret.clone()),
            None => Ok(Type::i32()),
        }
    }

    /// sic `base?.name(args)` (sic.md §"Safe access"): when `base` is a non-null
    /// pointer or a present Option/Result, call the method on it; else the zero
    /// value of its result type (`None` for an Option). The arguments are
    /// evaluated only when the method is called, and the call's temporaries are
    /// released on that path. A result that owns something (a `string`, a
    /// struct with a destructor, a container) is a temporary of its own, as a
    /// ternary's is.
    pub(crate) fn lower_opt_call(&mut self, base: &Expr, name: &str, args: &[Expr], sp: &crate::lexer::Span) -> Result<Val> {
        let (_, recv_ty) = self.opt_call_method(base, name, sp)?;
        let rty = self.opt_call_type(base, name, sp)?;
        let (present, recv, _) = self.opt_field_target(base, sp)?;
        // The receiver, in a hidden pointer local the call names, so that the
        // call goes through the ordinary method lowering (arguments, defaults,
        // the sret ABI).
        let pty = Type::Pointer(Box::new(recv_ty));
        let rslot = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: rslot, ty: pty.clone(), align: None });
        self.push_instr(Instr::Store { val: recv, ptr: Val::Local(rslot) });
        let hidden = format!("__sic_optrecv{}", rslot.0);
        self.define_local(hidden.clone(), pty, rslot);
        let callee = Expr::new(ExprKind::Field {
            base: Box::new(Expr::new(ExprKind::Ident(hidden), sp.clone())),
            name: name.to_string(),
        }, sp.clone());
        let call = Expr::new(ExprKind::Call { func: Box::new(callee), args: args.to_vec() }, sp.clone());

        let unsupported = super::types::is_tuple(&rty) || super::types::is_any(&rty)
            || super::types::is_bigint(&rty) || super::types::is_fixed(&rty)
            || super::types::is_task(&rty) || super::types::is_closure(&rty);
        if self.is_sic() && unsupported {
            return Err(CompileError::at(format!(
                "`?.{}()`: a method returning this type cannot be called through `?.`; test the receiver first",
                name), sp.file.clone(), sp.line, sp.col));
        }
        let is_enum = self.is_tagged_enum_struct(&rty);
        let none_variant = if is_enum {
            let Type::Struct(st) = &rty else { unreachable!() };
            let ename = st.name.clone().unwrap_or_default();
            let v = self.lowerer.enum_defs.get(&ename)
                .and_then(|info| info.variants.iter().find(|v| v.payload.is_none()).map(|v| v.name.clone()));
            match v {
                Some(v) => Some((ename, v)),
                None => return Err(CompileError::at(format!(
                    "`?.{}()` returns `{}`, which has no variant without a value to stand for a missing receiver",
                    name, ename), sp.file.clone(), sp.line, sp.col)),
            }
        } else { None };
        let is_str = self.is_sic() && super::types::is_sic_string(&rty);
        let is_managed = self.is_sic() && !is_enum && self.struct_has_dtor(&rty);
        let is_container = self.is_sic() && (super::types::is_list(&rty)
            || super::types::is_dict(&rty) || super::types::is_set(&rty));
        let is_agg = matches!(rty, Type::Struct(_) | Type::Union(_));

        let then_bb = self.new_block_after_current();
        let else_bb = self.new_block_after_current();
        let merge_bb = self.new_block_after_current();
        let slot = if matches!(rty, Type::Void) { None } else {
            let s = self.alloc_val();
            self.push_instr(Instr::Alloca { dest: s, ty: rty.clone(), align: None });
            Some(s)
        };
        self.set_terminator(Terminator::CondJump { cond: present, then_bb, else_bb });

        // Present: the call, in a scope of its own.
        self.switch_to_block(then_bb);
        self.enter_scope();
        let mark = self.temp_mark();
        self.last_struct_temp = None;
        match slot {
            None => { self.lower_expr(&call)?; }
            Some(s) if is_agg => {
                let size = rty.size_of(self.ptr_size());
                let align = rty.align_of(self.ptr_size());
                let p = self.lower_aggregate_ptr(&call)?;
                if is_managed {
                    if let Some(t) = self.last_struct_temp.take() { self.take_struct_temp(&t); }
                }
                // A managed struct or an Option moves out of the call's
                // temporary (an Option is adopted by its consumer); a string
                // is retained here, and the call's own released with the scope.
                self.push_instr(Instr::MemCopy { dst: Val::Local(s), src: p, size, align });
                if is_str { self.retain_string_at(&Val::Local(s))?; }
            }
            Some(s) => {
                let v = self.lower_expr(&call)?;
                let v = self.coerce(v, &rty)?;
                if is_container { self.container_retain(v.clone(), &rty)?; }
                self.push_instr(Instr::Store { val: v, ptr: Val::Local(s) });
            }
        }
        self.flush_temps_from(mark);
        self.exit_scope();
        self.set_terminator(Terminator::Jump(merge_bb));

        // Absent: the zero value, or the Option's `None`.
        self.switch_to_block(else_bb);
        if let Some(s) = slot {
            if let Some((ename, v)) = &none_variant {
                let n = self.construct_enum(ename, v, &[], sp)?;
                let size = rty.size_of(self.ptr_size());
                self.push_instr(Instr::MemCopy { dst: Val::Local(s), src: n, size, align: rty.align_of(self.ptr_size()) });
            } else if is_agg {
                let size = rty.size_of(self.ptr_size());
                self.push_instr(Instr::MemSet { dst: Val::Local(s), val: Constant::zero(), size, align: rty.align_of(self.ptr_size()) });
            } else {
                let z = self.coerce(Constant::zero(), &rty)?;
                self.push_instr(Instr::Store { val: z, ptr: Val::Local(s) });
            }
        }
        self.set_terminator(Terminator::Jump(merge_bb));

        self.switch_to_block(merge_bb);
        let Some(s) = slot else { return Ok(Constant::zero()) };
        if is_agg {
            if is_str {
                self.register_scope_exit(super::func::Cleanup::StringRelease { addr: Val::Local(s) });
            }
            if is_managed { self.register_struct_temp(&Val::Local(s), &rty); }
            self.val_types.insert(s.0, rty.clone());
            return Ok(Val::Local(s));
        }
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(s), ty: rty.clone() });
        self.val_types.insert(dest.0, rty.clone());
        // A container result holds one reference, which `lower_expr` records as
        // a producer, as for any call that is not method syntax.
        Ok(Val::Local(dest))
    }

    fn lower_opt_field(&mut self, base: &Expr, field: &str, sp: &crate::lexer::Span) -> Result<Val> {
        let (present, struct_ptr, struct_ty) = self.opt_field_target(base, sp)?;
        let fty = self.opt_field_type(&struct_ty, field).ok_or_else(|| CompileError::at(
            format!("no field '{}' in type", field), sp.file.clone(), sp.line, sp.col))?;

        let result_ptr = self.alloc_val();
        self.push_instr(Instr::Alloca { dest: result_ptr, ty: fty.clone(), align: None });
        let then_bb = self.new_block_after_current();
        let else_bb = self.new_block_after_current();
        let merge_bb = self.new_block_after_current();
        self.set_terminator(Terminator::CondJump { cond: present, then_bb, else_bb });

        // Present: load/copy the field into the result slot.
        self.switch_to_block(then_bb);
        let flv = self.field_ptr_from(LValue::plain(struct_ptr, struct_ty), field, false, sp)?;
        if super::types::is_sic_string(&fty) || matches!(fty, Type::Struct(_) | Type::Union(_)) {
            let size = fty.size_of(self.ptr_size());
            let align = fty.align_of(self.ptr_size());
            self.push_instr(Instr::MemCopy { dst: Val::Local(result_ptr), src: flv.ptr, size, align });
        } else {
            let d = self.alloc_val();
            self.push_instr(Instr::Load { dest: d, ptr: flv.ptr, ty: fty.clone() });
            self.push_instr(Instr::Store { val: Val::Local(d), ptr: Val::Local(result_ptr) });
        }
        self.set_terminator(Terminator::Jump(merge_bb));

        // Absent: a zero value of the field type.
        self.switch_to_block(else_bb);
        if super::types::is_sic_string(&fty) || matches!(fty, Type::Struct(_) | Type::Union(_)) {
            let size = fty.size_of(self.ptr_size());
            self.push_instr(Instr::MemSet { dst: Val::Local(result_ptr), val: Constant::zero(), size, align: fty.align_of(self.ptr_size()) });
        } else {
            let z = self.coerce(Constant::zero(), &fty)?;
            self.push_instr(Instr::Store { val: z, ptr: Val::Local(result_ptr) });
        }
        self.set_terminator(Terminator::Jump(merge_bb));

        self.switch_to_block(merge_bb);
        if super::types::is_sic_string(&fty) || matches!(fty, Type::Struct(_) | Type::Union(_)) {
            self.val_types.insert(result_ptr.0, fty.clone());
            return Ok(Val::Local(result_ptr));
        }
        let dest = self.alloc_val();
        self.push_instr(Instr::Load { dest, ptr: Val::Local(result_ptr), ty: fty.clone() });
        self.val_types.insert(dest.0, fty.clone());
        Ok(Val::Local(dest))
    }

    /// Lower a call argument. Struct/union arguments are passed by value using
    /// the pointer ABI: the callee receives a pointer to the value and copies it
    /// into its own local, so passing the argument's address is sufficient.
    fn lower_arg(&mut self, a: &Expr) -> Result<Val> {
        let aty = self.infer_expr_type(a).unwrap_or_else(|_| Type::i32());
        // sic `any` argument: `lower_expr` yields the address labeled `any`, so a
        // scalar/string parameter's `coerce` can implicitly unbox it, while an `any`
        // parameter receives it by-pointer unchanged (sic.md std).
        if self.is_sic() && super::types::is_any(&aty) {
            return self.lower_expr(a);
        }
        if matches!(aty, Type::Struct(_) | Type::Union(_)) {
            if let Ok(lv) = self.lower_lvalue(a) {
                // The callee's parameter is a copy that retains.
                self.share_counted_at(&lv.ptr, &aty)?;
                return Ok(lv.ptr);
            }
            // Non-lvalue aggregate (e.g. a struct returned by value): its rvalue
            // lowering already yields a pointer to the temporary, which is
            // destroyed here as the parameter is there: two owners.
            let p = self.lower_expr(a)?;
            self.share_counted_at(&p, &aty)?;
            // An owned enum temporary (`use(os())`): the parameter borrows it,
            // so it is the caller's to release (its payload leaked).
            if self.is_sic() && self.enum_is_managed(&aty) && self.is_owned_temporary(a) {
                self.register_scope_exit(super::func::Cleanup::EnumRelease { addr: p.clone(), ty: aty.clone() });
            }
            return Ok(p);
        }
        self.lower_expr(a)
    }

    /// Pointee type of a pointer value (resolving opaque aggregates).
    fn pointee_ty(&self, ptr: &Val) -> Type {
        match self.val_type(ptr) {
            Type::Pointer(t) => super::types::resolve_aggregate(&t, &self.lowerer.struct_types),
            other => other,
        }
    }

    /// `T __atomic_exchange_n(ptr, val)`: old = *ptr; *ptr = val; return old.
    fn lower_atomic_exchange(&mut self, ptr_expr: &Expr, val_expr: &Expr) -> Result<Val> {
        let ptr = self.lower_expr(ptr_expr)?;
        let ty = self.pointee_ty(&ptr);
        let val = self.lower_expr(val_expr)?;
        let val = self.coerce(val, &ty)?;
        let old = self.alloc_val();
        if atomic_lock_free_type(&ty, self.ptr_size()) {
            // One atomic exchange — the same instruction as sic's `.swap`.
            self.push_instr(Instr::AtomicRmw { dest: old, op: AtomicOp::Xchg, ptr, val, ty });
        } else {
            self.push_instr(Instr::Load { dest: old, ptr: ptr.clone(), ty: ty.clone() });
            self.push_instr(Instr::Store { val, ptr });
        }
        Ok(Val::Local(old))
    }

    /// `__sync_{val,bool}_compare_and_swap(ptr, oldv, newv)`: if `*ptr == oldv`
    /// set `*ptr = newv`. Returns the prior value (`ret_bool == false`) or whether
    /// the swap happened. Non-atomic (single-thread) emulation.
    /// Atomic compare-and-swap of `ty` at `ptr` — sic's one CAS primitive, shared
    /// by `x.cas(e, d)` and the C `__atomic_compare_exchange*` /
    /// `__sync_*_compare_and_swap` builtins. Returns `(old, ok)`: the value
    /// observed in memory, and `old == expected` (whether `desired` was stored).
    pub(crate) fn emit_atomic_cas(&mut self, ptr: Val, expected: Val, desired: Val, ty: &Type) -> (Val, Val) {
        let old = self.alloc_val();
        self.push_instr(Instr::AtomicCas { dest: old, ptr, expected: expected.clone(), desired, ty: ty.clone() });
        let ok = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: ok, op: CmpOp::IEq, lhs: Val::Local(old), rhs: expected, ty: ty.clone() });
        (Val::Local(old), Val::Local(ok))
    }

    fn lower_atomic_cas(&mut self, ptr_expr: &Expr, old_expr: &Expr, new_expr: &Expr, ret_bool: bool) -> Result<Val> {
        let ptr = self.lower_expr(ptr_expr)?;
        let ty = self.pointee_ty(&ptr);
        let oldv = self.lower_expr(old_expr)?; let oldv = self.coerce(oldv, &ty)?;
        let newv = self.lower_expr(new_expr)?; let newv = self.coerce(newv, &ty)?;
        let (cur, matched) = if atomic_lock_free_type(&ty, self.ptr_size()) {
            self.emit_atomic_cas(ptr, oldv, newv, &ty)
        } else {
            // Wider than one lock-free instruction (e.g. QEMU's 128-bit CAS):
            // plain compare-and-select.
            let cur = self.alloc_val();
            self.push_instr(Instr::Load { dest: cur, ptr: ptr.clone(), ty: ty.clone() });
            let matched = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: matched, op: CmpOp::IEq, lhs: Val::Local(cur), rhs: oldv, ty: ty.clone() });
            let sel = self.alloc_val();
            self.push_instr(Instr::Select { dest: sel, cond: Val::Local(matched), on_true: newv, on_false: Val::Local(cur), ty: ty.clone() });
            self.push_instr(Instr::Store { val: Val::Local(sel), ptr });
            (Val::Local(cur), Val::Local(matched))
        };
        if ret_bool {
            let ext = self.alloc_val();
            self.push_instr(Instr::Cast { dest: ext, op: CastOp::ZExt, val: matched, to_ty: Type::i32() });
            Ok(Val::Local(ext))
        } else {
            Ok(cur)
        }
    }

    /// `bool __atomic_compare_exchange_n(ptr, expected_ptr, desired, ...)`: like
    /// CAS, but on failure writes the current value back through `expected_ptr`.
    /// `bool __atomic_compare_exchange_n(T *p, T *expected, T desired, weak, s, f)`
    /// and the generic `__atomic_compare_exchange(T *p, T *expected, T *desired, …)`
    /// (`desired_by_ptr`). On failure the observed value is written back to
    /// `*expected` (C11 7.17.7.4). A weak CAS never fails spuriously here.
    fn lower_atomic_compare_exchange(&mut self, ptr_expr: &Expr, exp_ptr_expr: &Expr, des_expr: &Expr, desired_by_ptr: bool) -> Result<Val> {
        let ptr = self.lower_expr(ptr_expr)?;
        let ty = self.pointee_ty(&ptr);
        let eptr = self.lower_expr(exp_ptr_expr)?;
        let expected = self.alloc_val();
        self.push_instr(Instr::Load { dest: expected, ptr: eptr.clone(), ty: ty.clone() });
        let desired = if desired_by_ptr {
            let dp = self.lower_expr(des_expr)?;
            let d = self.alloc_val();
            self.push_instr(Instr::Load { dest: d, ptr: dp, ty: ty.clone() });
            Val::Local(d)
        } else {
            let d = self.lower_expr(des_expr)?;
            self.coerce(d, &ty)?
        };
        let (cur, matched) = if atomic_lock_free_type(&ty, self.ptr_size()) {
            self.emit_atomic_cas(ptr, Val::Local(expected), desired, &ty)
        } else {
            let cur = self.alloc_val();
            self.push_instr(Instr::Load { dest: cur, ptr: ptr.clone(), ty: ty.clone() });
            let matched = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: matched, op: CmpOp::IEq, lhs: Val::Local(cur), rhs: Val::Local(expected), ty: ty.clone() });
            let sel = self.alloc_val();
            self.push_instr(Instr::Select { dest: sel, cond: Val::Local(matched), on_true: desired, on_false: Val::Local(cur), ty: ty.clone() });
            self.push_instr(Instr::Store { val: Val::Local(sel), ptr });
            (Val::Local(cur), Val::Local(matched))
        };
        // *expected = ok ? expected : observed
        let esel = self.alloc_val();
        self.push_instr(Instr::Select { dest: esel, cond: matched.clone(), on_true: Val::Local(expected), on_false: cur, ty: ty.clone() });
        self.push_instr(Instr::Store { val: Val::Local(esel), ptr: eptr });
        let ext = self.alloc_val();
        self.push_instr(Instr::Cast { dest: ext, op: CastOp::ZExt, val: matched, to_ty: Type::i32() });
        Ok(Val::Local(ext))
    }

    /// `__builtin_constant_p(e)` ([`crate::lower::builtin_constant_p`]).
    pub(crate) fn is_constant_p(&self, e: &Expr) -> bool {
        crate::lower::builtin_constant_p(e, &self.lowerer.enum_consts)
    }

    /// Lower a floating-point classification builtin (`isnan`/`isinf`/
    /// `isinf_sign`/`isfinite`/`isnormal`) to an `int`.
    fn lower_fp_classify(&mut self, name: &str, arg: &Expr) -> Result<Val> {
        let x = self.lower_expr(arg)?;
        self.fp_classify_of(name, x)
    }

    /// Classify the float `x` with ordered comparisons: `x == x` is false only
    /// for NaN, `x - x == 0` true only for finite values, and a normal value is
    /// at least the type's smallest normal in magnitude. `isinf_sign` is -1 for
    /// -inf, 1 for +inf, 0 otherwise; the others are 0/1.
    pub(crate) fn fp_classify_of(&mut self, name: &str, x: Val) -> Result<Val> {
        let fty = match self.val_type(&x) {
            t if t.is_float() => t,
            _ => Type::Float64,
        };
        let x = self.coerce(x, &fty)?;
        let zero = Val::Const(Constant::Float(0.0));
        let cmp = |fc: &mut Self, op: CmpOp, a: Val, b: Val| -> Val {
            let d = fc.alloc_val();
            fc.push_instr(Instr::Cmp { dest: d, op, lhs: a, rhs: b, ty: fty.clone() });
            Val::Local(d)
        };
        let and = |fc: &mut Self, a: Val, b: Val| -> Val {
            let d = fc.alloc_val();
            fc.push_instr(Instr::BinOp { dest: d, op: BinOp::And, lhs: a, rhs: b, ty: Type::Bool });
            Val::Local(d)
        };
        let not = |fc: &mut Self, a: Val| -> Val {
            let d = fc.alloc_val();
            fc.push_instr(Instr::UnaryOp { dest: d, op: UnOp::BoolNot, val: a, ty: Type::Bool });
            Val::Local(d)
        };
        let self_eq = cmp(self, CmpOp::FOEq, x.clone(), x.clone());
        let diff = self.alloc_val();
        self.push_instr(Instr::BinOp { dest: diff, op: BinOp::FSub, lhs: x.clone(), rhs: x.clone(), ty: fty.clone() });
        let finite = cmp(self, CmpOp::FOEq, Val::Local(diff), zero.clone());
        let res = match name {
            "__builtin_isnan" => not(self, self_eq),
            "__builtin_isfinite" => finite,
            "__builtin_isinf" | "__builtin_isinf_sign" => {
                let nfin = not(self, finite);
                let inf = and(self, self_eq, nfin);
                if name == "__builtin_isinf_sign" {
                    let neg = cmp(self, CmpOp::FOLt, x, zero);
                    let ity = Type::i32();
                    let s = self.alloc_val();
                    self.push_instr(Instr::Select { dest: s, cond: neg, on_true: Constant::int(-1), on_false: Constant::int(1), ty: ity.clone() });
                    let r = self.alloc_val();
                    self.push_instr(Instr::Select { dest: r, cond: inf, on_true: Val::Local(s), on_false: Constant::int(0), ty: ity });
                    return Ok(Val::Local(r));
                }
                inf
            }
            _ => {
                // `long double` is computed in f64, so its values have f64's range.
                let min = if fty == Type::Float32 { f32::MIN_POSITIVE as f64 } else { f64::MIN_POSITIVE };
                let hi = cmp(self, CmpOp::FOGe, x.clone(), Val::Const(Constant::Float(min)));
                let lo = cmp(self, CmpOp::FOLe, x, Val::Const(Constant::Float(-min)));
                let big = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: big, op: BinOp::Or, lhs: hi, rhs: lo, ty: Type::Bool });
                and(self, finite, Val::Local(big))
            }
        };
        self.coerce(res, &Type::i32())
    }

    /// Lower a floating-point comparison builtin (`isgreater` etc.) — like the
    /// bare operator but without raising an invalid exception on NaN (which sic
    /// does not model anyway), yielding `int` 0/1.
    fn lower_fp_compare(&mut self, name: &str, a: &Expr, b: &Expr) -> Result<Val> {
        let av = self.lower_expr(a)?;
        let bv = self.lower_expr(b)?;
        let fty = match self.val_type(&av) {
            t if t.is_float() => t,
            _ => Type::Float64,
        };
        let av = self.coerce(av, &fty)?;
        let bv = self.coerce(bv, &fty)?;
        if name == "__builtin_isunordered" {
            // NaN in either operand: !(a == a) || !(b == b).
            let ae = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: ae, op: CmpOp::FOEq, lhs: av.clone(), rhs: av, ty: fty.clone() });
            let be = self.alloc_val();
            self.push_instr(Instr::Cmp { dest: be, op: CmpOp::FOEq, lhs: bv.clone(), rhs: bv, ty: fty });
            let both = self.alloc_val();
            self.push_instr(Instr::BinOp { dest: both, op: BinOp::And, lhs: Val::Local(ae), rhs: Val::Local(be), ty: Type::Bool });
            let r = self.alloc_val();
            self.push_instr(Instr::UnaryOp { dest: r, op: UnOp::BoolNot, val: Val::Local(both), ty: Type::Bool });
            return self.coerce(Val::Local(r), &Type::i32());
        }
        let op = match name {
            "__builtin_isgreater" => CmpOp::FOGt,
            "__builtin_isgreaterequal" => CmpOp::FOGe,
            "__builtin_isless" => CmpOp::FOLt,
            "__builtin_islessequal" => CmpOp::FOLe,
            _ /* islessgreater */ => CmpOp::FONe,
        };
        let r = self.alloc_val();
        self.push_instr(Instr::Cmp { dest: r, op, lhs: av, rhs: bv, ty: fty });
        self.coerce(Val::Local(r), &Type::i32())
    }

    /// Whether two IR types are the same for `__builtin_types_compatible_p`
    /// (sic already drops qualifiers; opaque aggregates compare by name).
    fn types_equal(&self, a: &Type, b: &Type) -> bool {
        super::types::resolve_aggregate(a, &self.lowerer.struct_types)
            == super::types::resolve_aggregate(b, &self.lowerer.struct_types)
    }

    /// Evaluate the (constant) controlling condition of a `__builtin_choose_expr`,
    /// understanding `__builtin_types_compatible_p` and the `||`/`&&`/`!` that
    /// glib/QEMU macros build them from. Unknown → 0 (pick the else branch).
    fn eval_choose_cond(&self, e: &Expr) -> i64 {
        match &e.kind {
            ExprKind::TypesCompatible(t1, t2) => self.types_compatible(t1, t2) as i64,
            ExprKind::ChooseExpr { cond, then, else_ } => {
                if self.eval_choose_cond(cond) != 0 { self.eval_choose_cond(then) }
                else { self.eval_choose_cond(else_) }
            }
            ExprKind::BinOp { op: BinOpKind::LogOr, lhs, rhs } =>
                (self.eval_choose_cond(lhs) != 0 || self.eval_choose_cond(rhs) != 0) as i64,
            ExprKind::BinOp { op: BinOpKind::LogAnd, lhs, rhs } =>
                (self.eval_choose_cond(lhs) != 0 && self.eval_choose_cond(rhs) != 0) as i64,
            ExprKind::Unary { op: UnOpKind::Not, expr } =>
                (self.eval_choose_cond(expr) == 0) as i64,
            // `__builtin_constant_p(E)` is 1 when E folds to a compile-time
            // constant. `__builtin_choose_expr` needs this accurate (unlike the
            // runtime `?:` fold, which conservatively treats it as 0): QEMU's
            // MIN_CONST/MAX_CONST (e.g. `BDRV_REQUEST_MAX_SECTORS` defaults in
            // virtio_blk_properties) do
            //   __builtin_choose_expr(__builtin_constant_p(a) && ..., min, (void)0)
            // — a 0 here selects the `(void)0` arm, which can't be lowered and
            // zeroed the whole property table.
            ExprKind::Call { func, args }
                if matches!(&func.kind, ExprKind::Ident(n) if n == "__builtin_constant_p") =>
            {
                args.first().map_or(0, |a| self.is_constant_p(a) as i64)
            }
            // Through `sizeof` of a local (Linux's `__inttype(*ptr)`).
            _ => self.eval_scoped_const(e).unwrap_or(0),
        }
    }

    /// Lower `__builtin_{clz,ctz,popcount,ffs}[l|ll]` on a `bits`-wide operand.
    /// The result is an `int`.
    fn lower_bit_count(&mut self, arg: &Expr, bits: u32, kind: BitOp) -> Result<Val> {
        let ty = Type::Int { bits, signed: false };
        let v = self.lower_expr(arg)?;
        let v = self.coerce(v, &ty)?;
        let result = match kind {
            BitOp::Clz | BitOp::Ctz | BitOp::Popcnt => {
                let op = match kind {
                    BitOp::Clz => UnOp::Clz,
                    BitOp::Ctz => UnOp::Ctz,
                    _ => UnOp::Popcnt,
                };
                let d = self.alloc_val();
                self.push_instr(Instr::UnaryOp { dest: d, op, val: v, ty: ty.clone() });
                Val::Local(d)
            }
            BitOp::Parity => {
                // parity(x) = popcount(x) & 1
                let pc = self.alloc_val();
                self.push_instr(Instr::UnaryOp { dest: pc, op: UnOp::Popcnt, val: v, ty: ty.clone() });
                let res = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: res, op: BinOp::And, lhs: Val::Local(pc), rhs: Constant::int(1), ty: ty.clone() });
                Val::Local(res)
            }
            BitOp::Clrsb => {
                // clrsb(x) = clz(x ^ (x >>arith (bits-1))) - 1: leading redundant
                // sign bits. The `x ^ sign` maps the leading sign run to zeros.
                let sign = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: sign, op: BinOp::AShr, lhs: v.clone(), rhs: Constant::int((bits - 1) as i64), ty: ty.clone() });
                let y = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: y, op: BinOp::Xor, lhs: v, rhs: Val::Local(sign), ty: ty.clone() });
                let clz = self.alloc_val();
                self.push_instr(Instr::UnaryOp { dest: clz, op: UnOp::Clz, val: Val::Local(y), ty: ty.clone() });
                let res = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: res, op: BinOp::Sub, lhs: Val::Local(clz), rhs: Constant::int(1), ty: ty.clone() });
                Val::Local(res)
            }
            BitOp::Ffs => {
                // ffs(x) = x == 0 ? 0 : ctz(x) + 1
                let ctz = self.alloc_val();
                self.push_instr(Instr::UnaryOp { dest: ctz, op: UnOp::Ctz, val: v.clone(), ty: ty.clone() });
                let ctzp1 = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: ctzp1, op: BinOp::Add, lhs: Val::Local(ctz), rhs: Constant::int(1), ty: ty.clone() });
                let iszero = self.alloc_val();
                self.push_instr(Instr::Cmp { dest: iszero, op: CmpOp::IEq, lhs: v, rhs: Constant::int(0), ty: ty.clone() });
                let sel = self.alloc_val();
                self.push_instr(Instr::Select { dest: sel, cond: Val::Local(iszero), on_true: Constant::int(0), on_false: Val::Local(ctzp1), ty: ty.clone() });
                Val::Local(sel)
            }
        };
        self.coerce(result, &Type::i32())
    }

    /// Lower an atomic read-modify-write as a non-atomic load/op/store, returning
    /// either the old value (`ret_new == false`) or the new value.
    fn lower_atomic_rmw(&mut self, ptr_expr: &Expr, val_expr: &Expr, op: BinOp, ret_new: bool) -> Result<Val> {
        let ptr = self.lower_expr(ptr_expr)?;
        let ty = match self.val_type(&ptr) {
            Type::Pointer(t) => super::types::resolve_aggregate(&t, &self.lowerer.struct_types),
            other => other,
        };
        let rhs = self.lower_expr(val_expr)?;
        let rhs = self.coerce(rhs, &ty)?;
        let aop = match op {
            BinOp::Add => Some(AtomicOp::Add), BinOp::Sub => Some(AtomicOp::Sub),
            BinOp::And => Some(AtomicOp::And), BinOp::Or => Some(AtomicOp::Or),
            BinOp::Xor => Some(AtomicOp::Xor), _ => None,
        };
        let old = self.alloc_val();
        match aop {
            // One atomic RMW instruction — the same as sic's `atomic x += v`. The
            // OP_fetch forms recompute the new value from the returned old one.
            Some(aop) if atomic_lock_free_type(&ty, self.ptr_size()) => {
                self.push_instr(Instr::AtomicRmw { dest: old, op: aop, ptr, val: rhs.clone(), ty: ty.clone() });
                if !ret_new { return Ok(Val::Local(old)); }
                let newv = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: newv, op, lhs: Val::Local(old), rhs, ty });
                Ok(Val::Local(newv))
            }
            _ => {
                self.push_instr(Instr::Load { dest: old, ptr: ptr.clone(), ty: ty.clone() });
                let newv = self.alloc_val();
                self.push_instr(Instr::BinOp { dest: newv, op, lhs: Val::Local(old), rhs, ty: ty.clone() });
                self.push_instr(Instr::Store { val: Val::Local(newv), ptr });
                Ok(Val::Local(if ret_new { newv } else { old }))
            }
        }
    }

    // ---- SIMD vector intrinsics (scalar-emulated over the byte aggregate) ----

    /// Pointer to the storage of a struct/union-typed expression. Lvalues yield
    /// their address; aggregate rvalues (compound literals, struct-returning
    /// calls) already lower to a pointer to their temporary.
    pub(crate) fn lower_aggregate_ptr(&mut self, e: &Expr) -> Result<Val> {
        // sic `dict[key]` yields an aggregate-by-pointer (`any`) directly — never an
        // lvalue-index, which would do bogus pointer arithmetic on the handle.
        if self.is_sic() {
            if let ExprKind::Index { base, index } = &e.kind {
                if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_dict(&t)
                    || matches!(&t, Type::Pointer(i) if super::types::is_dict(i))) {
                    return self.lower_dict_get(base, index, &e.span);
                }
                if matches!(self.infer_expr_type(base), Ok(t) if super::types::is_list(&t)
                    || matches!(&t, Type::Pointer(i) if super::types::is_list(i))) {
                    return self.lower_list_get(base, index, &e.span);
                }
            }
        }
        if let Ok(lv) = self.lower_lvalue(e) {
            Ok(lv.ptr)
        } else {
            self.lower_expr(e)
        }
    }

}

/// A resolved member access: cumulative byte offset from the start of the
/// aggregate, the member's type, and bit-field info if it is one. Drills through
/// anonymous (unnamed) struct/union members, whose fields are accessed as if they
/// were members of the enclosing aggregate (C11 anonymous struct/union).
pub(crate) fn resolve_field_access(
    ty: &Type,
    name: &str,
    ptr_size: u32,
    named: &sic_ir::fast_hash::HashMap<String, Type>,
) -> Option<(u64, Type, Option<BitField>)> {
    let resolved = super::types::resolve_aggregate(ty, named);
    match &resolved {
        Type::Struct(st) => {
            let (offs, bit_offs, _) = st.layout_full(ptr_size);
            // Direct member.
            for (i, (fname, fty)) in st.fields.iter().enumerate() {
                if fname == name {
                    let bf = st.bitfields.get(i).copied().flatten().map(|w| BitField {
                        bit_offset: *bit_offs.get(i).unwrap_or(&0),
                        width: w,
                        signed: fty.is_signed(),
                    });
                    return Some((*offs.get(i).unwrap_or(&0), fty.clone(), bf));
                }
            }
            // Anonymous member: recurse, adding that member's byte offset.
            for (i, (fname, fty)) in st.fields.iter().enumerate() {
                if fname.is_empty() && matches!(fty, Type::Struct(_) | Type::Union(_)) {
                    if let Some((sub_off, sub_ty, sub_bf)) = resolve_field_access(fty, name, ptr_size, named) {
                        return Some((offs.get(i).copied().unwrap_or(0) + sub_off, sub_ty, sub_bf));
                    }
                }
            }
            None
        }
        Type::Union(u) => {
            // All union members live at offset 0.
            for (fname, fty) in &u.fields {
                if fname == name {
                    return Some((0, fty.clone(), None));
                }
            }
            for (fname, fty) in &u.fields {
                if fname.is_empty() && matches!(fty, Type::Struct(_) | Type::Union(_)) {
                    if let Some(r) = resolve_field_access(fty, name, ptr_size, named) {
                        return Some(r);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Type equality for `_Generic` association matching. Aggregate pointees are
/// stored opaque in some contexts and fully resolved in others, so two
/// otherwise-identical `struct Foo *` can differ by field population; compare
/// named aggregates by name instead.
fn generic_type_eq(a: &Type, b: &Type) -> bool {
    match (a, b) {
        (Type::Pointer(x), Type::Pointer(y)) => generic_type_eq(x, y),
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

#[derive(Clone, Copy)]
enum BitOp { Clz, Ctz, Popcnt, Ffs, Clrsb, Parity }

/// Classify `__builtin_{clz,ctz,popcount,ffs}[l|ll]` into (kind, operand bits).
fn builtin_bit_op(name: &str) -> Option<(BitOp, u32)> {
    let (base, bits) = if let Some(b) = name.strip_suffix("ll") { (b, 64) }
        else if let Some(b) = name.strip_suffix('l') { (b, 64) }
        else { (name, 32) };
    let kind = match base {
        "__builtin_clz"      => BitOp::Clz,
        "__builtin_ctz"      => BitOp::Ctz,
        "__builtin_popcount" => BitOp::Popcnt,
        "__builtin_ffs"      => BitOp::Ffs,
        "__builtin_clrsb"    => BitOp::Clrsb,
        "__builtin_parity"   => BitOp::Parity,
        _ => return None,
    };
    Some((kind, bits))
}

/// Classify an atomic/sync read-modify-write builtin into its arithmetic op and
/// whether it returns the new value (vs the old). Returns `None` for names that
/// aren't of this family (or use an op we don't special-case, e.g. `nand`).
/// Map a `__sync_*`/`__atomic_*` builtin name to its width-generic base by
/// stripping a trailing `_1/_2/_4/_8/_16` size suffix. GCC exposes both the
/// type-generic form and these sized forms (QEMU's 128-bit host atomics use the
/// `_16` variant); both share one handler. Names without such a suffix (or that
/// aren't atomics) are returned unchanged.
fn sync_builtin_base(name: &str) -> &str {
    for w in ["_16", "_8", "_4", "_2", "_1"] {
        if let Some(base) = name.strip_suffix(w) {
            if base.starts_with("__sync_") || base.starts_with("__atomic_") {
                return base;
            }
        }
    }
    name
}

pub(crate) fn atomic_rmw_op(name: &str) -> Option<(BinOp, bool)> {
    let (op_name, ret_new) = if let Some(rest) = name.strip_prefix("__atomic_fetch_") {
        (rest, false)
    } else if let Some(rest) = name.strip_prefix("__atomic_").and_then(|r| r.strip_suffix("_fetch")) {
        (rest, true)
    } else if let Some(rest) = name.strip_prefix("__sync_fetch_and_") {
        (rest, false)
    } else if let Some(rest) = name.strip_prefix("__sync_").and_then(|r| r.strip_suffix("_and_fetch")) {
        (rest, true)
    } else {
        return None;
    };
    let op = match op_name {
        "add" => BinOp::Add,
        "sub" => BinOp::Sub,
        "or"  => BinOp::Or,
        "and" => BinOp::And,
        "xor" => BinOp::Xor,
        _ => return None,
    };
    Some((op, ret_new))
}


/// sic by-reference captures (sic.md §"Lambdas"): rewrite every bare use of
/// `name` in a lifted closure body to `*(__self->name)`, so reads see the live
/// value and `@mut` writes propagate to the captured variable. Does not descend
/// into a nested lambda's body (it has its own scope and captures).
fn rewrite_capture_ref(s: &mut ast::Stmt, name: &str, deref: bool) {
    use ast::Stmt::*;
    match s {
        Decl(d) => rewrite_capture_decl(d, name, deref),
        Expr(e, _) | GotoIndirect(e, _) => rewrite_capture_expr(e, name, deref),
        AddrLabels(_) => {}
        Block(ss, _) | Unsafe(ss, _) => { for x in ss { rewrite_capture_ref(x, name, deref); } }
        If { cond, then, else_, .. } => {
            rewrite_capture_expr(cond, name, deref);
            rewrite_capture_ref(then, name, deref);
            if let Some(e) = else_ { rewrite_capture_ref(e, name, deref); }
        }
        While { cond, body, .. } | DoWhile { body, cond, .. } => {
            rewrite_capture_expr(cond, name, deref);
            rewrite_capture_ref(body, name, deref);
        }
        For { init, cond, post, body, .. } => {
            if let Some(fi) = init {
                match fi {
                    ast::ForInit::Decl(d) => rewrite_capture_decl(d, name, deref),
                    ast::ForInit::Expr(e) => rewrite_capture_expr(e, name, deref),
                }
            }
            if let Some(c) = cond { rewrite_capture_expr(c, name, deref); }
            if let Some(p) = post { rewrite_capture_expr(p, name, deref); }
            rewrite_capture_ref(body, name, deref);
        }
        ForEach { iterable, body, .. } => {
            rewrite_capture_expr(iterable, name, deref);
            rewrite_capture_ref(body, name, deref);
        }
        Return(Some(e), _) | Delete(e, _) => rewrite_capture_expr(e, name, deref),
        Defer(b, _) | Label(_, b, _) | Default(b, _) => rewrite_capture_ref(b, name, deref),
        Case(e, b, _) => { rewrite_capture_expr(e, name, deref); rewrite_capture_ref(b, name, deref); }
        CaseRange(a, z, b, _) => {
            rewrite_capture_expr(a, name, deref); rewrite_capture_expr(z, name, deref); rewrite_capture_ref(b, name, deref);
        }
        Switch { val, body, .. } => { rewrite_capture_expr(val, name, deref); rewrite_capture_ref(body, name, deref); }
        Match { scrutinee, arms, .. } => {
            rewrite_capture_expr(scrutinee, name, deref);
            for a in arms { rewrite_capture_ref(&mut a.body, name, deref); }
        }
        Guard { cond, else_body, .. } => { rewrite_capture_expr(cond, name, deref); rewrite_capture_ref(else_body, name, deref); }
        Asm(a) => for o in a.outputs.iter_mut().chain(a.inputs.iter_mut()) { rewrite_capture_expr(&mut o.expr, name, deref); },
        Return(None, _) | Break(_) | Continue(_) | Fallthrough(_) | Goto(_, _) | Null(_) | Fence { .. } | UnknownType(..) => {}
    }
}

fn rewrite_capture_decl(d: &mut ast::Decl, name: &str, deref: bool) {
    if let ast::Decl::Var { declarators, .. } = d {
        for decl in declarators {
            if let Some(init) = &mut decl.init { rewrite_capture_init(init, name, deref); }
        }
    }
}

fn rewrite_capture_init(init: &mut ast::Initializer, name: &str, deref: bool) {
    match init {
        ast::Initializer::Expr(e) => rewrite_capture_expr(e, name, deref),
        ast::Initializer::List(items) => { for it in items { rewrite_capture_init(&mut it.init, name, deref); } }
    }
}

fn rewrite_capture_expr(e: &mut Expr, name: &str, deref: bool) {
    if let ExprKind::Ident(id) = &e.kind {
        if id == name {
            let sp = e.span.clone();
            // `__self->name`; for a by-reference (pointer) capture, dereference it.
            let field = Expr::new(ExprKind::Arrow {
                base: Box::new(Expr::new(ExprKind::Ident("__self".to_string()), sp.clone())),
                name: name.to_string(),
            }, sp.clone());
            *e = if deref {
                Expr::new(ExprKind::Unary { op: UnOpKind::Deref, expr: Box::new(field) }, sp)
            } else {
                field
            };
        }
        return;
    }
    match &mut e.kind {
        // A nested lambda has its own scope/captures — do not rewrite into it.
        ExprKind::Lambda { .. } => {}
        ExprKind::BinOp { lhs, rhs, .. } | ExprKind::Assign { lhs, rhs, .. }
        | ExprKind::Swap { lhs, rhs } | ExprKind::Comma(lhs, rhs) => {
            rewrite_capture_expr(lhs, name, deref); rewrite_capture_expr(rhs, name, deref);
        }
        ExprKind::Unary { expr, .. } | ExprKind::PreInc { expr, .. } | ExprKind::PostInc { expr, .. }
        | ExprKind::Cast { expr, .. } | ExprKind::SizeofExpr(expr) | ExprKind::AlignofExpr(expr)
        | ExprKind::Ref { expr, .. } | ExprKind::TypeId(expr) => rewrite_capture_expr(expr, name, deref),
        ExprKind::Field { base, .. } | ExprKind::Arrow { base, .. } | ExprKind::OptField { base, .. } =>
            rewrite_capture_expr(base, name, deref),
        ExprKind::Index { base, index } => { rewrite_capture_expr(base, name, deref); rewrite_capture_expr(index, name, deref); }
        ExprKind::Slice { base, lo, hi } => {
            rewrite_capture_expr(base, name, deref);
            if let Some(x) = lo { rewrite_capture_expr(x, name, deref); }
            if let Some(x) = hi { rewrite_capture_expr(x, name, deref); }
        }
        ExprKind::New { args, .. } | ExprKind::TupleExpr(args) => { for a in args { rewrite_capture_expr(a, name, deref); } }
        ExprKind::Ternary { cond, then, else_ } | ExprKind::ChooseExpr { cond, then, else_ } => {
            rewrite_capture_expr(cond, name, deref); rewrite_capture_expr(then, name, deref); rewrite_capture_expr(else_, name, deref);
        }
        ExprKind::Elvis { cond, else_ } => { rewrite_capture_expr(cond, name, deref); rewrite_capture_expr(else_, name, deref); }
        ExprKind::Call { func, args } => {
            rewrite_capture_expr(func, name, deref);
            for a in args { rewrite_capture_expr(a, name, deref); }
        }
        ExprKind::NamedArg { value, .. } => rewrite_capture_expr(value, name, deref),
        ExprKind::Match { scrutinee, arms } => {
            rewrite_capture_expr(scrutinee, name, deref);
            for a in arms { rewrite_capture_ref(&mut a.body, name, deref); }
        }
        ExprKind::Generic { controlling, assocs } => {
            rewrite_capture_expr(controlling, name, deref);
            for (_, x) in assocs { rewrite_capture_expr(x, name, deref); }
        }
        ExprKind::StmtExpr(ss) | ExprKind::Guard { body: ss, .. } => { for s in ss { rewrite_capture_ref(s, name, deref); } }
        ExprKind::CompoundLiteral { init, .. } => { for it in init { rewrite_capture_init(&mut it.init, name, deref); } }
        ExprKind::VaStart { list, last } => { rewrite_capture_expr(list, name, deref); rewrite_capture_expr(last, name, deref); }
        ExprKind::VaArg { list, .. } => rewrite_capture_expr(list, name, deref),
        ExprKind::VaEnd { list } => rewrite_capture_expr(list, name, deref),
        ExprKind::VaCopy { dst, src } => { rewrite_capture_expr(dst, name, deref); rewrite_capture_expr(src, name, deref); }
        _ => {}
    }
}

/// Whether `ty` is handled by one lock-free atomic instruction: a 1/2/4/8-byte
/// integer, `bool`, or a pointer (what the backend's atomic ops support). Wider
/// types (`__int128`, aggregates) take the builtins' plain fallback paths.
pub(crate) fn atomic_lock_free_type(ty: &Type, ptr_size: u32) -> bool {
    match ty {
        Type::Int { bits, .. } => matches!(bits, 8 | 16 | 32 | 64),
        Type::Bool => true,
        Type::Pointer(_) => ptr_size == 4 || ptr_size == 8,
        _ => false,
    }
}

/// A ternary arm that is a string literal (or a ternary of them).
fn is_string_lit_arm(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::StringLit(_) => true,
        ExprKind::Ternary { then, else_, .. } => is_string_lit_arm(then) && is_string_lit_arm(else_),
        _ => false,
    }
}

/// The type of `c ? a : b` when an arm is an array (and neither is a struct or
/// union): the arrays decay, so the result is a pointer to the element type —
/// except two arms of the SAME array type keep it, since that may be a GCC
/// `vector_size` value (sic's vectors are arrays); the value is then the
/// selected arm's address either way. `None` = no array arm.
pub(crate) fn ternary_array_result(tty: &Type, ety: &Type) -> Option<Type> {
    let agg = |t: &Type| matches!(t, Type::Struct(_) | Type::Union(_));
    if agg(tty) || agg(ety) { return None; }
    match (tty, ety) {
        (Type::Array { .. }, _) if tty == ety => Some(tty.clone()),
        (Type::Array { elem, .. }, _) | (_, Type::Array { elem, .. }) => Some(Type::Pointer(elem.clone())),
        _ => None,
    }
}

/// `e` can be evaluated twice with the same result and no side effects: names,
/// literals, member access, casts and arithmetic over those (no calls,
/// assignments or increments).
fn side_effect_free(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Ident(_) | ExprKind::IntLit(..) | ExprKind::UIntLit(..) | ExprKind::CharLit(_)
        | ExprKind::StringLit(_) | ExprKind::BoolLit(_) | ExprKind::FloatLit(_) | ExprKind::F80Lit(_)
        | ExprKind::DecimalLit(_) | ExprKind::EnumVariant { .. } => true,
        ExprKind::Field { base, .. } | ExprKind::Arrow { base, .. } => side_effect_free(base),
        ExprKind::Cast { expr, .. } => side_effect_free(expr),
        ExprKind::Unary { expr, .. } => side_effect_free(expr),
        ExprKind::BinOp { lhs, rhs, .. } | ExprKind::Index { base: lhs, index: rhs } =>
            side_effect_free(lhs) && side_effect_free(rhs),
        _ => false,
    }
}

/// An integer, `bool` or float type (a number a container element converts to).
fn is_number(t: &Type) -> bool {
    matches!(t, Type::Int { .. } | Type::Bool | Type::Float32 | Type::Float64 | Type::Float80)
}
