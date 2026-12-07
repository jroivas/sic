//! `.sir`: a [`sic_ir::Module`] serialized as CBOR (RFC 8949), the format
//! specified in sic/design/sir.md. A top-level map with string keys, arrays
//! below it; strings and types interned in tables; the core deterministic
//! encoding, so the same module always gives the same bytes.

use std::collections::HashMap;

use cbor2::Value;
use sic_ir::*;

/// The format version (`version`): a reader refuses any other.
pub const VERSION: u64 = 1;

/// CBOR's self-describe tag, the file's first three bytes (`d9 d9 f7`).
const SELF_DESCRIBE: u64 = 55799;

/// What a module was compiled for: its IR is target-shaped (offsets and sizes
/// are computed), so a reader for another target refuses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub triple: String,
    pub ptr_size: u32,
}

// ── Tag tables (sic/design/sir.md, appendix) ────────────────────────────────

const BINOPS: [BinOp; 20] = {
    use BinOp::*;
    [Add, Sub, Mul, SDiv, UDiv, SRem, URem, FAdd, FSub, FMul, FDiv, FRem, And, Or, Xor, Shl, AShr, LShr, Rotl, Rotr]
};
const UNOPS: [UnOp; 7] = {
    use UnOp::*;
    [Neg, FNeg, Not, BoolNot, Clz, Ctz, Popcnt]
};
const CMPOPS: [CmpOp; 16] = {
    use CmpOp::*;
    [IEq, INe, ISLt, ISLe, ISGt, ISGe, IULt, IULe, IUGt, IUGe, FOEq, FONe, FOLt, FOLe, FOGt, FOGe]
};
const FCMPS: [FCmp; 14] = {
    use FCmp::*;
    [Eq, Ne, Lt, Le, Gt, Ge, Ord, UEq, UNe, ULt, ULe, UGt, UGe, Uno]
};
const CASTOPS: [CastOp; 14] = {
    use CastOp::*;
    [SExt, ZExt, Trunc, IntToPtr, PtrToInt, BitCast, SIToFP, UIToFP, FPToSI, FPToUI, FPExt, FPTrunc, BoolToInt, Typed]
};
const ATOMICOPS: [AtomicOp; 6] = {
    use AtomicOp::*;
    [Add, Sub, And, Or, Xor, Xchg]
};
const LINKAGES: [Linkage; 5] = [Linkage::External, Linkage::Internal, Linkage::Private, Linkage::Import, Linkage::Weak];

/// Every `SimdOp`, in tag order; the ones with data carry a placeholder.
fn simd_ops() -> Vec<SimdOp> {
    use SimdOp::*;
    vec![
        Add, Sub, Mul, And, Or, Xor, AndNot, SAddSat, UAddSat, SSubSat, USubSat, SMin, SMax, UMin, UMax,
        AvgRound, SMulHi, UMulHi, MulHrs, FAdd, FSub, FMul, FDiv, FMin, FMax, AddPairwise, Abs, Neg, Not,
        Popcnt, FSqrt, FAbs, FNeg, FNearest, FFloor, FCeil, FTrunc, Shl, LShr, AShr, ICmp(CmpOp::IEq),
        FCmp(sic_ir::FCmp::Eq), SWidenLow, SWidenHigh, UWidenLow, UWidenHigh, SNarrow, UNarrow, SIToFP,
        FPToSI, FPromoteLow, FDemote, Shuffle(Box::new([0; 16])), Swizzle, Splat, Extract(0), Insert(0),
        Select, Bitcast, Fma, MoveMask, Const(Box::new([0; 16])),
    ]
}

fn tag_of<T: PartialEq>(table: &[T], v: &T) -> u64 {
    table.iter().position(|t| t == v).expect("every variant is in its tag table") as u64
}

// ── Writing ──────────────────────────────────────────────────────────────────

fn uint(v: u64) -> Value { Value::Integer(v.into()) }
fn int(v: i64) -> Value { Value::Integer(v.into()) }
fn arr(v: Vec<Value>) -> Value { Value::Array(v) }
fn opt(v: Option<Value>) -> Value { v.unwrap_or(Value::Null) }

fn funcref(f: FuncRef) -> Value {
    uint(f.index() as u64 * 2 + f.is_extern() as u64)
}

struct Writer {
    strings: Vec<Value>,
    string_ix: HashMap<String, u64>,
    types: Vec<Value>,
    type_ix: HashMap<Type, u64>,
}

impl Writer {
    fn s(&mut self, s: &str) -> Value {
        if let Some(&i) = self.string_ix.get(s) { return uint(i); }
        let i = self.strings.len() as u64;
        self.strings.push(Value::Text(s.to_string()));
        self.string_ix.insert(s.to_string(), i);
        uint(i)
    }

    fn opt_s(&mut self, s: &Option<String>) -> Value {
        match s { Some(s) => self.s(s), None => Value::Null }
    }

    fn strs<'a>(&mut self, v: impl IntoIterator<Item = &'a String>) -> Value {
        arr(v.into_iter().map(|s| self.s(s)).collect())
    }

    fn str_pairs(&mut self, v: &[(String, String)]) -> Value {
        arr(v.iter().map(|(a, b)| arr(vec![self.s(a), self.s(b)])).collect())
    }

    /// The type's index; its components are numbered first.
    fn ty(&mut self, t: &Type) -> Value {
        if let Some(&i) = self.type_ix.get(t) { return uint(i); }
        let entry = match t {
            Type::Void => arr(vec![uint(0)]),
            Type::Bool => arr(vec![uint(1)]),
            Type::Int { bits, signed } => arr(vec![uint(2), uint(*bits as u64), Value::Bool(*signed)]),
            Type::Float32 => arr(vec![uint(3)]),
            Type::Float64 => arr(vec![uint(4)]),
            Type::Float80 => arr(vec![uint(5)]),
            Type::Pointer(p) => { let p = self.ty(p); arr(vec![uint(6), p]) }
            Type::Array { elem, len } => { let e = self.ty(elem); arr(vec![uint(7), e, uint(*len as u64)]) }
            Type::Struct(st) => {
                let name = self.opt_s(&st.name);
                let fields = self.fields(&st.fields);
                arr(vec![
                    uint(8), name, opt(st.pack_limit.map(|v| uint(v as u64))), fields, Value::Bool(st.packed),
                    arr(st.bitfields.iter().map(|b| opt(b.map(|v| uint(v as u64)))).collect()),
                    arr(st.field_aligns.iter().map(|b| opt(b.map(|v| uint(v as u64)))).collect()),
                    arr(st.field_packed.iter().map(|b| Value::Bool(*b)).collect()),
                    opt(st.min_align.map(|v| uint(v as u64))),
                    opt(st.layout_order.as_ref().map(|o| arr(o.iter().map(|&i| uint(i as u64)).collect()))),
                ])
            }
            Type::Union(un) => {
                let name = self.opt_s(&un.name);
                let fields = self.fields(&un.fields);
                arr(vec![
                    uint(9), name, opt(un.pack_limit.map(|v| uint(v as u64))), fields,
                    arr(un.field_aligns.iter().map(|b| opt(b.map(|v| uint(v as u64)))).collect()),
                    arr(un.field_packed.iter().map(|b| Value::Bool(*b)).collect()),
                    Value::Bool(un.packed), opt(un.min_align.map(|v| uint(v as u64))),
                ])
            }
            Type::Function(ft) => {
                let ret = self.ty(&ft.ret);
                let params = arr(ft.params.iter().map(|p| self.ty(p)).collect());
                let cc = match ft.cc { CallConv::SysV => 0, CallConv::Win64 => 1 };
                arr(vec![uint(10), ret, params, Value::Bool(ft.variadic), uint(cc)])
            }
        };
        let i = self.types.len() as u64;
        self.types.push(entry);
        self.type_ix.insert(t.clone(), i);
        uint(i)
    }

    fn fields(&mut self, f: &[(String, Type)]) -> Value {
        arr(f.iter().map(|(n, t)| { let n = self.s(n); let t = self.ty(t); arr(vec![n, t]) }).collect())
    }

    fn fn_ty(&mut self, ft: &FunctionType) -> Value {
        self.ty(&Type::Function(Box::new(ft.clone())))
    }

    fn val(&mut self, v: &Val) -> Value {
        match v {
            Val::Local(id) => uint(id.0 as u64),
            Val::Global(g) => arr(vec![uint(1), uint(g.0 as u64)]),
            Val::Func(f) => arr(vec![uint(2), funcref(*f)]),
            Val::Const(c) => { let c = self.constant(c); arr(vec![uint(3), c]) }
        }
    }

    fn vals(&mut self, v: &[Val]) -> Value { arr(v.iter().map(|x| self.val(x)).collect()) }

    fn constant(&mut self, c: &Constant) -> Value {
        match c {
            Constant::Int(v) => arr(vec![uint(0), int(*v)]),
            Constant::UInt(v) => arr(vec![uint(1), uint(*v)]),
            Constant::Float(v) => arr(vec![uint(2), uint(v.to_bits())]),
            Constant::Bool(b) => arr(vec![uint(3), Value::Bool(*b)]),
            Constant::Null => arr(vec![uint(4)]),
            Constant::Undef => arr(vec![uint(5)]),
            Constant::Bytes(b) => arr(vec![uint(6), Value::Bytes(b.clone())]),
            Constant::Zeroinit => arr(vec![uint(7)]),
            Constant::GlobalAddr(g) => arr(vec![uint(8), uint(g.0 as u64)]),
            Constant::Aggregate { bytes, relocs } => arr(vec![
                uint(9), Value::Bytes(bytes.clone()),
                arr(relocs.iter().map(|(off, t)| arr(vec![uint(*off as u64), match t {
                    RelocTarget::Global(g, add) => arr(vec![uint(0), uint(g.0 as u64), int(*add)]),
                    RelocTarget::Func(f) => arr(vec![uint(1), funcref(*f)]),
                }])).collect()),
            ]),
            Constant::F80(x) => arr(vec![uint(10), Value::Bytes(x.to_vec())]),
        }
    }

    fn simd_op(&mut self, op: &SimdOp) -> Value {
        let table = simd_ops();
        let tag = table.iter().position(|t| std::mem::discriminant(t) == std::mem::discriminant(op))
            .expect("every SIMD op is in its tag table") as u64;
        match op {
            SimdOp::ICmp(c) => arr(vec![uint(tag), uint(tag_of(&CMPOPS, c))]),
            SimdOp::FCmp(c) => arr(vec![uint(tag), uint(tag_of(&FCMPS, c))]),
            SimdOp::Shuffle(b) | SimdOp::Const(b) => arr(vec![uint(tag), Value::Bytes(b.to_vec())]),
            SimdOp::Extract(n) | SimdOp::Insert(n) => arr(vec![uint(tag), uint(*n as u64)]),
            _ => uint(tag),
        }
    }

    fn instr(&mut self, i: &Instr) -> Value {
        let d = |id: &ValId| uint(id.0 as u64);
        let v = match i {
            Instr::Alloca { dest, ty, align } => vec![uint(0), d(dest), self.ty(ty), opt(align.map(|a| uint(a as u64)))],
            Instr::Load { dest, ptr, ty } => vec![uint(1), d(dest), self.val(ptr), self.ty(ty)],
            Instr::LoadReadonly { dest, ptr, ty } => vec![uint(2), d(dest), self.val(ptr), self.ty(ty)],
            Instr::Store { val, ptr } => vec![uint(3), self.val(val), self.val(ptr)],
            Instr::VolatileLoad { dest, ptr, ty } => vec![uint(4), d(dest), self.val(ptr), self.ty(ty)],
            Instr::VolatileStore { val, ptr } => vec![uint(5), self.val(val), self.val(ptr)],
            Instr::BinOp { dest, op, lhs, rhs, ty } =>
                vec![uint(6), d(dest), uint(tag_of(&BINOPS, op)), self.val(lhs), self.val(rhs), self.ty(ty)],
            Instr::UnaryOp { dest, op, val, ty } => vec![uint(7), d(dest), uint(tag_of(&UNOPS, op)), self.val(val), self.ty(ty)],
            Instr::Cast { dest, op, val, to_ty } => vec![uint(8), d(dest), uint(tag_of(&CASTOPS, op)), self.val(val), self.ty(to_ty)],
            Instr::Cmp { dest, op, lhs, rhs, ty } =>
                vec![uint(9), d(dest), uint(tag_of(&CMPOPS, op)), self.val(lhs), self.val(rhs), self.ty(ty)],
            Instr::Call { dest, func, args, ret_ty } =>
                vec![uint(10), opt(dest.as_ref().map(d)), funcref(*func), self.vals(args), self.ty(ret_ty)],
            Instr::CallIndirect { dest, fptr, args, ret_ty, func_ty } => vec![
                uint(11), opt(dest.as_ref().map(d)), self.val(fptr), self.vals(args), self.ty(ret_ty), self.fn_ty(func_ty)],
            Instr::GetFieldPtr { dest, base, field_idx, struct_name, byte_offset, result_ty } => vec![
                uint(12), d(dest), self.val(base), uint(*field_idx as u64), self.opt_s(struct_name),
                uint(*byte_offset), self.ty(result_ty)],
            Instr::GetElemPtr { dest, base, index, elem_size, result_ty } => vec![
                uint(13), d(dest), self.val(base), self.val(index), uint(*elem_size), self.ty(result_ty)],
            Instr::PtrOffset { dest, base, offset } => vec![uint(14), d(dest), self.val(base), self.val(offset)],
            Instr::Select { dest, cond, on_true, on_false, ty } => vec![
                uint(15), d(dest), self.val(cond), self.val(on_true), self.val(on_false), self.ty(ty)],
            Instr::VecMoveMask { dest, val, ty } => vec![uint(16), d(dest), self.val(val), self.ty(ty)],
            Instr::Simd { dest, op, args, arg_ty, ty } => vec![
                uint(17), d(dest), self.simd_op(op), self.vals(args), self.ty(arg_ty), self.ty(ty)],
            Instr::MemCopy { dst, src, size, align } => vec![uint(18), self.val(dst), self.val(src), uint(*size), uint(*align)],
            Instr::MemSet { dst, val, size, align } => vec![uint(19), self.val(dst), self.val(val), uint(*size), uint(*align)],
            Instr::VlaAlloc { dest, size, calloc } => vec![uint(20), d(dest), self.val(size), funcref(*calloc)],
            Instr::VlaFree { alloc, ptr, free } => vec![uint(21), d(alloc), self.val(ptr), funcref(*free)],
            Instr::DynAlloca { dest, size, malloc } => vec![uint(22), d(dest), self.val(size), funcref(*malloc)],
            Instr::InlineAsm { template, constraints, outputs, args, at } => {
                let t = self.s(template);
                let c = self.s(constraints);
                let o = arr(outputs.iter().map(|(v, ty)| arr(vec![self.val(v), self.ty(ty)])).collect());
                let a = arr(args.iter().map(|a| {
                    let e = a.elem.as_ref().map(|e| self.ty(e));
                    arr(vec![self.val(&a.val), self.ty(&a.ty), opt(e)])
                }).collect());
                vec![uint(23), t, c, o, a, self.s(at)]
            }
            Instr::BSwap { dest, val, ty } => vec![uint(24), d(dest), self.val(val), self.ty(ty)],
            Instr::AtomicLoad { dest, ptr, ty } => vec![uint(25), d(dest), self.val(ptr), self.ty(ty)],
            Instr::AtomicStore { ptr, val, ty } => vec![uint(26), self.val(ptr), self.val(val), self.ty(ty)],
            Instr::Fence => vec![uint(27)],
            Instr::AtomicRmw { dest, op, ptr, val, ty } => vec![
                uint(28), d(dest), uint(tag_of(&ATOMICOPS, op)), self.val(ptr), self.val(val), self.ty(ty)],
            Instr::AtomicCas { dest, ptr, expected, desired, ty } => vec![
                uint(29), d(dest), self.val(ptr), self.val(expected), self.val(desired), self.ty(ty)],
            Instr::VaStart { list_ptr } => vec![uint(30), self.val(list_ptr)],
            Instr::VaArg { dest, list_ptr, ty } => vec![uint(31), d(dest), self.val(list_ptr), self.ty(ty)],
            Instr::VaEnd { list_ptr } => vec![uint(32), self.val(list_ptr)],
            Instr::ReturnAddress { dest } => vec![uint(33), d(dest)],
            Instr::FrameAddress { dest } => vec![uint(34), d(dest)],
            Instr::SrcLine(l) => vec![uint(35), uint(*l as u64)],
            Instr::DbgVar { name, ty, slot, is_param } => vec![uint(36), self.s(name), self.ty(ty), d(slot), Value::Bool(*is_param)],
        };
        arr(v)
    }

    fn terminator(&mut self, t: &Terminator) -> Value {
        arr(match t {
            Terminator::Ret(v) => { let v = v.as_ref().map(|v| self.val(v)); vec![uint(0), opt(v)] }
            Terminator::Jump(b) => vec![uint(1), uint(b.0 as u64)],
            Terminator::CondJump { cond, then_bb, else_bb } => vec![uint(2), self.val(cond), uint(then_bb.0 as u64), uint(else_bb.0 as u64)],
            Terminator::Switch { val, default, arms } => vec![
                uint(3), self.val(val), uint(default.0 as u64),
                arr(arms.iter().map(|(v, b)| arr(vec![int(*v), uint(b.0 as u64)])).collect())],
            Terminator::Unreachable => vec![uint(4)],
        })
    }

    fn global(&mut self, g: &Global) -> Value {
        let name = self.s(&g.name);
        let ty = self.ty(&g.ty);
        let init = g.init.as_ref().map(|c| self.constant(c));
        arr(vec![name, ty, opt(init), uint(tag_of(&LINKAGES, &g.linkage)), Value::Bool(g.constant),
            opt(g.align.map(|a| uint(a as u64))), Value::Bool(g.thread_local)])
    }

    fn function(&mut self, f: &Function) -> Value {
        let name = self.s(&f.name);
        let sig = self.fn_ty(&f.sig);
        let params = arr(f.params.iter().map(|p| { let n = self.s(&p.name); let t = self.ty(&p.ty); arr(vec![n, t]) }).collect());
        let blocks = arr(f.blocks.iter().map(|b| {
            let label = self.opt_s(&b.label);
            let instrs = arr(b.instrs.iter().map(|i| self.instr(i)).collect());
            let term = self.terminator(&b.terminator);
            arr(vec![uint(b.id.0 as u64), label, instrs, term])
        }).collect());
        let ctor = f.constructor.map(|c| match c {
            RunAt::Startup(p) => arr(vec![uint(0), int(p as i64)]),
            RunAt::Exit(p) => arr(vec![uint(1), int(p as i64)]),
        });
        let (nv, nb) = f.next_ids();
        arr(vec![name, sig, params, blocks, uint(tag_of(&LINKAGES, &f.linkage)), opt(ctor),
            Value::Bool(f.noinline), Value::Bool(f.always_inline),
            arr(f.volatile_slots.iter().map(|s| uint(s.0 as u64)).collect()), uint(nv as u64), uint(nb as u64)])
    }
}

/// A set's strings in byte order: written sorted, so hash order never shows.
fn sorted(set: &sic_ir::fast_hash::HashSet<String>) -> Vec<&String> {
    let mut v: Vec<&String> = set.iter().collect();
    v.sort();
    v
}

/// `m` as `.sir` bytes, for `target`. `producer` names what wrote it.
pub fn write(m: &Module, target: &Target, producer: &str) -> Vec<u8> {
    let mut w = Writer { strings: Vec::new(), string_ix: HashMap::new(), types: Vec::new(), type_ix: HashMap::new() };
    // (key, value, required): built in the numbering order of the design.
    let mut e: Vec<(&str, Value, bool)> = Vec::new();
    let name = w.s(&m.name);
    e.push(("name", name, true));
    let v = arr(m.globals.iter().map(|g| w.global(g)).collect());
    e.push(("globals", v, true));
    let v = arr(m.functions.iter().map(|f| w.function(f)).collect());
    e.push(("functions", v, true));
    let v = arr(m.externs.iter().map(|x| { let n = w.s(&x.name); let s = w.fn_ty(&x.sig); arr(vec![n, s]) }).collect());
    e.push(("externs", v, true));
    let v = arr(m.type_defs.iter().map(|(n, t)| { let n = w.s(n); let t = w.ty(t); arr(vec![n, t]) }).collect());
    e.push(("type_defs", v, false));
    let v = w.str_pairs(&m.sic_type_aliases);
    e.push(("sic_type_aliases", v, false));
    let v = w.opt_s(&m.source_file);
    e.push(("source_file", v, false));
    let v = w.opt_s(&m.producer);
    e.push(("module_producer", v, false));
    let v = w.opt_s(&m.sic_module);
    e.push(("sic_module", v, false));
    let v = w.strs(&m.imported_links);
    e.push(("imported_links", v, false));
    let v = w.strs(&m.float_vararg_externs);
    e.push(("float_vararg_externs", v, false));
    let v = w.strs(&m.file_asm);
    e.push(("file_asm", v, false));
    let v = w.strs(&m.weak_externs);
    e.push(("weak_externs", v, false));
    let v = w.strs(sorted(&m.hidden_symbols));
    e.push(("hidden_symbols", v, false));
    let v = w.strs(sorted(&m.visible_symbols));
    e.push(("visible_symbols", v, false));
    let v = w.str_pairs(&m.asm_text_helpers);
    e.push(("asm_text_helpers", v, false));
    let v = arr(m.asm_deferred.iter().map(|a| {
        let h = w.s(&a.helper);
        let f = w.opt_s(&a.file);
        arr(vec![h, uint(a.first_imm as u64), arr(a.int_only.iter().map(|b| Value::Bool(*b)).collect()), f,
            uint(a.line as u64), uint(a.col as u64)])
    }).collect());
    e.push(("asm_deferred", v, false));
    let v = w.str_pairs(&m.data_sections);
    e.push(("data_sections", v, false));
    let v = w.str_pairs(&m.fn_sections);
    e.push(("fn_sections", v, false));
    let v = w.strs(&m.noreturn);
    e.push(("noreturn", v, false));
    let v = arr(m.debug_types.iter().map(|(n, t)| { let n = w.s(n); let t = w.ty(t); arr(vec![n, t]) }).collect());
    e.push(("debug_types", v, false));
    let v = w.strs(&m.no_stack_protector);
    e.push(("no_stack_protector", v, false));
    let v = arr(m.patchable_entry.iter().map(|(n, a, b)| arr(vec![w.s(n), uint(*a as u64), uint(*b as u64)])).collect());
    e.push(("patchable_entry", v, false));
    let v = w.str_pairs(&m.fn_targets);
    e.push(("fn_targets", v, false));
    let v = w.strs(&m.used_functions);
    e.push(("used_functions", v, false));
    let v = arr(m.sic_enum_exports.iter().map(|(n, vs)| {
        let n = w.s(n);
        arr(vec![n, arr(vs.iter().map(|(v, x)| arr(vec![w.s(v), int(*x)])).collect())])
    }).collect());
    e.push(("sic_enum_exports", v, false));
    let v = arr(m.sic_tagenum_exports.iter().map(|(n, vs)| {
        let n = w.s(n);
        arr(vec![n, arr(vs.iter().map(|(v, tag, p)| {
            let v = w.s(v);
            let p = p.as_ref().map(|t| w.ty(t));
            arr(vec![v, int(*tag), opt(p)])
        }).collect())])
    }).collect());
    e.push(("sic_tagenum_exports", v, false));
    let v = w.strs(&m.sic_generic_fn_exports);
    e.push(("sic_generic_fn_exports", v, false));
    let v = w.str_pairs(&m.sic_struct_ctors);
    e.push(("sic_struct_ctors", v, false));
    let v = w.str_pairs(&m.sic_struct_dtors);
    e.push(("sic_struct_dtors", v, false));
    let v = arr(m.sic_struct_owned.iter().map(|(n, fs)| { let n = w.s(n); arr(vec![n, w.strs(fs)]) }).collect());
    e.push(("sic_struct_owned", v, false));
    let v = arr(m.sic_struct_methods.iter().map(|(a, b, c)| arr(vec![w.s(a), w.s(b), w.s(c)])).collect());
    e.push(("sic_struct_methods", v, false));
    let v = w.strs(&m.sic_module_deps);
    e.push(("sic_module_deps", v, false));
    let v = arr(m.sic_fn_defaults.iter().map(|(n, ps, ds)| {
        let n = w.s(n);
        arr(vec![n, w.strs(ps), arr(ds.iter().map(|d| opt(d.map(int))).collect())])
    }).collect());
    e.push(("sic_fn_defaults", v, false));

    e.push(("format", Value::Text("sir".into()), true));
    e.push(("version", uint(VERSION), true));
    e.push(("producer", Value::Text(producer.to_string()), true));
    e.push(("target", Value::Text(target.triple.clone()), true));
    e.push(("ptr_size", uint(target.ptr_size as u64), true));
    e.push(("strings", Value::Array(std::mem::take(&mut w.strings)), true));
    e.push(("types", Value::Array(std::mem::take(&mut w.types)), true));

    // Optional keys are left out when empty; the rest in the deterministic
    // order, by their encoded bytes.
    let mut entries: Vec<(Vec<u8>, Value, Value)> = e.into_iter()
        .filter(|(_, v, req)| *req || !matches!(v, Value::Null) && !matches!(v, Value::Array(a) if a.is_empty()))
        .map(|(k, v, _)| {
            let key = Value::Text(k.to_string());
            (cbor2::to_vec(&key).expect("a text key encodes"), key, v)
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let map = Value::Map(entries.into_iter().map(|(_, k, v)| (k, v)).collect());
    cbor2::to_vec(&Value::Tag(SELF_DESCRIBE, Box::new(map))).expect("the module encodes")
}

// ── Reading ──────────────────────────────────────────────────────────────────

type R<T> = Result<T, String>;

fn u(v: &Value) -> R<u64> {
    match v {
        Value::Integer(i) => u64::try_from(*i).map_err(|_| format!("expected an unsigned integer, got {:?}", v)),
        _ => Err(format!("expected an unsigned integer, got {:?}", v)),
    }
}
fn u32_(v: &Value) -> R<u32> { u32::try_from(u(v)?).map_err(|_| "integer out of range".to_string()) }
fn i(v: &Value) -> R<i64> {
    match v {
        Value::Integer(i) => i64::try_from(*i).map_err(|_| format!("expected an integer, got {:?}", v)),
        _ => Err(format!("expected an integer, got {:?}", v)),
    }
}
fn b(v: &Value) -> R<bool> {
    match v { Value::Bool(b) => Ok(*b), _ => Err(format!("expected a bool, got {:?}", v)) }
}
fn a(v: &Value) -> R<&[Value]> {
    match v { Value::Array(a) => Ok(a), _ => Err(format!("expected an array, got {:?}", v)) }
}
fn bytes(v: &Value) -> R<&[u8]> {
    match v { Value::Bytes(b) => Ok(b), _ => Err(format!("expected bytes, got {:?}", v)) }
}
fn text(v: &Value) -> R<&str> {
    match v { Value::Text(t) => Ok(t), _ => Err(format!("expected text, got {:?}", v)) }
}
/// `v` or `null`.
fn o<T>(v: &Value, f: impl FnOnce(&Value) -> R<T>) -> R<Option<T>> {
    if matches!(v, Value::Null) { Ok(None) } else { f(v).map(Some) }
}
/// Element `n` of array `v`.
fn at(v: &[Value], n: usize) -> R<&Value> {
    v.get(n).ok_or_else(|| format!("array too short: no element {}", n))
}
fn from_table<T: Copy>(table: &[T], v: &Value, what: &str) -> R<T> {
    let n = u(v)?;
    table.get(n as usize).copied().ok_or_else(|| format!("unknown {} tag {}", what, n))
}
fn funcref_(v: &Value) -> R<FuncRef> {
    let n = u(v)?;
    let idx = (n / 2) as usize;
    Ok(if n % 2 == 1 { FuncRef::extern_(idx) } else { FuncRef::defined(idx) })
}

struct Reader {
    strings: Vec<String>,
    types: Vec<Type>,
}

impl Reader {
    fn s(&self, v: &Value) -> R<String> {
        let n = u(v)? as usize;
        self.strings.get(n).cloned().ok_or_else(|| format!("string index {} out of range", n))
    }
    fn ty(&self, v: &Value) -> R<Type> {
        let n = u(v)? as usize;
        self.types.get(n).cloned().ok_or_else(|| format!("type index {} out of range", n))
    }
    fn fn_ty(&self, v: &Value) -> R<FunctionType> {
        match self.ty(v)? { Type::Function(f) => Ok(*f), t => Err(format!("expected a function type, got {}", t)) }
    }
    fn strs(&self, v: &Value) -> R<Vec<String>> { a(v)?.iter().map(|x| self.s(x)).collect() }
    fn str_pairs(&self, v: &Value) -> R<Vec<(String, String)>> {
        a(v)?.iter().map(|p| { let p = a(p)?; Ok((self.s(at(p, 0)?)?, self.s(at(p, 1)?)?)) }).collect()
    }
    fn fields(&self, v: &Value) -> R<Vec<(String, Type)>> {
        a(v)?.iter().map(|p| { let p = a(p)?; Ok((self.s(at(p, 0)?)?, self.ty(at(p, 1)?)?)) }).collect()
    }

    /// A type-table entry; it refers only to earlier entries.
    fn type_entry(&self, v: &Value) -> R<Type> {
        let e = a(v)?;
        let opt_u32 = |x: &Value| o(x, u32_);
        Ok(match u(at(e, 0)?)? {
            0 => Type::Void,
            1 => Type::Bool,
            2 => Type::Int { bits: u32_(at(e, 1)?)?, signed: b(at(e, 2)?)? },
            3 => Type::Float32,
            4 => Type::Float64,
            5 => Type::Float80,
            6 => Type::Pointer(Box::new(self.ty(at(e, 1)?)?)),
            7 => Type::Array { elem: Box::new(self.ty(at(e, 1)?)?), len: u(at(e, 2)?)? as usize },
            8 => Type::Struct(StructType {
                name: o(at(e, 1)?, |x| self.s(x))?,
                pack_limit: opt_u32(at(e, 2)?)?,
                fields: self.fields(at(e, 3)?)?,
                packed: b(at(e, 4)?)?,
                bitfields: a(at(e, 5)?)?.iter().map(opt_u32).collect::<R<_>>()?,
                field_aligns: a(at(e, 6)?)?.iter().map(opt_u32).collect::<R<_>>()?,
                field_packed: a(at(e, 7)?)?.iter().map(b).collect::<R<_>>()?,
                min_align: opt_u32(at(e, 8)?)?,
                layout_order: o(at(e, 9)?, |x| a(x)?.iter().map(|i| u(i).map(|i| i as usize)).collect())?,
            }),
            9 => Type::Union(UnionType {
                name: o(at(e, 1)?, |x| self.s(x))?,
                pack_limit: opt_u32(at(e, 2)?)?,
                fields: self.fields(at(e, 3)?)?,
                field_aligns: a(at(e, 4)?)?.iter().map(opt_u32).collect::<R<_>>()?,
                field_packed: a(at(e, 5)?)?.iter().map(b).collect::<R<_>>()?,
                packed: b(at(e, 6)?)?,
                min_align: opt_u32(at(e, 7)?)?,
            }),
            10 => Type::Function(Box::new(FunctionType {
                ret: self.ty(at(e, 1)?)?,
                params: a(at(e, 2)?)?.iter().map(|p| self.ty(p)).collect::<R<_>>()?,
                variadic: b(at(e, 3)?)?,
                cc: match u(at(e, 4)?)? { 0 => CallConv::SysV, 1 => CallConv::Win64, n => return Err(format!("unknown calling convention {}", n)) },
            })),
            n => return Err(format!("unknown type tag {}", n)),
        })
    }

    fn val(&self, v: &Value) -> R<Val> {
        if let Value::Integer(_) = v { return Ok(Val::Local(ValId(u32_(v)?))); }
        let e = a(v)?;
        Ok(match u(at(e, 0)?)? {
            1 => Val::Global(GlobalRef(u32_(at(e, 1)?)?)),
            2 => Val::Func(funcref_(at(e, 1)?)?),
            3 => Val::Const(self.constant(at(e, 1)?)?),
            n => return Err(format!("unknown value tag {}", n)),
        })
    }
    fn vals(&self, v: &Value) -> R<Vec<Val>> { a(v)?.iter().map(|x| self.val(x)).collect() }

    fn constant(&self, v: &Value) -> R<Constant> {
        let e = a(v)?;
        Ok(match u(at(e, 0)?)? {
            0 => Constant::Int(i(at(e, 1)?)?),
            1 => Constant::UInt(u(at(e, 1)?)?),
            2 => Constant::Float(f64::from_bits(u(at(e, 1)?)?)),
            3 => Constant::Bool(b(at(e, 1)?)?),
            4 => Constant::Null,
            5 => Constant::Undef,
            6 => Constant::Bytes(bytes(at(e, 1)?)?.to_vec()),
            7 => Constant::Zeroinit,
            8 => Constant::GlobalAddr(GlobalRef(u32_(at(e, 1)?)?)),
            10 => Constant::F80(bytes(at(e, 1)?)?.try_into().map_err(|_| "an f80 constant is not 10 bytes".to_string())?),
            9 => Constant::Aggregate {
                bytes: bytes(at(e, 1)?)?.to_vec(),
                relocs: a(at(e, 2)?)?.iter().map(|r| {
                    let r = a(r)?;
                    let t = a(at(r, 1)?)?;
                    let target = match u(at(t, 0)?)? {
                        0 => RelocTarget::Global(GlobalRef(u32_(at(t, 1)?)?), i(at(t, 2)?)?),
                        1 => RelocTarget::Func(funcref_(at(t, 1)?)?),
                        n => return Err(format!("unknown relocation tag {}", n)),
                    };
                    Ok((u(at(r, 0)?)? as usize, target))
                }).collect::<R<_>>()?,
            },
            n => return Err(format!("unknown constant tag {}", n)),
        })
    }

    fn simd_op(&self, v: &Value) -> R<SimdOp> {
        let (tag, data) = match v {
            Value::Array(e) => (u(at(e, 0)?)?, Some(at(e, 1)?)),
            _ => (u(v)?, None),
        };
        let op = simd_ops().into_iter().nth(tag as usize).ok_or_else(|| format!("unknown SIMD op tag {}", tag))?;
        let need = || data.ok_or_else(|| format!("SIMD op {} needs its data", tag));
        let b16 = |v: &Value| -> R<Box<[u8; 16]>> {
            let b = bytes(v)?;
            Ok(Box::new(b.try_into().map_err(|_| "a shuffle needs 16 bytes".to_string())?))
        };
        Ok(match op {
            SimdOp::ICmp(_) => SimdOp::ICmp(from_table(&CMPOPS, need()?, "comparison")?),
            SimdOp::FCmp(_) => SimdOp::FCmp(from_table(&FCMPS, need()?, "float comparison")?),
            SimdOp::Shuffle(_) => SimdOp::Shuffle(b16(need()?)?),
            SimdOp::Const(_) => SimdOp::Const(b16(need()?)?),
            SimdOp::Extract(_) => SimdOp::Extract(u8::try_from(u(need()?)?).map_err(|_| "lane out of range")?),
            SimdOp::Insert(_) => SimdOp::Insert(u8::try_from(u(need()?)?).map_err(|_| "lane out of range")?),
            op => op,
        })
    }

    fn instr(&self, v: &Value) -> R<Instr> {
        let e = a(v)?;
        let f = |n: usize| at(e, n);
        let d = |n: usize| -> R<ValId> { Ok(ValId(u32_(at(e, n)?)?)) };
        let val = |n: usize| self.val(at(e, n)?);
        let ty = |n: usize| self.ty(at(e, n)?);
        Ok(match u(f(0)?)? {
            0 => Instr::Alloca { dest: d(1)?, ty: ty(2)?, align: o(f(3)?, u32_)? },
            1 => Instr::Load { dest: d(1)?, ptr: val(2)?, ty: ty(3)? },
            2 => Instr::LoadReadonly { dest: d(1)?, ptr: val(2)?, ty: ty(3)? },
            3 => Instr::Store { val: val(1)?, ptr: val(2)? },
            4 => Instr::VolatileLoad { dest: d(1)?, ptr: val(2)?, ty: ty(3)? },
            5 => Instr::VolatileStore { val: val(1)?, ptr: val(2)? },
            6 => Instr::BinOp { dest: d(1)?, op: from_table(&BINOPS, f(2)?, "binary op")?, lhs: val(3)?, rhs: val(4)?, ty: ty(5)? },
            7 => Instr::UnaryOp { dest: d(1)?, op: from_table(&UNOPS, f(2)?, "unary op")?, val: val(3)?, ty: ty(4)? },
            8 => Instr::Cast { dest: d(1)?, op: from_table(&CASTOPS, f(2)?, "cast")?, val: val(3)?, to_ty: ty(4)? },
            9 => Instr::Cmp { dest: d(1)?, op: from_table(&CMPOPS, f(2)?, "comparison")?, lhs: val(3)?, rhs: val(4)?, ty: ty(5)? },
            10 => Instr::Call { dest: o(f(1)?, |x| u32_(x).map(ValId))?, func: funcref_(f(2)?)?, args: self.vals(f(3)?)?, ret_ty: ty(4)? },
            11 => Instr::CallIndirect {
                dest: o(f(1)?, |x| u32_(x).map(ValId))?, fptr: val(2)?, args: self.vals(f(3)?)?, ret_ty: ty(4)?,
                func_ty: Box::new(self.fn_ty(f(5)?)?),
            },
            12 => Instr::GetFieldPtr {
                dest: d(1)?, base: val(2)?, field_idx: u(f(3)?)? as usize, struct_name: o(f(4)?, |x| self.s(x))?,
                byte_offset: u(f(5)?)?, result_ty: ty(6)?,
            },
            13 => Instr::GetElemPtr { dest: d(1)?, base: val(2)?, index: val(3)?, elem_size: u(f(4)?)?, result_ty: ty(5)? },
            14 => Instr::PtrOffset { dest: d(1)?, base: val(2)?, offset: val(3)? },
            15 => Instr::Select { dest: d(1)?, cond: val(2)?, on_true: val(3)?, on_false: val(4)?, ty: ty(5)? },
            16 => Instr::VecMoveMask { dest: d(1)?, val: val(2)?, ty: ty(3)? },
            17 => Instr::Simd { dest: d(1)?, op: self.simd_op(f(2)?)?, args: self.vals(f(3)?)?, arg_ty: ty(4)?, ty: ty(5)? },
            18 => Instr::MemCopy { dst: val(1)?, src: val(2)?, size: u(f(3)?)?, align: u(f(4)?)? },
            19 => Instr::MemSet { dst: val(1)?, val: val(2)?, size: u(f(3)?)?, align: u(f(4)?)? },
            20 => Instr::VlaAlloc { dest: d(1)?, size: val(2)?, calloc: funcref_(f(3)?)? },
            21 => Instr::VlaFree { alloc: d(1)?, ptr: val(2)?, free: funcref_(f(3)?)? },
            22 => Instr::DynAlloca { dest: d(1)?, size: val(2)?, malloc: funcref_(f(3)?)? },
            23 => Instr::InlineAsm {
                template: self.s(f(1)?)?,
                constraints: self.s(f(2)?)?,
                outputs: a(f(3)?)?.iter().map(|p| { let p = a(p)?; Ok((self.val(at(p, 0)?)?, self.ty(at(p, 1)?)?)) }).collect::<R<_>>()?,
                args: a(f(4)?)?.iter().map(|p| {
                    let p = a(p)?;
                    Ok(AsmArg { val: self.val(at(p, 0)?)?, ty: self.ty(at(p, 1)?)?, elem: o(at(p, 2)?, |x| self.ty(x))? })
                }).collect::<R<_>>()?,
                at: self.s(f(5)?)?,
            },
            24 => Instr::BSwap { dest: d(1)?, val: val(2)?, ty: ty(3)? },
            25 => Instr::AtomicLoad { dest: d(1)?, ptr: val(2)?, ty: ty(3)? },
            26 => Instr::AtomicStore { ptr: val(1)?, val: val(2)?, ty: ty(3)? },
            27 => Instr::Fence,
            28 => Instr::AtomicRmw { dest: d(1)?, op: from_table(&ATOMICOPS, f(2)?, "atomic op")?, ptr: val(3)?, val: val(4)?, ty: ty(5)? },
            29 => Instr::AtomicCas { dest: d(1)?, ptr: val(2)?, expected: val(3)?, desired: val(4)?, ty: ty(5)? },
            30 => Instr::VaStart { list_ptr: val(1)? },
            31 => Instr::VaArg { dest: d(1)?, list_ptr: val(2)?, ty: ty(3)? },
            32 => Instr::VaEnd { list_ptr: val(1)? },
            33 => Instr::ReturnAddress { dest: d(1)? },
            34 => Instr::FrameAddress { dest: d(1)? },
            35 => Instr::SrcLine(u32_(f(1)?)?),
            36 => Instr::DbgVar { name: self.s(f(1)?)?, ty: ty(2)?, slot: d(3)?, is_param: b(f(4)?)? },
            n => return Err(format!("unknown instruction tag {}", n)),
        })
    }

    fn terminator(&self, v: &Value) -> R<Terminator> {
        let e = a(v)?;
        let blk = |n: usize| -> R<BlockId> { Ok(BlockId(u32_(at(e, n)?)?)) };
        Ok(match u(at(e, 0)?)? {
            0 => Terminator::Ret(o(at(e, 1)?, |x| self.val(x))?),
            1 => Terminator::Jump(blk(1)?),
            2 => Terminator::CondJump { cond: self.val(at(e, 1)?)?, then_bb: blk(2)?, else_bb: blk(3)? },
            3 => Terminator::Switch {
                val: self.val(at(e, 1)?)?,
                default: blk(2)?,
                arms: a(at(e, 3)?)?.iter().map(|p| { let p = a(p)?; Ok((i(at(p, 0)?)?, BlockId(u32_(at(p, 1)?)?))) }).collect::<R<_>>()?,
            },
            4 => Terminator::Unreachable,
            n => return Err(format!("unknown terminator tag {}", n)),
        })
    }

    fn global(&self, v: &Value) -> R<Global> {
        let e = a(v)?;
        Ok(Global {
            name: self.s(at(e, 0)?)?,
            ty: self.ty(at(e, 1)?)?,
            init: o(at(e, 2)?, |x| self.constant(x))?,
            linkage: from_table(&LINKAGES, at(e, 3)?, "linkage")?,
            constant: b(at(e, 4)?)?,
            align: o(at(e, 5)?, u32_)?,
            thread_local: b(at(e, 6)?)?,
        })
    }

    fn function(&self, v: &Value) -> R<Function> {
        let e = a(v)?;
        let params = a(at(e, 2)?)?.iter().map(|p| {
            let p = a(p)?;
            Ok(Param { name: self.s(at(p, 0)?)?, ty: self.ty(at(p, 1)?)? })
        }).collect::<R<_>>()?;
        let mut f = Function::new(self.s(at(e, 0)?)?, self.fn_ty(at(e, 1)?)?, params,
            from_table(&LINKAGES, at(e, 4)?, "linkage")?);
        for blk in a(at(e, 3)?)? {
            let bl = a(blk)?;
            f.blocks.push(BasicBlock {
                id: BlockId(u32_(at(bl, 0)?)?),
                label: o(at(bl, 1)?, |x| self.s(x))?,
                instrs: a(at(bl, 2)?)?.iter().map(|x| self.instr(x)).collect::<R<_>>()?,
                terminator: self.terminator(at(bl, 3)?)?,
            });
        }
        f.constructor = o(at(e, 5)?, |x| {
            let c = a(x)?;
            let prio = i32::try_from(i(at(c, 1)?)?).map_err(|_| "priority out of range".to_string())?;
            match u(at(c, 0)?)? { 0 => Ok(RunAt::Startup(prio)), 1 => Ok(RunAt::Exit(prio)), n => Err(format!("unknown constructor kind {}", n)) }
        })?;
        f.noinline = b(at(e, 6)?)?;
        f.always_inline = b(at(e, 7)?)?;
        f.volatile_slots = a(at(e, 8)?)?.iter().map(|x| u32_(x).map(ValId)).collect::<R<_>>()?;
        f.set_next_ids(u32_(at(e, 9)?)?, u32_(at(e, 10)?)?);
        Ok(f)
    }
}

/// The type table of `.sir` bytes, in the file's order, and the target it is
/// for: the SIC compiler's checks compare what it computes per type (layouts,
/// ABI classes) with sic-ir's, by index.
pub fn types(data: &[u8]) -> R<(Vec<Type>, Target)> {
    let top: Value = cbor2::from_slice(data).map_err(|e| format!("not CBOR: {}", e))?;
    let Value::Tag(SELF_DESCRIBE, m) = top else { return Err("not a .sir file: no self-describe tag".into()) };
    let Value::Map(map) = *m else { return Err("not a .sir file: no top-level map".into()) };
    let get = |key: &str| map.iter().find(|(k, _)| text(k).ok() == Some(key)).map(|(_, v)| v)
        .ok_or_else(|| format!("missing key `{}`", key));
    let mut r = Reader { strings: Vec::new(), types: Vec::new() };
    r.strings = a(get("strings")?)?.iter().map(|s| text(s).map(str::to_string)).collect::<R<_>>()?;
    for t in a(get("types")?)? {
        let t = r.type_entry(t)?;
        r.types.push(t);
    }
    let target = Target { triple: text(get("target")?)?.to_string(), ptr_size: u32_(get("ptr_size")?)? };
    Ok((r.types, target))
}

/// Read `.sir` bytes written for `target`.
pub fn read(data: &[u8], target: &Target) -> R<Module> {
    let top: Value = cbor2::from_slice(data).map_err(|e| format!("not CBOR: {}", e))?;
    let map = match top {
        Value::Tag(SELF_DESCRIBE, m) => match *m { Value::Map(m) => m, _ => return Err("not a .sir file: no top-level map".into()) },
        _ => return Err("not a .sir file: no self-describe tag".into()),
    };
    let mut keys: HashMap<&str, &Value> = HashMap::new();
    for (k, v) in &map {
        let k = text(k).map_err(|_| "a top-level key is not text".to_string())?;
        if keys.insert(k, v).is_some() { return Err(format!("key `{}` twice", k)); }
    }
    let req = |k: &str| keys.get(k).copied().ok_or_else(|| format!("missing key `{}`", k));
    if text(req("format")?)? != "sir" { return Err("not a .sir file (`format` is not \"sir\")".into()); }
    let version = u(req("version")?)?;
    if version != VERSION { return Err(format!(".sir version {}, this sic reads version {}", version, VERSION)); }
    if let Some(r) = keys.get("requires") {
        if let Some(k) = a(r)?.first() {
            return Err(format!("the file requires `{}`, which this sic does not know", text(k)?));
        }
    }
    let triple = text(req("target")?)?;
    let ptr_size = u32_(req("ptr_size")?)?;
    if triple != target.triple || ptr_size != target.ptr_size {
        return Err(format!("the IR is for {} ({}-byte pointers), not {} ({}-byte pointers)",
            triple, ptr_size, target.triple, target.ptr_size));
    }

    let mut r = Reader { strings: Vec::new(), types: Vec::new() };
    r.strings = a(req("strings")?)?.iter().map(|s| text(s).map(str::to_string)).collect::<R<_>>()?;
    for t in a(req("types")?)? {
        let t = r.type_entry(t)?;
        r.types.push(t);
    }
    let empty = Value::Array(Vec::new());
    let get = |k: &str| keys.get(k).copied().unwrap_or(&empty);
    let opt_s = |k: &str| keys.get(k).map(|v| r.s(v)).transpose();

    let mut m = Module::new(r.s(req("name")?)?);
    m.globals = a(req("globals")?)?.iter().map(|g| r.global(g)).collect::<R<_>>()?;
    m.functions = a(req("functions")?)?.iter().map(|f| r.function(f)).collect::<R<_>>()?;
    m.externs = a(req("externs")?)?.iter().map(|x| {
        let x = a(x)?;
        Ok(ExternFunc { name: r.s(at(x, 0)?)?, sig: r.fn_ty(at(x, 1)?)? })
    }).collect::<R<_>>()?;
    m.type_defs = r.fields(get("type_defs"))?;
    m.sic_type_aliases = r.str_pairs(get("sic_type_aliases"))?;
    m.source_file = opt_s("source_file")?;
    m.producer = opt_s("module_producer")?;
    m.sic_module = opt_s("sic_module")?;
    m.imported_links = r.strs(get("imported_links"))?;
    m.float_vararg_externs = r.strs(get("float_vararg_externs"))?;
    m.file_asm = r.strs(get("file_asm"))?;
    m.weak_externs = r.strs(get("weak_externs"))?;
    m.hidden_symbols = r.strs(get("hidden_symbols"))?.into_iter().collect();
    m.visible_symbols = r.strs(get("visible_symbols"))?.into_iter().collect();
    m.asm_text_helpers = r.str_pairs(get("asm_text_helpers"))?;
    m.asm_deferred = a(get("asm_deferred"))?.iter().map(|x| {
        let x = a(x)?;
        Ok(AsmDeferred {
            helper: r.s(at(x, 0)?)?,
            first_imm: u(at(x, 1)?)? as usize,
            int_only: a(at(x, 2)?)?.iter().map(b).collect::<R<_>>()?,
            file: o(at(x, 3)?, |v| r.s(v))?,
            line: u32_(at(x, 4)?)?,
            col: u32_(at(x, 5)?)?,
        })
    }).collect::<R<_>>()?;
    m.data_sections = r.str_pairs(get("data_sections"))?;
    m.fn_sections = r.str_pairs(get("fn_sections"))?;
    m.noreturn = r.strs(get("noreturn"))?;
    m.debug_types = r.fields(get("debug_types"))?;
    m.no_stack_protector = r.strs(get("no_stack_protector"))?;
    m.patchable_entry = a(get("patchable_entry"))?.iter().map(|x| {
        let x = a(x)?;
        Ok((r.s(at(x, 0)?)?, u32_(at(x, 1)?)?, u32_(at(x, 2)?)?))
    }).collect::<R<_>>()?;
    m.fn_targets = r.str_pairs(get("fn_targets"))?;
    m.used_functions = r.strs(get("used_functions"))?;
    m.sic_enum_exports = a(get("sic_enum_exports"))?.iter().map(|x| {
        let x = a(x)?;
        let vs = a(at(x, 1)?)?.iter().map(|v| { let v = a(v)?; Ok((r.s(at(v, 0)?)?, i(at(v, 1)?)?)) }).collect::<R<_>>()?;
        Ok((r.s(at(x, 0)?)?, vs))
    }).collect::<R<_>>()?;
    m.sic_tagenum_exports = a(get("sic_tagenum_exports"))?.iter().map(|x| {
        let x = a(x)?;
        let vs = a(at(x, 1)?)?.iter().map(|v| {
            let v = a(v)?;
            Ok((r.s(at(v, 0)?)?, i(at(v, 1)?)?, o(at(v, 2)?, |t| r.ty(t))?))
        }).collect::<R<_>>()?;
        Ok((r.s(at(x, 0)?)?, vs))
    }).collect::<R<_>>()?;
    m.sic_generic_fn_exports = r.strs(get("sic_generic_fn_exports"))?;
    m.sic_struct_ctors = r.str_pairs(get("sic_struct_ctors"))?;
    m.sic_struct_dtors = r.str_pairs(get("sic_struct_dtors"))?;
    m.sic_struct_owned = a(get("sic_struct_owned"))?.iter().map(|x| {
        let x = a(x)?;
        Ok((r.s(at(x, 0)?)?, r.strs(at(x, 1)?)?))
    }).collect::<R<_>>()?;
    m.sic_struct_methods = a(get("sic_struct_methods"))?.iter().map(|x| {
        let x = a(x)?;
        Ok((r.s(at(x, 0)?)?, r.s(at(x, 1)?)?, r.s(at(x, 2)?)?))
    }).collect::<R<_>>()?;
    m.sic_module_deps = r.strs(get("sic_module_deps"))?;
    m.sic_fn_defaults = a(get("sic_fn_defaults"))?.iter().map(|x| {
        let x = a(x)?;
        let ds = a(at(x, 2)?)?.iter().map(|d| o(d, i)).collect::<R<_>>()?;
        Ok((r.s(at(x, 0)?)?, r.strs(at(x, 1)?)?, ds))
    }).collect::<R<_>>()?;
    Ok(m)
}

mod dump;
pub use dump::dump;

#[cfg(test)]
mod tests;
