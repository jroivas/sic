//! Every variant through `.sir` and back, the encoding against `cbor2`'s
//! canonical one, and the extensibility rules (sic/design/sir.md, Tests).

use super::*;

fn target() -> Target { Target { triple: "x86_64-unknown-linux-gnu".into(), ptr_size: 8 } }

fn st(name: &str) -> Type {
    let mut s = StructType::plain(Some(name.into()), vec![("a".into(), Type::i32()), ("b".into(), Type::ptr(Type::i8()))], false);
    s.pack_limit = Some(4);
    s.bitfields = vec![Some(3), None];
    s.field_aligns = vec![None, Some(16)];
    s.field_packed = vec![true, false];
    s.min_align = Some(32);
    s.layout_order = Some(vec![1, 0]);
    Type::Struct(s)
}

/// A module using every instruction, terminator, type, constant, operator and
/// metadata field.
fn every_variant() -> Module {
    let mut m = Module::new("everything".into());
    let fty = FunctionType { ret: Type::i32(), params: vec![Type::i64(), Type::Float80], variadic: true, cc: CallConv::Win64 };
    let un = Type::Union(UnionType {
        name: Some("u".into()), pack_limit: Some(2), fields: vec![("x".into(), Type::Float32), ("y".into(), Type::Float64)],
        field_aligns: vec![Some(8), None], field_packed: vec![false, true], packed: true, min_align: Some(8),
    });
    let types = [Type::Void, Type::Bool, Type::u16(), Type::Float32, Type::Float64, Type::Float80,
        Type::ptr(st("s")), Type::Array { elem: Box::new(un.clone()), len: 7 }, Type::Function(Box::new(fty.clone()))];
    let g = m.add_global(Global { name: "g".into(), ty: st("s"), init: Some(Constant::Aggregate {
        bytes: vec![1, 2, 3, 0, 0, 0, 0, 0], relocs: vec![(0, RelocTarget::Global(GlobalRef(0), -8)), (8, RelocTarget::Func(FuncRef::extern_(0)))] }),
        linkage: Linkage::Weak, constant: true, align: Some(64), thread_local: true });
    for (i, c) in [Constant::Int(-5), Constant::UInt(u64::MAX), Constant::Float(-0.0), Constant::Float(f64::from_bits(0x7ff8_0000_dead_beef)),
        Constant::Bool(true), Constant::Null, Constant::Undef, Constant::Bytes(b"hi\0".to_vec()), Constant::Zeroinit,
        Constant::GlobalAddr(g), Constant::F80(sic_ir::f80::parse("0.1L").unwrap())].into_iter().enumerate() {
        m.add_global(Global { name: format!("c{}", i), ty: Type::i64(), init: Some(c), linkage: Linkage::Internal,
            constant: false, align: None, thread_local: false });
    }
    let ext = m.add_extern(ExternFunc { name: "ext".into(), sig: fty.clone() });

    let mut f = Function::new("f".into(), fty.clone(), vec![Param { name: "p".into(), ty: Type::i64() }], Linkage::Private);
    f.constructor = Some(RunAt::Exit(101));
    f.noinline = true;
    f.always_inline = true;
    let v = |n: u32| Val::Local(ValId(n));
    let k = |n: i64| Val::Const(Constant::Int(n));
    let mut instrs = vec![
        Instr::Alloca { dest: ValId(1), ty: un.clone(), align: Some(16) },
        Instr::Load { dest: ValId(2), ptr: v(1), ty: Type::i32() },
        Instr::LoadReadonly { dest: ValId(3), ptr: Val::Global(g), ty: Type::u64() },
        Instr::Store { val: k(3), ptr: v(1) },
        Instr::VolatileLoad { dest: ValId(4), ptr: v(1), ty: Type::i8() },
        Instr::VolatileStore { val: Val::Func(ext), ptr: v(1) },
        Instr::Call { dest: Some(ValId(5)), func: ext, args: vec![k(1), v(2)], ret_ty: Type::i32() },
        Instr::Call { dest: None, func: FuncRef::defined(0), args: vec![], ret_ty: Type::Void },
        Instr::CallIndirect { dest: Some(ValId(6)), fptr: v(2), args: vec![v(3)], ret_ty: Type::i32(), func_ty: Box::new(fty.clone()) },
        Instr::GetFieldPtr { dest: ValId(7), base: v(1), field_idx: 1, struct_name: Some("s".into()), byte_offset: 8, result_ty: Type::ptr(Type::i8()) },
        Instr::GetFieldPtr { dest: ValId(8), base: v(1), field_idx: 0, struct_name: None, byte_offset: 0, result_ty: Type::ptr(Type::i32()) },
        Instr::GetElemPtr { dest: ValId(9), base: v(1), index: v(2), elem_size: 4, result_ty: Type::ptr(Type::i32()) },
        Instr::PtrOffset { dest: ValId(10), base: v(1), offset: k(-16) },
        Instr::Select { dest: ValId(11), cond: Val::Const(Constant::Bool(false)), on_true: v(2), on_false: k(0), ty: Type::i32() },
        Instr::VecMoveMask { dest: ValId(12), val: v(2), ty: Type::Array { elem: Box::new(Type::u8()), len: 16 } },
        Instr::MemCopy { dst: v(1), src: Val::Global(g), size: 24, align: 8 },
        Instr::MemSet { dst: v(1), val: k(0), size: 24, align: 8 },
        Instr::VlaAlloc { dest: ValId(13), size: v(2), calloc: ext },
        Instr::VlaFree { alloc: ValId(13), ptr: v(13), free: ext },
        Instr::DynAlloca { dest: ValId(14), size: k(64), malloc: ext },
        Instr::InlineAsm { template: "mov $1, $0".into(), constraints: "=r,r".into(), outputs: vec![(v(1), Type::i32())],
            args: vec![AsmArg { val: v(2), ty: Type::i32(), elem: None }, AsmArg { val: v(1), ty: Type::ptr(Type::i32()), elem: Some(Type::i32()) }],
            at: "a.c:1:2".into() },
        Instr::BSwap { dest: ValId(15), val: v(2), ty: Type::u32() },
        Instr::AtomicLoad { dest: ValId(16), ptr: v(1), ty: Type::i64() },
        Instr::AtomicStore { ptr: v(1), val: k(1), ty: Type::i64() },
        Instr::Fence,
        Instr::AtomicCas { dest: ValId(17), ptr: v(1), expected: k(0), desired: k(1), ty: Type::i64() },
        Instr::VaStart { list_ptr: v(1) },
        Instr::VaArg { dest: ValId(18), list_ptr: v(1), ty: Type::Float64 },
        Instr::VaEnd { list_ptr: v(1) },
        Instr::ReturnAddress { dest: ValId(19) },
        Instr::FrameAddress { dest: ValId(20) },
        Instr::SrcLine(42),
        Instr::DbgVar { name: "p".into(), ty: Type::i64(), slot: ValId(1), is_param: true },
    ];
    let mut n = 100;
    for op in BINOPS { n += 1; instrs.push(Instr::BinOp { dest: ValId(n), op, lhs: v(2), rhs: k(1), ty: Type::i32() }); }
    for op in UNOPS { n += 1; instrs.push(Instr::UnaryOp { dest: ValId(n), op, val: v(2), ty: Type::i32() }); }
    for op in CASTOPS { n += 1; instrs.push(Instr::Cast { dest: ValId(n), op, val: v(2), to_ty: Type::i64() }); }
    for op in CMPOPS { n += 1; instrs.push(Instr::Cmp { dest: ValId(n), op, lhs: v(2), rhs: k(1), ty: Type::i32() }); }
    for op in ATOMICOPS { n += 1; instrs.push(Instr::AtomicRmw { dest: ValId(n), op, ptr: v(1), val: k(1), ty: Type::i32() }); }
    let v16 = Type::Array { elem: Box::new(Type::i8()), len: 16 };
    let mut simd = simd_ops();
    simd.extend(CMPOPS.iter().map(|c| SimdOp::ICmp(*c)));
    simd.extend(FCMPS.iter().map(|c| SimdOp::FCmp(*c)));
    simd.push(SimdOp::Shuffle(Box::new([7; 16])));
    simd.push(SimdOp::Const(Box::new(core::array::from_fn(|i| i as u8))));
    simd.push(SimdOp::Extract(15));
    simd.push(SimdOp::Insert(3));
    for op in simd { n += 1; instrs.push(Instr::Simd { dest: ValId(n), op, args: vec![v(2), v(3)], arg_ty: v16.clone(), ty: v16.clone() }); }
    for t in &types { n += 1; instrs.push(Instr::Alloca { dest: ValId(n), ty: t.clone(), align: None }); }
    let terms = [Terminator::Ret(Some(k(0))), Terminator::Ret(None), Terminator::Jump(BlockId(0)),
        Terminator::CondJump { cond: v(11), then_bb: BlockId(1), else_bb: BlockId(2) },
        Terminator::Switch { val: v(2), default: BlockId(0), arms: vec![(-1, BlockId(1)), (i64::MAX, BlockId(2))] },
        Terminator::Unreachable];
    for (i, t) in terms.into_iter().enumerate() {
        let id = f.alloc_block();
        let mut b = BasicBlock::new(id);
        if i == 0 { b.instrs = std::mem::take(&mut instrs); }
        if i == 1 { b.label = Some("out".into()); }
        b.terminator = t;
        f.blocks.push(b);
    }
    for _ in 0..=n { f.alloc_val(); }
    f.volatile_slots = vec![ValId(1)];
    m.add_function(f);

    m.type_defs = vec![("s".into(), st("s")), ("u".into(), un)];
    m.sic_type_aliases = vec![("P".into(), "geo::Point".into())];
    m.source_file = Some("a.sic".into());
    m.producer = Some("sic test".into());
    m.sic_module = Some("geo".into());
    m.imported_links = vec!["-lm".into()];
    m.float_vararg_externs = vec!["printf".into()];
    m.file_asm = vec![".globl x".into()];
    m.weak_externs = vec!["w".into()];
    m.hidden_symbols = ["h2", "h1", "h3"].iter().map(|s| s.to_string()).collect();
    m.visible_symbols = ["v"].iter().map(|s| s.to_string()).collect();
    m.asm_text_helpers = vec![("helper".into(), "ret".into())];
    m.asm_deferred = vec![AsmDeferred { helper: "helper".into(), first_imm: 2, int_only: vec![true, false], file: Some("a.c".into()), line: 3, col: 4 },
        AsmDeferred { helper: "h2".into(), first_imm: 0, int_only: vec![], file: None, line: 0, col: 0 }];
    m.data_sections = vec![("g".into(), ".data.x".into())];
    m.fn_sections = vec![("f".into(), ".text.y".into())];
    m.noreturn = vec!["abort".into()];
    m.debug_types = vec![("s".into(), st("s"))];
    m.no_stack_protector = vec!["f".into()];
    m.patchable_entry = vec![("f".into(), 16, 4)];
    m.fn_targets = vec![("f".into(), "avx2".into())];
    m.used_functions = vec!["f".into()];
    m.sic_enum_exports = vec![("Color".into(), vec![("Red".into(), 0), ("Blue".into(), -2)])];
    m.sic_tagenum_exports = vec![("Opt".into(), vec![("Some".into(), 0, Some(Type::i32())), ("None".into(), 1, None)])];
    m.sic_generic_fn_exports = vec!["T id<T>(T x) { return x; }".into()];
    m.sic_struct_ctors = vec![("S".into(), "S$ctor".into())];
    m.sic_struct_dtors = vec![("S".into(), "S$dtor".into())];
    m.sic_struct_owned = vec![("S".into(), vec!["a".into(), "b".into()])];
    m.sic_struct_methods = vec![("S".into(), "len".into(), "S$len".into())];
    m.sic_module_deps = vec!["std".into()];
    m.sic_fn_defaults = vec![("f".into(), vec!["a".into(), "b".into()], vec![None, Some(-5)])];
    m
}

/// `{:?}` of a module, with its two sets sorted (their order is a hash's).
fn debug_text(m: &Module) -> String {
    let mut m = m.clone();
    let sorted = |s: &sic_ir::fast_hash::HashSet<String>| { let mut v: Vec<_> = s.iter().cloned().collect(); v.sort(); v };
    let (h, vi) = (sorted(&m.hidden_symbols), sorted(&m.visible_symbols));
    m.hidden_symbols.clear();
    m.visible_symbols.clear();
    format!("{:?} {:?} {:?} {:?}", m, h, vi, m.functions.iter().map(|f| f.next_ids()).collect::<Vec<_>>())
}

#[test]
fn every_variant_round_trips() {
    let m = every_variant();
    let bytes = write(&m, &target(), "test");
    let back = read(&bytes, &target()).expect("reads back");
    assert_eq!(debug_text(&back), debug_text(&m), "the module read back differs");
    assert_eq!(write(&back, &target(), "test"), bytes, "writing it again gives other bytes");
    // The file the SIC reader and writer are tested with (sic/tests/ir).
    if let Ok(path) = std::env::var("SIC_SIR_EVERY_VARIANT") {
        std::fs::write(&path, &bytes).expect("writes the file");
    }
}

#[test]
fn the_encoding_is_cbor2s_deterministic_one() {
    let bytes = write(&every_variant(), &target(), "test");
    assert_eq!(&bytes[..3], &[0xd9, 0xd9, 0xf7], "the self-describe tag starts the file");
    cbor2::validate_slice(&bytes).expect("well-formed CBOR");
    let v: Value = cbor2::from_slice(&bytes).unwrap();
    assert_eq!(cbor2::to_canonical_vec(&v).unwrap(), bytes, "not the core deterministic encoding");
}

#[test]
fn an_empty_module_round_trips() {
    let m = Module::new("empty".into());
    let bytes = write(&m, &target(), "test");
    let back = read(&bytes, &target()).unwrap();
    assert_eq!(debug_text(&back), debug_text(&m));
}

/// The top-level map of `m`'s file, to edit.
fn top(m: &Module) -> Vec<(Value, Value)> {
    match cbor2::from_slice::<Value>(&write(m, &target(), "test")).unwrap() {
        Value::Tag(_, m) => match *m { Value::Map(m) => m, _ => unreachable!() },
        _ => unreachable!(),
    }
}

fn file(map: Vec<(Value, Value)>) -> Vec<u8> {
    cbor2::to_vec(&Value::Tag(SELF_DESCRIBE, Box::new(Value::Map(map)))).unwrap()
}

fn key(k: &str) -> Value { Value::Text(k.into()) }

#[test]
fn an_unknown_key_is_skipped() {
    let m = every_variant();
    let mut map = top(&m);
    map.push((key("a_hint_from_the_future"), Value::Array(vec![uint(1)])));
    let back = read(&file(map), &target()).expect("an unknown key is skipped");
    assert_eq!(debug_text(&back), debug_text(&m));
}

#[test]
fn what_a_reader_must_not_ignore_is_refused() {
    let m = every_variant();
    // A key named in `requires`.
    let mut map = top(&m);
    map.push((key("requires"), Value::Array(vec![key("attrs2")])));
    map.push((key("attrs2"), Value::Array(vec![])));
    assert!(read(&file(map), &target()).unwrap_err().contains("attrs2"));
    // A replaced key: `functions2` and no `functions` is not a module without code.
    let mut map = top(&m);
    for (k, _) in map.iter_mut() { if *k == key("functions") { *k = key("functions2"); } }
    assert!(read(&file(map), &target()).unwrap_err().contains("missing key `functions`"));
    // Another version.
    let mut map = top(&m);
    for (k, v) in map.iter_mut() { if *k == key("version") { *v = uint(2); } }
    assert!(read(&file(map), &target()).unwrap_err().contains("version 2"));
    // An unknown instruction tag.
    let mut map = top(&m);
    for (k, v) in map.iter_mut() {
        if *k == key("functions") {
            let Value::Array(fs) = v else { unreachable!() };
            let Value::Array(f) = &mut fs[0] else { unreachable!() };
            let Value::Array(bs) = &mut f[3] else { unreachable!() };
            let Value::Array(b0) = &mut bs[0] else { unreachable!() };
            let Value::Array(is) = &mut b0[2] else { unreachable!() };
            is[0] = Value::Array(vec![uint(999)]);
        }
    }
    assert!(read(&file(map), &target()).unwrap_err().contains("unknown instruction tag 999"));
    // Another target.
    let other = Target { triple: "i386-unknown-linux-gnu".into(), ptr_size: 4 };
    assert!(read(&write(&m, &target(), "test"), &other).unwrap_err().contains("i386"));
}

#[test]
fn the_dump_names_every_instruction() {
    let text = crate::dump(&write(&every_variant(), &target(), "test")).unwrap();
    let comments: Vec<&str> = text.lines().filter_map(|l| l.split_once("  # ").map(|(_, c)| c)).collect();
    for (name, _) in crate::dump::INSTRS.iter().chain(&crate::dump::TERMS) {
        assert!(comments.iter().any(|c| c.split(' ').any(|w| w == *name)), "{} is not in the dump", name);
    }
    for c in &comments {
        assert!(!c.contains('?') && !c.contains("unknown tag"), "unresolved: {}", c);
    }
}
