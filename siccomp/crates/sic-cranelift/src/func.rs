use sic_ir::fast_hash::HashMap;
use cranelift_codegen::ir::{self as cir, InstBuilder, MemFlagsData};
use cranelift_codegen::ir::types as ct;
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use cranelift_module::{FuncId, DataId, Module};
use cranelift_object::ObjectModule;
use sic_ir::*;
use super::types::{cl_type, ptr_cl, vector_clty};
use super::{build_cl_sig, va_named_reg_counts, VA_GP_REGS, VA_FP_REGS};

/// Runtime handles for a variadic function's System V register save area, used
/// by `va_start`/`va_arg`. See `compile_function`'s prologue.
#[derive(Clone, Copy)]
struct VaInfo {
    /// Pointer to the 176-byte register save area (48B GP + 128B XMM).
    reg_save: cir::Value,
    /// Pointer to the captured stack overflow area.
    overflow: cir::Value,
    /// Initial `gp_offset`: named GP args * 8.
    gp_start: u32,
    /// Initial `fp_offset`: 48 + named FP args * 16.
    fp_start: u32,
    /// Microsoft x64 (`ms_abi`): `va_list` is a `char *`, `reg_save` its start
    /// (the first variadic home slot).
    ms: bool,
}

/// The module's `long double` helpers (sic_ir::f80), when it uses any.
#[derive(Clone, Copy)]
pub struct F80Fns { pub load: FuncId, pub store: FuncId, pub st0: FuncId, pub ret: FuncId }

/// [`F80Fns`] imported into the function being compiled.
#[derive(Clone, Copy)]
struct F80Refs { load: cir::FuncRef, store: cir::FuncRef, st0: cir::FuncRef, ret: cir::FuncRef }

impl F80Refs {
    /// Read the x87 value at `addr` as a double.
    fn load(&self, b: &mut FunctionBuilder<'_>, addr: cir::Value) -> cir::Value {
        let c = b.ins().call(self.load, &[addr]);
        b.inst_results(c)[0]
    }
    /// Write double `v` (any float/int value is converted first) at `addr` in x87 format.
    fn store(&self, b: &mut FunctionBuilder<'_>, addr: cir::Value, v: cir::Value, ptr_ty: cir::Type) {
        let v = coerce(v, ct::F64, b, ptr_ty);
        b.ins().call(self.store, &[addr, v]);
    }
    /// Pop the `st(0)` result of the call just made, as a double.
    fn st0(&self, b: &mut FunctionBuilder<'_>) -> cir::Value {
        let c = b.ins().call(self.st0, &[]);
        b.inst_results(c)[0]
    }
}

/// The largest VLA kept on the stack (see `Instr::VlaAlloc`).
const VLA_SLOT: u32 = 512;

/// The fixed stack slot of the VLA allocated as `id`.
fn vla_slot(id: ValId, slot_map: &mut HashMap<u32, cir::StackSlot>, b: &mut FunctionBuilder<'_>) -> cir::StackSlot {
    *slot_map.entry(id.0).or_insert_with(|| b.create_sized_stack_slot(
        cir::StackSlotData::new(cir::StackSlotKind::ExplicitSlot, VLA_SLOT, 4)))
}

/// A 16-byte, 16-aligned stack temporary for one x87 value.
fn f80_temp(b: &mut FunctionBuilder<'_>, ptr_ty: cir::Type) -> cir::Value {
    let slot = b.create_sized_stack_slot(cir::StackSlotData::new(cir::StackSlotKind::ExplicitSlot, 16, 4));
    b.ins().stack_addr(ptr_ty, slot, 0)
}

fn is_f80(vty: &HashMap<u32, Type>, v: &Val) -> bool {
    matches!(v, Val::Const(Constant::F80(_)))
        || matches!(v, Val::Local(id) if vty.get(&id.0) == Some(&Type::Float80))
}

/// A store writes a `long double` when the value is one (a `long double`
/// constant too), or when a float constant goes through a `long double *`.
fn is_f80_store(vty: &HashMap<u32, Type>, val: &Val, ptr: &Val) -> bool {
    if is_f80(vty, val) { return true; }
    let to_f80 = matches!(ptr, Val::Local(id)
        if matches!(vty.get(&id.0), Some(Type::Pointer(t)) if **t == Type::Float80));
    to_f80 && matches!(val, Val::Const(Constant::Float(_)))
}

/// A source variable's debug info collected during codegen: its name, IR type,
/// the Cranelift stack slot it lives in, and whether it is a formal parameter.
// Fields are currently unread: Cranelift 0.132 dropped the `CompiledCode` frame-size
// / stack-slot-offset accessors used to emit per-variable DWARF locations. Kept for
// the planned rewiring through `value_labels_ranges`.
#[allow(dead_code)]
pub struct VarDbg {
    pub name: String,
    pub ty: sic_ir::Type,
    pub slot: cir::StackSlot,
    pub is_param: bool,
}

pub fn compile_function(
    f: &Function,
    module_ir: &sic_ir::Module,
    obj_module: &mut ObjectModule,
    func_ids: &HashMap<u32, FuncId>,
    global_ids: &HashMap<u32, DataId>,
    cl_func: &mut cir::Function,
    ptr_size: u32,
    var_dbg: &mut Vec<VarDbg>,
    f80_fns: Option<F80Fns>,
    sse: bool,
) -> Result<(), super::CraneliftError> {
    if f.blocks.is_empty() { return Ok(()); }

    let mut fbctx = FunctionBuilderContext::new();
    let mut builder = FunctionBuilder::new(cl_func, &mut fbctx);
    let ptr_ty = ptr_cl(ptr_size);
    let target_config = obj_module.target_config();

    // If this function returns a small aggregate in registers, the return
    // terminator gets a pointer to the value and must load these eightbytes into
    // the return registers.
    let ret_chunks: Option<Vec<sic_ir::abi::Chunk>> = match &f.sig.ret {
        sic_ir::Type::Struct(_) | sic_ir::Type::Union(_) => {
            match sic_ir::abi::classify_ret_cc(&f.sig.ret, ptr_size, f.sig.cc) {
                sic_ir::abi::AggClass::Regs(chunks) => Some(chunks),
                sic_ir::abi::AggClass::Memory(_) => None,
            }
        }
        _ => None,
    };

    // Pre-declare all callees and globals inside this function's IR.
    // Sort by key for deterministic ordering (avoids HashMap non-determinism).
    let mut callee_refs: HashMap<u32, cir::FuncRef> = HashMap::default();
    let mut sorted_funcs: Vec<(u32, FuncId)> = func_ids.iter().map(|(&k, &v)| (k, v)).collect();
    sorted_funcs.sort_by_key(|(k, _)| *k);
    for (fref_idx, func_id) in sorted_funcs {
        let fref = obj_module.declare_func_in_func(func_id, builder.func);
        callee_refs.insert(fref_idx, fref);
    }
    let f80: Option<F80Refs> = f80_fns.map(|h| F80Refs {
        load: obj_module.declare_func_in_func(h.load, builder.func),
        store: obj_module.declare_func_in_func(h.store, builder.func),
        st0: obj_module.declare_func_in_func(h.st0, builder.func),
        ret: obj_module.declare_func_in_func(h.ret, builder.func),
    });
    // Value types: of `long double` values, and of the aggregates passed
    // through `...` (`marshal_args`).
    let vty = sic_ir::analysis::value_types(f);
    let mut data_refs: HashMap<u32, cir::GlobalValue> = HashMap::default();
    let mut sorted_globals: Vec<(u32, DataId)> = global_ids.iter().map(|(&k, &v)| (k, v)).collect();
    sorted_globals.sort_by_key(|(k, _)| *k);
    for (gidx, data_id) in sorted_globals {
        let gv = obj_module.declare_data_in_func(data_id, builder.func);
        data_refs.insert(gidx, gv);
    }

    // Create all CL blocks.
    let mut bb_map: HashMap<u32, cir::Block> = HashMap::default();
    for bb in &f.blocks {
        let cl_bb = builder.create_block();
        bb_map.insert(bb.id.0, cl_bb);
    }

    // Entry block: function parameters become block params.
    let entry_cl = bb_map[&f.blocks[0].id.0];
    builder.append_block_params_for_function_params(entry_cl);
    builder.switch_to_block(entry_cl);

    let mut val_map: HashMap<u32, cir::Value> = HashMap::default();

    // Map param sentinels ValId(0x10000+i) → actual entry-block param values.
    // For variadic functions the signature was padded with extra trailing i64
    // params (see `build_cl_sig_def`); spill those into a contiguous save area
    // that `va_start`/`va_arg` walk with a single cursor pointer.
    let mut va_info: Option<VaInfo> = None;
    {
        let params = builder.block_params(entry_cl).to_vec();
        let named = f.params.len();
        // Bind each named IR param to its entry-block value(s). A small struct/union
        // (Direct) arrives spread across several block params (one per eightbyte);
        // reconstruct it into a fresh slot and bind the sentinel to that pointer, so
        // the body — which treats every aggregate as a pointer — sees what it expects.
        // A ByValStack aggregate already arrives as a pointer (Cranelift's copy).
        let mut bp = 0usize; // entry-block param cursor
        // 16-byte stack alignment pads (abi::stack_pads) are extra block params.
        let passes: Vec<crate::abi::ParamPass> =
            crate::abi::classify_params(f.params.iter().map(|p| &p.ty), ptr_size, f.sig.cc);
        let kinds_of = |i: usize| crate::abi::param_kinds(&passes[i], &f.params[i].ty, ptr_size);
        let kinds: Vec<crate::abi::ArgKind> = (0..passes.len()).flat_map(kinds_of).collect();
        let (pads, named_stack) = crate::abi::stack_pads(&kinds);
        let mut kcur = 0usize;
        for i in 0..named {
            let pty = &f.params[i].ty;
            let nk = kinds_of(i).len();
            if nk > 0 && pads[kcur] { bp += 1; }
            kcur += nk;
            match passes[i].clone() {
                crate::abi::ParamPass::X87 => {
                    // Arrives as a pointer to the caller's 16-byte stack copy.
                    if bp < params.len() {
                        let v = match f80 {
                            Some(h) => h.load(&mut builder, params[bp]),
                            None => builder.ins().f64const(0.0),
                        };
                        val_map.insert(0x10000 + i as u32, v);
                    }
                    bp += 1;
                }
                // A by-reference aggregate (Microsoft x64) arrives as the address
                // of the caller's copy, which the body uses as the aggregate.
                crate::abi::ParamPass::Scalar | crate::abi::ParamPass::ByValStack(..)
                | crate::abi::ParamPass::ByRef(..) => {
                    if bp < params.len() {
                        val_map.insert(0x10000 + i as u32, params[bp]);
                    }
                    bp += 1;
                }
                crate::abi::ParamPass::Direct(chunks) => {
                    let size = pty.size_of(ptr_size) as u32;
                    let align = pty.align_of(ptr_size).max(1);
                    let slot = builder.create_sized_stack_slot(cir::StackSlotData::new(
                        cir::StackSlotKind::ExplicitSlot, size, align.trailing_zeros() as u8,
                    ));
                    let addr = builder.ins().stack_addr(ptr_ty, slot, 0);
                    for c in &chunks {
                        if bp < params.len() {
                            crate::abi::store_chunk(&mut builder, params[bp], addr, c);
                        }
                        bp += 1;
                    }
                    val_map.insert(0x10000 + i as u32, addr);
                }
            }
        }
        if f.sig.variadic && f.sig.cc == sic_ir::CallConv::Win64 {
            // Microsoft x64: the caller's 32-byte home area for the four
            // register arguments is just above the return address, and the
            // stack arguments follow it, so storing the register arguments past
            // the named ones into their home slots makes one array of 8-byte
            // slots: `va_list` (a `char *`) starts at the first variadic one.
            let fp = builder.ins().get_frame_pointer(ptr_ty);
            let home = builder.ins().iadd_imm_s(fp, 16);
            let mut idx = bp;
            for k in named.min(4)..4 {
                if idx < params.len() {
                    builder.ins().store(MemFlagsData::new(), params[idx], home, (k * 8) as i32);
                }
                idx += 1;
            }
            let start = builder.ins().iadd_imm_s(home, (named * 8) as i64);
            va_info = Some(VaInfo { reg_save: start, overflow: start, gp_start: 0, fp_start: 0, ms: true });
        } else if f.sig.variadic {
            // Reconstruct the System V register save area from the over-declared
            // trailing params (see `build_cl_sig_def`): GP fillers, then FP
            // fillers. Only the *vararg* slots need
            // correct values — `va_arg`/glibc never read below `gp_offset`/
            // `fp_offset`, which start past the named params.
            let (n_gp, n_fp) = va_named_reg_counts(&f.sig, ptr_size);
            let rsa_slot = builder.create_sized_stack_slot(cir::StackSlotData::new(
                cir::StackSlotKind::ExplicitSlot, 176, 4, // 16-byte aligned
            ));
            let reg_save = builder.ins().stack_addr(ptr_ty, rsa_slot, 0);
            // The stack varargs in place, past the saved frame pointer, return
            // address and named stack params (frame pointers are always kept).
            // Copying them would read past the caller's frame: off the end of a
            // stack, for a call near its top (Linux's `_printk` from `kernel_init`).
            let fp = builder.ins().get_frame_pointer(ptr_ty);
            let overflow = builder.ins().iadd_imm_s(fp, 16 + named_stack as i64);

            let n_gp_fill = VA_GP_REGS - n_gp;
            // No vector argument registers without SSE (`build_cl_sig_def`).
            let n_fp_fill = if sse { VA_FP_REGS - n_fp } else { 0 };
            // The over-declared va filler params follow the (possibly expanded)
            // named params, so start at the block-param cursor, not the IR count.
            let mut idx = bp;
            for k in 0..n_gp_fill {
                if idx < params.len() {
                    builder.ins().store(MemFlagsData::new(), params[idx], reg_save, ((n_gp + k) * 8) as i32);
                }
                idx += 1;
            }
            for k in 0..n_fp_fill {
                if idx < params.len() {
                    builder.ins().store(MemFlagsData::new(), params[idx], reg_save, (48 + (n_fp + k) * 16) as i32);
                }
                idx += 1;
            }
            va_info = Some(VaInfo {
                reg_save, overflow,
                gp_start: (n_gp * 8) as u32,
                // Without SSE every FP slot counts as used (176 = the end).
                fp_start: if sse { (48 + n_fp * 16) as u32 } else { 176 },
                ms: false,
            });
        }
    }

    // Emit all blocks.
    // ValId → stack slot (for `Alloca`s), so `DbgVar` can resolve a variable's
    // storage to a Cranelift stack slot for the DWARF location.
    let mut slot_map: HashMap<u32, cir::StackSlot> = HashMap::default();

    // mem2reg for pointer locals (register promotion). An `Alloca` of pointer type
    // whose address never escapes — its ValId is used ONLY as the `ptr` of a
    // Load/Store (never stored elsewhere, GEP'd, passed to a call, memset, …) —
    // becomes a Cranelift `Variable` instead of a stack slot. Cranelift's SSA
    // builder then keeps it in a register with automatic phi insertion, so the
    // pointer isn't reloaded from the stack on every use — which in turn lets the
    // mid-end hoist loop-invariant pointer loads and the `readonly` bounds-size
    // loads that depend on them out of hot loops. Pointer type is required so
    // `def_var` always sees a `ptr_ty`-typed value (sound without tracking every
    // stored value's type). A local with no initializer is zero-set with `MemSet`,
    // which uses the slot address → it escapes and stays a stack slot.
    let mut escaped: sic_ir::fast_hash::HashSet<u32> = sic_ir::fast_hash::HashSet::default();
    for bb in &f.blocks {
        for instr in &bb.instrs {
            match instr {
                // The `ptr` of a load/store is a legitimate slot use, not an escape.
                Instr::Load { .. } | Instr::LoadReadonly { .. } => {}
                Instr::Store { val, ptr: _ } => {
                    if let Val::Local(id) = val { escaped.insert(id.0); }
                }
                other => other.for_each_val(|v| if let Val::Local(id) = v { escaped.insert(id.0); }),
            }
        }
        bb.terminator.for_each_val(|v| if let Val::Local(id) = v { escaped.insert(id.0); });
    }
    // Cranelift type of a slot: a pointer is `ptr_ty`, any other scalar is its
    // `cl_type` (aggregates return None → not promotable).
    let slot_clty = |t: &Type| if matches!(t, Type::Pointer(_)) { Some(ptr_ty) }
        else if let Some(vt) = vector_clty(t) { Some(vt) }
        else { cl_type(t, ptr_size) };
    let mut promoted: HashMap<u32, (Variable, cir::Type)> = HashMap::default();
    for bb in &f.blocks {
        for instr in &bb.instrs {
            if let Instr::Alloca { dest, ty, .. } = instr {
                if escaped.contains(&dest.0) { continue; }
                // Aggregates (arrays/structs/unions) are memory objects, never a
                // scalar register — EXCEPT a 128-bit SIMD-vector array, which we
                // promote to a vector register (Variable) so chained vector ops
                // (`vc + va*vb`) stay in XMM instead of round-tripping through the
                // stack slot on every step. A vector slot that escapes (its address
                // taken, MemCopy'd, or accessed lane-by-lane via PtrOffset) already
                // failed the escape/consistency checks, so it stays in memory.
                let is_simd_vec = vector_clty(ty).is_some();
                if !is_simd_vec && matches!(ty, Type::Array { .. } | Type::Struct(_) | Type::Union(_)) { continue; }
                let ct = match slot_clty(ty) { Some(t) => t, None => continue };
                // Require every load of this slot to read exactly the slot type — a
                // load of a different width/category is a type-pun that relies on the
                // memory layout, so leave such a slot in memory (sound).
                let mut consistent = true;
                'scan: for b2 in &f.blocks {
                    for i2 in &b2.instrs {
                        if let Instr::Load { ptr: Val::Local(p), ty: lty, .. } = i2 {
                            // A vector slot may be read as other 128-bit lanes (a free bitcast).
                            let same = slot_clty(lty) == Some(ct)
                                || (ct.is_vector() && vector_clty(lty).is_some());
                            if p.0 == dest.0 && !same { consistent = false; break 'scan; }
                        }
                    }
                }
                if !consistent { continue; }
                let var = builder.declare_var(ct);
                promoted.insert(dest.0, (var, ct));
            }
        }
    }

    // Materialize every non-promoted `Alloca`'s address in the entry block up front.
    // A stack slot is function-global, but its `stack_addr` value must dominate all
    // uses — and an `Alloca` can appear inside a non-entry block (e.g. a local
    // declared in a `switch` case), whose address would otherwise be referenced
    // from sibling blocks it does not dominate. The current fill block here is
    // still the entry block.
    for (dest, ty, align) in f.allocas() {
        if promoted.contains_key(&dest.0) { continue; }
        let size = ty.size_of(ptr_size).max(1) as u32;
        let mut align_bytes = ty.align_of(ptr_size).max(1) as u32;
        if let Some(req) = align { align_bytes = align_bytes.max(req); }
        let align_bytes = align_bytes.next_power_of_two();
        // The frame itself is 16-aligned: above that, make room and round.
        if align_bytes > 16 {
            let slot = builder.create_sized_stack_slot(cir::StackSlotData::new(
                cir::StackSlotKind::ExplicitSlot, size + align_bytes, 4,
            ));
            let base = builder.ins().stack_addr(ptr_ty, slot, 0);
            let up = builder.ins().iadd_imm_s(base, align_bytes as i64 - 1);
            let addr = builder.ins().band_imm_s(up, -(align_bytes as i64));
            val_map.insert(dest.0, addr);
            continue;
        }
        let align_shift = align_bytes.trailing_zeros() as u8;
        let slot = builder.create_sized_stack_slot(cir::StackSlotData::new(
            cir::StackSlotKind::ExplicitSlot, size, align_shift,
        ));
        let addr = builder.ins().stack_addr(ptr_ty, slot, 0);
        slot_map.insert(dest.0, slot);
        val_map.insert(dest.0, addr);
    }

    // Seal each block as soon as all its predecessors have been emitted (only a
    // terminator can branch to an IR block, so the edges are known up front).
    // Sealing everything only at the end left the SSA builder chains of loop-
    // header params for loop-INVARIANT promoted variables — redundant together,
    // not one by one, so they survived — and regalloc shuffled them between
    // registers on every back edge (`mov; mov; jmp`).
    let mut pending: HashMap<u32, usize> = HashMap::default();
    for bb in &f.blocks {
        for s in terminator_successors(&bb.terminator) { *pending.entry(s.0).or_insert(0) += 1; }
    }
    if !pending.contains_key(&f.blocks[0].id.0) { builder.seal_block(entry_cl); }

    for (bi, bb) in f.blocks.iter().enumerate() {
        if bi > 0 {
            let cl_bb = bb_map[&bb.id.0];
            builder.switch_to_block(cl_bb);
        }
        for instr in &bb.instrs {
            emit_instr(
                instr, &mut builder, &mut val_map, &callee_refs, &data_refs,
                ptr_ty, target_config, ptr_size, va_info,
                &mut slot_map, var_dbg, module_ir, &promoted, f80, &vty, sse,
            );
        }
        let f80_ret = if f.sig.ret == Type::Float80 || sic_ir::abi::is_complex_x87(&f.sig.ret) { f80 } else { None };
        let x87_complex = sic_ir::abi::is_complex_x87(&f.sig.ret);
        emit_terminator(&bb.terminator, &mut builder, &val_map, &callee_refs, &data_refs, &bb_map, ptr_ty, ret_chunks.as_deref(), f80_ret, x87_complex);
        for s in terminator_successors(&bb.terminator) {
            if let Some(n) = pending.get_mut(&s.0) {
                *n -= 1;
                if *n == 0 { builder.seal_block(bb_map[&s.0]); }
            }
        }
    }

    // Blocks no edge reaches (and any not sealed above).
    builder.seal_all_blocks();
    builder.finalize(target_config);
    // Debugging aid: `SIC_DUMP_CLIF=<function>` prints that function's Cranelift
    // IR (after SSA construction, before Cranelift's own optimization) to stderr.
    if std::env::var("SIC_DUMP_CLIF").map_or(false, |v| v == f.name) { eprintln!("{}", cl_func.display()); }
    Ok(())
}

/// The IR blocks a terminator can branch to, one entry per edge.
fn terminator_successors(t: &Terminator) -> Vec<sic_ir::BlockId> {
    match t {
        Terminator::Jump(b) => vec![*b],
        Terminator::CondJump { then_bb, else_bb, .. } => vec![*then_bb, *else_bb],
        Terminator::Switch { default, arms, .. } => {
            let mut v: Vec<_> = arms.iter().map(|(_, b)| *b).collect();
            v.push(*default);
            v
        }
        Terminator::Ret(_) | Terminator::Unreachable => Vec::new(),
    }
}

// ── Instruction emission ──────────────────────────────────────────────────────

fn memory_barrier(builder: &mut FunctionBuilder<'_>, ptr_ty: cir::Type) {
    let sp = builder.ins().get_stack_pointer(ptr_ty);
    builder.ins().atomic_load(ct::I8, MemFlagsData::new(), sp);
}

fn emit_instr(
    instr: &Instr,
    builder: &mut FunctionBuilder<'_>,
    val_map: &mut HashMap<u32, cir::Value>,
    callee_refs: &HashMap<u32, cir::FuncRef>,
    data_refs: &HashMap<u32, cir::GlobalValue>,
    ptr_ty: cir::Type,
    target_config: cranelift_codegen::isa::TargetFrontendConfig,
    ptr_size: u32,
    va_info: Option<VaInfo>,
    slot_map: &mut HashMap<u32, cir::StackSlot>,
    var_dbg: &mut Vec<VarDbg>,
    module_ir: &sic_ir::Module,
    promoted: &HashMap<u32, (Variable, cir::Type)>,
    f80: Option<F80Refs>,
    vty: &HashMap<u32, Type>,
    sse: bool,
) {
    match instr {
        Instr::Alloca { dest, ty, align } => {
            // A register-promoted scalar local has no stack slot (it is a Variable).
            if promoted.contains_key(&dest.0) { return; }
            // Already materialized in the entry block by the up-front pre-pass.
            if val_map.contains_key(&dest.0) { return; }
            let size = ty.size_of(ptr_size).max(1) as u32;
            // `_Alignas` overrides the natural alignment (take the larger).
            let mut align_bytes = ty.align_of(ptr_size).max(1) as u32;
            if let Some(req) = align {
                align_bytes = align_bytes.max(*req);
            }
            let align_bytes = align_bytes.next_power_of_two();
            // StackSlotData takes align as log2(bytes), not bytes
            let align_shift = align_bytes.trailing_zeros() as u8;
            let slot = builder.create_sized_stack_slot(cir::StackSlotData::new(
                cir::StackSlotKind::ExplicitSlot,
                size,
                align_shift,
            ));
            let addr = builder.ins().stack_addr(ptr_ty, slot, 0);
            slot_map.insert(dest.0, slot);
            val_map.insert(dest.0, addr);
        }

        Instr::Load { dest, ptr, ty } => {
            // Reading a register-promoted scalar local: use the SSA value directly
            // (no memory load), so it stays in a register. Every load of a promoted
            // slot matches the slot type by construction, except that a vector
            // slot may be read as other 128-bit lanes (a bitcast).
            if let Val::Local(id) = ptr {
                if let Some(&(var, vt)) = promoted.get(&id.0) {
                    let mut v = builder.use_var(var);
                    if vt.is_vector() {
                        if let Some(lt) = vector_clty(ty) { v = super::simd::bitcast(builder, v, lt); }
                    }
                    val_map.insert(dest.0, v);
                    return;
                }
            }
            let pv = rval(ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            if let (Type::Float80, Some(h)) = (ty, f80) {
                let v = h.load(builder, pv);
                val_map.insert(dest.0, v);
                return;
            }
            // A vector-typed load reads a whole XMM register in one unaligned move
            // (the `new[]`/stack arrays these come from are only element-aligned).
            let cl_ty = vector_clty(ty).unwrap_or_else(|| cl_type(ty, ptr_size).unwrap_or(ct::I32));
            let v = builder.ins().load(cl_ty, MemFlagsData::new(), pv, 0);
            val_map.insert(dest.0, v);
        }

        // Load from immutable, always-mapped memory (a `new[]` size/rc header):
        // `readonly` lets the mid-end hoist/CSE it (e.g. a loop-invariant bounds
        // size out of a hot loop); `notrap` says it can never fault.
        Instr::LoadReadonly { dest, ptr, ty } => {
            let pv = rval(ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let flags = MemFlagsData::new().with_readonly().with_notrap();
            let v = builder.ins().load(cl_ty, flags, pv, 0);
            val_map.insert(dest.0, v);
        }

        // Cranelift has no volatile access: a plain one next to a barrier for its
        // alias analysis, an atomic load, which is one `mov` of a stack byte. Before
        // a load nothing is forwarded into it; after a store it is not dead.
        Instr::VolatileLoad { dest, ptr, ty } => {
            memory_barrier(builder, ptr_ty);
            emit_instr(&Instr::Load { dest: *dest, ptr: ptr.clone(), ty: ty.clone() }, builder, val_map, callee_refs, data_refs,
                ptr_ty, target_config, ptr_size, va_info, slot_map, var_dbg, module_ir, promoted, f80, vty, sse);
        }
        Instr::VolatileStore { val, ptr } => {
            emit_instr(&Instr::Store { val: val.clone(), ptr: ptr.clone() }, builder, val_map, callee_refs, data_refs,
                ptr_ty, target_config, ptr_size, va_info, slot_map, var_dbg, module_ir, promoted, f80, vty, sse);
            memory_barrier(builder, ptr_ty);
        }

        Instr::Store { val, ptr } => {
            // Writing a register-promoted scalar local: define the SSA variable (no
            // memory store), coercing the value to the variable's type — an
            // int/float resize matches what a narrower/wider memory store would have
            // done, so `def_var` never sees a type mismatch.
            if let Val::Local(id) = ptr {
                if let Some(&(var, vt)) = promoted.get(&id.0) {
                    let sv0 = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, vt);
                    let sv = coerce_scalar(builder, sv0, vt);
                    builder.def_var(var, sv);
                    return;
                }
            }
            let pv = rval(ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            if let Some(h) = f80.filter(|_| is_f80_store(vty, val, ptr)) {
                let sv = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, ct::F64);
                h.store(builder, pv, sv, ptr_ty);
                return;
            }
            // Infer hint from existing value if available
            let hint = match val {
                Val::Local(id) => val_map.get(&id.0).map(|&v| builder.func.dfg.value_type(v)).unwrap_or(ct::I32),
                // `null` is a pointer: all of it is written.
                Val::Const(Constant::Null) => ptr_ty,
                _ => ct::I32,
            };
            let sv = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, hint);
            builder.ins().store(MemFlagsData::new(), sv, pv, 0);
        }

        // Atomic operations (sic `atomic` types). All sequentially consistent —
        // Cranelift lowers these to the locked/fenced x86 sequences.
        Instr::AtomicLoad { dest, ptr, ty } => {
            let pv = rval(ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let v = builder.ins().atomic_load(cl_ty, MemFlagsData::new(), pv);
            val_map.insert(dest.0, v);
        }
        Instr::Fence => { builder.ins().fence(); }
        Instr::AtomicStore { ptr, val, ty } => {
            let pv = rval(ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let sv = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let sv = coerce(sv, cl_ty, builder, ptr_ty);
            builder.ins().atomic_store(MemFlagsData::new(), sv, pv);
        }
        Instr::AtomicRmw { dest, op, ptr, val, ty } => {
            let pv = rval(ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let xv = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let xv = coerce(xv, cl_ty, builder, ptr_ty);
            let clop = match op {
                AtomicOp::Add  => cir::AtomicRmwOp::Add,
                AtomicOp::Sub  => cir::AtomicRmwOp::Sub,
                AtomicOp::And  => cir::AtomicRmwOp::And,
                AtomicOp::Or   => cir::AtomicRmwOp::Or,
                AtomicOp::Xor  => cir::AtomicRmwOp::Xor,
                AtomicOp::Xchg => cir::AtomicRmwOp::Xchg,
            };
            let old = builder.ins().atomic_rmw(cl_ty, MemFlagsData::new(), clop, pv, xv);
            val_map.insert(dest.0, old);
        }
        Instr::AtomicCas { dest, ptr, expected, desired, ty } => {
            let pv = rval(ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let ev = rval(expected, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let ev = coerce(ev, cl_ty, builder, ptr_ty);
            let dv = rval(desired, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let dv = coerce(dv, cl_ty, builder, ptr_ty);
            // Returns the observed old value; success is old == expected (the
            // frontend does that comparison for `.cas() -> bool`).
            let old = builder.ins().atomic_cas(MemFlagsData::new(), pv, ev, dv);
            val_map.insert(dest.0, old);
        }

        Instr::BinOp { dest, op, lhs, rhs, ty } => {
            // A vector-typed binop takes two whole XMM values (from vector loads)
            // and lowers to one real SIMD instruction; feed them straight to
            // `emit_binop` (the scalar `coerce`/`cl_type` path would treat the
            // array type as a pointer and corrupt the operands).
            if let Some(vt) = vector_clty(ty) {
                let l = rval(lhs, val_map, callee_refs, data_refs, builder, ptr_ty, vt);
                let r = rval(rhs, val_map, callee_refs, data_refs, builder, ptr_ty, vt);
                let v = emit_binop(op, l, r, builder);
                val_map.insert(dest.0, v);
                return;
            }
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let l = rval(lhs, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let r = rval(rhs, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let l = coerce(l, cl_ty, builder, ptr_ty);
            let r = coerce(r, cl_ty, builder, ptr_ty);
            let v = emit_binop(op, l, r, builder);
            val_map.insert(dest.0, v);
        }

        Instr::UnaryOp { dest, op, val, ty } => {
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let v = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let result = match op {
                UnOp::Neg     => builder.ins().ineg(v),
                UnOp::FNeg    => builder.ins().fneg(v),
                UnOp::Not     => builder.ins().bnot(v),
                UnOp::BoolNot => {
                    let vty = builder.func.dfg.value_type(v);
                    let zero = builder.ins().iconst(vty, 0);
                    builder.ins().icmp(cir::condcodes::IntCC::Equal, v, zero)
                }
                UnOp::Clz    => builder.ins().clz(v),
                UnOp::Ctz    => builder.ins().ctz(v),
                UnOp::Popcnt => builder.ins().popcnt(v),
            };
            val_map.insert(dest.0, result);
        }

        Instr::Cast { dest, op, val, to_ty } => {
            let dst_cl = cl_type(to_ty, ptr_size).unwrap_or(ct::I32);
            // Hint the source with a compatible type for the cast operation
            let src_hint = match op {
                CastOp::SIToFP | CastOp::UIToFP => ct::I64,  // source must be integer
                CastOp::FPToSI | CastOp::FPToUI | CastOp::FPExt | CastOp::FPTrunc => ct::F64,  // source must be float
                _ => dst_cl,
            };
            let src_v = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, src_hint);
            let src_ty = builder.func.dfg.value_type(src_v);
            let result = emit_cast(src_v, src_ty, *op, dst_cl, builder, ptr_ty);
            val_map.insert(dest.0, result);
        }

        Instr::Cmp { dest, op, lhs, rhs, ty } => {
            // A vector-typed comparison is a per-lane SIMD compare: both operands
            // are whole XMM values and the result is a lane mask (all-ones per
            // matching lane). Feed them straight through — the scalar path would
            // treat the array type as a pointer and corrupt them.
            if let Some(vt) = vector_clty(ty) {
                let l = rval(lhs, val_map, callee_refs, data_refs, builder, ptr_ty, vt);
                let r = rval(rhs, val_map, callee_refs, data_refs, builder, ptr_ty, vt);
                let v = emit_cmp(op, l, r, vt, builder);
                val_map.insert(dest.0, v);
                return;
            }
            // Materialize both operands at the comparison's declared type so a
            // constant operand isn't truncated to a narrower guessed width.
            let cmp_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let l = rval(lhs, val_map, callee_refs, data_refs, builder, ptr_ty, cmp_ty);
            let r = rval(rhs, val_map, callee_refs, data_refs, builder, ptr_ty, cmp_ty);
            let l = coerce(l, cmp_ty, builder, ptr_ty);
            let r = coerce(r, cmp_ty, builder, ptr_ty);
            let v = emit_cmp(op, l, r, cmp_ty, builder);
            val_map.insert(dest.0, v);
        }

        Instr::Call { dest, func, args, ret_ty } => {
            let Some(&cl_fref) = callee_refs.get(&func.0) else {
                let cl_ty = cl_type(ret_ty, ptr_size).unwrap_or(ct::I32);
                let v = builder.ins().iconst(cl_ty, 0);
                if let Some(d) = dest { val_map.insert(d.0, v); }
                return;
            };

            let sig_ref = builder.func.dfg.ext_funcs[cl_fref].signature;
            let (param_tys, declared_count) = {
                let sig = &builder.func.stencil.dfg.signatures[sig_ref];
                let tys: Vec<cir::Type> = sig.params.iter().map(|p| p.value_type).collect();
                let n = tys.len();
                (tys, n)
            };

            // A variadic callee's declared signature is padded with trailing
            // GP/FP filler params (see `build_cl_sig_def`) that only exist so the
            // *callee* can spill argument registers. At a call site those fillers
            // must be ignored: arguments past the real named parameters are
            // variadic and must be passed in their natural register class (so a
            // `double` lands in XMM, not a GP filler slot). Use the real named
            // parameter count from the IR as the boundary.
            let ir_sig = module_ir.func_sig(*func);
            let named_count = ir_sig.params.len();
            let is_variadic = ir_sig.variadic;
            let _ = &param_tys;
            let cc = ir_sig.cc;
            let (arg_vals, arg_abi) = marshal_args(
                args, &ir_sig.params, named_count, is_variadic, cc, ptr_size,
                val_map, callee_refs, data_refs, builder, ptr_ty, f80, vty,
            );

            let inst = if is_variadic {
                // Named (already ABI-expanded) params + the actual variadic arg
                // types. Cranelift's SysV lowering places each in its natural class.
                let base = &builder.func.stencil.dfg.signatures[sig_ref];
                let mut new_sig = cir::Signature::new(base.call_conv);
                new_sig.returns = base.returns.clone();
                new_sig.params = arg_abi.clone();
                let new_sig_ref = builder.func.import_signature(new_sig);
                let faddr = builder.ins().func_addr(ptr_ty, cl_fref);
                builder.ins().call_indirect(new_sig_ref, faddr, &arg_vals)
            } else if arg_vals.len() != declared_count {
                // Argument count doesn't match the declared (expanded) signature —
                // e.g. a no-prototype/K&R call. Build a signature from the actual
                // marshalled values.
                let base = &builder.func.stencil.dfg.signatures[sig_ref];
                let mut new_sig = cir::Signature::new(base.call_conv);
                new_sig.returns = base.returns.clone();
                new_sig.params = arg_abi;
                let new_sig_ref = builder.func.import_signature(new_sig);
                let faddr = builder.ins().func_addr(ptr_ty, cl_fref);
                builder.ins().call_indirect(new_sig_ref, faddr, &arg_vals)
            } else {
                builder.ins().call(cl_fref, &arg_vals)
            };
            let mut results = builder.inst_results(inst).to_vec();
            if let (Type::Float80, Some(h)) = (ret_ty, f80) { results = vec![h.st0(builder)]; }
            if let Some(h) = f80.filter(|_| sic_ir::abi::is_complex_x87(ret_ty)) {
                bind_x87_complex(dest, h, builder, ptr_ty, val_map);
                return;
            }
            bind_call_result(dest, &results, ret_ty, cc, ptr_size, builder, ptr_ty, val_map);
        }

        Instr::CallIndirect { dest, fptr, args, ret_ty, func_ty } => {
            let base_sig = build_cl_sig(func_ty, ptr_size, builder.func.signature.call_conv);
            let fp = rval(fptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let (arg_vals, arg_abi) = marshal_args(
                args, &func_ty.params, func_ty.params.len(), func_ty.variadic, func_ty.cc, ptr_size,
                val_map, callee_refs, data_refs, builder, ptr_ty, f80, vty,
            );
            // Build the call signature from the marshalled values: base returns
            // plus the actual (ABI-expanded / variadic) argument types.
            let mut sig = cir::Signature::new(base_sig.call_conv);
            sig.returns = base_sig.returns.clone();
            sig.params = arg_abi;
            let sig_ref = builder.func.import_signature(sig);
            let inst = builder.ins().call_indirect(sig_ref, fp, &arg_vals);
            let mut results = builder.inst_results(inst).to_vec();
            if let (Type::Float80, Some(h)) = (ret_ty, f80) { results = vec![h.st0(builder)]; }
            if let Some(h) = f80.filter(|_| sic_ir::abi::is_complex_x87(ret_ty)) {
                bind_x87_complex(dest, h, builder, ptr_ty, val_map);
                return;
            }
            bind_call_result(dest, &results, ret_ty, func_ty.cc, ptr_size, builder, ptr_ty, val_map);
        }

        Instr::GetElemPtr { dest, base, index, elem_size, .. } => {
            let bv = rval(base, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let iv = rval(index, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let ic = coerce(iv, ptr_ty, builder, ptr_ty);
            let addr = if *elem_size <= 1 {
                builder.ins().iadd(bv, ic)
            } else {
                let size_val = builder.ins().iconst(ptr_ty, *elem_size as i64);
                let scaled = builder.ins().imul(ic, size_val);
                builder.ins().iadd(bv, scaled)
            };
            val_map.insert(dest.0, addr);
        }

        Instr::GetFieldPtr { dest, base, byte_offset, .. } => {
            let bv = rval(base, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let addr = builder.ins().iadd_imm_s(bv, *byte_offset as i64);
            val_map.insert(dest.0, addr);
        }

        Instr::PtrOffset { dest, base, offset } => {
            let bv = rval(base, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let ov = rval(offset, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let oc = coerce(ov, ptr_ty, builder, ptr_ty);
            let addr = builder.ins().iadd(bv, oc);
            val_map.insert(dest.0, addr);
        }

        Instr::Select { dest, cond, on_true, on_false, ty } => {
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let cv = rval(cond, val_map, callee_refs, data_refs, builder, ptr_ty, ct::I8);
            let tv = rval(on_true, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let fv = rval(on_false, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let cb = builder.ins().icmp_imm_s(cir::condcodes::IntCC::NotEqual, cv, 0);
            let tv = coerce(tv, cl_ty, builder, ptr_ty);
            let fv = coerce(fv, cl_ty, builder, ptr_ty);
            let v = if cl_ty == ct::I128 {
                // Cranelift's mid-end turns `select(icmp(x, y), x, y)` into
                // `smin`/`umin`/`smax`/`umax` for every integer type, but the x64
                // back end cannot lower those on i128 ("should be implemented in
                // ISLE": QEMU's int128_min/max at -O2). A branch the optimizer
                // cannot fold back into a select avoids that.
                let then_b = builder.create_block();
                let else_b = builder.create_block();
                let join = builder.create_block();
                let res = builder.append_block_param(join, ct::I128);
                builder.ins().brif(cb, then_b, &[], else_b, &[]);
                builder.switch_to_block(then_b);
                builder.ins().jump(join, &[tv.into()]);
                builder.switch_to_block(else_b);
                builder.ins().jump(join, &[fv.into()]);
                builder.switch_to_block(join);
                res
            } else {
                builder.ins().select(cb, tv, fv)
            };
            val_map.insert(dest.0, v);
        }

        Instr::MemCopy { dst, src, size, .. } => {
            let dv = rval(dst, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let sv = rval(src, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            if *size <= SMALL_MEM_OP {
                // Every load before the first store: correct for overlapping
                // ranges too (memmove), and the loads can issue together.
                let pieces = small_mem_pieces(*size, sse);
                let vals: Vec<cir::Value> = pieces.iter()
                    .map(|&(off, t)| builder.ins().load(t, MemFlagsData::new(), sv, off))
                    .collect();
                for (&(off, _), v) in pieces.iter().zip(vals) {
                    builder.ins().store(MemFlagsData::new(), v, dv, off);
                }
            } else {
                let szv = builder.ins().iconst(ptr_ty, *size as i64);
                builder.call_memcpy(target_config, dv, sv, szv);
            }
        }

        Instr::MemSet { dst, val, size, .. } => {
            let dv = rval(dst, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let vv = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, ct::I8);
            let vb = coerce(vv, ct::I8, builder, ptr_ty);
            if *size <= SMALL_MEM_OP {
                // The byte repeated across a 64-bit word, narrowed per piece.
                let wide = builder.ins().uextend(ct::I64, vb);
                let word = builder.ins().imul_imm_u(wide, 0x0101_0101_0101_0101u64 as i64);
                for (off, t) in small_mem_pieces(*size, sse) {
                    let v = if t == ct::I8X16 { builder.ins().splat(ct::I8X16, vb) }
                            else if t == ct::I64 { word } else { builder.ins().ireduce(t, word) };
                    builder.ins().store(MemFlagsData::new(), v, dv, off);
                }
            } else {
                let szv = builder.ins().iconst(ptr_ty, *size as i64);
                builder.call_memset(target_config, dv, vb, szv);
            }
        }

        // A VLA: Cranelift has no dynamic stack allocation, so a fixed stack slot
        // holds one of up to `VLA_SLOT` bytes (no allocator needed: musl's dynamic
        // linker has a VLA before it can call `calloc`), and `calloc` a larger one.
        Instr::VlaAlloc { dest, size, calloc } => {
            let slot = vla_slot(*dest, slot_map, builder);
            let sz = rval(size, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let sz = coerce(sz, ptr_ty, builder, ptr_ty);
            let fits = builder.ins().icmp_imm_s(IntCC::UnsignedLessThanOrEqual, sz, VLA_SLOT as i64);
            let small = builder.create_block();
            let big = builder.create_block();
            let join = builder.create_block();
            let res = builder.append_block_param(join, ptr_ty);
            builder.ins().brif(fits, small, &[], big, &[]);
            builder.switch_to_block(small);
            let addr = builder.ins().stack_addr(ptr_ty, slot, 0);
            let zero = builder.ins().iconst(ct::I8, 0);
            builder.call_memset(target_config, addr, zero, sz);
            builder.ins().jump(join, &[addr.into()]);
            builder.switch_to_block(big);
            let p = match callee_refs.get(&calloc.0) {
                Some(&f) => {
                    let one = builder.ins().iconst(ptr_ty, 1);
                    let c = builder.ins().call(f, &[one, sz]);
                    builder.inst_results(c)[0]
                }
                None => builder.ins().iconst(ptr_ty, 0),
            };
            builder.ins().jump(join, &[p.into()]);
            builder.switch_to_block(join);
            val_map.insert(dest.0, res);
        }

        // The end of a VLA's scope: a `calloc`ed one is freed.
        Instr::VlaFree { alloc, ptr, free } => {
            let slot = vla_slot(*alloc, slot_map, builder);
            let p = rval(ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let p = coerce(p, ptr_ty, builder, ptr_ty);
            let addr = builder.ins().stack_addr(ptr_ty, slot, 0);
            let heap = builder.ins().icmp(IntCC::NotEqual, p, addr);
            let release = builder.create_block();
            let join = builder.create_block();
            builder.ins().brif(heap, release, &[], join, &[]);
            builder.switch_to_block(release);
            if let Some(&f) = callee_refs.get(&free.0) { builder.ins().call(f, &[p]); }
            builder.ins().jump(join, &[]);
            builder.switch_to_block(join);
        }

        // LLVM's inline assembly (`-m32`, which LLVM compiles): never here.
        Instr::InlineAsm { .. } => { builder.ins().trap(cir::TrapCode::unwrap_user(1)); }

        // `alloca`: heap storage (never freed), as there is no dynamic stack.
        Instr::DynAlloca { dest, size, malloc } => {
            let sz = rval(size, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            let sz = coerce(sz, ptr_ty, builder, ptr_ty);
            let p = match callee_refs.get(&malloc.0) {
                Some(&f) => { let c = builder.ins().call(f, &[sz]); builder.inst_results(c)[0] }
                None => builder.ins().iconst(ptr_ty, 0),
            };
            val_map.insert(dest.0, p);
        }

        Instr::BSwap { dest, val, ty } => {
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let v = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, cl_ty);
            let v = coerce(v, cl_ty, builder, ptr_ty);
            let result = builder.ins().bswap(v);
            val_map.insert(dest.0, result);
        }

        Instr::Simd { dest, op, args, arg_ty, ty } => {
            let vals: Vec<cir::Value> = args.iter().enumerate().map(|(i, a)| {
                let t = super::simd::operand_type(op, i, arg_ty, ty);
                let v = rval(a, val_map, callee_refs, data_refs, builder, ptr_ty, t);
                if t.is_vector() { super::simd::bitcast(builder, v, t) } else { v }
            }).collect();
            let v = super::simd::emit(builder, op, &vals, arg_ty, ty);
            val_map.insert(dest.0, v);
        }

        Instr::VecMoveMask { dest, val, ty } => {
            // Extract each lane's high bit into a scalar bitmask (x86 `pmovmskb`).
            // `val` is a SIMD vector; feed it straight through (the scalar path
            // would misread the vector type as a pointer). The result is an i32.
            let vt = vector_clty(ty).unwrap_or(ct::I8X16);
            let v = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, vt);
            let result = builder.ins().vhigh_bits(ct::I32, v);
            val_map.insert(dest.0, result);
        }

        Instr::VaStart { list_ptr } => {
            // Initialize the System V va_list tag:
            //   {u32 gp_offset; u32 fp_offset; void* overflow; void* reg_save;}
            if let Some(va) = va_info.filter(|v| v.ms) {
                // `__builtin_ms_va_start`: the `char *` to the first variadic slot.
                let lp = rval(list_ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
                builder.ins().store(MemFlagsData::new(), va.reg_save, lp, 0);
            } else if let Some(va) = va_info {
                let lp = rval(list_ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
                let gp = builder.ins().iconst(ct::I32, va.gp_start as i64);
                builder.ins().store(MemFlagsData::new(), gp, lp, 0);
                let fp = builder.ins().iconst(ct::I32, va.fp_start as i64);
                builder.ins().store(MemFlagsData::new(), fp, lp, 4);
                builder.ins().store(MemFlagsData::new(), va.overflow, lp, 8);
                builder.ins().store(MemFlagsData::new(), va.reg_save, lp, 16);
            }
        }

        Instr::VaEnd { .. } => {}

        Instr::ReturnAddress { dest } => {
            // `__builtin_return_address(0)` — QEMU's GETPC() restart pointer.
            let v = builder.ins().get_return_address(ptr_ty);
            val_map.insert(dest.0, v);
        }

        Instr::FrameAddress { dest } => {
            // `__builtin_frame_address(0)` (frame pointers are always kept).
            let v = builder.ins().get_frame_pointer(ptr_ty);
            val_map.insert(dest.0, v);
        }

        Instr::VaArg { dest, list_ptr, ty } => {
            // Walk the System V va_list: integer/pointer args come from the GP
            // region (gp_offset < 48) or the overflow area; floating-point args
            // from the FP region (fp_offset < 176) or overflow. Update whichever
            // cursor advanced. No branches: addresses/offsets are chosen with
            // `select`.
            let lp = rval(list_ptr, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
            if let (Type::Float80, Some(h)) = (ty, f80) {
                // `long double` is always in the overflow area, 16-aligned.
                let overflow = builder.ins().load(ptr_ty, MemFlagsData::new(), lp, 8);
                let up = builder.ins().iadd_imm_s(overflow, 15);
                let addr = builder.ins().band_imm_s(up, -16);
                let next = builder.ins().iadd_imm_s(addr, 16);
                builder.ins().store(MemFlagsData::new(), next, lp, 8);
                let v = h.load(builder, addr);
                val_map.insert(dest.0, v);
                return;
            }
            let cl_ty = cl_type(ty, ptr_size).unwrap_or(ct::I32);
            let is_fp = cl_ty.is_float();
            let (off_field, threshold, step): (i32, i64, i64) =
                if is_fp { (4, 176, 16) } else { (0, 48, 8) };

            let offset = builder.ins().load(ct::I32, MemFlagsData::new(), lp, off_field);
            let offset64 = builder.ins().uextend(ct::I64, offset);
            let reg_save = builder.ins().load(ptr_ty, MemFlagsData::new(), lp, 16);
            let overflow = builder.ins().load(ptr_ty, MemFlagsData::new(), lp, 8);

            let thr = builder.ins().iconst(ct::I32, threshold);
            let in_reg = builder.ins().icmp(IntCC::UnsignedLessThan, offset, thr);

            let reg_addr = builder.ins().iadd(reg_save, offset64);
            let new_off = builder.ins().iadd_imm_s(offset, step);
            let new_ovf = builder.ins().iadd_imm_s(overflow, 8);

            let addr = builder.ins().select(in_reg, reg_addr, overflow);
            // Advance gp/fp_offset only when the value came from a register.
            let stored_off = builder.ins().select(in_reg, new_off, offset);
            builder.ins().store(MemFlagsData::new(), stored_off, lp, off_field);
            // Advance overflow only when the value came from the stack.
            let stored_ovf = builder.ins().select(in_reg, overflow, new_ovf);
            builder.ins().store(MemFlagsData::new(), stored_ovf, lp, 8);

            let v = builder.ins().load(cl_ty, MemFlagsData::new(), addr, 0);
            val_map.insert(dest.0, v);
        }

        // Debug marker: tag subsequently-emitted instructions with this source
        // line. Cranelift records it per machine instruction, which we later
        // read back (`get_srclocs_sorted`) to build the DWARF line table.
        Instr::SrcLine(line) => {
            builder.set_srcloc(cir::SourceLoc::new(*line));
        }

        // Record the variable→stack-slot association for DWARF (no code).
        Instr::DbgVar { name, ty, slot, is_param } => {
            if let Some(&stack_slot) = slot_map.get(&slot.0) {
                var_dbg.push(VarDbg {
                    name: name.clone(),
                    ty: ty.clone(),
                    slot: stack_slot,
                    is_param: *is_param,
                });
            }
        }
    }
}

/// Apply C default argument promotions to a variadic argument: `float` widens
/// to `double` (so it occupies an XMM register per the ABI). Integer/pointer
/// values keep their class.
fn va_promote(v: cir::Value, builder: &mut FunctionBuilder<'_>) -> cir::Value {
    if builder.func.dfg.value_type(v) == ct::F32 {
        builder.ins().fpromote(ct::F64, v)
    } else {
        v
    }
}

/// Bind a call's result(s) to its `dest`. A small aggregate returns in registers
/// (one value per eightbyte); reconstruct it into a fresh slot and bind `dest` to
/// that pointer (aggregates flow as pointers). Scalars bind directly.
fn bind_call_result(
    dest: &Option<ValId>,
    results: &[cir::Value],
    ret_ty: &sic_ir::Type,
    cc: sic_ir::CallConv,
    ptr_size: u32,
    builder: &mut FunctionBuilder<'_>,
    ptr_ty: cir::Type,
    val_map: &mut HashMap<u32, cir::Value>,
) {
    let Some(d) = dest else { return };
    if results.is_empty() {
        return;
    }
    if matches!(ret_ty, sic_ir::Type::Struct(_) | sic_ir::Type::Union(_)) {
        if let sic_ir::abi::AggClass::Regs(chunks) =
            sic_ir::abi::classify_ret_cc(ret_ty, ptr_size, cc)
        {
            let size = ret_ty.size_of(ptr_size) as u32;
            let align = ret_ty.align_of(ptr_size).max(1);
            let slot = builder.create_sized_stack_slot(cir::StackSlotData::new(
                cir::StackSlotKind::ExplicitSlot, size, align.trailing_zeros() as u8,
            ));
            let addr = builder.ins().stack_addr(ptr_ty, slot, 0);
            for (c, r) in chunks.iter().zip(results) {
                crate::abi::store_chunk(builder, *r, addr, c);
            }
            val_map.insert(d.0, addr);
            return;
        }
    }
    val_map.insert(d.0, results[0]);
}

/// A call's `_Complex long double` result, popped from `st(0)` (real part) and
/// `st(1)` into a stack temporary in x87 format; the destination is its address.
fn bind_x87_complex(
    dest: &Option<ValId>,
    h: F80Refs,
    builder: &mut FunctionBuilder<'_>,
    ptr_ty: cir::Type,
    val_map: &mut HashMap<u32, cir::Value>,
) {
    let re = h.st0(builder);
    let im = h.st0(builder);
    let slot = builder.create_sized_stack_slot(cir::StackSlotData::new(cir::StackSlotKind::ExplicitSlot, 32, 4));
    let addr = builder.ins().stack_addr(ptr_ty, slot, 0);
    h.store(builder, addr, re, ptr_ty);
    let im_at = builder.ins().iadd_imm_s(addr, 16);
    h.store(builder, im_at, im, ptr_ty);
    if let Some(d) = dest { val_map.insert(d.0, addr); }
}

/// Marshal IR call arguments into Cranelift values per the System V ABI:
/// a small aggregate (Direct) is loaded from its pointer into one value per
/// eightbyte; a MEMORY aggregate (ByValStack) is passed as a pointer (Cranelift
/// copies it to the stack); a `long double` is written in x87 format to a
/// temporary passed the same way; scalars pass through with coercion. Arguments
/// past `named` are variadic and get the C default promotions in their natural
/// class. 16-byte stack alignment pads are inserted (abi::stack_pads). Returns
/// the flat value list and the matching `AbiParam`s.
#[allow(clippy::too_many_arguments)]
fn marshal_args(
    args: &[Val],
    ir_params: &[sic_ir::Type],
    named: usize,
    is_variadic: bool,
    cc: sic_ir::CallConv,
    ptr_size: u32,
    val_map: &HashMap<u32, cir::Value>,
    callee_refs: &HashMap<u32, cir::FuncRef>,
    data_refs: &HashMap<u32, cir::GlobalValue>,
    builder: &mut FunctionBuilder<'_>,
    ptr_ty: cir::Type,
    f80: Option<F80Refs>,
    vty: &HashMap<u32, Type>,
) -> (Vec<cir::Value>, Vec<cir::AbiParam>) {
    use crate::abi::{ParamPass, ArgKind};
    // One (value, AbiParam, kind) group per IR argument.
    let mut groups: Vec<Vec<(cir::Value, cir::AbiParam, ArgKind)>> = Vec::with_capacity(args.len());
    let mut regs = sic_ir::abi::ArgRegs::new(ptr_size, cc);
    for (i, a) in args.iter().enumerate() {
        let is_named = !is_variadic || i < named;
        let pass = if is_named && i < ir_params.len() {
            Some(regs.next(&ir_params[i]))
        } else if f80.is_some() && is_f80(vty, a) && cc == sic_ir::CallConv::SysV {
            Some(ParamPass::X87)
        } else if let Val::Local(id) = a {
            // A variadic aggregate (typed so by the frontend) is passed as a
            // named one of its type would be.
            vty.get(&id.0).filter(|t| matches!(t, Type::Struct(_) | Type::Union(_)))
                .map(|t| regs.next(t))
        } else {
            None
        };
        let mut g = Vec::new();
        match pass {
            Some(ParamPass::Scalar) => {
                let t = cl_type(&ir_params[i], ptr_size).unwrap_or(ct::I64);
                let v = rval(a, val_map, callee_refs, data_refs, builder, ptr_ty, t);
                let v = coerce(v, t, builder, ptr_ty);
                g.push((v, crate::abi::scalar_abi_param(&ir_params[i], ptr_size), ArgKind::Reg(t)));
            }
            Some(ParamPass::ByValStack(size, align)) => {
                let v = rval(a, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
                let v = coerce(v, ptr_ty, builder, ptr_ty);
                let size = (size + 7) & !7;
                g.push((v, cir::AbiParam::special(ptr_ty, cir::ArgumentPurpose::StructArgument(size)),
                        ArgKind::Stack { size, align }));
            }
            Some(ParamPass::X87) => {
                let v = rval(a, val_map, callee_refs, data_refs, builder, ptr_ty, ct::F64);
                let tmp = f80_temp(builder, ptr_ty);
                if let Some(h) = f80 { h.store(builder, tmp, v, ptr_ty); }
                g.push((tmp, cir::AbiParam::special(ptr_ty, cir::ArgumentPurpose::StructArgument(16)),
                        ArgKind::Stack { size: 16, align: 16 }));
            }
            Some(ParamPass::Direct(chunks)) => {
                let base = rval(a, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
                for c in &chunks {
                    let v = crate::abi::load_chunk(builder, base, c);
                    let t = crate::abi::chunk_cl_type(c);
                    g.push((v, cir::AbiParam::new(t), ArgKind::Reg(t)));
                }
            }
            Some(ParamPass::ByRef(size, align)) => {
                let src = rval(a, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
                let copy = crate::abi::byref_copy(builder, src, size, align, ptr_ty);
                g.push((copy, cir::AbiParam::new(ptr_ty), ArgKind::Reg(ptr_ty)));
            }
            None => {
                // Variadic (or over-provided) argument.
                let v = rval(a, val_map, callee_refs, data_refs, builder, ptr_ty, ct::I64);
                let mut v = va_promote(v, builder);
                // Microsoft x64: a variadic callee reads every argument from the
                // integer registers' home slots, so a `double` goes as its bits
                // in the integer register of its position.
                regs.note_scalar(builder.func.dfg.value_type(v).is_float());
                if cc == sic_ir::CallConv::Win64 && builder.func.dfg.value_type(v) == ct::F64 {
                    v = builder.ins().bitcast(ct::I64, cir::MemFlagsData::new(), v);
                }
                let t = builder.func.dfg.value_type(v);
                g.push((v, cir::AbiParam::new(t), ArgKind::Reg(t)));
            }
        }
        groups.push(g);
    }
    let kinds: Vec<ArgKind> = groups.iter().flatten()
        .map(|(_, _, k)| match k { ArgKind::Reg(t) => ArgKind::Reg(*t), ArgKind::Stack { size, align } => ArgKind::Stack { size: *size, align: *align } })
        .collect();
    let (pads, _) = crate::abi::stack_pads(&kinds);
    let mut vals = Vec::with_capacity(kinds.len());
    let mut abi = Vec::with_capacity(kinds.len());
    let mut k = 0usize;
    for g in groups {
        for (v, p, _) in g {
            if pads[k] {
                let slot = builder.create_sized_stack_slot(cir::StackSlotData::new(cir::StackSlotKind::ExplicitSlot, 8, 3));
                vals.push(builder.ins().stack_addr(ptr_ty, slot, 0));
                abi.push(crate::abi::pad_abi_param(ptr_ty));
            }
            vals.push(v);
            abi.push(p);
            k += 1;
        }
    }
    (vals, abi)
}

fn emit_terminator(
    term: &Terminator,
    builder: &mut FunctionBuilder<'_>,
    val_map: &HashMap<u32, cir::Value>,
    callee_refs: &HashMap<u32, cir::FuncRef>,
    data_refs: &HashMap<u32, cir::GlobalValue>,
    bb_map: &HashMap<u32, cir::Block>,
    ptr_ty: cir::Type,
    ret_chunks: Option<&[sic_ir::abi::Chunk]>,
    f80_ret: Option<F80Refs>,
    x87_complex: bool,
) {
    match term {
        Terminator::Ret(None) => { builder.ins().return_(&[]); }
        Terminator::Ret(Some(v)) => {
            if let Some(h) = f80_ret.filter(|_| x87_complex) {
                // `_Complex long double` result: the real part in `st(0)`, the
                // imaginary in `st(1)` (pushed first).
                let base = rval(v, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
                let re = h.load(builder, base);
                let im_at = builder.ins().iadd_imm_s(base, 16);
                let im = h.load(builder, im_at);
                builder.ins().call(h.ret, &[im]);
                builder.ins().call(h.ret, &[re]);
                builder.ins().return_(&[]);
            } else if let Some(h) = f80_ret {
                // `long double` result: leave it in x87 `st(0)` (C convention).
                let rv = rval(v, val_map, callee_refs, data_refs, builder, ptr_ty, ct::F64);
                let rv = coerce(rv, ct::F64, builder, ptr_ty);
                builder.ins().call(h.ret, &[rv]);
                builder.ins().return_(&[]);
            } else if let Some(chunks) = ret_chunks {
                // Small aggregate return: `v` is a pointer to the value; load each
                // eightbyte into its return register.
                let base = rval(v, val_map, callee_refs, data_refs, builder, ptr_ty, ptr_ty);
                let rets: Vec<cir::Value> =
                    chunks.iter().map(|c| crate::abi::load_chunk(builder, base, c)).collect();
                builder.ins().return_(&rets);
            } else {
                let hint = builder.func.signature.returns
                    .first().map(|p| p.value_type).unwrap_or(ct::I32);
                let rv = rval(v, val_map, callee_refs, data_refs, builder, ptr_ty, hint);
                let rv = coerce(rv, hint, builder, ptr_ty);
                builder.ins().return_(&[rv]);
            }
        }
        Terminator::Jump(bb) => {
            let cl_bb = bb_map[&bb.0];
            builder.ins().jump(cl_bb, &[]);
        }
        Terminator::CondJump { cond, then_bb, else_bb } => {
            let cv = rval(cond, val_map, callee_refs, data_refs, builder, ptr_ty, ct::I8);
            let then_cl = bb_map[&then_bb.0];
            let else_cl = bb_map[&else_bb.0];
            builder.ins().brif(cv, then_cl, &[], else_cl, &[]);
        }
        Terminator::Switch { val, default, arms } => {
            let v = rval(val, val_map, callee_refs, data_refs, builder, ptr_ty, ct::I32);
            let default_cl = bb_map[&default.0];
            for (arm_val, arm_bb) in arms {
                let arm_cl = bb_map[&arm_bb.0];
                let next_bb = builder.create_block();
                // A label is the value in its type; the comparison has that width.
                let bits = builder.func.dfg.value_type(v).bits();
                let imm = if bits < 64 { (*arm_val << (64 - bits)) >> (64 - bits) } else { *arm_val };
                let eq = builder.ins().icmp_imm_s(cir::condcodes::IntCC::Equal, v, imm);
                builder.ins().brif(eq, arm_cl, &[], next_bb, &[]);
                builder.seal_block(next_bb);
                builder.switch_to_block(next_bb);
            }
            builder.ins().jump(default_cl, &[]);
        }
        Terminator::Unreachable => {
            builder.ins().trap(cir::TrapCode::STACK_OVERFLOW);
        }
    }
}

// ── Low-level helpers ─────────────────────────────────────────────────────────

/// Coerce a scalar Cranelift value to `to` for a promoted-variable `def_var`:
/// int↔int resize (matching a narrower/wider memory store), float↔float resize, or
/// a same-width bitcast across categories. A no-op when already `to`.
fn coerce_scalar(builder: &mut FunctionBuilder<'_>, v: cir::Value, to: cir::Type) -> cir::Value {
    let from = builder.func.dfg.value_type(v);
    if from == to { return v; }
    if from.is_int() && to.is_int() {
        if from.bits() < to.bits() { builder.ins().uextend(to, v) } else { builder.ins().ireduce(to, v) }
    } else if from.is_float() && to.is_float() {
        if from.bits() < to.bits() { builder.ins().fpromote(to, v) } else { builder.ins().fdemote(to, v) }
    } else if from.bits() == to.bits() {
        if from.is_vector() && to.is_vector() { return super::simd::bitcast(builder, v, to); }
        builder.ins().bitcast(to, MemFlagsData::new(), v)
    } else {
        v // width+category mismatch — not produced for a promoted scalar local
    }
}

fn rval(
    val: &Val,
    val_map: &HashMap<u32, cir::Value>,
    callee_refs: &HashMap<u32, cir::FuncRef>,
    data_refs: &HashMap<u32, cir::GlobalValue>,
    builder: &mut FunctionBuilder<'_>,
    ptr_ty: cir::Type,
    hint: cir::Type,
) -> cir::Value {
    let safe_hint = if hint == ct::INVALID { ct::I64 } else { hint };
    match val {
        Val::Local(id) => val_map.get(&id.0).copied()
            .unwrap_or_else(|| builder.ins().iconst(safe_hint, 0)),
        Val::Const(c)  => emit_const(c, safe_hint, builder, ptr_ty),
        Val::Global(gref) => {
            if let Some(&gv) = data_refs.get(&gref.0) {
                // A TLS symbol is accessed through the TLS ABI (%fs-relative /
                // __tls_get_addr), not a plain GOT/PC-relative address.
                let is_tls = matches!(
                    builder.func.global_values[gv],
                    cir::GlobalValueData::Symbol { tls: true, .. }
                );
                if is_tls {
                    builder.ins().tls_value(ptr_ty, gv)
                } else {
                    builder.ins().symbol_value(ptr_ty, gv)
                }
            } else {
                builder.ins().iconst(ptr_ty, 0)
            }
        }
        Val::Func(fref) => {
            if let Some(&cl_fref) = callee_refs.get(&fref.0) {
                builder.ins().func_addr(ptr_ty, cl_fref)
            } else {
                builder.ins().iconst(ptr_ty, 0)
            }
        }
    }
}

/// Choose an integer type that can hold `v` without truncation. If the value
/// fits the requested `hint` width it is used as-is; otherwise it is widened to
/// i64. This prevents a 64-bit constant from being silently masked to 32 bits
/// when a caller passes a narrow hint.
fn int_const_type(fits: bool, hint: cir::Type) -> cir::Type {
    if fits { hint } else { ct::I64 }
}

fn emit_const(c: &Constant, hint: cir::Type, builder: &mut FunctionBuilder<'_>, ptr_ty: cir::Type) -> cir::Value {
    match c {
        Constant::Int(v) => {
            if hint.is_float() { builder.ins().f64const(*v as f64) }
            // Cranelift's `iconst` maxes out at I64; build an I128 by extending
            // a 64-bit const (sign-extend a signed constant).
            else if hint == ct::I128 {
                let lo = builder.ins().iconst(ct::I64, *v);
                builder.ins().sextend(ct::I128, lo)
            }
            else {
                let fits = match hint.bits() {
                    8  => *v >= i8::MIN as i64 && *v <= u8::MAX as i64,
                    16 => *v >= i16::MIN as i64 && *v <= u16::MAX as i64,
                    32 => *v >= i32::MIN as i64 && *v <= u32::MAX as i64,
                    _  => true,
                };
                builder.ins().iconst(int_const_type(fits, hint), *v)
            }
        }
        Constant::UInt(v) => {
            if hint.is_float() { builder.ins().f64const(*v as f64) }
            else if hint == ct::I128 {
                let lo = builder.ins().iconst(ct::I64, *v as i64);
                builder.ins().uextend(ct::I128, lo)
            }
            else {
                let fits = match hint.bits() {
                    8  => *v <= u8::MAX as u64,
                    16 => *v <= u16::MAX as u64,
                    32 => *v <= u32::MAX as u64,
                    _  => true,
                };
                builder.ins().iconst(int_const_type(fits, hint), *v as i64)
            }
        }
        Constant::Float(v) => {
            if hint == ct::F32 { builder.ins().f32const(*v as f32) }
            else { builder.ins().f64const(*v) }
        }
        // Cranelift computes `long double` as a double (doc/backends.md).
        Constant::F80(x) => builder.ins().f64const(sic_ir::f80::to_f64(x)),
        Constant::Bool(b) => builder.ins().iconst(ct::I8, if *b { 1 } else { 0 }),
        Constant::Null | Constant::Undef | Constant::Zeroinit if hint == ct::I128 => {
            let lo = builder.ins().iconst(ct::I64, 0);
            builder.ins().uextend(ct::I128, lo)
        }
        Constant::Null | Constant::Undef | Constant::Zeroinit => builder.ins().iconst(hint, 0),
        Constant::Bytes(_) => builder.ins().iconst(ptr_ty, 0),
        // Only appears in global initializers (handled in the data section);
        // never emitted into a function body.
        Constant::GlobalAddr(_) => builder.ins().iconst(ptr_ty, 0),
        Constant::Aggregate { .. } => builder.ins().iconst(ptr_ty, 0),
    }
}

pub fn coerce(v: cir::Value, target: cir::Type, builder: &mut FunctionBuilder<'_>, _ptr_ty: cir::Type) -> cir::Value {
    let src = builder.func.dfg.value_type(v);
    if src == target || target == ct::INVALID || src == ct::INVALID { return v; }
    if target.is_float() {
        if src.is_float() {
            return if target.bits() > src.bits() {
                builder.ins().fpromote(target, v)
            } else {
                builder.ins().fdemote(target, v)
            };
        }
        return builder.ins().fcvt_from_sint(target, v);
    }
    if src.is_float() && target.is_int() {
        return builder.ins().fcvt_to_sint_sat(target, v);
    }
    if src.is_int() && target.is_int() {
        return if src.bits() < target.bits() {
            builder.ins().uextend(target, v)
        } else if src.bits() > target.bits() {
            builder.ins().ireduce(target, v)
        } else {
            v
        };
    }
    v
}

fn emit_binop(op: &BinOp, l: cir::Value, r: cir::Value, builder: &mut FunctionBuilder<'_>) -> cir::Value {
    match op {
        BinOp::Add  => builder.ins().iadd(l, r),
        BinOp::Sub  => builder.ins().isub(l, r),
        BinOp::Mul  => builder.ins().imul(l, r),
        BinOp::SDiv => builder.ins().sdiv(l, r),
        BinOp::UDiv => builder.ins().udiv(l, r),
        BinOp::SRem => builder.ins().srem(l, r),
        BinOp::URem => builder.ins().urem(l, r),
        BinOp::FAdd => builder.ins().fadd(l, r),
        BinOp::FSub => builder.ins().fsub(l, r),
        BinOp::FMul => builder.ins().fmul(l, r),
        BinOp::FDiv => builder.ins().fdiv(l, r),
        BinOp::FRem => {
            // fmod(a,b) = a - trunc(a/b) * b
            let q = builder.ins().fdiv(l, r);
            let t = builder.ins().trunc(q);
            let p = builder.ins().fmul(t, r);
            builder.ins().fsub(l, p)
        }
        BinOp::And  => builder.ins().band(l, r),
        BinOp::Or   => builder.ins().bor(l, r),
        BinOp::Xor  => builder.ins().bxor(l, r),
        BinOp::Shl  => builder.ins().ishl(l, r),
        BinOp::AShr => builder.ins().sshr(l, r),
        BinOp::LShr => builder.ins().ushr(l, r),
        BinOp::Rotl => builder.ins().rotl(l, r),
        BinOp::Rotr => builder.ins().rotr(l, r),
    }
}

fn emit_cmp(op: &CmpOp, l: cir::Value, r: cir::Value, ty: cir::Type, builder: &mut FunctionBuilder<'_>) -> cir::Value {
    if ty.is_float() {
        let fcc = match op {
            CmpOp::FOEq => cir::condcodes::FloatCC::Equal,
            CmpOp::FONe => cir::condcodes::FloatCC::NotEqual,
            CmpOp::FOLt => cir::condcodes::FloatCC::LessThan,
            CmpOp::FOLe => cir::condcodes::FloatCC::LessThanOrEqual,
            CmpOp::FOGt => cir::condcodes::FloatCC::GreaterThan,
            CmpOp::FOGe => cir::condcodes::FloatCC::GreaterThanOrEqual,
            _ => cir::condcodes::FloatCC::Equal,
        };
        return builder.ins().fcmp(fcc, l, r);
    }
    let icc = match op {
        CmpOp::IEq  => cir::condcodes::IntCC::Equal,
        CmpOp::INe  => cir::condcodes::IntCC::NotEqual,
        CmpOp::ISLt => cir::condcodes::IntCC::SignedLessThan,
        CmpOp::ISLe => cir::condcodes::IntCC::SignedLessThanOrEqual,
        CmpOp::ISGt => cir::condcodes::IntCC::SignedGreaterThan,
        CmpOp::ISGe => cir::condcodes::IntCC::SignedGreaterThanOrEqual,
        CmpOp::IULt => cir::condcodes::IntCC::UnsignedLessThan,
        CmpOp::IULe => cir::condcodes::IntCC::UnsignedLessThanOrEqual,
        CmpOp::IUGt => cir::condcodes::IntCC::UnsignedGreaterThan,
        CmpOp::IUGe => cir::condcodes::IntCC::UnsignedGreaterThanOrEqual,
        _           => cir::condcodes::IntCC::Equal,
    };
    builder.ins().icmp(icc, l, r)
}

fn emit_cast(
    val: cir::Value, src: cir::Type, op: CastOp, dst: cir::Type,
    builder: &mut FunctionBuilder<'_>, ptr_ty: cir::Type,
) -> cir::Value {
    if src == dst { return val; }
    match op {
        CastOp::SExt => {
            if dst.bits() > src.bits() { builder.ins().sextend(dst, val) }
            else if dst.bits() < src.bits() { builder.ins().ireduce(dst, val) }
            else { val }
        }
        CastOp::ZExt | CastOp::BoolToInt => {
            if dst.bits() > src.bits() { builder.ins().uextend(dst, val) }
            else if dst.bits() < src.bits() { builder.ins().ireduce(dst, val) }
            else { val }
        }
        CastOp::Trunc => {
            if dst.bits() < src.bits() { builder.ins().ireduce(dst, val) }
            else { coerce(val, dst, builder, ptr_ty) }
        }
        CastOp::BitCast | CastOp::IntToPtr | CastOp::PtrToInt | CastOp::Typed => coerce(val, dst, builder, ptr_ty),
        // x64 float<->int conversions require the GPR side to be 32 or 64 bits.
        // For narrower ints (i8/i16) widen to i32 first / reduce afterwards.
        CastOp::SIToFP  => {
            let v = if src.bits() < 32 { builder.ins().sextend(ct::I32, val) } else { val };
            builder.ins().fcvt_from_sint(dst, v)
        }
        CastOp::UIToFP  => {
            let v = if src.bits() < 32 { builder.ins().uextend(ct::I32, val) } else { val };
            builder.ins().fcvt_from_uint(dst, v)
        }
        CastOp::FPToSI  => {
            if dst.bits() < 32 {
                let w = builder.ins().fcvt_to_sint_sat(ct::I32, val);
                builder.ins().ireduce(dst, w)
            } else {
                builder.ins().fcvt_to_sint_sat(dst, val)
            }
        }
        CastOp::FPToUI  => {
            // As GCC on x86-64: a narrow result through a 32-bit signed
            // conversion, a 32-bit one through a 64-bit one (so all of
            // 0..=u32::MAX converts), truncated; a 64-bit one unsigned when
            // the value is not negative (a negative one converts as signed).
            // Out of range, each saturates where GCC gives what `cvttsd2si`
            // does: undefined in C, and defined here.
            if dst.bits() < 32 {
                let w = builder.ins().fcvt_to_sint_sat(ct::I32, val);
                builder.ins().ireduce(dst, w)
            } else if dst.bits() == 32 {
                let w = builder.ins().fcvt_to_sint_sat(ct::I64, val);
                builder.ins().ireduce(dst, w)
            } else {
                let s = builder.ins().fcvt_to_sint_sat(dst, val);
                let u = builder.ins().fcvt_to_uint_sat(dst, val);
                let zero = if builder.func.dfg.value_type(val) == ct::F32 {
                    builder.ins().f32const(0.0)
                } else {
                    builder.ins().f64const(0.0)
                };
                let neg = builder.ins().fcmp(cir::condcodes::FloatCC::LessThan, val, zero);
                builder.ins().select(neg, s, u)
            }
        }
        CastOp::FPExt   => builder.ins().fpromote(dst, val),
        CastOp::FPTrunc => builder.ins().fdemote(dst, val),
    }
}

/// Copies and fills up to this many bytes are expanded to loads and stores
/// (at most eight 16-byte pieces) instead of calling `memcpy`/`memset`, as GCC
/// and Clang do for small constant sizes.
const SMALL_MEM_OP: u64 = 128;

/// Split `size` bytes into (offset, type) pieces of 16 (a vector register; not
/// without `sse`), 8, 4, 2 and 1 bytes, largest first. The accesses carry no
/// alignment promise.
/// Whole 16-byte pieces matter for SIMD data: a vector load of bytes that were
/// just stored in 8-byte halves cannot be forwarded from the store buffer and
/// stalls.
fn small_mem_pieces(size: u64, sse: bool) -> Vec<(i32, cir::Type)> {
    let mut out = Vec::new();
    let mut off = 0u64;
    for (w, t) in [(16u64, ct::I8X16), (8, ct::I64), (4, ct::I32), (2, ct::I16), (1, ct::I8)] {
        if w == 16 && !sse { continue; }
        while size - off >= w {
            out.push((off as i32, t));
            off += w;
        }
    }
    out
}
