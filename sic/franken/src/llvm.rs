//! The `llvm` stage in SIC: sic/llvm, the LLVM back end over LLVM-C, through
//! the crate `sic --emit-crate` wrote for it (sic/design/llvm.md). The module
//! crosses as `.sir`, the options as a flat struct, and the object comes back.

use sic_ir::{Backend, BackendError, BackendOptions, Module, OptLevel, StackProtector};

#[allow(dead_code, unused_imports, clippy::all)]
mod bindings {
    include!(env!("SIC_LLVM_BINDINGS"));
}

pub struct SicLlvm;

impl Backend for SicLlvm {
    fn name(&self) -> &'static str { "llvm" }

    fn compile_module(&mut self, module: &Module, opts: &BackendOptions) -> Result<Vec<u8>, BackendError> {
        // The triple .sir records is not read: the back end takes LLVM's, as sic-llvm.
        let triple = if opts.ptr_size == 4 { "i386-unknown-linux-gnu" } else { "x86_64-unknown-linux-gnu" };
        let target = sic_sir::Target { triple: triple.to_string(), ptr_size: opts.ptr_size };
        let sir = sic_sir::write(module, &target, &format!("sic {}", env!("CARGO_PKG_VERSION")));
        let m = &opts.mitigations;
        // Scalars only, which zero bits make valid: built zeroed, then set.
        let mut o: bindings::Options = unsafe { std::mem::zeroed() };
        o.ptr_size = opts.ptr_size;
        o.opt = match opts.opt { OptLevel::None => 0, OptLevel::Basic => 1, OptLevel::Speed => 2, OptLevel::Size => 3 };
        o.debug_info = opts.debug_info;
        o.pic = opts.pic;
        o.pie = opts.pie;
        o.assembly = opts.assembly;
        o.function_sections = opts.function_sections;
        o.sse = opts.sse;
        o.x87 = opts.x87;
        o.no_text_data = opts.no_text_data;
        o.no_red_zone = opts.no_red_zone;
        o.function_align = opts.function_align.map_or(-1, |a| a as i64);
        o.return_thunk = m.return_thunk;
        o.retpoline = m.retpoline;
        o.retpoline_external = m.retpoline_external;
        o.indirect_branch_cs_prefix = m.indirect_branch_cs_prefix;
        o.harden_sls_ret = m.harden_sls_ret;
        o.harden_sls_ijmp = m.harden_sls_ijmp;
        o.stack_protector = match m.stack_protector {
            StackProtector::None => 0, StackProtector::On => 1, StackProtector::Strong => 2, StackProtector::All => 3,
        };
        o.has_stack_guard = m.stack_guard.is_some();
        o.has_stack_guard_reg = m.stack_guard_reg.is_some();
        o.has_stack_guard_symbol = m.stack_guard_symbol.is_some();
        o.has_stack_guard_offset = m.stack_guard_offset.is_some();
        o.stack_guard_offset = m.stack_guard_offset.unwrap_or(0);
        o.has_patchable_entry = m.patchable_entry.is_some();
        (o.patchable_n, o.patchable_prefix) = m.patchable_entry.unwrap_or((0, 0));
        o.cf_branch = m.cf_branch;
        o.cf_return = m.cf_return;
        o.has_zero_call_used_regs = m.zero_call_used_regs.is_some();
        o.has_stack_alignment = m.stack_alignment.is_some();
        o.stack_alignment = m.stack_alignment.unwrap_or(0);
        let s = |v: &Option<String>| v.clone().unwrap_or_default();
        let mut obj = bindings::compile(&sir, &mut o, opts.features.join(","), s(&m.stack_guard),
            s(&m.stack_guard_reg), s(&m.stack_guard_symbol), s(&m.zero_call_used_regs));
        let out = if !obj.error.is_empty() {
            Err(obj.error.to_string_lossy().into_owned().into())
        } else if obj.size == 0 || obj.data.is_null() {
            Ok(Vec::new())
        } else {
            Ok(unsafe { std::slice::from_raw_parts(obj.data, obj.size as usize) }.to_vec())
        };
        bindings::free(&mut obj);
        out
    }

    fn mitigations(&self) -> bool { true }

    fn writes_assembly(&self) -> bool { true }

    fn sic(&self) -> bool { true }
}

/// The back ends with SIC's LLVM in place of sic-llvm.
pub fn backends() -> Vec<Box<dyn Backend>> {
    (sic::Stages::RUST.backends)().into_iter()
        .map(|b| if b.name() == "llvm" { Box::new(SicLlvm) as Box<dyn Backend> } else { b })
        .collect()
}
