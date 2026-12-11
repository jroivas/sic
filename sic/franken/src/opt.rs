//! The `opt.<pass>` stages in SIC: sic/opt, sic-opt's IR passes
//! (sic/design/opt.md), through the crate `sic --emit-crate` wrote for it.
//!
//! This is sic-opt's `run_ir_passes` with each pass in Rust or in SIC. When
//! every enabled pass is SIC, sic/opt runs the whole stage in one call. Else
//! the fixpoint loop is here: a Rust pass runs on the module in place, and a
//! run of SIC passes in a row is one `.sir` round trip per round, the module
//! written, rewritten by SIC and read back.

use std::sync::OnceLock;
use sic_ir::Module;
use sic_opt::ir::{self as passes, IrPass};
use sic_opt::PassConfig;

#[allow(dead_code, unused_imports, clippy::all)]
mod bindings {
    include!(env!("SIC_OPT_BINDINGS"));
}

/// The IR passes in pipeline order, as sic/opt's bits (`1 << index`) and the
/// stages `opt.<name>`. The first seven are sic-opt's `-f` names; `slots` is
/// what runs after the loop when `dce` is on, and `asm` is specialize_asm,
/// after the IR stage.
const PASSES: [&str; 9] = ["inline", "vec-split", "devirtual", "ir-fold", "algebraic", "dce", "tree-rec", "slots", "asm"];
const SLOTS: u32 = 1 << 7;
const DCE: u32 = 1 << 5;

fn bit(name: &str) -> u32 {
    PASSES.iter().position(|p| *p == name).map_or(0, |i| 1 << i)
}

/// Whether sic/opt has pass `name`.
pub fn built(name: &str) -> bool {
    bindings::built() & bit(name) != 0
}

/// The passes that run in SIC, as bits.
static SIC: OnceLock<u32> = OnceLock::new();

pub fn set_active(active: &[&str]) {
    let mask = active.iter().filter_map(|n| n.strip_prefix("opt.")).fold(0, |m, n| m | bit(n));
    let _ = SIC.set(mask);
}

/// A Rust pass, as run_ir_passes makes it.
fn rust_pass(i: usize, cfg: &PassConfig) -> Box<dyn IrPass> {
    match i {
        0 => Box::new(passes::inline::Inline::new(cfg.inline_threshold, cfg.inline_aggressive)),
        1 => Box::new(passes::vec_split::VecSplit::new()),
        2 => Box::new(passes::devirtual::Devirtualize::new()),
        3 => Box::new(passes::fold::IrFold::new()),
        4 => Box::new(passes::algebraic::Algebraic::new()),
        5 => Box::new(passes::dce::Dce::new()),
        _ => Box::new(passes::tree_rec::TreeRec::new()),
    }
}

/// The module through sic/opt's `Run`: `m` is replaced by what came back;
/// whether a pass changed it. `self_done` is the SIC inliner's state, kept
/// from round to round as sic-opt's `Inline` keeps its own.
fn sic_run(m: &mut Module, mask: u32, self_done: &mut String, fixpoint: bool, cfg: &PassConfig, enabled: u32) -> bool {
    let ptr_size = sic_ir::target::ptr_size();
    let triple = if ptr_size == 4 { "i386-unknown-linux-gnu" } else { "x86_64-unknown-linux-gnu" };
    let target = sic_sir::Target { triple: triple.to_string(), ptr_size };
    let sir = sic_sir::write(m, &target, &format!("sic {}", env!("CARGO_PKG_VERSION")));
    // Scalars only, which zero bits make valid: built zeroed, then set.
    let mut c: bindings::Config = unsafe { std::mem::zeroed() };
    c.enabled = enabled;
    c.sic = cfg.sic;
    c.debug = cfg.debug;
    c.max_iters = cfg.max_iters as u32;
    c.inline_threshold = cfg.inline_threshold as u32;
    c.inline_aggressive = cfg.inline_aggressive;
    let mut r = bindings::run(&sir, mask, self_done.as_str(), fixpoint, &mut c);
    let out = if !r.error.is_empty() {
        Err(r.error.to_string_lossy().into_owned())
    } else {
        let bytes = if r.size == 0 || r.data.is_null() { &[][..] } else { unsafe { std::slice::from_raw_parts(r.data, r.size as usize) } };
        sic_sir::read(bytes, &target).map_err(|e| format!("reading SIC's module: {}", e))
    };
    let changed = r.changed;
    *self_done = r.self_done.to_string_lossy().into_owned();
    bindings::free(&mut r);
    match out {
        Ok(back) => *m = back,
        Err(e) => {
            eprintln!("sic: error: SIC optimizer: {}", e);
            std::process::exit(1);
        }
    }
    changed
}

/// `Stages::specialize_asm`: sic/opt's, through `.sir`.
pub fn specialize_asm(m: &mut Module) -> Result<(), String> {
    let ptr_size = sic_ir::target::ptr_size();
    let triple = if ptr_size == 4 { "i386-unknown-linux-gnu" } else { "x86_64-unknown-linux-gnu" };
    let target = sic_sir::Target { triple: triple.to_string(), ptr_size };
    let sir = sic_sir::write(m, &target, &format!("sic {}", env!("CARGO_PKG_VERSION")));
    let mut r = bindings::specialize_asm(&sir);
    let out = if !r.error.is_empty() {
        Err(r.error.to_string_lossy().into_owned())
    } else {
        let bytes = if r.size == 0 || r.data.is_null() { &[][..] } else { unsafe { std::slice::from_raw_parts(r.data, r.size as usize) } };
        sic_sir::read(bytes, &target).map_err(|e| format!("reading SIC's module: {}", e))
    };
    bindings::free(&mut r);
    *m = out?;
    Ok(())
}

/// `Stages::ir_passes`: sic-opt's run_ir_passes with the passes `SIC_PARTS`
/// names in SIC.
pub fn ir_passes(m: &mut Module, cfg: &PassConfig) {
    let sic = *SIC.get().unwrap_or(&0);
    let mut enabled = 0;
    for (i, name) in PASSES[..7].iter().enumerate() {
        if cfg.is_enabled(name) { enabled |= 1 << i; }
    }
    if enabled & DCE != 0 { enabled |= SLOTS; }
    if sic == 0 || enabled & sic == 0 {
        return sic_opt::run_ir_passes(m, cfg);
    }
    if enabled & !sic == 0 {
        sic_run(m, 0, &mut String::new(), true, cfg, enabled);
        return;
    }
    // IrPassManager::run, in Rust and SIC.
    let order: Vec<usize> = (0..7).filter(|i| enabled & (1 << i) != 0).collect();
    let mut self_done = String::new();
    let mut rust: Vec<Option<Box<dyn IrPass>>> = (0..7)
        .map(|i| (enabled & !sic & (1 << i) != 0).then(|| rust_pass(i, cfg))).collect();
    if !order.is_empty() {
        if cfg.debug {
            let names: Vec<&str> = order.iter().map(|&i| PASSES[i]).collect();
            eprintln!("ir passes: {}", names.join(", "));
        }
        for iter in 0..cfg.max_iters {
            let mut changed = false;
            let mut k = 0;
            while k < order.len() {
                let i = order[k];
                if let Some(p) = rust[i].as_mut() {
                    changed |= p.run(m);
                    k += 1;
                    continue;
                }
                let mut mask = 0;
                while k < order.len() && rust[order[k]].is_none() {
                    mask |= 1 << order[k];
                    k += 1;
                }
                changed |= sic_run(m, mask, &mut self_done, false, cfg, enabled);
            }
            if !changed { break; }
            if iter + 1 == cfg.max_iters && cfg.debug {
                eprintln!("ir passes: hit fixpoint cap ({} iters)", cfg.max_iters);
            }
        }
    }
    if enabled & DCE != 0 {
        if sic & SLOTS != 0 {
            sic_run(m, SLOTS, &mut self_done, false, cfg, enabled);
        } else {
            passes::asm_imm::prune_dead_blocks(m);
            passes::slots::run(m);
        }
    }
}
