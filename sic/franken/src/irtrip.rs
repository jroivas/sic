//! `SIC_SIR_ROUNDTRIP=sic`: a module's `.sir` bytes read and written again by
//! sic/ir (ReadSir, WriteSir), through sic/irtrip, the part `sic --emit-crate`
//! wrote a crate for. The driver compares the bytes (sic/design/sir.md). Each
//! type's layout and ABI classes, as sic/ir computes them, must also be
//! sic-ir's.

use sic_ir::abi::{classify_params, classify_param_cc, classify_ret_cc, ret_in_memory_cc, ret_in_x87_pair, AggClass, Chunk, ParamPass, RegClass};
use sic_ir::analysis::{store_type, value_types};
use sic_ir::{CallConv, Instr, Type};
use std::fmt::Write;

#[allow(dead_code, unused_imports, clippy::all)]
mod bindings {
    include!(env!("SIC_IRTRIP_BINDINGS"));
}

/// What a SIC function returned: its bytes, or its error.
fn take(mut b: bindings::Bytes) -> Result<Vec<u8>, String> {
    let out = if !b.error.is_empty() {
        Err(b.error.to_string_lossy().into_owned())
    } else if b.size == 0 || b.data.is_null() {
        Ok(Vec::new())
    } else {
        Ok(unsafe { std::slice::from_raw_parts(b.data, b.size as usize) }.to_vec())
    };
    bindings::free(&mut b);
    out
}

pub fn round_trip(sir: &[u8]) -> Result<Vec<u8>, String> {
    let again = take(bindings::round_trip(sir))?;
    let sic = String::from_utf8_lossy(&take(bindings::facts(sir))?).into_owned();
    let rust = facts(sir)?;
    if let Some((s, r)) = sic.lines().zip(rust.lines()).find(|(s, r)| s != r) {
        return Err(format!("type facts differ:\n  SIC:  {}\n  Rust: {}", s, r));
    }
    if sic.lines().count() != rust.lines().count() {
        return Err("type facts differ in length".into());
    }
    Ok(again)
}

fn chunks(out: &mut String, cs: &[Chunk]) {
    out.push('D');
    for c in cs {
        let _ = write!(out, "{}{}+{}", if c.class == RegClass::Int { "i" } else { "s" }, c.offset, c.bytes);
    }
}

fn pass(out: &mut String, p: &ParamPass) {
    match p {
        ParamPass::Scalar => out.push('S'),
        ParamPass::X87 => out.push('X'),
        ParamPass::ByValStack(s, a) => { let _ = write!(out, "V{}/{}", s, a); }
        ParamPass::ByRef(s, a) => { let _ = write!(out, "R{}/{}", s, a); }
        ParamPass::Direct(cs) => chunks(out, cs),
    }
}

fn agg(out: &mut String, c: &AggClass) {
    match c {
        AggClass::Memory(s) => { let _ = write!(out, "M{}", s); }
        AggClass::Regs(cs) => chunks(out, cs),
    }
}

/// irtrip.sic's `Facts`, from sic-ir.
fn facts(sir: &[u8]) -> Result<String, String> {
    let (types, target) = sic_sir::types(sir)?;
    let ps = target.ptr_size;
    let mut out = String::new();
    for (i, t) in types.iter().enumerate() {
        let _ = write!(out, "{} s{} a{}", i, t.size_of(ps), t.align_of(ps));
        match t {
            Type::Struct(s) => {
                let (offs, bits, _) = s.layout_full(ps);
                out.push_str(" f");
                for j in 0..s.fields.len() {
                    let _ = write!(out, " {}.{}.{}", offs[j], bits[j], s.member_align(j, ps));
                }
            }
            Type::Union(u) => {
                out.push_str(" f");
                for j in 0..u.fields.len() { let _ = write!(out, " {}", u.member_align(j, ps)); }
            }
            _ => {}
        }
        if matches!(t, Type::Struct(_) | Type::Union(_)) {
            out.push_str(" rs:");
            agg(&mut out, &classify_ret_cc(t, ps, CallConv::SysV));
            out.push_str(" rw:");
            agg(&mut out, &classify_ret_cc(t, ps, CallConv::Win64));
        }
        if matches!(t, Type::Struct(_) | Type::Union(_) | Type::Array { .. } | Type::Float80) {
            out.push_str(" ps:");
            pass(&mut out, &classify_param_cc(t, ps, CallConv::SysV));
            out.push_str(" pw:");
            pass(&mut out, &classify_param_cc(t, ps, CallConv::Win64));
            let _ = write!(out, " m{}{} x{}", ret_in_memory_cc(t, ps, CallConv::SysV) as u8,
                ret_in_memory_cc(t, ps, CallConv::Win64) as u8, ret_in_x87_pair(t, ps) as u8);
        }
        if let Type::Function(f) = t {
            out.push_str(" p");
            for p in classify_params(&f.params, ps, f.cc) {
                out.push(' ');
                pass(&mut out, &p);
            }
        }
        out.push('\n');
    }
    analysis(&mut out, sir, &types, &target)?;
    Ok(out)
}

/// irtrip.sic's `TypeName`: the type's index in the file's table, or its shape.
fn type_name(types: &[Type], t: &Type) -> String {
    if let Some(i) = types.iter().position(|x| x == t) { return i.to_string(); }
    match t {
        Type::Pointer(p) => format!("*{}", type_name(types, p)),
        Type::Bool => "bool".into(),
        Type::Void => "void".into(),
        Type::Float64 => "f64".into(),
        Type::Float80 => "f80".into(),
        Type::Int { bits, signed } => format!("{}{}", if *signed { "i" } else { "u" }, bits),
        _ => "?".into(),
    }
}

fn set<T: Copy + Ord + std::fmt::Display>(out: &mut String, what: &str, s: impl IntoIterator<Item = T>) {
    let mut v: Vec<T> = s.into_iter().collect();
    v.sort();
    out.push_str(what);
    for x in v { let _ = write!(out, " {}", x); }
}

/// irtrip.sic's `Analysis`, from sic-ir.
fn analysis(out: &mut String, sir: &[u8], types: &[Type], target: &sic_sir::Target) -> Result<(), String> {
    let m = sic_sir::read(sir, target)?;
    set(out, "live f", m.reachable_functions());
    set(out, " g", m.used_globals());
    set(out, " x", m.used_externs());
    out.push('\n');
    for (fi, f) in m.functions.iter().enumerate() {
        let vt = value_types(f);
        let _ = write!(out, "fn {}:", fi);
        let mut ids: Vec<&u32> = vt.keys().collect();
        ids.sort();
        for id in ids { let _ = write!(out, " {}={}", id, type_name(types, &vt[id])); }
        out.push_str(" st");
        for bb in &f.blocks {
            for i in &bb.instrs {
                if let Instr::Store { val, .. } | Instr::VolatileStore { val, .. } = i {
                    match store_type(&vt, val) {
                        Some(t) => { let _ = write!(out, " {}", type_name(types, &t)); }
                        None => out.push_str(" -"),
                    }
                }
            }
        }
        out.push('\n');
    }
    Ok(())
}
