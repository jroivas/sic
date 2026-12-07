//! `SIC_SIR_ROUNDTRIP=sic`: a module's `.sir` bytes read and written again by
//! sic/ir (ReadSir, WriteSir), through sic/irtrip, the part `sic --emit-crate`
//! wrote a crate for. The driver compares the bytes (sic/design/sir.md).

#[allow(dead_code, unused_imports, clippy::all)]
mod bindings {
    include!(env!("SIC_IRTRIP_BINDINGS"));
}

pub fn round_trip(sir: &[u8]) -> Result<Vec<u8>, String> {
    let mut b = bindings::round_trip(sir);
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
