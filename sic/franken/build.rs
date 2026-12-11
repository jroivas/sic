//! Links in each part sic/build.sh built, and sets `cfg(sic_<part>)` for it. A part
//! is a SIC folder module `sic/<part>/` built with `--emit-crate`: the library
//! `sic/<part>/lib<part>.a` and its bindings `sic/<part>/rust/src/bindings.rs`,
//! included as `SIC_<PART>_BINDINGS`. A part that is not built is left out, and
//! its Rust stage runs. Parts use std, so with any part libstd (the sysroot's,
//! which ./build.sh installed) is linked too, after the libraries in sic/ that
//! parts import (LIBS). (The sicpp module comes in through the sic crate.)

use std::path::Path;

/// The parts there are, as sic/<name>/ folders; parts.rs lists the stages they
/// give (opt: the `opt.<pass>` stages). irtrip is no stage: it is
/// `SIC_SIR_ROUNDTRIP=sic`. llvm needs LLVM, so only with the `llvm` feature
/// (whose inkwell links libLLVM).
const PARTS: &[&str] = &["lexer", "irtrip", "opt", "llvm"];

/// The libraries the parts import, as sic/build.sh's LIBS, in link order (a
/// library before the ones it imports).
const LIBS: &[&str] = &["ir", "cbor"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let sic_dir = Path::new(&manifest).join("..");
    let std_dir = sic_dir.join("../siccomp/target/lib/sic");
    println!("cargo:rerun-if-changed={}", std_dir.join("libstd.a").display());
    let mut any = false;
    for part in PARTS {
        println!("cargo:rustc-check-cfg=cfg(sic_{})", part);
        let dir = sic_dir.join(part);
        let lib = dir.join(format!("lib{}.a", part));
        let bindings = dir.join("rust/src/bindings.rs");
        for f in [&lib, &bindings] { println!("cargo:rerun-if-changed={}", f.display()); }
        if !lib.exists() || !bindings.exists() { continue; }
        if *part == "llvm" && std::env::var_os("CARGO_FEATURE_LLVM").is_none() { continue; }
        println!("cargo:rustc-cfg=sic_{}", part);
        println!("cargo:rustc-env=SIC_{}_BINDINGS={}", part.to_uppercase(), bindings.canonicalize().unwrap().display());
        println!("cargo:rustc-link-search=native={}", dir.display());
        println!("cargo:rustc-link-lib=static={}", part);
        any = true;
    }
    if any {
        for lib in LIBS {
            let dir = sic_dir.join(lib);
            println!("cargo:rerun-if-changed={}", dir.join(format!("lib{}.a", lib)).display());
            println!("cargo:rustc-link-search=native={}", dir.display());
            println!("cargo:rustc-link-lib=static={}", lib);
        }
        println!("cargo:rustc-link-search=native={}", std_dir.display());
        println!("cargo:rustc-link-lib=static=std");
        println!("cargo:rustc-link-lib=m");
    }
}
