//! sic module manifests (`module_<name>.smod`) — sic.md §"Imports".
//!
//! A manifest is the **portable, self-describing** compiled form of a module: a
//! small line-oriented text file (no YAML/JSON dependency) that lists a module's
//! exported symbols with their sic types, the concrete mangled linker symbol, the
//! target triple it was built for, and the link flags a consumer needs. It sits
//! on top of a normal object/archive like pkg-config + a typed `.def`, so any
//! toolchain matching the triple can read the symbols and link — no compiler
//! private blob (unlike a C++20 BMI or Rust rmeta).
//!
//! Format (v3):
//! ```text
//! sicmod 4
//! module std
//! triple x86_64-linux-gnu
//! link -L/opt/sic/lib -lstd
//! struct __sic_string data:*i8 size:u64 rc:*u64
//! struct __sic_va_array data:*@__sic_any len:u64
//! fn Fmt (@__sic_string,@__sic_va_array) -> @__sic_string std_Fmt
//! var meaning i32 std_meaning
//! ```
//! A `fn` param list is comma-separated with no spaces; a trailing `...` marks a
//! variadic function. Type tokens come from [`encode_type`]: scalars (`i32`,
//! `u64`, `f64`, `bool`, `void`), pointers (`*<t>`), and aggregates referenced by
//! name (`@<name>`; `*@<name>` for a pointer to one). Every aggregate used **by
//! value** gets a `struct`/`union` record (emitted in dependency order, so a
//! nested by-value aggregate precedes its user); a pointer to an aggregate needs
//! no record (opaque, pointer-sized). v2 also carries `bool` and the four
//! compiler-known sic aggregates (`__sic_string`, `__sic_va_array`, `__sic_any`,
//! `__sic_type_info`), which decode via the `types::` constructors so their
//! layout is exactly the built-in one. A record also carries its layout
//! attributes after the fields: `@order:…` (sic reordering), `@packed`,
//! `@align:N` (the type's `aligned(N)`), `@falign:I:N` (member I's) and
//! `@bits:I:W` (member I is a W-bit bit-field), `@fpacked:I` (member I is
//! packed); a reader refuses an `@`
//! token it does not know rather than mislay the type.
//!
//! A `fn` record may end in attributes after its symbol too: `@cc:win64` (v3)
//! is a function called with the Microsoft x64 convention (`ms_abi`); without
//! one it is System V.

use sic_ir::{Type, StructType, UnionType, FunctionType, Linkage, Module};
use crate::lower::types as ltypes;

/// Current manifest format version. Bumped on any incompatible format change; a
/// consumer hard-errors on a version it does not understand. v2 adds `struct`/
/// `union` records and `@name` aggregate tokens (v1 was scalars + pointers only);
/// v3 a function's calling convention (`@cc:win64`), which a v2 reader would
/// ignore and call as System V. v4: a `list` holds its elements unboxed (the
/// format is v3's; a module built with lists boxed can't be linked with one
/// built since).
pub const MANIFEST_VERSION: u32 = 4;

/// One exported symbol in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// Source-level (unmangled) name, e.g. `sq`.
    pub name: String,
    /// Concrete linker symbol, e.g. `math_sq`.
    pub symbol: String,
    /// The sic/IR type: `Type::Function(..)` for `fn`, the value type for `var`.
    pub ty: Type,
}

/// A parsed (or to-be-written) module manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleManifest {
    pub version: u32,
    pub module: String,
    pub triple: String,
    /// Link flags needed to link against this module (its own `-l*`/`-L*` plus
    /// any transitively imported modules' flags).
    pub links: Vec<String>,
    pub exports: Vec<Export>,
    /// sic module type export (sic.md §"Namespace"): public aggregate types this
    /// module defines, `(name, type)`, so a consumer can name `mod::Type`.
    pub types: Vec<(String, Type)>,
    /// `(alias, type)`: another name of an exported type (`alias Point geo__Point`).
    pub type_aliases: Vec<(String, String)>,
    /// Rust generic types of a `cargo sic` binding (`rgeneric HashMap
    /// hash_map__HashMap 4 2`): `(path key, canonical key, type parameters,
    /// defaulted ones)`. A consumer naming `m::HashMap<K, V>` gets the instance
    /// `hash_map__HashMap__K__V`, built on demand.
    pub rust_generics: Vec<(String, String, usize, usize)>,
    /// sic module enum export: public payload-less enums, `(name, [(variant,
    /// value)])`, so a consumer can use `mod::Enum::Variant`.
    pub enums: Vec<(String, Vec<(String, i64)>)>,
    /// sic module tagged-enum export: `(name, [(variant, tag, payload type)])`, so a
    /// consumer can construct/match `mod::Enum::Variant(x)`.
    pub tagenums: Vec<(String, Vec<(String, i64, Option<Type>)>)>,
    /// sic module generic-function export (sic.md §"Generics"): the source text of
    /// each public generic function template. A consumer re-parses and instantiates
    /// these locally (no importable symbol, like a C++ template in a header).
    pub generic_fns: Vec<String>,
    /// sic module struct constructor/destructor export (sic.md §"Memory safety"):
    /// `(struct name, ctor symbol)` / `(struct name, dtor symbol)`, so a consumer's
    /// `new S()` / `del p` / scope-exit cleanup calls the module's `S()` / `~S()`.
    pub struct_ctors: Vec<(String, String)>,
    pub struct_dtors: Vec<(String, String)>,
    /// `(struct, owned fields)`: the fields the destructor `del`s, which a copy
    /// retains. Serialized as trailing tokens of the struct's `dtor` line.
    pub struct_owned: Vec<(String, Vec<String>)>,
    /// sic module struct methods: `(struct, method, symbol)`; the method's
    /// signature is the `fn` export of that symbol.
    pub struct_methods: Vec<(String, String, String)>,
    /// sic module dependencies (sic.md §"Imports"): the other modules this one
    /// `import`s, so a consumer chain-loads them (their types/enums/dtors + links).
    pub deps: Vec<String>,
    /// sic default-argument export (sic.md §"Default parameters"): `(fn name, fixed
    /// param names, per-param int-literal default — `None` = required)`, so a
    /// consumer's `mod::f(...)` fills omitted defaults and binds keyword-only ones.
    pub fn_defaults: Vec<(String, Vec<String>, Vec<Option<i64>>)>,
}

impl ModuleManifest {
    /// Build a manifest by scanning a lowered IR module for this unit's exports.
    /// Exports are the defined (bodied) functions and defined globals whose names
    /// carry the `<module>_` mangling prefix applied during lowering. An export
    /// whose type is not representable (a value-position aggregate with no name)
    /// is skipped and a note is written to stderr. `ptr_size` (bytes) is the
    /// target pointer width, used to detect the hidden sret parameter.
    pub fn from_ir(ir: &Module, module: &str, triple: &str, links: &[String], ptr_size: u32) -> Self {
        let prefix = format!("{}_", module);
        let mut exports = Vec::new();
        let tagenums: sic_ir::fast_hash::HashMap<&str, Vec<&Type>> = ir.sic_tagenum_exports.iter()
            .map(|(n, vs)| (n.as_str(), vs.iter().filter_map(|(_, _, p)| p.as_ref()).collect()))
            .collect();

        for f in &ir.functions {
            if f.linkage != Linkage::External || !f.name.starts_with(&prefix) {
                continue;
            }
            let unmangled = f.name[prefix.len()..].to_string();
            // Compiler-internal runtime symbols (the bigint/fixed core prepended
            // into a module that uses them) are an implementation detail, not part
            // of the module's public API — keep them in the object, off the manifest.
            if unmangled.starts_with("__sic_") {
                continue;
            }
            // The lowered signature of a struct/union-returning function carries a
            // hidden sret pointer as param 0 (frontend convention). Export the
            // USER-FACING signature (sret stripped) — a consumer re-derives the sret
            // ABI itself; leaving it in would double the pointer.
            let mut sig = f.sig.clone();
            if sic_ir::abi::ret_in_memory_cc(&sig.ret, ptr_size, sig.cc) && !sig.params.is_empty() {
                sig.params.remove(0);
            }
            // Every aggregate passed or returned BY VALUE must be fully described,
            // or the consumer would assume a different size (a record-less struct
            // decodes as empty: std::random::chacha12's by-value return overran
            // the caller's buffer). Omit such an export instead of exporting a lie.
            let described = by_value_ok(&sig.ret, &tagenums, ptr_size)
                && sig.params.iter().all(|p| by_value_ok(p, &tagenums, ptr_size));
            if !fn_type_representable(&sig) || !described {
                eprintln!(
                    "sic: note: module '{}' export '{}' passes or returns a type the \
                     manifest cannot describe and is omitted from the manifest",
                    module, unmangled
                );
                continue;
            }
            exports.push(Export {
                name: unmangled,
                symbol: f.name.clone(),
                ty: Type::Function(Box::new(sig)),
            });
        }

        for g in &ir.globals {
            if g.linkage != Linkage::External || !g.name.starts_with(&prefix) {
                continue;
            }
            let unmangled = g.name[prefix.len()..].to_string();
            if encode_type(&g.ty).is_none() {
                eprintln!(
                    "sic: note: module '{}' export '{}' has a non-representable \
                     type and is omitted from the manifest",
                    module, unmangled
                );
                continue;
            }
            exports.push(Export {
                name: unmangled,
                symbol: g.name.clone(),
                ty: g.ty.clone(),
            });
        }

        // Public aggregate types this module defines (frontend-populated), kept
        // only if representable as a manifest record.
        let types: Vec<(String, Type)> = ir.type_defs.iter()
            .filter(|(_, t)| encode_aggregate_record(t).is_some())
            .cloned()
            .collect();

        // Only methods whose signature is exported (representable) as `fn`.
        let struct_methods: Vec<(String, String, String)> = ir.sic_struct_methods.iter()
            .filter(|(_, _, sym)| exports.iter().any(|e| &e.symbol == sym))
            .cloned().collect();
        ModuleManifest {
            version: MANIFEST_VERSION,
            module: module.to_string(),
            triple: triple.to_string(),
            links: links.to_vec(),
            exports,
            types,
            type_aliases: ir.sic_type_aliases.clone(),
            rust_generics: Vec::new(),
            enums: ir.sic_enum_exports.clone(),
            tagenums: ir.sic_tagenum_exports.clone(),
            generic_fns: ir.sic_generic_fn_exports.clone(),
            struct_ctors: ir.sic_struct_ctors.clone(),
            struct_dtors: ir.sic_struct_dtors.clone(),
            struct_owned: ir.sic_struct_owned.clone(),
            struct_methods,
            deps: ir.sic_module_deps.clone(),
            fn_defaults: ir.sic_fn_defaults.clone(),
        }
    }

    /// Serialize to the `.smod` text form.
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("sicmod {}\n", self.version));
        s.push_str(&format!("module {}\n", self.module));
        s.push_str(&format!("triple {}\n", self.triple));
        if !self.links.is_empty() {
            s.push_str(&format!("link {}\n", self.links.join(" ")));
        }
        // Dependency modules (chain-loaded by a consumer): `dep <module>`.
        for d in &self.deps {
            s.push_str(&format!("dep {}\n", d));
        }

        // Emit a record for every by-value aggregate reachable from an export, in
        // dependency (post-)order so a nested aggregate precedes the one using it.
        let mut aggs: Vec<Type> = Vec::new();
        for e in &self.exports {
            match &e.ty {
                Type::Function(ft) => {
                    collect_aggregates(&ft.ret, &mut aggs);
                    for p in &ft.params { collect_aggregates(p, &mut aggs); }
                }
                other => collect_aggregates(other, &mut aggs),
            }
        }
        // Public exported types also need their records (and any nested aggregates),
        // emitted before the `pubtype` markers that name them.
        for (_, t) in &self.types { collect_aggregates(t, &mut aggs); }
        // Tagged-enum payloads may be by-value aggregates — record them first.
        for (_, variants) in &self.tagenums {
            for (_, _, p) in variants {
                if let Some(t) = p { collect_aggregates(t, &mut aggs); }
            }
        }
        for a in &aggs {
            if let Some(rec) = encode_aggregate_record(a) { s.push_str(&rec); s.push('\n'); }
        }
        // Mark which records are public type exports (consumers register these).
        for (name, _) in &self.types {
            s.push_str(&format!("pubtype {}\n", name));
        }
        for (alias, target) in &self.type_aliases {
            s.push_str(&format!("alias {} {}\n", alias, target));
        }
        for (key, canon, n, d) in &self.rust_generics {
            s.push_str(&format!("rgeneric {} {} {} {}\n", key, canon, n, d));
        }
        // Public payload-less enums: `enum Name V1=0,V2=5,…`.
        for (name, variants) in &self.enums {
            let vs: Vec<String> = variants.iter().map(|(v, n)| format!("{}={}", v, n)).collect();
            s.push_str(&format!("enum {} {}\n", name, vs.join(",")));
        }
        // Public tagged enums: `tagenum Name V:tag:ptok,…` (ptok `-` = no payload).
        for (name, variants) in &self.tagenums {
            let vs: Vec<String> = variants.iter().map(|(v, tag, p)| {
                let ptok = p.as_ref().and_then(encode_type).unwrap_or_else(|| "-".to_string());
                format!("{}:{}:{}", v, tag, ptok)
            }).collect();
            s.push_str(&format!("tagenum {} {}\n", name, vs.join(",")));
        }

        // Public generic-function templates: the whole source text, escaped onto a
        // single line (`\` → `\\`, newline → `\n`).
        for src in &self.generic_fns {
            s.push_str(&format!("genericfn {}\n", escape_line(src)));
        }

        // Struct constructor/destructor symbols: `ctor Struct symbol` / `dtor …`.
        for (name, sym) in &self.struct_ctors {
            s.push_str(&format!("ctor {} {}\n", name, sym));
        }
        for (name, sym) in &self.struct_dtors {
            let mut line = format!("dtor {} {}", name, sym);
            if let Some((_, owned)) = self.struct_owned.iter().find(|(n, _)| n == name) {
                for f in owned { line.push(' '); line.push_str(f); }
            }
            s.push_str(&line);
            s.push('\n');
        }
        // Struct methods: `method Struct name symbol`.
        for (sname, m, sym) in &self.struct_methods {
            s.push_str(&format!("method {} {} {}\n", sname, m, sym));
        }
        // Default arguments: `default <fn> <pname>:<lit|-> …` (`-` = required).
        for (fname, pnames, lits) in &self.fn_defaults {
            let mut line = format!("default {}", fname);
            for (i, pn) in pnames.iter().enumerate() {
                let d = lits.get(i).copied().flatten();
                line.push_str(&format!(" {}:{}", pn, d.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string())));
            }
            line.push('\n');
            s.push_str(&line);
        }

        for e in &self.exports {
            match &e.ty {
                Type::Function(ft) => {
                    let params: Vec<String> = ft.params.iter()
                        .map(|p| encode_type(p).unwrap_or_else(|| "opaque".to_string()))
                        .collect();
                    let mut plist = params.join(",");
                    if ft.variadic {
                        if plist.is_empty() { plist.push_str("..."); }
                        else { plist.push_str(",..."); }
                    }
                    let ret = encode_type(&ft.ret).unwrap_or_else(|| "opaque".to_string());
                    let cc = match ft.cc {
                        sic_ir::CallConv::SysV => "",
                        sic_ir::CallConv::Win64 => " @cc:win64",
                    };
                    s.push_str(&format!("fn {} ({}) -> {} {}{}\n", e.name, plist, ret, e.symbol, cc));
                }
                _ => {
                    let ty = encode_type(&e.ty).unwrap_or_else(|| "opaque".to_string());
                    s.push_str(&format!("var {} {} {}\n", e.name, ty, e.symbol));
                }
            }
        }
        s
    }

    /// Parse the `.smod` text form. `ptr_size` (bytes) reconstructs pointer-sized
    /// (`usize`) fields of the compiler-known aggregates. Returns an error string
    /// on any malformed line or an unsupported version.
    pub fn parse(text: &str, ptr_size: u32) -> Result<ModuleManifest, String> {
        let mut version = None;
        let mut module = None;
        let mut triple = None;
        let mut links: Vec<String> = Vec::new();
        let mut exports = Vec::new();
        let mut types: Vec<(String, Type)> = Vec::new();
        let mut type_aliases: Vec<(String, String)> = Vec::new();
        let mut rust_generics: Vec<(String, String, usize, usize)> = Vec::new();
        let mut enums: Vec<(String, Vec<(String, i64)>)> = Vec::new();
        let mut tagenums: Vec<(String, Vec<(String, i64, Option<Type>)>)> = Vec::new();
        let mut generic_fns: Vec<String> = Vec::new();
        let mut struct_ctors: Vec<(String, String)> = Vec::new();
        let mut struct_dtors: Vec<(String, String)> = Vec::new();
        let mut struct_owned: Vec<(String, Vec<String>)> = Vec::new();
        let mut struct_methods: Vec<(String, String, String)> = Vec::new();
        let mut deps: Vec<String> = Vec::new();
        let mut fn_defaults: Vec<(String, Vec<String>, Vec<Option<i64>>)> = Vec::new();
        // Aggregate records decoded so far, keyed by name; later records and
        // exports resolve `@name` tokens against this (records are emitted in
        // dependency order, so a reference is always already present).
        let mut registry: sic_ir::fast_hash::HashMap<String, Type> = sic_ir::fast_hash::HashMap::default();

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            // A generic-function template's source is a single escaped line whose
            // payload contains spaces — handle it before the whitespace split.
            if let Some(rest) = line.strip_prefix("genericfn ") {
                generic_fns.push(unescape_line(rest));
                continue;
            }
            let mut it = line.split_whitespace();
            let kw = it.next().unwrap();
            match kw {
                "sicmod" => {
                    let v: u32 = it.next().and_then(|s| s.parse().ok())
                        .ok_or_else(|| format!("line {}: bad sicmod version", lineno + 1))?;
                    version = Some(v);
                }
                "module" => {
                    module = Some(it.next()
                        .ok_or_else(|| format!("line {}: module name missing", lineno + 1))?
                        .to_string());
                }
                "triple" => {
                    triple = Some(it.next()
                        .ok_or_else(|| format!("line {}: triple missing", lineno + 1))?
                        .to_string());
                }
                "link" => {
                    links.extend(it.map(|s| s.to_string()));
                }
                "dep" => {
                    deps.push(it.next()
                        .ok_or_else(|| format!("line {}: dep module missing", lineno + 1))?
                        .to_string());
                }
                "struct" | "union" => {
                    let name = it.next()
                        .ok_or_else(|| format!("line {}: {} name missing", lineno + 1, kw))?;
                    let is_union = kw == "union";
                    let ty = decode_aggregate_record(name, is_union, it, ptr_size, &registry)
                        .ok_or_else(|| format!("line {}: bad {} record", lineno + 1, kw))?;
                    registry.insert(name.to_string(), ty);
                }
                "fn" => {
                    let name = it.next()
                        .ok_or_else(|| format!("line {}: fn name missing", lineno + 1))?;
                    let plist = it.next()
                        .ok_or_else(|| format!("line {}: fn params missing", lineno + 1))?;
                    let arrow = it.next();
                    if arrow != Some("->") {
                        return Err(format!("line {}: expected '->' in fn record", lineno + 1));
                    }
                    let ret_tok = it.next()
                        .ok_or_else(|| format!("line {}: fn return type missing", lineno + 1))?;
                    let symbol = it.next()
                        .ok_or_else(|| format!("line {}: fn linker symbol missing", lineno + 1))?;
                    // One pair: the last type may end in its own `)`, `*@(list|i32)`.
                    let inner = plist.strip_prefix('(').and_then(|p| p.strip_suffix(')')).unwrap_or(plist);
                    let mut variadic = false;
                    let mut params = Vec::new();
                    for tok in inner.split(',') {
                        if tok.is_empty() { continue; }
                        if tok == "..." { variadic = true; continue; }
                        params.push(decode_type(tok, ptr_size, &registry)
                            .ok_or_else(|| format!("line {}: bad param type '{}'", lineno + 1, tok))?);
                    }
                    let ret = decode_type(ret_tok, ptr_size, &registry)
                        .ok_or_else(|| format!("line {}: bad return type '{}'", lineno + 1, ret_tok))?;
                    let mut cc = sic_ir::CallConv::SysV;
                    for attr in it.by_ref() {
                        match attr {
                            "@cc:win64" => cc = sic_ir::CallConv::Win64,
                            _ => return Err(format!("line {}: unknown fn attribute '{}'", lineno + 1, attr)),
                        }
                    }
                    exports.push(Export {
                        name: name.to_string(),
                        symbol: symbol.to_string(),
                        ty: Type::Function(Box::new(FunctionType { cc, ret, params, variadic })),
                    });
                }
                "var" => {
                    let name = it.next()
                        .ok_or_else(|| format!("line {}: var name missing", lineno + 1))?;
                    let ty_tok = it.next()
                        .ok_or_else(|| format!("line {}: var type missing", lineno + 1))?;
                    let symbol = it.next()
                        .ok_or_else(|| format!("line {}: var linker symbol missing", lineno + 1))?;
                    let ty = decode_type(ty_tok, ptr_size, &registry)
                        .ok_or_else(|| format!("line {}: bad var type '{}'", lineno + 1, ty_tok))?;
                    exports.push(Export { name: name.to_string(), symbol: symbol.to_string(), ty });
                }
                // A public payload-less enum: `enum Name V1=0,V2=5,…`.
                "enum" => {
                    let name = it.next()
                        .ok_or_else(|| format!("line {}: enum name missing", lineno + 1))?;
                    let mut variants = Vec::new();
                    if let Some(list) = it.next() {
                        for pair in list.split(',') {
                            if pair.is_empty() { continue; }
                            let (v, n) = pair.split_once('=')
                                .ok_or_else(|| format!("line {}: bad enum variant '{}'", lineno + 1, pair))?;
                            let val: i64 = n.parse()
                                .map_err(|_| format!("line {}: bad enum value '{}'", lineno + 1, n))?;
                            variants.push((v.to_string(), val));
                        }
                    }
                    enums.push((name.to_string(), variants));
                }
                // A public tagged enum: `tagenum Name V:tag:ptok,…`.
                "tagenum" => {
                    let name = it.next()
                        .ok_or_else(|| format!("line {}: tagenum name missing", lineno + 1))?;
                    let mut variants = Vec::new();
                    if let Some(list) = it.next() {
                        for spec in split_top_level(list, ',') {
                            if spec.is_empty() { continue; }
                            let mut parts = spec.splitn(3, ':');
                            let v = parts.next()
                                .ok_or_else(|| format!("line {}: tagenum variant name missing", lineno + 1))?;
                            let tag: i64 = parts.next().and_then(|t| t.parse().ok())
                                .ok_or_else(|| format!("line {}: bad tagenum tag", lineno + 1))?;
                            let ptok = parts.next()
                                .ok_or_else(|| format!("line {}: tagenum payload token missing", lineno + 1))?;
                            let payload = if ptok == "-" { None } else {
                                Some(decode_type(ptok, ptr_size, &registry)
                                    .ok_or_else(|| format!("line {}: bad tagenum payload '{}'", lineno + 1, ptok))?)
                            };
                            variants.push((v.to_string(), tag, payload));
                        }
                    }
                    // Register the enum's `{tag,union}` struct type so a later `@Name`
                    // token (e.g. a function returning it by value) decodes correctly.
                    let payload_fields: Vec<(String, Type)> = variants.iter()
                        .filter_map(|(v, _, p)| p.clone().map(|t| (v.clone(), t))).collect();
                    let data = Type::Union(UnionType { pack_limit: None,
                        packed: false, field_packed: Vec::new(),
                        name: None, fields: payload_fields, field_aligns: vec![], min_align: None });
                    let st = Type::Struct(StructType::plain(Some(name.to_string()), vec![
                        ("tag".to_string(), Type::Int { bits: 32, signed: true }),
                        ("data".to_string(), data),
                    ], false));
                    registry.insert(name.to_string(), st);
                    tagenums.push((name.to_string(), variants));
                }
                // A public type export names an already-decoded aggregate record.
                "pubtype" => {
                    let name = it.next()
                        .ok_or_else(|| format!("line {}: pubtype name missing", lineno + 1))?;
                    let ty = registry.get(name).cloned()
                        .ok_or_else(|| format!("line {}: pubtype '{}' has no record", lineno + 1, name))?;
                    types.push((name.to_string(), ty));
                }
                "rgeneric" => {
                    let mut f = || it.next().map(|s| s.to_string())
                        .ok_or_else(|| format!("line {}: rgeneric record incomplete", lineno + 1));
                    let (key, canon) = (f()?, f()?);
                    let n = f()?.parse::<usize>().map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                    let d = f()?.parse::<usize>().map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                    rust_generics.push((key, canon, n, d));
                }
                "alias" => {
                    let alias = it.next().ok_or_else(|| format!("line {}: alias name missing", lineno + 1))?;
                    let target = it.next().ok_or_else(|| format!("line {}: alias target missing", lineno + 1))?;
                    type_aliases.push((alias.to_string(), target.to_string()));
                }
                "ctor" | "dtor" => {
                    let name = it.next()
                        .ok_or_else(|| format!("line {}: {} struct name missing", lineno + 1, kw))?;
                    let sym = it.next()
                        .ok_or_else(|| format!("line {}: {} symbol missing", lineno + 1, kw))?;
                    if kw == "ctor" { struct_ctors.push((name.to_string(), sym.to_string())); }
                    else {
                        struct_dtors.push((name.to_string(), sym.to_string()));
                        let owned: Vec<String> = it.map(|f| f.to_string()).collect();
                        if !owned.is_empty() { struct_owned.push((name.to_string(), owned)); }
                    }
                }
                "method" => {
                    let mut field = |what: &str| it.next().map(|s| s.to_string())
                        .ok_or_else(|| format!("line {}: method {} missing", lineno + 1, what));
                    let (sname, m, sym) = (field("struct name")?, field("name")?, field("symbol")?);
                    struct_methods.push((sname, m, sym));
                }
                "default" => {
                    // `default <fn> <pname>:<lit|-> …`
                    let fname = it.next()
                        .ok_or_else(|| format!("line {}: default function name missing", lineno + 1))?
                        .to_string();
                    let mut pnames = Vec::new();
                    let mut lits = Vec::new();
                    for tok in it {
                        let (pn, d) = tok.rsplit_once(':')
                            .ok_or_else(|| format!("line {}: bad default entry '{}'", lineno + 1, tok))?;
                        pnames.push(pn.to_string());
                        lits.push(if d == "-" { None } else {
                            Some(d.parse::<i64>().map_err(|_| format!("line {}: bad default value '{}'", lineno + 1, d))?)
                        });
                    }
                    fn_defaults.push((fname, pnames, lits));
                }
                other => {
                    return Err(format!("line {}: unknown record '{}'", lineno + 1, other));
                }
            }
        }

        Ok(ModuleManifest {
            version: version.ok_or("missing 'sicmod' version line")?,
            module: module.ok_or("missing 'module' line")?,
            triple: triple.ok_or("missing 'triple' line")?,
            types,
            type_aliases,
            rust_generics,
            enums,
            tagenums,
            generic_fns,
            struct_ctors,
            struct_dtors,
            struct_owned,
            struct_methods,
            deps,
            links,
            exports,
            fn_defaults,
        })
    }
}

/// Escape a string onto one manifest line: backslash → `\\`, newline → `\n`,
/// carriage return → `\r`. Reversed by [`unescape_line`].
fn escape_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn unescape_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => { out.push('\\'); out.push(other); }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// True if every type in a function signature is representable in the manifest.
/// Whether every struct/union reached BY VALUE from `ty` (through arrays and
/// tagged-enum payloads; a pointer stops the walk) can be reconstructed by a
/// consumer: a compiler-known marker, an exported tagged enum, or a type whose
/// manifest record encodes completely.
fn by_value_ok(ty: &Type, tagenums: &sic_ir::fast_hash::HashMap<&str, Vec<&Type>>, ptr_size: u32) -> bool {
    match ty {
        Type::Struct(s) => {
            let Some(name) = s.name.as_deref() else { return false };
            if known_marker(name, ptr_size).is_some() { return true; }
            if let Some(payloads) = tagenums.get(name) {
                return payloads.iter().all(|p| by_value_ok(p, tagenums, ptr_size));
            }
            encode_aggregate_record(ty).is_some()
                && s.fields.iter().all(|(_, f)| by_value_ok(f, tagenums, ptr_size))
        }
        Type::Union(u) => u.name.is_some() && encode_aggregate_record(ty).is_some()
            && u.fields.iter().all(|(_, f)| by_value_ok(f, tagenums, ptr_size)),
        Type::Array { elem, .. } => by_value_ok(elem, tagenums, ptr_size),
        _ => true,
    }
}

fn fn_type_representable(ft: &FunctionType) -> bool {
    encode_type(&ft.ret).is_some() && ft.params.iter().all(|p| encode_type(p).is_some())
}

/// The aggregate's tag name, if it has one (anonymous aggregates are unnameable).
fn agg_name(ty: &Type) -> Option<&str> {
    match ty {
        Type::Struct(s) => s.name.as_deref(),
        Type::Union(u) => u.name.as_deref(),
        _ => None,
    }
}

/// Collect, in dependency (post-)order, every named aggregate reached **by value**
/// from `ty` — its own by-value fields first, then itself. A pointer stops the
/// walk (its pointee is opaque and needs no record); an array recurses into its
/// element. Deduped by name.
fn collect_aggregates(ty: &Type, out: &mut Vec<Type>) {
    match ty {
        Type::Struct(s) => {
            for (_, fty) in &s.fields { collect_aggregates(fty, out); }
            push_agg(ty, out);
        }
        Type::Union(u) => {
            for (_, fty) in &u.fields { collect_aggregates(fty, out); }
            push_agg(ty, out);
        }
        Type::Array { elem, .. } => collect_aggregates(elem, out),
        // Pointer pointee is opaque (pointer-sized), function types don't occur
        // by value, scalars have no aggregates.
        _ => {}
    }
}

fn push_agg(ty: &Type, out: &mut Vec<Type>) {
    if let Some(name) = agg_name(ty) {
        if !out.iter().any(|t| agg_name(t) == Some(name)) {
            out.push(ty.clone());
        }
    }
}

/// Encode a `struct`/`union` record line (without the trailing newline), or
/// `None` for an unnameable aggregate.
fn encode_aggregate_record(ty: &Type) -> Option<String> {
    let (kw, name, fields, order): (&str, &str, &Vec<(String, Type)>, Option<&Vec<usize>>) = match ty {
        Type::Struct(s) => ("struct", s.name.as_deref()?, &s.fields, s.layout_order.as_ref()),
        Type::Union(u) => ("union", u.name.as_deref()?, &u.fields, None),
        _ => return None,
    };
    let mut toks = Vec::new();
    for (fname, fty) in fields {
        toks.push(format!("{}:{}", fname, encode_type(fty)?));
    }
    // sic struct reordering (sic.md §"Struct reordering"): a public struct may have
    // its fields physically reordered by size. Carry the permutation so a consumer
    // reconstructs the *exact* layout — otherwise `s.field` reads the wrong offset.
    if let Some(perm) = order {
        let p: Vec<String> = perm.iter().map(|i| i.to_string()).collect();
        toks.push(format!("@order:{}", p.join(",")));
    }
    // Layout attributes, so a consumer computes the same offsets: `@packed`,
    // the type's `aligned(N)` (`@align:N`), a member's (`@falign:I:N`) and
    // bit-field widths (`@bits:I:W`).
    let (packed, min_align, faligns, bits, fpacked): (bool, Option<u32>, &Vec<Option<u32>>, &[Option<u32>], &Vec<bool>) = match ty {
        Type::Struct(s) => (s.packed, s.min_align, &s.field_aligns, &s.bitfields, &s.field_packed),
        Type::Union(u) => (u.packed, u.min_align, &u.field_aligns, &[], &u.field_packed),
        _ => unreachable!(),
    };
    for (i, p) in fpacked.iter().enumerate() {
        if *p { toks.push(format!("@fpacked:{}", i)); }
    }
    if packed { toks.push("@packed".to_string()); }
    if let Some(a) = min_align { toks.push(format!("@align:{}", a)); }
    for (i, a) in faligns.iter().enumerate() {
        if let Some(a) = a { toks.push(format!("@falign:{}:{}", i, a)); }
    }
    for (i, w) in bits.iter().enumerate() {
        if let Some(w) = w { toks.push(format!("@bits:{}:{}", i, w)); }
    }
    Some(format!("{} {} {}", kw, name, toks.join(" ")))
}

/// Decode a `struct`/`union` record's fields into an aggregate type. A
/// compiler-known aggregate (by name) is rebuilt via its `types::` constructor so
/// its layout is exactly the built-in one; the serialized fields are ignored.
fn decode_aggregate_record<'a>(
    name: &str,
    is_union: bool,
    field_toks: impl Iterator<Item = &'a str>,
    ptr_size: u32,
    registry: &sic_ir::fast_hash::HashMap<String, Type>,
) -> Option<Type> {
    if let Some(t) = known_marker(name, ptr_size) { return Some(t); }
    let mut fields = Vec::new();
    let mut order: Option<Vec<usize>> = None;
    let (mut packed, mut min_align) = (false, None);
    let mut faligns: Vec<(usize, u32)> = Vec::new();
    let mut bits: Vec<(usize, u32)> = Vec::new();
    let mut fpacked: Vec<usize> = Vec::new();
    // `@falign:I:N` / `@bits:I:W`.
    let pair = |rest: &str| -> Option<(usize, u32)> {
        let (i, v) = rest.split_once(':')?;
        Some((i.parse().ok()?, v.parse().ok()?))
    };
    for tok in field_toks {
        // The `@order:…` token carries the struct's field-reordering permutation.
        if let Some(rest) = tok.strip_prefix("@order:") {
            order = Some(rest.split(',').filter_map(|s| s.parse().ok()).collect());
            continue;
        }
        if tok == "@packed" { packed = true; continue; }
        if let Some(rest) = tok.strip_prefix("@align:") { min_align = Some(rest.parse().ok()?); continue; }
        if let Some(rest) = tok.strip_prefix("@falign:") { faligns.push(pair(rest)?); continue; }
        if let Some(rest) = tok.strip_prefix("@bits:") { bits.push(pair(rest)?); continue; }
        if let Some(rest) = tok.strip_prefix("@fpacked:") { fpacked.push(rest.parse().ok()?); continue; }
        if tok.starts_with('@') { return None; }   // a layout attribute this reader does not know
        let (fname, tty) = tok.split_once(':')?;
        fields.push((fname.to_string(), decode_type(tty, ptr_size, registry)?));
    }
    // A per-member list, or empty when no member has one (the IR default).
    let per_field = |list: &[(usize, u32)], n: usize| -> Option<Vec<Option<u32>>> {
        if list.is_empty() { return Some(Vec::new()); }
        let mut v = vec![None; n];
        for &(i, x) in list { *v.get_mut(i)? = Some(x); }
        Some(v)
    };
    let field_aligns = per_field(&faligns, fields.len())?;
    let field_packed = if fpacked.is_empty() { Vec::new() } else {
        let mut v = vec![false; fields.len()];
        for i in fpacked { *v.get_mut(i)? = true; }
        v
    };
    Some(if is_union {
        if !bits.is_empty() { return None; }
        Type::Union(UnionType { pack_limit: None, packed, field_packed, name: Some(name.to_string()), fields, field_aligns, min_align })
    } else {
        let bitfields = per_field(&bits, fields.len())?;
        let mut st = StructType::plain(Some(name.to_string()), fields, packed);
        st.layout_order = order;
        st.field_aligns = field_aligns;
        st.bitfields = bitfields;
        st.min_align = min_align;
        st.field_packed = field_packed;
        Type::Struct(st)
    })
}

/// Split on `sep` outside `<…>`: a payload token may name a generic instance
/// whose own argument list has commas (`@Result<i32,i64>`).
fn split_top_level(s: &str, sep: char) -> Vec<&str> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0i32, 0usize);
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            c if c == sep && depth == 0 => { out.push(&s[start..i]); start = i + c.len_utf8(); }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

/// The four compiler-known sic aggregates, reconstructed with their exact
/// built-in layout. Returns the STRUCT value type (`__sic_type_info` is the
/// opaque pointee — a `type` value is a *pointer* to it).
fn known_marker(name: &str, ptr_size: u32) -> Option<Type> {
    match name {
        n if n == ltypes::SIC_STRING_NAME => Some(ltypes::sic_string_type(ptr_size)),
        n if n == ltypes::VA_ARRAY_MARKER => Some(ltypes::va_array_type(ptr_size)),
        n if n == ltypes::ANY_MARKER => Some(ltypes::any_type()),
        n if n == ltypes::TYPEINFO_MARKER => Some(Type::Struct(
            StructType::plain(Some(ltypes::TYPEINFO_MARKER.to_string()), vec![], false))),
        _ => None,
    }
}

/// Encode an IR type to the compact manifest token, or `None` if not
/// representable (an unnameable/anonymous aggregate, a bare function type).
pub fn encode_type(ty: &Type) -> Option<String> {
    Some(match ty {
        Type::Void => "void".to_string(),
        Type::Bool => "bool".to_string(),
        Type::Int { bits, signed } => {
            format!("{}{}", if *signed { 'i' } else { 'u' }, bits)
        }
        Type::Float32 => "f32".to_string(),
        Type::Float64 => "f64".to_string(),
        Type::Float80 => "f80".to_string(),
        Type::Pointer(inner) => {
            // `*void` for opaque pointees keeps ABI (pointer-sized) correct even
            // when the pointee itself is not representable.
            let t = encode_type(inner).unwrap_or_else(|| "void".to_string());
            format!("*{}", t)
        }
        // A named aggregate is referenced by `@name`; its record carries the layout.
        Type::Struct(_) | Type::Union(_) => format!("@{}", agg_name(ty)?),
        // A fixed-size array is `[N]elem` (`key:[8]u32`): without it a struct with
        // an array field had no record, decoded as an EMPTY struct in a consumer,
        // and a by-value return of it overran the caller's buffer.
        Type::Array { elem, len } => format!("[{}]{}", len, encode_type(elem)?),
        Type::Function(_) => return None,
    })
}

/// Decode a manifest type token back to an IR type. `registry` resolves `@name`
/// aggregate references to their (already-decoded) type.
pub fn decode_type(tok: &str, ptr_size: u32, registry: &sic_ir::fast_hash::HashMap<String, Type>) -> Option<Type> {
    if let Some(rest) = tok.strip_prefix('[') {
        let (n, elem) = rest.split_once(']')?;
        let len: usize = n.parse().ok()?;
        return Some(Type::Array { elem: Box::new(decode_type(elem, ptr_size, registry)?), len });
    }
    if let Some(rest) = tok.strip_prefix('*') {
        let inner = decode_type(rest, ptr_size, registry)?;
        return Some(Type::Pointer(Box::new(inner)));
    }
    if let Some(name) = tok.strip_prefix('@') {
        // A by-value reference resolves from the registry; a pointer pointee not
        // in the registry is left opaque (a named, field-less struct — pointer-
        // sized, ABI-correct). Known markers always reconstruct exactly.
        if let Some(t) = registry.get(name) { return Some(t.clone()); }
        if let Some(t) = known_marker(name, ptr_size) { return Some(t); }
        return Some(Type::Struct(StructType::plain(Some(name.to_string()), vec![], false)));
    }
    Some(match tok {
        "void" => Type::Void,
        "bool" => Type::Bool,
        "f32" => Type::Float32,
        "f64" => Type::Float64,
        "f80" => Type::Float80,
        _ => {
            let (signed, num) = match tok.split_at(1) {
                ("i", n) => (true, n),
                ("u", n) => (false, n),
                _ => return None,
            };
            let bits: u32 = num.parse().ok()?;
            Type::Int { bits, signed }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sic_ir::fast_hash::HashMap;

    #[test]
    fn roundtrip_types() {
        let reg = HashMap::default();
        for ty in [
            Type::Void, Type::Bool, Type::Int { bits: 32, signed: true },
            Type::Int { bits: 64, signed: false }, Type::Float64,
            Type::Pointer(Box::new(Type::Int { bits: 8, signed: true })),
            Type::Pointer(Box::new(Type::Void)),
        ] {
            let enc = encode_type(&ty).unwrap();
            assert_eq!(decode_type(&enc, 8, &reg), Some(ty));
        }
    }

    #[test]
    fn roundtrip_manifest() {
        let m = ModuleManifest {
            version: MANIFEST_VERSION,
            module: "math".into(),
            triple: "x86_64-linux-gnu".into(),
            links: vec!["-lm".into()],
            exports: vec![
                Export {
                    name: "sq".into(), symbol: "math_sq".into(),
                    ty: Type::Function(Box::new(FunctionType { cc: Default::default(),
                        ret: Type::Int { bits: 32, signed: true },
                        params: vec![Type::Int { bits: 32, signed: true }],
                        variadic: false,
                    })),
                },
                // `ms_abi`: the calling convention survives the round trip.
                Export {
                    name: "efi".into(), symbol: "math_efi".into(),
                    ty: Type::Function(Box::new(FunctionType { cc: sic_ir::CallConv::Win64,
                        ret: Type::Int { bits: 64, signed: true },
                        params: vec![Type::void_ptr(), Type::Int { bits: 64, signed: true }],
                        variadic: true,
                    })),
                },
                Export {
                    name: "meaning".into(), symbol: "math_meaning".into(),
                    ty: Type::Int { bits: 32, signed: true },
                },
            ],
            types: vec![],
            type_aliases: vec![("Point".into(), "geo__Point".into())],
            rust_generics: vec![("HashMap".into(), "hash_map__HashMap".into(), 4, 2)],
            enums: vec![],
            tagenums: vec![],
            generic_fns: vec![],
            struct_ctors: vec![],
            struct_dtors: vec![],
            struct_owned: vec![],
            struct_methods: vec![],
            deps: vec![],
            fn_defaults: vec![],
        };
        let text = m.to_text();
        assert!(text.contains(" math_efi @cc:win64\n"), "{text}");
        assert!(!text.contains(" math_sq @"), "{text}");
        let back = ModuleManifest::parse(&text, 8).unwrap();
        assert_eq!(m, back);
        // A reader refuses a `fn` attribute it does not know.
        let bad = text.replace("@cc:win64", "@cc:vectorcall");
        assert!(ModuleManifest::parse(&bad, 8).is_err());
    }

    #[test]
    fn roundtrip_aggregate_signature() {
        // A std-like `string Fmt(string, va_array)` round-trips: the aggregates
        // get `struct` records and decode via the `types::` markers.
        let strt = ltypes::sic_string_type(8);
        let vat = ltypes::va_array_type(8);
        let m = ModuleManifest {
            version: MANIFEST_VERSION,
            module: "std".into(),
            triple: "x86_64-linux-gnu".into(),
            links: vec![],
            exports: vec![Export {
                name: "Fmt".into(), symbol: "std_Fmt".into(),
                ty: Type::Function(Box::new(FunctionType { cc: Default::default(),
                    ret: strt.clone(), params: vec![strt.clone(), vat.clone()], variadic: false,
                })),
            }],
            types: vec![],
            type_aliases: vec![],
            rust_generics: vec![],
            enums: vec![],
            tagenums: vec![],
            generic_fns: vec![],
            struct_ctors: vec![],
            struct_dtors: vec![],
            struct_owned: vec![],
            struct_methods: vec![],
            deps: vec![],
            fn_defaults: vec![],
        };
        let text = m.to_text();
        assert!(text.contains("struct __sic_string"), "manifest:\n{}", text);
        assert!(text.contains("fn Fmt (@__sic_string,@__sic_va_array) -> @__sic_string std_Fmt"),
            "manifest:\n{}", text);
        let back = ModuleManifest::parse(&text, 8).unwrap();
        assert_eq!(m, back);
    }

    #[test]
    fn roundtrip_layout_attributes() {
        // packed / aligned(N) / member aligned / bit-fields survive the record,
        // so an importer computes the exporter's offsets.
        let i32t = Type::Int { bits: 32, signed: true };
        let mut st = StructType::plain(Some("Hdr".into()), vec![
            ("a".into(), Type::Int { bits: 16, signed: false }),
            ("b".into(), Type::Int { bits: 64, signed: false }),
            ("f".into(), i32t.clone()),
            ("g".into(), i32t.clone()),
        ], true);
        st.min_align = Some(4);
        st.field_aligns = vec![None, None, Some(8), None];
        st.bitfields = vec![None, None, Some(3), Some(30)];
        st.field_packed = vec![false, true, false, false];
        let su = Type::Union(UnionType { pack_limit: None, packed: true, field_packed: Vec::new(), name: Some("U".into()), fields: vec![
            ("c".into(), Type::Int { bits: 8, signed: true }), ("i".into(), i32t.clone())],
            field_aligns: vec![], min_align: None });
        for ty in [Type::Struct(st), su] {
            let rec = encode_aggregate_record(&ty).unwrap();
            let mut it = rec.split_whitespace();
            let kw = it.next().unwrap();
            let name = it.next().unwrap();
            let back = decode_aggregate_record(name, kw == "union", it, 8, &Default::default()).unwrap();
            assert_eq!(ty, back, "record: {}", rec);
            assert_eq!(ty.size_of(8), back.size_of(8));
        }
        // An attribute this reader does not know is refused, not dropped.
        assert!(decode_aggregate_record("X", false, "a:i32 @future:1".split_whitespace(), 8, &Default::default()).is_none());
    }

    #[test]
    fn roundtrip_user_struct_by_value() {
        // A user module exporting `Point mid(Point, Point)` by value: the `Point`
        // struct is serialized and reconstructed from its fields.
        let point = Type::Struct(StructType::plain(Some("Point".into()), vec![
            ("x".into(), Type::Int { bits: 32, signed: true }),
            ("y".into(), Type::Int { bits: 32, signed: true }),
        ], false));
        let m = ModuleManifest {
            version: MANIFEST_VERSION,
            module: "geo".into(),
            triple: "x86_64-linux-gnu".into(),
            links: vec![],
            exports: vec![Export {
                name: "mid".into(), symbol: "geo_mid".into(),
                ty: Type::Function(Box::new(FunctionType { cc: Default::default(),
                    ret: point.clone(), params: vec![point.clone(), point.clone()], variadic: false,
                })),
            }],
            types: vec![],
            type_aliases: vec![],
            rust_generics: vec![],
            enums: vec![],
            tagenums: vec![],
            generic_fns: vec![],
            struct_ctors: vec![],
            struct_dtors: vec![],
            struct_owned: vec![],
            struct_methods: vec![],
            deps: vec![],
            fn_defaults: vec![],
        };
        let text = m.to_text();
        assert!(text.contains("struct Point x:i32 y:i32"), "manifest:\n{}", text);
        let back = ModuleManifest::parse(&text, 8).unwrap();
        assert_eq!(m, back);
    }
}
