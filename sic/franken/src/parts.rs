//! The stages a part written in SIC can take over, and `SIC_PARTS`, which picks
//! the ones that run in SIC (sic/PLAN.md §"SIC_PARTS").

/// A stage that has, or will have, a SIC version.
pub struct Part {
    pub name: &'static str,
    /// Its letter in the compiler's identifier (doc/version.md); ' ' for an
    /// optimizer pass: `o` is uppercase only when every pass is SIC, and the
    /// AST passes are Rust until the parser is SIC.
    pub letter: char,
    /// Its SIC version is built into this compiler.
    pub built: bool,
    /// It runs in SIC when `SIC_PARTS` is not set.
    pub default: bool,
}

/// When a part comes, its `built` is `cfg!(sic_<name>)` (build.rs's PARTS lists
/// it) and `stages` puts its function in. The IR passes are each a stage,
/// `opt.<pass>`, in sic/opt, which says which of them are written ([`built`]);
/// `opt` names them all.
pub const PARTS: &[Part] = &[
    Part { name: "lexer", letter: 'l', built: cfg!(sic_lexer), default: true },
    Part { name: "parser", letter: 'p', built: false, default: false },
    Part { name: "lower", letter: 'i', built: false, default: false },
    Part { name: "opt.inline", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "opt.vec-split", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "opt.devirtual", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "opt.ir-fold", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "opt.algebraic", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "opt.dce", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "opt.tree-rec", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "opt.slots", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "opt.asm", letter: ' ', built: cfg!(sic_opt), default: false },
    Part { name: "llvm", letter: 'b', built: cfg!(sic_llvm), default: false },
];

/// Whether `p`'s SIC version is in this compiler: an optimizer pass only once
/// sic/opt has it.
fn built(p: &Part) -> bool {
    #[cfg(sic_opt)]
    if let Some(pass) = p.name.strip_prefix("opt.") { return crate::opt::built(pass); }
    p.built
}

fn names() -> String { PARTS.iter().map(|p| p.name).collect::<Vec<_>>().join(", ") + ", opt" }

/// The stages that run in SIC for `SIC_PARTS` (`None`: not set).
///
/// A comma-separated list: a name adds that stage, `-name` takes it out, `+name`
/// adds it too; `all` or `+all` is every built stage, `none` or `-all` no stage
/// (`+all,-llvm`: every built stage but `llvm`); `opt` is every built
/// `opt.<pass>`. A list whose items
/// all start with `+` or `-` changes the default set; any other starts from
/// nothing. A name that is not a stage is an error, and so is asking for a stage
/// that is not built: a run must not test the Rust stage thinking it is the SIC one.
pub fn active(spec: Option<&str>) -> Result<Vec<&'static str>, String> {
    let defaults: Vec<&'static str> = PARTS.iter().filter(|p| p.default).map(|p| p.name).collect();
    let Some(spec) = spec.filter(|s| !s.trim().is_empty()) else { return Ok(defaults) };
    let items: Vec<&str> = spec.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    let relative = items.iter().all(|i| i.starts_with('+') || i.starts_with('-'));
    let mut set = if relative { defaults } else { Vec::new() };
    for item in items {
        match item {
            "all" | "+all" => set = PARTS.iter().filter(|p| built(p)).map(|p| p.name).collect(),
            "none" | "-all" => set.clear(),
            _ => {
                let (add, name) = match item.strip_prefix('-') {
                    Some(n) => (false, n),
                    None => (true, item.strip_prefix('+').unwrap_or(item)),
                };
                let parts: Vec<&Part> = if name == "opt" {
                    let passes: Vec<&Part> = PARTS.iter().filter(|p| p.name.starts_with("opt.")).collect();
                    // `opt`: the passes sic/opt has; `-opt` takes out any.
                    let have: Vec<&Part> = passes.iter().copied().filter(|p| built(p)).collect();
                    if add && have.is_empty() {
                        return Err("no optimizer pass is built into this compiler (sic/build.sh builds sic/opt/)".into());
                    }
                    if add { have } else { passes }
                } else {
                    match PARTS.iter().find(|p| p.name == name) {
                        Some(p) => vec![p],
                        None => return Err(format!("unknown stage '{}' (stages: {})", name, names())),
                    }
                };
                for part in parts {
                    let dir = part.name.split('.').next().unwrap_or(part.name);
                    if !add {
                        set.retain(|n| *n != part.name);
                    } else if !built(part) {
                        return Err(format!("the stage '{}' is not built into this compiler (sic/build.sh builds sic/{}/)", part.name, dir));
                    } else if !set.contains(&part.name) {
                        set.push(part.name);
                    }
                }
            }
        }
    }
    Ok(set)
}

/// `-print-parts`: a header, then one line per stage: name, built, default, active.
pub fn print(active: &[&str]) {
    let yes = |b: bool| if b { "yes" } else { "no" };
    println!("{:<14} {:<6} {:<8} {}", "stage", "built", "default", "active");
    for p in PARTS {
        println!("{:<14} {:<6} {:<8} {}", p.name, yes(built(p)), yes(p.default), yes(active.contains(&p.name)));
    }
}

/// The driver's stages: Rust, with the active ones replaced by their SIC version.
/// The back end's letter comes from the back end in use (`Backend::sic`).
pub fn stages(active: &[&str]) -> sic::Stages {
    let mut stages = sic::Stages::RUST;
    #[cfg(sic_lexer)]
    if active.contains(&"lexer") { stages.lex = crate::lexer::lex; }
    #[cfg(sic_opt)]
    if active.iter().any(|n| n.starts_with("opt.")) {
        crate::opt::set_active(active);
        stages.ir_passes = crate::opt::ir_passes;
        if active.contains(&"opt.asm") { stages.specialize_asm = crate::opt::specialize_asm; }
    }
    #[cfg(sic_llvm)]
    if active.contains(&"llvm") { stages.backends = crate::llvm::backends; }
    // Not a stage: used when SIC_SIR_ROUNDTRIP=sic asks for it.
    #[cfg(sic_irtrip)]
    { stages.sir_roundtrip = Some(crate::irtrip::round_trip); }
    let letters: String = PARTS.iter()
        .filter(|p| p.letter != 'b' && p.letter != ' ' && active.contains(&p.name)).map(|p| p.letter).collect();
    stages.sic = Box::leak(letters.into_boxed_str());
    stages
}
