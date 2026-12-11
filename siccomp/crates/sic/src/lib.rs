//! The sic driver: the command line, and the pipeline from a source file to an
//! object (preprocess, lex, parse, AST passes, lower, IR passes, back end). The
//! `sic` binary is [`main`]; a driver built on this library calls [`main_with`]
//! with some [`Stages`] replaced.

use std::fs;
use std::io::Write as IoWrite;
use std::path::PathBuf;
use std::process::Command;

mod bigint_runtime;
mod dict_runtime;
mod async_runtime;
mod emit_crate;

/// The `sicpp` module, built in when it is there (see build.rs), through the crate
/// `sic --emit-crate` wrote for it.
#[cfg(builtin_cpp)]
#[allow(dead_code, unused_imports, clippy::all)]
mod sicpp {
    include!(env!("SICPP_BINDINGS"));
}

#[cfg(builtin_cpp)]
fn builtin_cpp(args: &[String], info: &str, text: Option<&[u8]>) -> sic_frontend::BuiltinOutput {
    let list: sicpp::SicList<sicpp::SicString> = args.iter().collect();
    let out = match text {
        Some(t) => sicpp::run_text(&list, info, t),
        None => sicpp::run(&list, info),
    };
    sic_frontend::BuiltinOutput {
        status: out.status,
        text: out.text.as_bytes().to_vec(),
        errors: out.errors.as_bytes().to_vec(),
    }
}

mod list_runtime;
mod stringbuilder_runtime;
mod tuple_runtime;
mod cpu_runtime;
mod ia32_runtime;
mod isa;
mod asm_out;
mod assert_runtime;
mod module_conf;
mod rust_module;

use clap::Parser as ClapParser;
#[cfg(not(any(feature = "cranelift", feature = "llvm")))]
compile_error!("sic needs a back end: the feature `cranelift` or `llvm`");

use sic_frontend::{preprocess_ex, Lang, Lexer, Parser, Lowerer};
use sic_frontend::ast::TranslationUnit;
use sic_frontend::lexer::Token;
use sic_frontend::parser::ModuleScope;
use sic_ir::{Backend, BackendOptions, OptLevel, display::print_module};
use sic_opt::PassConfig;

/// The stages of compiling a source, each a function a driver may replace (the
/// `sic` binary runs [`Stages::RUST`]). Lexing the prelude and prototypes inside
/// the front end is not a stage.
#[derive(Clone, Copy)]
pub struct Stages {
    /// Preprocessed text to tokens, and the text as characters (token offsets
    /// index them). The flag turns on C23's keywords.
    pub lex: fn(&str, Lang, bool) -> sic_frontend::Result<(Vec<Token>, Vec<char>)>,
    /// Tokens to a translation unit: the tokens, the source path, the language,
    /// the characters `lex` gave, and what the other files of a folder module
    /// declare (empty for a single source).
    pub parse: fn(Vec<Token>, &str, Lang, &[char], &ModuleScope) -> sic_frontend::Result<TranslationUnit>,
    pub ast_passes: fn(&mut TranslationUnit, &PassConfig),
    /// A lowerer set up from the command line, run on the unit.
    pub lower: fn(Lowerer, &TranslationUnit) -> sic_frontend::Result<sic_ir::Module>,
    pub ir_passes: fn(&mut sic_ir::Module, &PassConfig),
    /// After the IR passes: inline-asm `"i"` operands that only optimization
    /// made constant, or the error for one that isn't.
    pub specialize_asm: fn(&mut sic_ir::Module) -> std::result::Result<(), String>,
    /// The back ends: the first is the default, unless the build's back-end
    /// order (`SIC_BACKEND_ORDER`) says otherwise.
    pub backends: fn() -> Vec<Box<dyn Backend>>,
    /// `SIC_SIR_ROUNDTRIP=sic`: a module's `.sir` bytes, read and written again
    /// by SIC (franken's; `None` in siccomp's compiler), or what went wrong.
    pub sir_roundtrip: Option<fn(&[u8]) -> std::result::Result<Vec<u8>, String>>,
    /// The stages above that run in SIC, by their letters in the compiler's
    /// identifier (see [`compiler_id`]): `l` lex, `p` parse, `i` lower, `o` the
    /// passes. The back end's is [`Backend::sic`].
    pub sic: &'static str,
}

impl Stages {
    /// Every stage in Rust: siccomp's compiler.
    pub const RUST: Stages = Stages {
        lex: rust_lex,
        parse: rust_parse,
        ast_passes: sic_opt::run_ast_passes,
        lower: |lowerer, tu| lowerer.lower(tu),
        ir_passes: sic_opt::run_ir_passes,
        specialize_asm: sic_opt::ir::asm_imm::specialize_asm,
        backends: rust_backends,
        sir_roundtrip: None,
        sic: "",
    };
}

/// The compiler's identifier: a letter per part, in pipeline order, uppercase
/// when the part is written in SIC and lowercase when in Rust: `c` the
/// preprocessor (`-` when it is not sicpp: the system's), `l` the lexer, `p` the
/// parser, `i` the lowering to IR, `o` the optimizer, `b` the back end in use, `d`
/// the driver. siccomp's compiler is `Clpiobd`: only the preprocessor is SIC.
pub fn compiler_id(backend: &dyn Backend) -> String {
    let cmd = sic_frontend::preprocessor_cmd();
    let sicpp = cmd.first().map_or(true, |c| sic_frontend::preprocess::is_sic_cpp(c));
    let mut id = String::from(if sicpp { 'C' } else { '-' });
    for c in "lpiobd".chars() {
        let sic = if c == 'b' { backend.sic() } else { stages().sic.contains(c) };
        id.push(if sic { c.to_ascii_uppercase() } else { c });
    }
    id
}

static STAGES: std::sync::OnceLock<Stages> = std::sync::OnceLock::new();

fn stages() -> &'static Stages { STAGES.get().unwrap_or(&Stages::RUST) }

fn rust_lex(text: &str, lang: Lang, c23: bool) -> sic_frontend::Result<(Vec<Token>, Vec<char>)> {
    let mut lexer = Lexer::new_lang(text, Default::default(), lang);
    lexer.set_c23_keywords(c23);
    let tokens = lexer.tokenize()?;
    Ok((tokens, lexer.into_source_chars()))
}

fn rust_parse(tokens: Vec<Token>, path: &str, lang: Lang, chars: &[char], scope: &ModuleScope) -> sic_frontend::Result<TranslationUnit> {
    let mut parser = Parser::new_lang(tokens, path.to_string(), lang);
    parser.set_module_scope(scope);
    // The source, so the parser can recover the exact text of generic function
    // templates (sic.md §"Generics"), exported to the module manifest.
    parser.set_source_chars(chars);
    parser.parse()
}

/// Value of a GCC/Clang-style `-f<name>` option.
#[derive(Debug, Clone, PartialEq)]
enum FOption {
    /// `-f<name>` — the feature is enabled.
    Enabled,
    /// `-fno-<name>` — the feature is disabled.
    Disabled,
    /// `-f<name>=<value>` — the feature carries a value.
    Value(String),
}

#[derive(ClapParser, Debug, Clone)]
#[command(name = "sic", about = "SIC compiler (Rust/Cranelift)", args_override_self = true)]
struct Args {
    /// Input files: C sources to compile and/or object files to link
    #[arg(value_name = "FILE")]
    filenames: Vec<String>,

    /// Output file
    #[arg(short = 'o', long = "output")]
    output: Option<String>,

    /// Emit sic's IR text instead of compiling
    #[arg(long = "emit-ir")]
    emit_ir: bool,

    /// Write the IR after the optimizer as `.sir` (CBOR) instead of compiling;
    /// a `.sir` input is compiled from there
    #[arg(long = "emit-sir")]
    emit_sir: bool,

    /// Print a `.sir` file's CBOR as annotated diagnostic notation
    #[arg(long = "dump-sir")]
    dump_sir: bool,

    /// Compile to assembler text (GNU as syntax), do not assemble or link
    #[arg(short = 'S')]
    emit_asm: bool,

    /// Compile to object file, do not link
    #[arg(short = 'c', long = "emit-obj")]
    emit_obj: bool,

    /// sic: build a folder module. Compiles every `.sic` in DIR that declares the
    /// same `module x;` together (cross-file visibility), archives them into
    /// `lib<x>.a`, and writes `module_<x>.smod`/`.h`/`.def` into DIR
    /// (sic.md §"Imports").
    #[arg(long = "emit-module", value_name = "DIR")]
    emit_module: Option<String>,

    /// sic: `--emit-module DIR`, then a Rust crate for the module in `DIR/rust`
    /// (doc/rust-crates.md).
    #[arg(long = "emit-crate", value_name = "DIR")]
    emit_crate: Option<String>,

    /// Optimization level: 0 = constants folded only, 2/3 = + the back end's optimizer
    /// (speed), s/z = optimize for size (Cranelift speed_and_size). A repeated `-O`
    /// takes the last value (as in gcc/clang), so `-O2 -O0` means `-O0`.
    #[arg(short = 'O', long = "opt", default_value = "0", value_name = "LEVEL", overrides_with = "opt")]
    opt: String,

    /// Preprocessor defines
    #[arg(short = 'D', action = clap::ArgAction::Append, value_name = "MACRO")]
    defines: Vec<String>,

    /// Include directories
    #[arg(short = 'I', action = clap::ArgAction::Append, value_name = "DIR")]
    includes: Vec<String>,

    /// C standard to preprocess against (e.g. c99, c11, c17, c23)
    #[arg(long = "std", value_name = "STD", default_value = "c2x")]
    std: String,

    /// Link against a library (passed to the linker as -l<LIB>)
    #[arg(short = 'l', action = clap::ArgAction::Append, value_name = "LIB")]
    libs: Vec<String>,

    /// Add a directory to the library search path (passed as -L<DIR>)
    #[arg(short = 'L', action = clap::ArgAction::Append, value_name = "DIR")]
    lib_dirs: Vec<String>,

    /// Warning flags (`-Wall`, `-Wextra`, `-Werror`, `-Werror=<w>`, `-Wno-<w>`,
    /// …), applied in order by `sic_frontend::diag`; names sic does not
    /// implement are accepted and ignored. `-Wl,<args>` goes to the linker.
    #[arg(short = 'W', action = clap::ArgAction::Append, value_name = "WARNING")]
    warnings: Vec<String>,

    /// Inhibit all warnings
    #[arg(short = 'w')]
    no_warnings: bool,

    /// Dump AST
    #[arg(long = "ast")]
    ast: bool,

    /// `-dump-tokens`: write the tokens of each source, one per line, and stop
    /// (for comparing lexers).
    #[arg(long = "dump-tokens", hide = true)]
    dump_tokens: bool,

    /// Enable debug output
    #[arg(short = 'd', long = "debug")]
    debug: bool,

    /// Run the compile on a spawned thread with a large (1 GiB) stack. The
    /// parser and lowering descend recursively, so a deeply nested expression
    /// (hundreds of operators in one chain) can overflow the default 8 MiB main
    /// stack and abort. Off by default; enable it for pathologically nested input.
    #[arg(long = "large-stack")]
    large_stack: bool,

    /// Generate debug information (`-g` and variants). Set from the argv pre-pass
    /// rather than parsed by clap. sic emits an ELF symbol table (function-level
    /// backtraces work); full DWARF line/variable info is not yet produced.
    #[arg(skip)]
    debug_info: bool,

    /// Preprocess only (`-E`): write the preprocessed source and stop. Set from
    /// the argv pre-pass.
    #[arg(skip)]
    preprocess_only: bool,

    /// GCC `-d<letters>` dump flag (e.g. `-dM` to dump macros) forwarded to the
    /// preprocessor. Implies preprocess-only. Set from the argv pre-pass.
    #[arg(skip)]
    dump_flag: Option<String>,

    /// GCC/Clang-style `-f<name>[=<value>]` options, parsed into a map. Accepted
    /// for compatibility and stored (mostly no-ops for now); e.g. `-fPIC` →
    /// `{"PIC": Enabled}`, `-fno-builtin` → `{"builtin": Disabled}`,
    /// `-fdiagnostics-color=always` → `{"diagnostics-color": Value("always")}`.
    /// Set from the argv pre-pass.
    #[arg(skip)]
    f_options: std::collections::HashMap<String, FOption>,

    /// Dependency-generation flags (`-MD`, `-MMD`, `-MF <file>`, `-MT`/`-MQ
    /// <target>`, `-MP`, ...) forwarded verbatim to the preprocessor. Set from
    /// the argv pre-pass.
    #[arg(skip)]
    dep_flags: Vec<String>,

    /// `-iquote`/`-isystem`/`-idirafter` include-search flags, forwarded to cpp
    /// verbatim so their quote-vs-angle search semantics are preserved (unlike
    /// `-I`, an `-iquote` dir is NOT searched for `#include <...>`). Set from the
    /// argv pre-pass.
    #[arg(skip)]
    cpp_include_flags: Vec<String>,

    /// Link-line tokens (objects/archives/sources, `-l`/`-L`/`-Wl,`/`-pthread`) in
    /// original order, so the linker sees archives inside their `--start-group`.
    #[arg(skip)]
    link_order: Vec<String>,

    /// Every argument as given (see `warn_ignored_options`).
    #[arg(skip)]
    given: Vec<String>,

    /// Inputs named after `-x <language>` (not `none`), with that language: a
    /// source whatever its suffix.
    #[arg(skip)]
    x_inputs: std::collections::HashMap<String, String>,

    /// Dependency-only mode (`-M` / `-MM`): emit make rules and don't compile.
    #[arg(skip)]
    deps_only: bool,

    /// `-pthread`: compile with `_REENTRANT` defined and link the pthread
    /// library. Set from the argv pre-pass.
    #[arg(skip)]
    pthread: bool,

    /// The machine flags (`-msse4.1`, `-mno-avx`, `-march=…`), in order; they
    /// decide the x86 feature macros (see `isa.rs`).
    #[arg(skip)]
    machine_flags: Vec<String>,

    /// The last of `-f{pic,PIC,pie,PIE}` / `-fno-…` (GCC: the last one wins):
    /// `Some(false)` for `-fno-PIE` (Linux's kernel build).
    #[arg(skip)]
    pic_flag: Option<bool>,

    /// The last of those was `-fpic`/`-fPIC`: code for a shared library, whose
    /// global definitions may be preempted (not `-fpie`, the default).
    #[arg(skip)]
    pic_library: bool,

    /// `-shared`: produce a shared object (`.so`) instead of an executable.
    /// Passed through to the linker; implies position-independent code.
    #[arg(skip)]
    shared: bool,

    /// `-static`: link statically. Passed through to the linker (so a module's
    /// `lib<name>.a` is chosen over its `lib<name>.so`) and suppresses the
    /// module-dir rpath (sic.md §"Imports").
    #[arg(skip)]
    static_link: bool,

    /// `-pie` (Some(true); with `-static-pie` also `static_link`) / `-no-pie`
    /// (Some(false)); None = the default (PIE unless static).
    #[arg(skip)]
    pie: Option<bool>,
}

/// The x86 feature macros (`-D__AVX2__=1`, …) the machine flags select;
/// warnings (an unknown `-march`) are printed once.
fn isa_defines(args: &Args) -> Vec<String> {
    let (isa, warnings) = isa::Isa::from_flags(&args.machine_flags);
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| for w in &warnings { eprintln!("sic: warning: {}", w); });
    isa.defines()
}

/// The dependency-generation flags to hand to cpp. When the user didn't give a
/// `-MT`/`-MQ` target but did give an output (`-o`), default the rule's target
/// to that output — matching gcc, which otherwise derives it from the input.
fn effective_dep_flags(args: &Args) -> Vec<String> {
    // Nothing to do unless dependency generation was actually requested.
    if args.dep_flags.is_empty() {
        return Vec::new();
    }
    let mut flags = args.dep_flags.clone();
    let has_target = flags.iter()
        .any(|f| f.starts_with("-MT") || f.starts_with("-MQ"));
    // A default target only when dependency output is requested — `-P` rides in
    // this list too, and gcc's cpp rejects `-MQ` without `-M`/`-MD`
    // (`sic -E -P -o x.i` failed with SIC_CPP=cpp).
    let wants_deps = flags.iter().any(|f| matches!(f.as_str(), "-M" | "-MM" | "-MD" | "-MMD"));
    if !has_target && wants_deps {
        if let Some(out) = &args.output {
            flags.push("-MQ".to_string());
            flags.push(out.clone());
        }
    }
    flags
}

/// Parse a `-f<...>` argument into its (name, value) map entry. Returns `None`
/// for a bare `-f` with no name.
fn parse_f_option(arg: &str) -> Option<(String, FOption)> {
    let rest = arg.strip_prefix("-f")?;
    if rest.is_empty() {
        return None;
    }
    if let Some((name, value)) = rest.split_once('=') {
        // `-fname=value`
        Some((name.to_string(), FOption::Value(value.to_string())))
    } else if let Some(name) = rest.strip_prefix("no-") {
        // `-fno-name` disables the feature (canonical key is the base name).
        Some((name.to_string(), FOption::Disabled))
    } else {
        // `-fname`
        Some((rest.to_string(), FOption::Enabled))
    }
}

/// GCC/Clang-style target triple describing this build's host.
fn target_triple() -> String {
    format!("{}-unknown-{}-gnu", std::env::consts::ARCH, std::env::consts::OS)
}

/// Whether `-std=<std>` is C23 or later (its keywords `bool`, `true`, … apply).
/// Unknown spellings count as the newest standard.
fn std_has_c23_keywords(std: &str) -> bool {
    !matches!(std,
        "c89" | "c90" | "c99" | "c9x" | "c11" | "c1x" | "c17" | "c18" | "ansi"
        | "gnu89" | "gnu90" | "gnu99" | "gnu9x" | "gnu11" | "gnu1x" | "gnu17" | "gnu18"
        | "iso9899:1990" | "iso9899:199409" | "iso9899:1999" | "iso9899:199x"
        | "iso9899:2011" | "iso9899:2017" | "iso9899:2018")
}

/// Whether a target triple names the host: `<arch>[-<vendor>]-<os>[-<env>]` with
/// the host's architecture (`amd64` too for x86_64) and OS, vendor `unknown`/`pc`
/// or none, and a GNU environment (`gnu`, or none).
fn target_is_host(t: &str) -> bool {
    let parts: Vec<&str> = t.split('-').collect();
    let arch_ok = |a: &str| a == std::env::consts::ARCH
        || (std::env::consts::ARCH == "x86_64" && a == "amd64");
    let os = std::env::consts::OS;
    match parts.as_slice() {
        [a, o] => arch_ok(a) && *o == os,
        [a, o, e] if *o == os => arch_ok(a) && *e == "gnu",
        [a, v, o] => arch_ok(a) && matches!(*v, "unknown" | "pc") && *o == os,
        [a, v, o, e] => arch_ok(a) && matches!(*v, "unknown" | "pc") && *o == os && *e == "gnu",
        _ => false,
    }
}

/// Default directories the compiler searches for installed module manifests
/// (`module_<name>.smod`) and their `lib<name>.{so,a}` — so `import std;` works
/// with no flags (sic.md §"Imports"). In order: every entry of `$SIC_MODULE_PATH`
/// (`:`-separated), then `cargo sic`'s Rust bindings (`<project>/sic-deps/*`,
/// `~/.sic-deps/*`), then the compiler's relocatable sysroot relative to its own
/// binary — `<exe_dir>/../lib/sic` and `<exe_dir>/lib/sic`. Consulted before `-I`
/// and cwd. Only existing directories are returned.
fn module_search_dirs() -> Vec<String> {
    let mut dirs: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("SIC_MODULE_PATH") {
        for d in p.split(':').filter(|s| !s.is_empty()) {
            dirs.push(d.to_string());
        }
    }
    // Rust crate bindings installed by `cargo sic`: the project's (`sic-deps/`
    // of the nearest directory at or above the current one holding a sic.toml
    // or a sic-deps/), then the user's global ones (`~/.sic-deps`).
    let mut deps_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(r) = cwd.ancestors().find(|d| d.join("sic.toml").is_file() || d.join("sic-deps").is_dir()) {
            deps_dirs.push(r.join("sic-deps"));
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        deps_dirs.push(PathBuf::from(home).join(".sic-deps"));
    }
    for deps in deps_dirs {
        let Ok(rd) = fs::read_dir(&deps) else { continue };
        let mut ds: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.join(format!("module_{}.smod", p.file_name().unwrap_or_default().to_string_lossy())).is_file())
            .collect();
        ds.sort();
        dirs.extend(ds.into_iter().map(|d| d.to_string_lossy().into_owned()));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(bin) = exe.parent() {
            for rel in [PathBuf::from("../lib/sic"), PathBuf::from("lib/sic")] {
                let d = bin.join(rel);
                if let Ok(c) = fs::canonicalize(&d) {
                    dirs.push(c.to_string_lossy().into_owned());
                }
            }
        }
    }
    dirs.retain(|d| std::path::Path::new(d).is_dir());
    dirs.dedup();
    dirs
}

/// Handle GCC/Clang-style version queries that short-circuit compilation:
/// `--version`, `-dumpversion`, `-dumpmachine`. Returns true if one was handled
/// (and the program should exit 0). These are checked before clap so they work
/// without any input files, exactly as gcc/clang do.
fn handle_version_query(args: &[String]) -> bool {
    let version = env!("CARGO_PKG_VERSION");
    for a in args {
        // gcc/clang `-print-file-name=NAME`: the full path of NAME in the
        // linker's directories (start files, libraries, the compiler runtime's
        // directory), or NAME itself when it is not there. Linux's Kconfig asks
        // for `plugin` (GCC plugins; none here, so it gets `plugin` back).
        if let Some(name) = a.strip_prefix("-print-file-name=").or_else(|| a.strip_prefix("--print-file-name=")) {
            let tc = sic_link::toolchain();
            let dirs = tc.crt_dir.iter().cloned()
                .chain(tc.lib_dirs.iter().cloned())
                .chain(tc.rt.iter().filter_map(|r| r.parent().map(|p| p.to_path_buf())));
            let found = dirs.map(|d| d.join(name)).find(|p| !name.is_empty() && p.exists());
            println!("{}", found.map_or(name.to_string(), |p| p.display().to_string()));
            return true;
        }
        match a.as_str() {
            // The compiler runtime archive the link uses (libgcc.a / compiler-rt).
            "-print-libgcc-file-name" | "--print-libgcc-file-name" => {
                match &sic_link::toolchain().rt {
                    Some(r) => println!("{}", r.display()),
                    None => println!("libgcc.a"),
                }
                return true;
            }
            "--version" => {
                // clang-like banner.
                // Linux shows this line in /proc/version, and needs `clang` in it.
                let flag = args.iter().rev().find_map(|a| a.strip_prefix("-fbackend=")).map(String::from);
                let mut backends = available_backends();
                let i = flag.or_else(|| std::env::var("SIC_BACKEND").ok().filter(|v| !v.is_empty()))
                    .and_then(|v| backends.iter().position(|b| b.name() == v)).unwrap_or(0);
                let backend = backends.swap_remove(i);
                let name = if backend.name() == "llvm" { "LLVM" } else { "Cranelift" };
                println!("sic version {} (SIC Compiler, clang compatible, {}, {})",
                    version, name, compiler_id(backend.as_ref()));
                println!("Target: {}", target_triple());
                println!("Thread model: posix");
                return true;
            }
            "-dumpversion" | "--dumpversion" => {
                // Just the version number — build systems (e.g. CMake) parse this.
                println!("{}", version);
                return true;
            }
            "-dumpmachine" | "--dumpmachine" => {
                println!("{}", target_triple());
                return true;
            }
            // gcc's `-print-prog-name=cpp`: the preprocessor sic will run
            // (SIC_CPP, else sic-cpp on PATH / in the sic repo, else cpp).
            // What a preprocessor needs to preprocess for sic (include dirs,
            // target macros, `__has_*` answers) — sic-cpp run standalone asks
            // for it with SIC_RECURSION=1. Needs no preprocessor itself.
            "-print-cpp-info" | "--print-cpp-info" => {
                print!("{}", sic_frontend::cpp_info::info_text());
                return true;
            }
            "-print-prog-name=cpp" | "--print-prog-name=cpp" => {
                println!("{}", sic_frontend::preprocessor_bin());
                return true;
            }
            // Whether preprocessing happens in this process: the module built in,
            // and neither $SIC_CPP nor $CPP chose a command.
            "-print-cpp-builtin" | "--print-cpp-builtin" => {
                println!("{}", if sic_frontend::preprocessor_cmd().is_empty() { "yes" } else { "no" });
                return true;
            }
            // … and the linker it uses: wild built in, $SIC_LD, or the legacy
            // C driver named by $SIC_CC.
            // The back ends this sic can use, the default first (`-fbackend=`).
            "-print-backends" | "--print-backends" => {
                for b in available_backends() { println!("{}", b.name()); }
                return true;
            }
            "-print-prog-name=ld" | "--print-prog-name=ld" => {
                match legacy_link_driver() {
                    Some(cc) => println!("{} (legacy C driver, SIC_CC)", cc),
                    None => println!("{}", sic_link::backend_name()),
                }
                return true;
            }
            _ => {}
        }
    }
    false
}

/// The first of `clang`, `gcc` on `$PATH` (not sic itself under that name).
fn system_compiler() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for name in ["clang", "gcc"] {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(name);
            if p.is_file() && !resolves_to_self(&p.to_string_lossy()) { return Some(p); }
        }
    }
    None
}

/// The arguments `cc` said it does not know, from its error output: Clang's
/// "unknown argument", "unknown warning option", "optimization flag … is not
/// supported" and "argument unused during compilation", GCC's "unrecognized
/// command-line option". Only exact members of `args`.
fn rejected_flags(stderr: &str, args: &[String]) -> Vec<String> {
    const MARKERS: [&str; 5] = ["unknown argument: ", "unknown warning option ", "optimization flag ",
        "argument unused during compilation: ", "unrecognized command-line option "];
    let mut out = Vec::new();
    for line in stderr.lines() {
        for m in MARKERS {
            let Some(at) = line.find(m) else { continue };
            let quoted = line[at + m.len()..].trim_start_matches(|c| c == '\'' || c == '\u{2018}');
            let flag = quoted.split(|c| c == '\'' || c == '\u{2019}').next().unwrap_or("");
            if args.iter().any(|a| a == flag) && !out.iter().any(|f| f == flag) { out.push(flag.to_string()); }
        }
    }
    out
}

/// sic generates x86-64 only (Cranelift has no i386 back end). A compile for
/// 32-bit or 16-bit x86 (the last of `-m16`/`-m32`/`-mx32`/`-m64` decides;
/// Linux's vDSO32 and real-mode code) is handed to the system compiler: Clang
/// when installed, else GCC. Never returns then, and fails when neither exists
/// — it must not emit 64-bit code for a 32-bit request.
/// sic accepts any `-f`/`-W`/`-m` flag, so a build system that probes the
/// compiler (Kbuild's cc-option) passes flags the real one may reject: those
/// it names as unknown are dropped and it runs again. Other errors stand.
fn delegate_non_64bit(args: &[String]) {
    use std::io::Write;
    let expanded = expand_response_files(args.iter().cloned());
    let last = expanded.iter().skip(1).rev().find(|a| matches!(a.as_str(), "-m16" | "-m32" | "-mx32" | "-m64"));
    let Some(flag) = last.filter(|a| a.as_str() != "-m64") else { return };
    // i386 is the LLVM back end's, when this sic has it: all `-m32` code is
    // compiled with it, whatever the default back end.
    if flag == "-m32" && has_llvm_backend() {
        sic_frontend::target::set_i386();
        return;
    }
    let Some(cc) = system_compiler() else {
        eprintln!("sic: error: '{}' needs clang or gcc on PATH (sic only generates 64-bit x86-64)", flag);
        std::process::exit(1);
    };
    let mut argv: Vec<String> = expanded[1..].to_vec();
    loop {
        let out = Command::new(&cc).args(&argv).stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::piped()).spawn().and_then(|c| c.wait_with_output());
        let out = match out {
            Ok(o) => o,
            Err(e) => { eprintln!("sic: error: cannot run {}: {}", cc.display(), e); std::process::exit(1); }
        };
        let text = String::from_utf8_lossy(&out.stderr);
        let rejected = if out.status.success() { Vec::new() } else { rejected_flags(&text, &argv) };
        if rejected.is_empty() {
            let _ = std::io::stderr().write_all(&out.stderr);
            std::process::exit(out.status.code().unwrap_or(1));
        }
        argv.retain(|a| !rejected.contains(a));
    }
}

/// The `sic` command, with every stage in Rust.
pub fn main() { main_with(Stages::RUST) }

/// The `sic` command, with these stages.
pub fn main_with(stages: Stages) {
    let _ = STAGES.set(stages);
    #[cfg(builtin_cpp)]
    sic_frontend::set_builtin(builtin_cpp);
    let raw_args: Vec<String> = std::env::args().collect();
    if handle_version_query(&raw_args) {
        return;
    }
    delegate_non_64bit(&raw_args);
    // Before preprocessing: the macros and literals follow it.
    if let Some(f) = expand_response_files(raw_args.iter().cloned()).iter().rev()
        .find(|a| matches!(a.as_str(), "-fshort-wchar" | "-fno-short-wchar"))
    {
        sic_frontend::target::set_short_wchar(f == "-fshort-wchar");
    }

    // Normalize a few GCC-style flags before clap sees them.
    let mut want_debug = false;
    let mut preprocess_only = false;
    let mut dump_flag: Option<String> = None;
    let mut f_options: std::collections::HashMap<String, FOption> = std::collections::HashMap::new();
    let mut dep_flags: Vec<String> = Vec::new();
    let mut cpp_include_flags: Vec<String> = Vec::new();
    // Link-line tokens (objects, archives, sources, `-l`/`-L`/`-Wl,`/`-Xlinker`,
    // `-pthread`) in their ORIGINAL order. The linker is order-sensitive —
    // `-Wl,--start-group <archives> -Wl,--end-group` must keep the archives
    // between the group markers, or circular inter-archive deps don't resolve.
    let mut link_order: Vec<String> = Vec::new();
    // The language `-x` sets for the inputs after it (`-x none`: by suffix again).
    let mut x_lang: Option<String> = None;
    let mut x_inputs: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut deps_only = false;
    let mut pthread = false;
    let mut machine_flags: Vec<String> = Vec::new();
    let mut pic_flag: Option<bool> = None;
    let mut pic_library = false;
    let mut shared = false;
    let mut static_link = false;
    let mut pie: Option<bool> = None;
    let mut argv: Vec<String> = Vec::new();
    // Expand `@file` response files (GCC/Clang convention): meson passes the huge
    // link command line as `@qemu-system-*.rsp`. Read and tokenize them into the
    // argument stream before processing.
    let expanded = expand_response_files(std::env::args());
    let mut iter = expanded.into_iter().peekable();
    // argv[0] is the program name; clap needs it but it is not a link input.
    if let Some(arg0) = iter.next() {
        argv.push(arg0);
    }
    // Every argument as given, for the options sic accepts but does not do.
    let mut given: Vec<String> = Vec::new();
    while let Some(a) = iter.next() {
        given.push(a.clone());
        if a == "-dump-tokens" {
            argv.push("--dump-tokens".to_string());
        } else if a == "-pedantic" || a == "-pedantic-errors" {
            // gcc spellings of -Wpedantic (+ -Werror=pedantic); single-dash long
            // options clap cannot parse.
            argv.push("-Wpedantic".to_string());
            if a == "-pedantic-errors" { argv.push("-Werror=pedantic".to_string()); }
        } else if a == "-pthread" || a == "-pthreads" {
            // Compile with `_REENTRANT` and link the pthread library.
            pthread = true;
            link_order.push("-pthread".to_string());
        } else if a == "-o" {
            // Output file: forward to clap (`-o <path>`); the path is NOT a link
            // input, so it must not enter `link_order`.
            argv.push(a);
            if let Some(v) = iter.next() { argv.push(v); }
        } else if a == "-I" || a == "-D" {
            // `-I <dir>` / `-D <macro>` with the value as the next argument: both
            // go to clap; the value is not a link input.
            argv.push(a);
            if let Some(v) = iter.next() { argv.push(v); }
        } else if a == "-l" || a == "-L" {
            // `-l <lib>` / `-L <dir>`: as `-l<lib>` / `-L<dir>`, in link order.
            if let Some(v) = iter.next() { link_order.push(format!("{}{}", a, v)); }
        } else if a.starts_with("-Wl,") {
            // Linker pass-through: keep it in link order (group markers etc.).
            link_order.push(a);
        } else if a.starts_with("-l") && a.len() > 2 {
            // `-l<lib>`: a link input whose position matters (archive ordering).
            link_order.push(a);
        } else if a.starts_with("-L") && a.len() > 2 {
            link_order.push(a);
        } else if matches!(a.as_str(), "-nostdlib" | "-nostartfiles" | "-nodefaultlibs" | "-nolibc" | "-static-libgcc") {
            // Start files / default libraries left out of the link (sic-link
            // honours them; an external driver gets them verbatim).
            link_order.push(a);
        } else if a == "-nostdinc" {
            // No system include directories: the preprocessor's flag.
            cpp_include_flags.push(a);
        } else if a == "-shared" {
            // Produce a shared object; pass through to the linker.
            shared = true;
        } else if a == "-pie" {
            // sic always emits position-independent code; these pick the link mode.
            pie = Some(true);
        } else if a == "-no-pie" || a == "-nopie" {
            pie = Some(false);
        } else if a == "-static-pie" {
            static_link = true;
            pie = Some(true);
        } else if a == "-static" {
            // Static link: pass through to the linker AND keep it in link order so
            // `cc` prefers a module's `.a` over its `.so`.
            static_link = true;
            link_order.push(a);
        } else if a == "-std" {
            // Accept `-std c99` in addition to clap's `--std c99`.
            argv.push("--std".to_string());
        } else if let Some(rest) = a.strip_prefix("-std=") {
            // Accept GCC-style single-dash `-std=c99`.
            argv.push(format!("--std={}", rest));
        } else if a.starts_with("-g") {
            // Debug-info flags: `-g`, `-g0..3`, `-ggdb`, `-gdwarf-4`, ... These
            // are always attached in GCC/Clang, so a plain prefix match is safe
            // and avoids clap swallowing the following filename as a value.
            // As GCC's, the last one wins: `-g0` turns debug information off,
            // and what only tunes it (`-gno-…`, `-gz…`) leaves it as it is.
            if a == "-g0" { want_debug = false; }
            else if !a.starts_with("-gno-") && !a.starts_with("-gz") { want_debug = true; }
        } else if a == "-O" {
            // Bare `-O` means `-O1` in GCC/Clang; clap requires an attached value.
            argv.push("-O1".to_string());
        } else if a == "-E" {
            // Preprocess only.
            preprocess_only = true;
        } else if a == "-P" {
            // Inhibit linemarkers in preprocessed output (`cpp -P`). meson passes
            // `-E -P` for its header-detection probes; forward it to cpp. Without
            // accepting it, clap rejected the whole invocation → every such probe
            // failed at configure time (HAVE_PTY_H etc. wrongly came out unset).
            dep_flags.push("-P".to_string());
        } else if a == "-U" || (a.starts_with("-U") && a.len() > 2) {
            // Undefine a macro (`-Ux86`, Linux's linker scripts; or `-U name`):
            // forwarded to cpp.
            if a == "-U" {
                if let Some(v) = iter.next() { dep_flags.push(format!("-U{}", v)); }
            } else {
                dep_flags.push(a.clone());
            }
        } else if a == "-C" || a == "-CC" {
            // Keep comments in the preprocessed output (`cpp -C`; `-CC` also
            // in macro expansions): Linux preprocesses its linker scripts with
            // `-E -P -C`. Forwarded to cpp.
            dep_flags.push(a.clone());
        } else if a == "-x" || (a.starts_with("-x") && a.len() > 2) {
            // `-x <lang>` (or `-xc`): the inputs after it are sources in that
            // language whatever their suffix, until `-x none`.
            let lang = if a == "-x" { iter.next().unwrap_or_default() } else { a[2..].to_string() };
            x_lang = (lang != "none").then_some(lang);
        } else if a == "-isystem" || a == "-iquote" || a == "-idirafter" {
            // GCC include-path variants — forward to cpp VERBATIM (as flag + dir).
            // They must NOT collapse to `-I`: an `-iquote` dir is only searched for
            // `#include "..."`, so flattening it lets a local header shadow a
            // system `#include <...>` (QEMU's include/elf.h shadowed the system
            // <elf.h> that gelf.h needs, breaking tcg/debuginfo.c).
            cpp_include_flags.push(a.clone());
            if let Some(dir) = iter.next() {
                cpp_include_flags.push(dir);
            }
        } else if a.starts_with("-isystem")
            || a.starts_with("-iquote")
            || a.starts_with("-idirafter")
        {
            // Attached form, e.g. `-isystem../linux-headers`: forward verbatim.
            cpp_include_flags.push(a);
        } else if a == "-Xlinker" {
            // `-Xlinker <arg>` passes one token straight to the linker; forward it
            // as `-Wl,<arg>` (the link driver understands both), keeping its place
            // in the link order.
            if let Some(v) = iter.next() {
                link_order.push(format!("-Wl,{}", v));
            }
        } else if let Some(rest) = a.strip_prefix("-Xlinker=") {
            link_order.push(format!("-Wl,{}", rest));
        } else if a == "-Xassembler" || a == "-Xpreprocessor" {
            // Pass-through for the assembler/preprocessor stages; consume the arg.
            let _ = iter.next();
        } else if a == "-include" || a == "-imacros" {
            // Force-include a file / its macros: forward to cpp verbatim.
            dep_flags.push(a);
            if let Some(v) = iter.next() { dep_flags.push(v); }
        } else if a.starts_with("-f") && a.len() > 2 {
            // GCC/Clang `-f<name>[=<value>]` options: parse and store. Accepted
            // for compatibility; acted upon only where sic implements them.
            if let Some((name, value)) = parse_f_option(&a) {
                if matches!(name.as_str(), "pic" | "PIC" | "pie" | "PIE") {
                    pic_flag = Some(!matches!(value, FOption::Disabled));
                    // `-fpic` is for a shared library, `-fpie` an executable.
                    pic_library = matches!(name.as_str(), "pic" | "PIC") && !matches!(value, FOption::Disabled);
                }
                f_options.insert(name, value);
            }
        } else if a.starts_with("--target=") || a == "-target" || a == "--target" {
            // Clang's target triple (Linux's Kconfig passes `--target=x86_64-linux-gnu`
            // with every probe). sic produces only host code: accept a triple that
            // names it, reject any other rather than build for the wrong target.
            let t = match a.strip_prefix("--target=") {
                Some(t) => t.to_string(),
                None => iter.next().unwrap_or_default(),
            };
            if !target_is_host(&t) {
                eprintln!("sic: error: target '{}' is not supported (sic only targets {})", t, target_triple());
                std::process::exit(1);
            }
        } else if a == "-m64" {
            // sic targets x86-64; `-m64` is the default. Accept as a no-op.
        } else if a == "-m32" || a == "-mx32" || a == "-m16" {
            // The target the last of these picked (see `delegate_non_64bit`):
            // i386 with `-m32` there, else 64-bit (a later `-m64`).
        } else if a.starts_with("-m") && a.len() > 2 {
            // Other machine-dependent flags: the instruction-set ones (`-mavx2`,
            // `-mno-sse4.1`, `-march=...`) set the x86 feature macros; tuning
            // (`-mtune=...`, `-mfpmath=...`) changes nothing here.
            machine_flags.push(a.clone());
        } else if a == "-M" || a == "-MM" {
            // Dependency-only: emit make rules and don't compile.
            deps_only = true;
            dep_flags.push(a);
        } else if let Some(list) = a.strip_prefix("-Wp,") {
            // Options for the preprocessor, comma-separated. As in GCC, `-MD`/`-MMD`
            // there take the dependency file as their value (`-Wp,-MMD,dir/.f.o.d`,
            // how Linux asks for its .d files); the rest go to cpp verbatim.
            let parts: Vec<String> = list.split(',').map(|x| x.to_string()).collect();
            let mut pi = parts.into_iter();
            while let Some(p) = pi.next() {
                match p.as_str() {
                    "-MD" | "-MMD" => {
                        dep_flags.push(p);
                        if let Some(f) = pi.next() { dep_flags.push("-MF".to_string()); dep_flags.push(f); }
                    }
                    "-MF" | "-MT" | "-MQ" => {
                        dep_flags.push(p);
                        if let Some(v) = pi.next() { dep_flags.push(v); }
                    }
                    "-MG" | "-MP" => dep_flags.push(p),
                    "" => {}
                    _ => cpp_include_flags.push(p),
                }
            }
        } else if a == "-MD" || a == "-MMD" || a == "-MG" || a == "-MP" {
            // Generate dependencies as a side effect of compilation.
            dep_flags.push(a);
        } else if a == "-MF" || a == "-MT" || a == "-MQ" || a == "-MJ" {
            // These take a following argument (dep file / target name).
            dep_flags.push(a);
            if let Some(v) = iter.next() {
                dep_flags.push(v);
            }
        } else if a.len() > 3
            && (a.starts_with("-MF") || a.starts_with("-MT") || a.starts_with("-MQ")) {
            // Attached forms `-MF<file>`, `-MT<target>`, `-MQ<target>`.
            dep_flags.push(a);
        } else if a.len() > 2 && a.starts_with("-d") && !a.starts_with("-dump") {
            // GCC `-d<letters>` dump flags (`-dM`, `-dD`, `-dN`, ...). `-d` alone
            // is sic's own --debug (handled by clap), and `-dump*` are separate
            // (handled earlier). These dump macros/defines and imply -E output.
            dump_flag = Some(a.clone());
            preprocess_only = true;
        } else {
            // A positional argument: a source to compile or a link input
            // (object/archive). Record its place in the link order (sources are
            // substituted with their compiled temp object at link time). Flags
            // beginning with `-` are not link inputs.
            if !a.starts_with('-') {
                link_order.push(a.clone());
                if let Some(l) = &x_lang { x_inputs.insert(a.clone(), l.clone()); }
            }
            argv.push(a);
        }
    }
    let mut args = Args::parse_from(argv);
    // An optimization level is a number, `s`, `z`, `g` or `fast`, as gcc's: anything
    // else was taken silently for -O0.
    let level_ok = args.opt.is_empty() || args.opt.parse::<u32>().is_ok() || matches!(args.opt.as_str(), "s" | "z" | "g" | "fast");
    if !level_ok {
        eprintln!("sic: error: argument to '-O' should be a non-negative integer, 's', 'z', 'g' or 'fast', not '{}'", args.opt);
        std::process::exit(1);
    }
    args.debug_info = want_debug;
    args.preprocess_only = preprocess_only;
    args.dump_flag = dump_flag;
    args.f_options = f_options;
    args.dep_flags = dep_flags;
    args.cpp_include_flags = cpp_include_flags;
    args.link_order = link_order;
    args.given = given;
    args.x_inputs = x_inputs;
    args.pthread = pthread;
    args.machine_flags = machine_flags;
    args.pic_flag = pic_flag;
    args.pic_library = pic_library;
    args.shared = shared;
    args.static_link = static_link;
    args.pie = pie;
    args.deps_only = deps_only;

    // `--large-stack`: run the compile on a thread with a 1 GiB stack so a
    // pathologically deep expression doesn't overflow the default main stack.
    // The error type isn't `Send`, so stringify it inside the thread.
    let result: Result<(), String> = if args.large_stack {
        const LARGE_STACK: usize = 1 << 30; // 1 GiB
        std::thread::Builder::new()
            .stack_size(LARGE_STACK)
            .spawn(move || run(&args).map_err(|e| e.to_string()))
            .expect("failed to spawn compile thread")
            .join()
            .unwrap_or_else(|_| std::process::exit(1))
    } else {
        run(&args).map_err(|e| e.to_string())
    };
    if let Err(e) = result {
        eprintln!("{}", e);
        std::process::exit(1);
    }
}

/// The legacy link path: link through an external C compiler driver, used only
/// when `SIC_CC` explicitly names one (e.g. `SIC_CC=cc`). Otherwise sic is the
/// driver itself and links with sic-link (wild in-process, or `SIC_LD`).
fn legacy_link_driver() -> Option<String> {
    std::env::var("SIC_CC").ok().filter(|s| !s.is_empty() && !resolves_to_self(s))
}

/// Build a sic-link request from driver-level link tokens.
fn link_with_driver(output: &str, inputs: Vec<String>, shared: bool, static_link: bool, pie: Option<bool>, gc_sections: bool)
    -> Result<(), Box<dyn std::error::Error>>
{
    let req = sic_link::LinkRequest { output: output.to_string(), inputs, shared, static_link, pie, gc_sections };
    sic_link::link(&req).map_err(|e| e.into())
}

/// Resolve the external C driver used to assemble `.s`/`.S` sources (and to
/// link, on the legacy `SIC_CC` path).
///
/// We deliberately do NOT honor `$CC` here: build systems (CMake, autotools)
/// commonly set `CC=sic` to use sic as *their* compiler, and if sic then read
/// `$CC` to find its own linker it would invoke itself recursively forever.
/// Precedence: `SIC_CC`, then `LD`, then the system `cc`. Whatever is chosen,
/// we refuse anything that resolves back to this very executable (e.g. a build
/// system that also set `LD=sic`) and fall back to `cc`.
fn resolve_linker() -> String {
    let choice = std::env::var("SIC_CC").ok().filter(|s| !s.is_empty())
        .or_else(|| std::env::var("LD").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "cc".to_string());

    if resolves_to_self(&choice) { "cc".to_string() } else { choice }
}

/// The C compiler driver that assembles `.s` / `.S` files and the inline-asm
/// helpers: `$SIC_CC`, else `cc`. Never `$LD` — a build system's `LD=ld` (Linux's
/// Kbuild) would read the assembler source as a linker script.
fn resolve_assembler() -> String {
    let choice = std::env::var("SIC_CC").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "cc".to_string());
    if resolves_to_self(&choice) { "cc".to_string() } else { choice }
}

/// True if `prog` names this very executable — by file stem (`sic`) or by
/// resolving to the same canonical path as the running binary.
fn resolves_to_self(prog: &str) -> bool {
    if PathBuf::from(prog).file_stem().and_then(|s| s.to_str()) == Some("sic") {
        return true;
    }
    match (std::env::current_exe(), std::fs::canonicalize(prog)) {
        (Ok(exe), Ok(p)) => p == exe,
        _ => false,
    }
}

/// Build the optimization [`PassConfig`] from the `-O` level and any per-pass
/// `-f<pass>` / `-fno-<pass>` overrides. `-O` chooses a default set; the `-f`
/// flags then force individual passes on or off (so `-O0 -fconst-fold` enables
/// just that pass, and `-O2 -fno-dce` runs everything but DCE).
///
/// Pass names: `const-fold`, `dead-branch` (AST stage); `ir-fold`, `algebraic`,
/// `dce` (typed IR stage).
fn pass_config(args: &Args) -> PassConfig {
    const ALL: [&str; 10] = ["const-fold", "dead-branch", "ir-fold", "algebraic", "dce", "tree-rec", "inline", "devirtual", "licm", "vec-split"];
    let o = args.opt.as_str();
    let level2 = matches!(o, "2" | "3" | "s" | "z")
        || o.parse::<u32>().map_or(false, |n| n >= 2);
    // `-O3` and higher: more aggressive inlining (bigger callees, always-inline).
    let level3 = o.parse::<u32>().map_or(false, |n| n >= 3);

    let mut enabled: std::collections::HashSet<String> = std::collections::HashSet::new();
    // A constant is a constant at every level.
    for p in ["const-fold", "dead-branch", "ir-fold"] { enabled.insert(p.to_string()); }
    if level2 {
        for p in ["algebraic", "dce", "tree-rec", "inline", "devirtual", "licm", "vec-split"] { enabled.insert(p.to_string()); }
    }
    // `always_inline` functions are inlined at every level, as in GCC (below
    // -O2 the threshold is 0, so nothing else is): an `"i"` asm operand that is
    // such a function's parameter (Linux's `arch_static_branch(key, branch)`)
    // is only a constant once inlined.
    enabled.insert("inline".to_string());
    // Per-pass overrides win over the -O default.
    for name in ALL {
        match args.f_options.get(name) {
            Some(FOption::Enabled) | Some(FOption::Value(_)) => { enabled.insert(name.to_string()); }
            Some(FOption::Disabled) => { enabled.remove(name); }
            None => {}
        }
    }
    // Vector slots need vector registers (a 16-byte struct that is only copied
    // qualifies, not just GCC vectors).
    if !isa::Isa::from_flags(&args.machine_flags).0.sse2() { enabled.remove("vec-split"); }
    let mut cfg = PassConfig::new(enabled.into_iter().collect(), args.debug);
    // Inliner budget: the threshold bounds the size of a callee that gets spliced
    // in. Modest at -O2 (small helpers like a `min3`/`edge`); at -O3+ a much larger
    // gate AND always-inline (`inline_aggressive` — every eligible callee regardless
    // of size, bounded only by the per-caller growth cap). `-finline=<n>` overrides
    // the threshold explicitly.
    cfg.inline_threshold = if level3 { 200 } else if level2 { 24 } else { 0 };
    cfg.inline_aggressive = level3;
    if let Some(FOption::Value(v)) = args.f_options.get("inline") {
        if let Ok(n) = v.parse::<usize>() { cfg.inline_threshold = n; }
    }
    cfg
}

/// Map a GCC-style `-O` level to what a back end optimizes for.
fn backend_opt_level(opt: &str) -> OptLevel {
    match opt {
        "s" | "z" => OptLevel::Size,
        // `-Ofast` is -O3 (and fast math, which sic does not do), `-Og` close to
        // -O1, a bare `-O` is -O1.
        "fast" => OptLevel::Speed,
        "g" | "" => OptLevel::Basic,
        _ => match opt.parse::<u32>() {
            Ok(2..) => OptLevel::Speed,
            Ok(1) => OptLevel::Basic,
            _ => OptLevel::None, // unrecognized level: stay safe
        },
    }
}

/// `-ffreestanding`: no hosted environment (`__STDC_HOSTED__` is 0, the
/// preprocessor's business too).
fn freestanding(args: &Args) -> bool {
    matches!(args.f_options.get("freestanding"), Some(FOption::Enabled))
}

/// Whether this sic has the LLVM back end (which compiles `-m32`).
fn has_llvm_backend() -> bool { cfg!(feature = "llvm") }

/// The back ends built into this sic: the first is the default.
fn available_backends() -> Vec<Box<dyn Backend>> {
    let mut backends = (stages().backends)();
    // In the order sic was built with (`SIC_BACKEND_ORDER`, from build.sh's
    // `--backend llvm,cranelift`); one it does not name keeps its place after.
    let order = option_env!("SIC_BACKEND_ORDER").unwrap_or("");
    backends.sort_by_key(|b| order.split(',').position(|n| n == b.name()).unwrap_or(usize::MAX));
    backends
}

/// The back ends compiled into this crate.
fn rust_backends() -> Vec<Box<dyn Backend>> {
    let mut backends: Vec<Box<dyn Backend>> = Vec::new();
    #[cfg(feature = "cranelift")]
    backends.push(Box::new(sic_cranelift::CraneliftBackend::new()));
    #[cfg(feature = "llvm")]
    backends.push(Box::new(sic_llvm::LlvmBackend::new()));
    backends
}

/// The back end `-fbackend=` or else `$SIC_BACKEND` names, else the default.
fn select_backend(args: &Args) -> Result<Box<dyn Backend>, Box<dyn std::error::Error>> {
    let name = match args.f_options.get("backend") {
        Some(FOption::Value(v)) => Some(v.clone()),
        _ => std::env::var("SIC_BACKEND").ok().filter(|v| !v.is_empty()),
    };
    let mut backends = available_backends();
    // `-m32`: LLVM, the back end with i386 (see `delegate_non_64bit`).
    let name = if sic_frontend::target::is_i386() { Some("llvm".to_string()) } else { name };
    let Some(name) = name else { return Ok(backends.remove(0)) };
    let names: Vec<&str> = backends.iter().map(|b| b.name()).collect();
    let Some(i) = names.iter().position(|n| *n == name) else {
        return Err(format!("unknown back end '{}' (this sic has: {})", name, names.join(", ")).into());
    };
    Ok(backends.remove(i))
}

/// Expand GCC/Clang `@file` response-file arguments into a flat argument list.
/// The file holds whitespace-separated arguments (with `'`/`"` quoting and `\`
/// escapes); expansion is recursive. meson uses these for the huge link lines.
fn expand_response_files(args: impl Iterator<Item = String>) -> Vec<String> {
    fn push_expanded(arg: String, out: &mut Vec<String>, depth: u32) {
        if depth < 32 {
            if let Some(path) = arg.strip_prefix('@') {
                if let Ok(contents) = std::fs::read_to_string(path) {
                    for tok in tokenize_response(&contents) {
                        push_expanded(tok, out, depth + 1);
                    }
                    return;
                }
            }
        }
        out.push(arg);
    }
    let mut out = Vec::new();
    for a in args {
        push_expanded(a, &mut out, 0);
    }
    out
}

/// Split a response-file's contents into arguments: whitespace-separated, with
/// `'`/`"` quoting and `\`-escapes (GCC's `@file` lexing).
fn tokenize_response(s: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q { quote = None; }
                else if c == '\\' && q == '"' {
                    if let Some(&n) = chars.peek() { cur.push(n); chars.next(); }
                } else { cur.push(c); }
            }
            None => {
                if c == '\'' || c == '"' { quote = Some(c); in_tok = true; }
                else if c == '\\' {
                    if let Some(&n) = chars.peek() { cur.push(n); chars.next(); in_tok = true; }
                } else if c.is_whitespace() {
                    if in_tok { toks.push(std::mem::take(&mut cur)); in_tok = false; }
                } else { cur.push(c); in_tok = true; }
            }
        }
    }
    if in_tok { toks.push(cur); }
    toks
}

/// An input file is a linker input rather than a source to compile: as gcc, any
/// file without a source suffix (`.c`, `.i`, `.sic`, `.s`, `.S`, `.sx`, `.h`)
/// that no `-x` names — an object, an archive, a shared library, libtool's `.lo`
/// (musl links its `.lo` objects; they were preprocessed as C).
fn is_link_input(path: &str, args: &Args) -> bool {
    if args.x_inputs.contains_key(path) || path == "-" { return false; }
    let ext = std::path::Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("");
    !matches!(ext, "c" | "i" | "h" | "sic" | "s" | "S" | "sx" | "sir")
}

/// The target `.sir` records and checks: the IR is target-shaped.
fn sir_target() -> sic_sir::Target {
    let ptr_size = sic_frontend::target::ptr_size();
    let triple = if ptr_size == 4 { "i386-unknown-linux-gnu".to_string() } else { target_triple() };
    sic_sir::Target { triple, ptr_size }
}

/// What writes `.sir`: this compiler.
fn sir_producer() -> String { format!("sic {}", env!("CARGO_PKG_VERSION")) }

/// `SIC_SIR_ROUNDTRIP`: pass the module through `.sir` and go on with what was
/// read, so a build shows that the format loses nothing (sic/design/sir.md).
/// `rust`: written, read back and written again: the two must be the same bytes.
/// `sic` (franken): written, then read and written again by SIC
/// ([`Stages::sir_roundtrip`]), which must give the same bytes, read back.
fn sir_roundtrip(m: &mut sic_ir::Module) -> Result<(), Box<dyn std::error::Error>> {
    let Ok(mode) = std::env::var("SIC_SIR_ROUNDTRIP") else { return Ok(()) };
    let sic = match (mode.as_str(), stages().sir_roundtrip) {
        ("", _) => return Ok(()),
        ("rust", _) => None,
        ("sic", Some(f)) => Some(f),
        (other, f) => {
            let modes = if f.is_some() { "`rust` and `sic`" } else { "`rust`; franken has `sic` too" };
            return Err(format!("SIC_SIR_ROUNDTRIP={}: unknown mode (this sic has {})", other, modes).into());
        }
    };
    let (t, p) = (sir_target(), sir_producer());
    let bytes = sic_sir::write(m, &t, &p);
    let (again, back) = match sic {
        Some(sic) => {
            let again = sic(&bytes).map_err(|e| format!("SIC_SIR_ROUNDTRIP: SIC: {}", e))?;
            let back = sic_sir::read(&again, &t).map_err(|e| format!("SIC_SIR_ROUNDTRIP: reading SIC's: {}", e))?;
            (again, back)
        }
        None => {
            let back = sic_sir::read(&bytes, &t).map_err(|e| format!("SIC_SIR_ROUNDTRIP: reading back: {}", e))?;
            (sic_sir::write(&back, &t, &p), back)
        }
    };
    if again != bytes {
        let at = bytes.iter().zip(&again).position(|(a, b)| a != b).unwrap_or(bytes.len().min(again.len()));
        let byte = |b: &[u8]| b.get(at).map_or("none".to_string(), |x| format!("{:#04x}", x));
        return Err(format!("SIC_SIR_ROUNDTRIP={}: module `{}` written again differs at byte {} of {} ({} then {}; {} bytes again)",
            mode, m.name, at, bytes.len(), byte(&bytes), byte(&again), again.len()).into());
    }
    *m = back;
    Ok(())
}

/// An assembly source (`.s` = plain, `.S`/`.sx` = needs the C preprocessor, or
/// one `-x assembler…` names). sic has no assembler; these are handed to the
/// system compiler driver as-is.
fn is_assembly(path: &str, args: &Args) -> bool {
    match args.x_inputs.get(path) {
        Some(l) => l.starts_with("assembler"),
        None => path.ends_with(".s") || path.ends_with(".S") || path.ends_with(".sx"),
    }
}

/// Assemble a `.s`/`.S` source to an object file via the system compiler driver
/// (which preprocesses `.S` and runs the assembler), forwarding the include and
/// define flags an `.S` file may rely on.
fn assemble_source(src: &str, obj: &str, args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    let cc = resolve_assembler();
    let mut cmd = Command::new(&cc);
    if let Some(l) = args.x_inputs.get(src) { cmd.arg("-x").arg(l); }
    cmd.arg("-c").arg(src).arg("-o").arg(obj);
    // i386 code (Linux's vdso32 `.S` files): preprocessed and assembled as such.
    if sic_frontend::target::is_i386() { cmd.arg("-m32"); }
    for d in &args.defines { cmd.arg(format!("-D{}", d)); }
    for i in &args.includes { cmd.arg(format!("-I{}", i)); }
    // `-nostdinc`, `-isystem`, `-iquote`, … as for C.
    cmd.args(&args.cpp_include_flags);
    if args.pthread { cmd.arg("-pthread"); }
    for f in effective_dep_flags(args) { cmd.arg(f); }
    let status = cmd.status()?;
    if status.success() { Ok(()) }
    else { Err(format!("assembler failed with exit code {:?}", status.code()).into()) }
}

/// `-dump-tokens`: one line per token, `kind line:col start..end pack hidden
/// text` (tab-separated, the text quoted: printable ASCII but `"` and `\` as it
/// is, every other byte `\xNN`, since a token's text need not be UTF-8); a line
/// `# file NAME` before the first token of each file the spans name.
fn write_tokens(out: &mut impl IoWrite, tokens: &[Token]) -> std::io::Result<()> {
    let mut file: Option<&str> = None;
    for (i, t) in tokens.iter().enumerate() {
        let f = t.span.file.as_deref();
        if i == 0 || f != file {
            writeln!(out, "# file {}", f.unwrap_or("-"))?;
            file = f;
        }
        write!(out, "{:?}\t{}:{}\t{}..{}\t{}\t{}\t\"",
            t.kind, t.span.line, t.span.col, t.start, t.end, t.pack, t.hidden as u8)?;
        for &c in t.text.as_bytes() {
            if (b' '..=b'~').contains(&c) && c != b'"' && c != b'\\' { out.write_all(&[c])?; }
            else { write!(out, "\\x{:02x}", c)?; }
        }
        writeln!(out, "\"")?;
    }
    Ok(())
}

/// Preprocess and lex one source: its tokens, its text as characters, and the
/// language selected from the file extension.
fn lex_source(path: &str, args: &Args) -> Result<(Vec<Token>, Vec<char>, Lang), Box<dyn std::error::Error>> {
    // Forward dependency-generation flags (`-MD`/`-MF`/...) so cpp writes the
    // `.d` file as a side effect of preprocessing.
    let dep_owned = effective_dep_flags(args);
    let mut extra: Vec<&str> = dep_owned.iter().map(|s| s.as_str()).collect();
    // Preserve `-iquote`/`-isystem`/`-idirafter` search semantics (forwarded to
    // cpp verbatim rather than flattened to `-I`).
    extra.extend(args.cpp_include_flags.iter().map(|s| s.as_str()));
    // `-pthread` compiles with `_REENTRANT` defined.
    if args.pthread {
        extra.push("-D_REENTRANT");
    }
    let isa_defs = isa_defines(args);
    extra.extend(isa_defs.iter().map(|s| s.as_str()));
    if freestanding(args) { extra.push("-ffreestanding"); }
    let mut preprocessed = preprocess_ex(path, &args.defines, &args.includes, &args.std, &extra)
        .map_err(|e| format!("{}", e))?;

    // Pick the source language from the file extension: `.sic` is sic-lang (its
    // Rust-style primitive aliases `i32`/`u64`/`isize`/… are reserved types);
    // everything else is C, where those names are ordinary identifiers.
    let lang = if path.to_ascii_lowercase().ends_with(".sic") {
        sic_frontend::Lang::Sic
    } else {
        sic_frontend::Lang::C
    };
    // The sic runtimes below are prepended only to SIC sources: in C those words
    // (`tuple`, `list`, `set`, `fixed`, …) are ordinary identifiers, never the
    // features (QEMU's qom-test.c has a `QDict *tuple` — the SIC-only tuple
    // runtime then failed to parse in C mode). Each runtime is named in
    // diagnostics (`<sic runtime>`) instead of a bare `line N`.
    let is_sic = lang == sic_frontend::Lang::Sic;
    // sic `tuple` (sic.md §"Tuples"): the checked accessors a dynamically typed
    // tuple uses. Scanned first, on the user's own source (the runtimes below
    // mention `tuple` themselves).
    // The prelude `assert` macro's failure report (sic.md §"Macros").
    if is_sic && assert_runtime::uses_assert(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            assert_runtime::ASSERT_RUNTIME, path, preprocessed
        );
    }
    // `__builtin_cpu_supports` / `__builtin_cpu_is`, in C as in SIC.
    if cpu_runtime::uses_cpu(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            cpu_runtime::CPU_RUNTIME, path, preprocessed
        );
    }
    if ia32_runtime::uses_ia32(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            ia32_runtime::IA32_RUNTIME, path, preprocessed
        );
    }
    if is_sic && tuple_runtime::uses_tuple(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            tuple_runtime::TUPLE_RUNTIME, path, preprocessed
        );
    }

    // sic `bigint` / `fixed` (sic.md §"Integer sizes", §"Built-in fixed point"):
    // only when the unit actually uses them, prepend the self-contained
    // arbitrary-precision runtime (no external lib; fixed builds on it). A `#line`
    // directive restores the user's line numbering for diagnostics.
    if is_sic && bigint_runtime::uses_bignum(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            bigint_runtime::BIGINT_RUNTIME, path, preprocessed
        );
    }

    // sic `async`/`await` (sic.md §"Async"): prepend the stub task runtime only when
    // the unit uses async support.
    if is_sic && async_runtime::uses_async(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            async_runtime::ASYNC_RUNTIME, path, preprocessed
        );
    }

    // sic `stringbuilder` (sic.md §"Stringbuilder"): prepend its runtime when used.
    if is_sic && stringbuilder_runtime::uses_stringbuilder(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            stringbuilder_runtime::STRINGBUILDER_RUNTIME, path, preprocessed
        );
    }

    // sic `list` (sic.md §"List"): prepend the growable-array runtime when used —
    // also whenever `dict` is used, since dict's `.keys`/`.values` enumeration
    // (sic.md §"Iterators") builds `list` handles via the list runtime.
    if is_sic && (list_runtime::uses_list(&preprocessed) || dict_runtime::uses_dict(&preprocessed)) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            list_runtime::LIST_RUNTIME, path, preprocessed
        );
    }

    // sic `dict` (sic.md §"Dict"): prepend the self-contained hash-map runtime only
    // when the unit uses `dict`.
    if is_sic && dict_runtime::uses_dict(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            dict_runtime::DICT_RUNTIME, path, preprocessed
        );
    }

    // sic `string.utf8` (sic.md §"Integer sizes"): prepend the UTF-8 decoder only
    // when the unit uses `.utf8`.
    if is_sic && bigint_runtime::uses_utf8(&preprocessed) {
        preprocessed = format!(
            "#line 1 \"<sic runtime>\"\n{}\n#line 1 \"{}\"\n{}",
            bigint_runtime::UTF8_RUNTIME, path, preprocessed
        );
    }

    let (tokens, chars) = (stages().lex)(&preprocessed, lang, std_has_c23_keywords(&args.std))
        .map_err(|e| format!("{}", e))?;
    Ok((tokens, chars, lang))
}

/// Preprocess, lex and parse one source into a translation unit, returning it
/// with the source language selected from the file extension.
fn parse_source(
    path: &str,
    args: &Args,
) -> Result<(sic_frontend::ast::TranslationUnit, sic_frontend::Lang), Box<dyn std::error::Error>> {
    let (tokens, chars, lang) = lex_source(path, args)?;
    parse_tokens(tokens, chars, lang, path, args, &ModuleScope::default())
}

/// [`parse_source`] after lexing, with what a folder module's other files declare.
fn parse_tokens(
    tokens: Vec<Token>,
    chars: Vec<char>,
    lang: sic_frontend::Lang,
    path: &str,
    args: &Args,
    scope: &ModuleScope,
) -> Result<(sic_frontend::ast::TranslationUnit, sic_frontend::Lang), Box<dyn std::error::Error>> {
    let mut tu = (stages().parse)(tokens, path, lang, &chars, scope).map_err(|e| format!("{}", e))?;
    drop(chars);

    if args.ast {
        eprintln!("{:#?}", tu);
    }

    let mut passes = pass_config(args);
    passes.sic = lang == sic_frontend::Lang::Sic;
    (stages().ast_passes)(&mut tu, &passes);
    Ok((tu, lang))
}

/// Lower a parsed translation unit to an IR module.
/// The global struct-ordering default from `-fstruct-order=sic|c|random`. Absent
/// → `Default` (the language default: Sic for `.sic`, C for C). A per-struct
/// `order_*` attribute overrides this. (sic.md §"Struct reordering")
fn struct_order_default(args: &Args) -> sic_frontend::ast::StructOrder {
    use sic_frontend::ast::StructOrder;
    match args.f_options.get("struct-order") {
        Some(FOption::Value(v)) => match v.as_str() {
            "sic" => StructOrder::Sic,
            "c" | "C" => StructOrder::C,
            "random" => StructOrder::Random(None),
            other => {
                eprintln!("sic: warning: unknown -fstruct-order={} (use sic|c|random); ignoring", other);
                StructOrder::Default
            }
        },
        _ => StructOrder::Default,
    }
}

/// The build-wide seed for `order_random` layouts. `-fstruct-order-seed=N` pins it
/// (decimal or `0x…`); otherwise a fresh seed is drawn once per process so every
/// TU in this invocation shares it (a differing layout across TUs would break the
/// ABI) while a later build gets a different layout.
fn struct_order_seed(args: &Args) -> u64 {
    use std::sync::OnceLock;
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| {
        if let Some(FOption::Value(v)) = args.f_options.get("struct-order-seed") {
            let s = v.trim();
            let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).ok(),
                None => s.parse::<u64>().ok(),
            };
            if let Some(n) = parsed { return n; }
            eprintln!("sic: warning: invalid -fstruct-order-seed={} (want an integer); using a random seed", v);
        }
        // Entropy without extra crates: mix wall-clock nanos, pid, and an address.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let pid = std::process::id() as u64;
        let addr = &nanos as *const u64 as u64;
        let mut z = nanos ^ pid.rotate_left(32) ^ addr.rotate_left(17);
        // splitmix64 finalizer for a well-distributed seed.
        z = z.wrapping_add(0x9e3779b97f4a7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    })
}

/// Lower a unit; when it names Rust generic instances its `cargo sic`
/// bindings lack (`m::HashMap<i64, string>`), build them and lower it again.
fn lower_tu(
    tu: &sic_frontend::ast::TranslationUnit,
    lang: sic_frontend::Lang,
    module_name: &str,
    args: &Args,
) -> Result<sic_ir::Module, Box<dyn std::error::Error>> {
    let marker = sic_frontend::lower::RUST_INSTANCES_MARKER;
    let mut built = false;
    loop {
        match lower_tu_once(tu, lang, module_name, args) {
            Err(e) if e.to_string().contains(marker) => {
                if built {
                    return Err(format!("Rust generic instances are still missing after building them:{}",
                        e.to_string().split_once(marker).map(|x| x.1).unwrap_or("")).into());
                }
                build_rust_instances(&e.to_string(), marker, args)?;
                built = true;
            }
            r => return r,
        }
    }
}

/// Record the requested instances in each binding's `instances` file and run
/// `cargo sic build <module>` in its project (`<root>/sic-deps/<module>`).
fn build_rust_instances(msg: &str, marker: &str, args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    let body = msg.split_once(marker).map(|x| x.1).unwrap_or("");
    let mut by_dir: Vec<(String, String, Vec<String>)> = Vec::new();
    for line in body.lines() {
        let mut f = line.splitn(3, '\t');
        let (Some(dir), Some(module), Some(ty)) = (f.next(), f.next(), f.next()) else { continue };
        match by_dir.iter_mut().find(|(d, _, _)| d == dir) {
            Some((_, _, v)) => v.push(ty.to_string()),
            None => by_dir.push((dir.to_string(), module.to_string(), vec![ty.to_string()])),
        }
    }
    for (dir, module, tys) in by_dir {
        let dirp = PathBuf::from(&dir);
        // `<root>/sic-deps/<module>` (a project) or `~/.sic-deps/<module>` (global).
        let deps = dirp.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let global = deps.file_name().map_or(false, |n| n == ".sic-deps");
        let root = if global { deps.clone() } else {
            deps.parent().filter(|_| deps.file_name().map_or(false, |n| n == "sic-deps"))
                .ok_or_else(|| format!("module '{}' ({}) is not a `cargo sic` binding: its generic types \
                    cannot be instantiated on demand", module, dir))?
                .to_path_buf()
        };
        let file = dirp.join("instances");
        let mut have: Vec<String> = fs::read_to_string(&file).unwrap_or_default()
            .lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        for t in &tys { if !have.contains(t) { have.push(t.clone()); } }
        fs::write(&file, have.join("\n") + "\n")?;
        let cargo_sic = std::env::current_exe().ok().map(|e| e.with_file_name("cargo-sic"))
            .filter(|p| p.is_file()).unwrap_or_else(|| PathBuf::from("cargo-sic"));
        if args.debug { eprintln!("sic: building Rust instances {:?} of '{}'", tys, module); }
        eprintln!("sic: building {} for `{}`", tys.join(", "), module);
        let mut cmd = Command::new(&cargo_sic);
        if global { cmd.arg("--global"); }
        let st = cmd.arg("build").arg(&module).current_dir(&root)
            .env("SIC", std::env::current_exe().unwrap_or_default())
            .status().map_err(|e| format!("cannot run {}: {}", cargo_sic.display(), e))?;
        if !st.success() {
            return Err(format!("building Rust instances of '{}' failed", module).into());
        }
    }
    Ok(())
}

fn lower_tu_once(
    tu: &sic_frontend::ast::TranslationUnit,
    lang: sic_frontend::Lang,
    module_name: &str,
    args: &Args,
) -> Result<sic_ir::Module, Box<dyn std::error::Error>> {
    let mut lowerer = Lowerer::new(module_name.to_string());
    // `.sic` REPL inputs may synthesize a `main` from top-level statements; a C
    // translation unit must define `main` itself.
    lowerer.set_repl_main(lang == sic_frontend::Lang::Sic);
    // Enable SIC-language defined-behavior semantics for `.sic` sources.
    lowerer.set_sic(lang == sic_frontend::Lang::Sic);
    // sic modules: `import x;` searches the `-I` dirs for `module_x.smod` and the
    // manifest's triple is checked against this target (sic.md §"Imports").
    lowerer.set_include_dirs(args.includes.clone());
    lowerer.set_module_dirs(module_search_dirs());
    lowerer.set_target_triple(target_triple());
    // sic struct reordering (sic.md §"Struct reordering"): global default mode and
    // the build-wide random seed. Per-struct `order_*` attributes override the mode.
    lowerer.set_struct_order(struct_order_default(args), struct_order_seed(args));
    // Auto-vectorization is on by default; `-fno-vectorize` disables it (e.g. to
    // keep C-mode codegen scalar while validating SQLite/QEMU).
    lowerer.vectorize = !matches!(args.f_options.get("vectorize"), Some(FOption::Disabled))
        && isa::Isa::from_flags(&args.machine_flags).0.sse2();
    lowerer.dynamic_stack = select_backend(args).is_ok_and(|b| b.name() == "llvm");
    lowerer.native_asm = lowerer.dynamic_stack;
    lowerer.debug_info = args.debug_info;
    lowerer.builtin_mem = !matches!(args.f_options.get("builtin"), Some(FOption::Disabled))
        && !freestanding(args);
    // Dead counted-loop elimination: default on at -O2+, overridable via -f.
    {
        let o = args.opt.as_str();
        let level2 = matches!(o, "2" | "3" | "s" | "z")
            || o.parse::<u32>().map_or(false, |n| n >= 2);
        lowerer.loop_delete = match args.f_options.get("loop-delete") {
            Some(FOption::Enabled) | Some(FOption::Value(_)) => true,
            Some(FOption::Disabled) => false,
            None => level2,
        };
        // GCC's spelling: `-funroll-loops` / `-fno-unroll-loops`.
        lowerer.unroll = match args.f_options.get("unroll-loops") {
            Some(FOption::Enabled) | Some(FOption::Value(_)) => true,
            Some(FOption::Disabled) => false,
            None => level2,
        };
    }
    (stages().lower)(lowerer, tu).map_err(|e| format!("{}", e).into())
}

/// Compile one C source through the front end to an IR module.
fn build_ir(path: &str, args: &Args) -> Result<sic_ir::Module, Box<dyn std::error::Error>> {
    // `.sir`: the IR as written after the optimizer; on to the back end.
    if path.ends_with(".sir") {
        let bytes = fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        return sic_sir::read(&bytes, &sir_target()).map_err(|e| format!("{}: {}", path, e).into());
    }
    let (tu, lang) = parse_source(path, args)?;
    let module_name = PathBuf::from(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("module")
        .to_string();
    let mut ir_module = lower_tu(&tu, lang, &module_name, args)?;
    // Nothing reads the AST again, and this process is short: leave it.
    std::mem::forget(tu);
    // `-Werror` / `-Werror=<w>`: a promoted warning fails the compilation.
    let errs = sic_frontend::diag::promoted_errors();
    if errs > 0 {
        return Err(format!("{} warning{} treated as error{}", errs,
            if errs == 1 { "" } else { "s" }, if errs == 1 { "" } else { "s" }).into());
    }
    ir_module.source_file = Some(path.to_string());
    // Record which preprocessor produced this object (`readelf -p .comment`):
    // its program name, not the full path, so objects don't encode where the
    // toolchain lives.
    ir_module.producer = Some(producer_string(args));

    // `-fvisibility=hidden`: what is defined here, unless a declaration says otherwise.
    if matches!(args.f_options.get("visibility"), Some(FOption::Value(v)) if v == "hidden" || v == "internal") {
        let m = &mut ir_module;
        let defined: Vec<String> = m.functions.iter().map(|f| f.name.clone())
            .chain(m.globals.iter().filter(|g| g.linkage != sic_ir::Linkage::Import).map(|g| g.name.clone()))
            .filter(|n| !m.visible_symbols.contains(n)).collect();
        m.hidden_symbols.extend(defined);
    }

    sir_roundtrip(&mut ir_module)?;
    // Typed IR optimization stage (post-lowering, pre-codegen).
    (stages().ir_passes)(&mut ir_module, &pass_config(args));

    if args.debug {
        eprintln!("{}", print_module(&ir_module));
    }
    // Inline-asm `"i"` operands that only optimization made constant.
    (stages().specialize_asm)(&mut ir_module)?;
    sir_roundtrip(&mut ir_module)?;
    Ok(ir_module)
}

/// `sic <version> (preprocessor: <name>)` — the identification sic writes
/// into every object's `.comment` (and DWARF producer with `-g`).
fn producer_string(args: &Args) -> String {
    let bin = sic_frontend::preprocessor_cmd().first().cloned().unwrap_or_else(|| "sic-cpp".to_string());
    let name = std::path::Path::new(&bin).file_name()
        .map(|n| n.to_string_lossy().into_owned()).unwrap_or(bin.clone());
    // An unknown back end is reported when it is selected to compile.
    let backend = select_backend(args).map_or("?", |b| b.name());
    format!("sic {} (preprocessor: {}, backend: {})", env!("CARGO_PKG_VERSION"), name, backend)
}

/// Each function in its own section (the default), unless `-fno-function-sections`.
fn function_sections(args: &Args) -> bool {
    !matches!(args.f_options.get("function-sections"), Some(FOption::Disabled))
}

/// `-falign-functions=N` (GCC's `N:M:…`: only N counts), rounded up to a power
/// of two; `-fno-align-functions` is 1. A bare `-falign-functions` or N = 0
/// leaves it to the back end.
fn function_align(args: &Args) -> Option<u32> {
    match args.f_options.get("align-functions")? {
        FOption::Disabled => Some(1),
        FOption::Enabled => None,
        FOption::Value(v) => match v.split(':').next()?.parse::<u32>().ok()? {
            0 => None,
            n => Some(n.min(4096).next_power_of_two()),
        },
    }
}

/// Codegen a lowered IR module to object-file bytes.
fn compile_ir(ir_module: &sic_ir::Module, args: &Args, src: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let obj = compile_ir_code(ir_module, args)?;
    if ir_module.asm_text_helpers.is_empty() && ir_module.file_asm.is_empty() { return Ok(obj); }
    // LLVM: inline assembly is its own (`Instr::InlineAsm`), file-scope `asm` in
    // the module's assembly; the text helpers are Cranelift's.
    if select_backend(args).is_ok_and(|b| b.name() == "llvm") { return Ok(obj); }
    merge_asm_helpers(&obj, ir_module, src, function_sections(args))
}

/// The backend's object for `ir_module`, without the text inline-asm helpers.
fn compile_ir_code(ir_module: &sic_ir::Module, args: &Args) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    compile_ir_output(ir_module, args, false).map(|(o, _)| o)
}

/// The backend's output for `ir_module`: an object, or with `assembly` the
/// assembler text of a back end that writes it (then `true`).
fn compile_ir_output(ir_module: &sic_ir::Module, args: &Args, assembly: bool) -> Result<(Vec<u8>, bool), Box<dyn std::error::Error>> {
    // Position-independent unless `-fno-PIE`/`-fno-pic` (the last such flag
    // wins) or the kernel code model, which is never PIC.
    let (isa, _) = isa::Isa::from_flags(&args.machine_flags);
    let kernel_model = args.machine_flags.iter().any(|m| m == "-mcmodel=kernel");
    let pic = args.pic_flag.unwrap_or(true) && !kernel_model;
    let function_sections = function_sections(args);
    let opts = BackendOptions {
        ptr_size: sic_frontend::target::ptr_size(),
        pie: pic && !args.pic_library && !args.shared,
        opt: backend_opt_level(&args.opt),
        debug_info: args.debug_info,
        pic,
        function_sections,
        sse: isa.sse2(),
        x87: isa.x87(),
        no_text_data: kernel_model,
        no_red_zone: args.machine_flags.iter().rev()
            .find(|m| *m == "-mno-red-zone" || *m == "-mred-zone").is_some_and(|m| m == "-mno-red-zone"),
        features: isa.backend_features().into_iter().map(String::from).collect(),
        function_align: function_align(args),
        mitigations: mitigations(args),
        ..BackendOptions::default()
    };
    let mut backend = select_backend(args)?;
    let text = assembly && backend.writes_assembly();
    let opts = BackendOptions { assembly: text, ..opts };
    let out = backend.compile_module(ir_module, &opts)
        .map_err(|e| format!("codegen error: {}", e))?;
    Ok((out, text))
}

/// Add the C inline-assembly helpers given as text (`Module::asm_text_helpers`)
/// to `obj`: the object is written back as assembler text with the helpers
/// appended (as `-S` writes it) and assembled once by the system C driver, so
/// a helper may name any symbol of the unit — a `static` one too (Linux's
/// static keys and per-CPU variables), which a separately assembled helper
/// object could not reach (local symbols do not link across objects).
fn merge_asm_helpers(obj: &[u8], ir_module: &sic_ir::Module, src: &str, function_sections: bool) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let asm_s = dir.path().join("unit.s");
    let out_o = dir.path().join("unit.o");
    fs::write(&asm_s, asm_out::object_to_asm(obj, ir_module, src, function_sections)?)?;
    let cc = resolve_assembler();
    let st = Command::new(&cc).arg("-c").arg(&asm_s).arg("-o").arg(&out_o).status()
        .map_err(|e| format!("inline assembly: cannot run the assembler ({}): {}", cc, e))?;
    if !st.success() { return Err(format!("inline assembly: the assembler ({}) failed", cc).into()); }
    Ok(fs::read(&out_o)?)
}

/// Write `module_<name>.smod` next to the object file. The manifest records the
/// module's exported symbols (typed + mangled), the target triple, and the link
/// flags a consumer needs — this unit's own `-l`/`-L`/`-pthread` plus any flags
/// pulled in transitively from imported modules (sic.md §"Imports").
fn emit_module_manifest(
    ir_module: &sic_ir::Module,
    modname: &str,
    obj_path: &str,
    args: &Args,
) -> Result<(), Box<dyn std::error::Error>> {
    use sic_frontend::ModuleManifest;

    // A module records the link inputs a consumer needs: its own `-l`/`-L`/
    // `-pthread` flags (captured in `link_order` by the argv pre-pass) plus any
    // flags pulled in transitively from modules it imported.
    let mut links: Vec<String> = Vec::new();
    for tok in &args.link_order {
        if tok == "-pthread" || tok.starts_with("-l") || tok.starts_with("-L") {
            if !links.contains(tok) { links.push(tok.clone()); }
        }
    }
    for l in &ir_module.imported_links {
        if !links.contains(l) { links.push(l.clone()); }
    }

    let manifest = ModuleManifest::from_ir(ir_module, modname, &target_triple(), &links, std::mem::size_of::<usize>() as u32);
    let dir = PathBuf::from(obj_path).parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let manifest_path = dir.join(format!("module_{}.smod", modname));
    fs::write(&manifest_path, manifest.to_text())?;
    Ok(())
}


/// Build a folder module (`--emit-module DIR`): compile every `.sic` in DIR that
/// declares the *same* `module x;` together — so files can call one another's
/// functions — archive them into `lib<x>.a`, and emit the portable interface
/// artifacts (`module_<x>.smod`, a C header, and a Windows `.def`) into DIR.
fn emit_folder_module(dir: &str, args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    use sic_frontend::ModuleManifest;

    let dirp = PathBuf::from(dir);
    if !dirp.is_dir() {
        return Err(format!("--emit-module: '{}' is not a directory", dir).into());
    }
    // The folder's `module.conf` (optional): compile flags for its sources, link
    // flags for lib<name>.so and its consumers, pkg-config packages for both.
    let absdir = fs::canonicalize(&dirp).unwrap_or(dirp.clone());
    let conf = module_conf::load(&dirp)?;
    let margs = apply_module_cflags(args, &conf.cflags, &absdir)?;
    let args = &margs;
    let mut conf_links = module_link_tokens(&conf.ldflags, &absdir)?;
    if args.pthread && !conf_links.iter().any(|t| t == "-pthread") { conf_links.push("-pthread".to_string()); }

    // A folder with a Cargo.toml is a Rust crate: generate its glue and sic
    // wrapper (rust_module.rs), build the glue with cargo, and compile the wrapper
    // as the module's only source; the Rust archive joins lib<name>.a/.so.
    let rust = if rust_module::is_rust_module(&absdir) {
        Some(rust_module::prepare(&absdir, args.debug)?)
    } else { None };

    // Gather `.sic` files (no recursion) and parse each. A file participates iff
    // it declares a `module x;`; all participants must name the same module.
    let mut entries: Vec<PathBuf> = match &rust {
        Some(rb) => vec![rb.sic_source.clone()],
        None => fs::read_dir(&dirp)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sic"))
            .collect(),
    };
    entries.sort();

    let mut module_name: Option<String> = None;
    let mut combined = sic_frontend::ast::TranslationUnit { hidden: Vec::new(), visible: Vec::new(), decls: Vec::new(), source_file: dir.to_string(), expr_types: Vec::new(), strict_files: Vec::new(), always_inline: Vec::new(), noinline: Vec::new(), weak_fns: Vec::new(), file_asm: Vec::new(), used_fns: Vec::new(), fn_sections: Vec::new(), no_stack_protector: Vec::new(), patchable_entry: Vec::new(), fn_targets: Vec::new(), noreturn: Vec::new(), ms_abi_fns: Vec::new(), reg_vars: Vec::new(), private_syms: Vec::new() };
    let mut used_files: Vec<String> = Vec::new();
    // Every file is lexed first: what one declares (types, generic functions,
    // macros) the others' parsers must know.
    let mut lexed = Vec::new();
    for path in &entries {
        let ps = path.to_string_lossy().into_owned();
        let (tokens, chars, lang) = lex_source(&ps, args)?;
        lexed.push((ps, tokens, chars, lang));
    }
    let scope = ModuleScope::of(&lexed.iter()
        .map(|(ps, t, c, _)| (t.as_slice(), c.as_slice(), ps.as_str())).collect::<Vec<_>>())
        .map_err(|e| format!("{}", e))?;
    let mut parsed = Vec::new();
    for (ps, tokens, chars, lang) in lexed {
        let (tu, _lang) = parse_tokens(tokens, chars, lang, &ps, args, &scope)?;
        // Find this file's module declaration, if any.
        let this = tu.decls.iter().find_map(|d| match d {
            sic_frontend::ast::Decl::Module(n, _) => Some(n.clone()),
            _ => None,
        });
        let Some(name) = this else { continue };
        parsed.push((ps, name, tu));
    }
    // With more than one file, each file's statics are its own (as in C).
    if parsed.len() > 1 {
        for (ps, _, tu) in parsed.iter_mut() {
            let stem = std::path::Path::new(ps.as_str()).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let tag: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
            sic_frontend::lower::localize_statics(tu, &tag);
        }
    }
    for (ps, name, tu) in parsed {
        match &module_name {
            None => module_name = Some(name.clone()),
            Some(existing) if *existing != name => {
                return Err(format!(
                    "--emit-module: '{}' declares module '{}' but '{}' was expected \
                     (a folder module must declare one module)",
                    ps, name, existing
                ).into());
            }
            _ => {}
        }
        combined.decls.extend(tu.decls);
        combined.expr_types.extend(tu.expr_types);
        combined.strict_files.extend(tu.strict_files);
        combined.always_inline.extend(tu.always_inline);
        combined.noinline.extend(tu.noinline);
        combined.reg_vars.extend(tu.reg_vars);
        combined.weak_fns.extend(tu.weak_fns);
        combined.hidden.extend(tu.hidden);
        combined.visible.extend(tu.visible);
        combined.file_asm.extend(tu.file_asm);
        combined.used_fns.extend(tu.used_fns);
        combined.fn_sections.extend(tu.fn_sections);
        combined.no_stack_protector.extend(tu.no_stack_protector);
        combined.patchable_entry.extend(tu.patchable_entry);
        combined.fn_targets.extend(tu.fn_targets);
        combined.noreturn.extend(tu.noreturn);
        combined.ms_abi_fns.extend(tu.ms_abi_fns);
        combined.private_syms.extend(tu.private_syms);
        used_files.push(ps);
    }

    let name = module_name.ok_or_else(|| format!(
        "--emit-module: no `.sic` file in '{}' declares a `module`", dir))?;

    // The files have no order, so a function sees every file's globals and
    // constants, as it sees their types and functions: the definitions go
    // after all else (the declarations keep their order).
    if used_files.len() > 1 {
        let (defs, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut combined.decls).into_iter()
            .partition(|d| matches!(d, sic_frontend::ast::Decl::Func { body: Some(_), .. }));
        combined.decls = rest;
        combined.decls.extend(defs);
    }

    // Lower the combined unit once so intra-module references across files resolve.
    let mut ir_module = lower_tu(&combined, sic_frontend::Lang::Sic, &name, args)?;
    sir_roundtrip(&mut ir_module)?;
    // A module is optimized like any other unit: `-O2 --emit-module`.
    (stages().ir_passes)(&mut ir_module, &pass_config(args));
    (stages().specialize_asm)(&mut ir_module)?;
    sir_roundtrip(&mut ir_module)?;

    // Codegen to a temp object and archive it into `lib<name>.a`. The object
    // also goes into `lib<name>.so`: code for a shared library (`-fPIC`), whose
    // definitions may be preempted (a weak runtime function is reached through
    // the PLT, not directly as in an executable).
    let lib_args = Args { pic_library: true, ..args.clone() };
    let obj_bytes = compile_ir(&ir_module, &lib_args, &name)?;
    let mut obj = tempfile::Builder::new().suffix(".o").tempfile()?;
    obj.write_all(&obj_bytes)?;
    let archive = dirp.join(format!("lib{}.a", name));
    let _ = fs::remove_file(&archive);
    let status = Command::new("ar").arg("rcs").arg(&archive).arg(obj.path()).status()?;
    // A Rust module's code (Rust std, the crate, the glue) ships beside it as its
    // own archive, `lib<name>_rs.a` — linked after `lib<name>.a` by a `-static`
    // consumer (no archive merging: that needs GNU `ar -M`).
    let rust_archive = dirp.join(format!("lib{}_rs.a", name));
    if let Some(rb) = &rust {
        let _ = fs::remove_file(&rust_archive);
        fs::copy(&rb.archive, &rust_archive)
            .map_err(|e| format!("{} → {}: {}", rb.archive.display(), rust_archive.display(), e))?;
    }
    if !status.success() {
        return Err(format!("ar failed with exit code {:?}", status.code()).into());
    }
    // The Rust code links into lib<name>.so; its system libraries go there and,
    // for `-static` consumers, into the manifest.
    if let Some(rb) = &rust {
        for l in &rb.native_libs {
            if !conf_links.contains(l) { conf_links.push(l.clone()); }
        }
    }

    // Also link a shared object `lib<name>.so` for dynamic linking (the default;
    // `-static` consumers pick the archive instead). Its own weak runtime is in
    // the object; libc symbols (malloc/write/…) stay undefined and resolve at load
    // time. The object is `-fPIC` code (above) without being asked.
    let shared = dirp.join(format!("lib{}.so", name));
    let _ = fs::remove_file(&shared);
    // The module's own link flags go into the shared object itself, so it records
    // its dependencies (a std using libm needs `-lm` here: `acos` was undefined).
    if legacy_link_driver().is_none() {
        let mut inputs = vec![obj.path().to_string_lossy().into_owned()];
        if rust.is_some() {
            inputs.push(rust_archive.to_string_lossy().into_owned());
            // Rust's std ships with full debug info: drop it from the library
            // (a linker option, not a separate `strip` tool) unless -g.
            if !args.debug_info { inputs.push("-Wl,--strip-debug".into()); }
        }
        inputs.extend(conf_links.iter().cloned());
        link_with_driver(&shared.to_string_lossy(), inputs, true, false, None, false)?;
    } else {
        let cc = resolve_linker();
        let status = Command::new(&cc)
            .arg("-shared").arg("-o").arg(&shared).arg(obj.path())
            .args(rust.as_ref().map(|_| rust_archive.clone()))
            .args(rust.as_ref().filter(|_| !args.debug_info).map(|_| "-Wl,--strip-debug"))
            .args(&conf_links)
            .status()?;
        if !status.success() {
            return Err(format!("linking {} failed with exit code {:?}", shared.display(), status.code()).into());
        }
    }


    // Manifest link line: `-L<absdir> -Wl,-rpath,<absdir> -l<name>` makes the
    // module self-linking for a consumer that only passes `-I<dir>`. Both `.a` and
    // `.so` sit in `<absdir>`; the linker prefers the `.so` (dynamic — the
    // default), and the rpath lets the produced binary find it at run time. A
    // `-static` consumer ignores the `.so`/rpath and pulls the archive instead.
    // Then this module's own libs and any transitively imported modules' flags.
    let mut links: Vec<String> = vec![
        format!("-L{}", absdir.display()),
        format!("-Wl,-rpath,{}", absdir.display()),
        format!("-l{}", name),
    ];
    // A Rust module's own archive, for `-static` (a dynamic link takes nothing
    // from it: lib<name>.so already holds the code).
    if rust.is_some() { links.push(format!("-l{}_rs", name)); }
    for tok in &args.link_order {
        if tok == "-pthread" || tok.starts_with("-l") || tok.starts_with("-L") {
            if !links.contains(tok) { links.push(tok.clone()); }
        }
    }
    // module.conf link flags, so consumers (and `-static` ones) link them too.
    for l in &conf_links {
        if !links.contains(l) { links.push(l.clone()); }
    }
    for l in &ir_module.imported_links {
        if !links.contains(l) { links.push(l.clone()); }
    }

    let mut manifest = ModuleManifest::from_ir(&ir_module, &name, &target_triple(), &links, std::mem::size_of::<usize>() as u32);
    if let Some(rb) = &rust { manifest.rust_generics = rb.generics.clone(); }
    fs::write(dirp.join(format!("module_{}.smod", name)), manifest.to_text())?;
    fs::write(dirp.join(format!("module_{}.h", name)), c_header_for(&manifest))?;
    fs::write(dirp.join(format!("module_{}.def", name)), def_file_for(&manifest))?;

    if args.debug {
        eprintln!("sic: module '{}' from {} file(s) -> {}", name, used_files.len(), archive.display());
    }
    Ok(())
}

/// Spell an IR type as C for the generated header. Only the scalar/pointer types
/// the manifest can represent occur here.
fn c_type_spell(ty: &sic_ir::Type) -> String {
    use sic_ir::Type;
    match ty {
        Type::Void => "void".to_string(),
        Type::Bool => "_Bool".to_string(),
        Type::Int { bits, signed } => match (*bits, *signed) {
            (8, true) => "int8_t", (8, false) => "uint8_t",
            (16, true) => "int16_t", (16, false) => "uint16_t",
            (32, true) => "int32_t", (32, false) => "uint32_t",
            (64, true) => "int64_t", (64, false) => "uint64_t",
            (128, true) => "__int128", (128, false) => "unsigned __int128",
            _ => "int",
        }.to_string(),
        Type::Float32 => "float".to_string(),
        Type::Float64 => "double".to_string(),
        Type::Float80 => "long double".to_string(),
        Type::Pointer(inner) => format!("{}*", c_type_spell(inner)),
        // Aggregates never reach here (filtered by the manifest writer).
        _ => "void*".to_string(),
    }
}

/// Generate a C header exposing the module's exports under their mangled names,
/// so a C translation unit can call into a sic module.
fn c_header_for(manifest: &sic_frontend::ModuleManifest) -> String {
    use sic_ir::Type;
    let guard = format!("SIC_MODULE_{}_H", manifest.module.to_uppercase());
    let mut s = String::new();
    s.push_str(&format!("/* Generated by sic --emit-module. C interface for module '{}'. */\n", manifest.module));
    s.push_str(&format!("#ifndef {}\n#define {}\n", guard, guard));
    s.push_str("#include <stdint.h>\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");
    for e in &manifest.exports {
        match &e.ty {
            Type::Function(ft) => {
                let params = if ft.params.is_empty() && !ft.variadic {
                    "void".to_string()
                } else {
                    let mut ps: Vec<String> = ft.params.iter().map(c_type_spell).collect();
                    if ft.variadic { ps.push("...".to_string()); }
                    ps.join(", ")
                };
                // Its calling convention, as GCC and Clang spell it.
                let cc = match ft.cc {
                    sic_ir::CallConv::SysV => "",
                    sic_ir::CallConv::Win64 => "__attribute__((ms_abi)) ",
                };
                s.push_str(&format!("{}{} {}({});\n", cc, c_type_spell(&ft.ret), e.symbol, params));
            }
            other => {
                s.push_str(&format!("extern {} {};\n", c_type_spell(other), e.symbol));
            }
        }
    }
    s.push_str("\n#ifdef __cplusplus\n}\n#endif\n#endif\n");
    s
}

/// Generate a Windows module-definition (`.def`) file listing the exports.
fn def_file_for(manifest: &sic_frontend::ModuleManifest) -> String {
    let mut s = format!("LIBRARY {}\nEXPORTS\n", manifest.module);
    for e in &manifest.exports {
        s.push_str(&format!("    {}\n", e.symbol));
    }
    s
}

/// Configure the warning engine from `-W…`/`-w`. `-Wl,`/`-Wp,`/`-Wa,` are
/// pass-through options, not warnings.
fn configure_warnings(args: &Args) {
    let warn_flags: Vec<&String> = args.warnings.iter()
        .filter(|w| !(w.starts_with("l,") || w.starts_with("p,") || w.starts_with("a,")))
        .collect();
    sic_frontend::diag::configure(&warn_flags, args.no_warnings);
    warn_ignored_options(args);
}

/// One of the mitigation, hardening and instrumentation options: its kind (the
/// last of a kind wins), whether it asks for anything (`-mfunction-return=keep`,
/// `-fno-stack-protector` do not), and whether a back end with [`Mitigations`]
/// (LLVM) does it.
fn mitigation_option(a: &str) -> Option<(&'static str, bool, bool)> {
    let i386 = sic_frontend::target::is_i386();
    let val = |p: &str| a.strip_prefix(p);
    Some(match a {
        "-fno-stack-protector" => ("stack-protector", false, true),
        "-fstack-protector-explicit" => ("stack-protector", true, false),
        _ if a.starts_with("-fstack-protector") => ("stack-protector", true, true),
        _ if val("-mfunction-return=").is_some() => {
            let v = val("-mfunction-return=");
            ("function-return", v != Some("keep"), v == Some("thunk-extern"))
        }
        _ if val("-mindirect-branch=").is_some() => ("indirect-branch", val("-mindirect-branch=") != Some("keep"), true),
        "-mretpoline" | "-mretpoline-external-thunk" => ("indirect-branch", true, true),
        "-mindirect-branch-cs-prefix" => ("cs-prefix", true, true),
        "-mindirect-branch-register" => ("indirect-branch-register", true, true),
        _ if val("-mharden-sls=").is_some() => ("harden-sls", val("-mharden-sls=") != Some("none"), true),
        _ if a == "-fcf-protection" || val("-fcf-protection=").is_some() => ("cf-protection", val("-fcf-protection=") != Some("none"), true),
        _ if val("-fpatchable-function-entry=").is_some() =>
            ("patchable", !val("-fpatchable-function-entry=").is_some_and(|v| v == "0" || v.starts_with("0,")), true),
        _ if val("-fzero-call-used-regs=").is_some() => ("zero-call-used-regs", val("-fzero-call-used-regs=") != Some("skip"), true),
        _ if val("-fsanitize=").is_some() => ("sanitize", true, false),
        "-fno-sanitize=all" => ("sanitize", false, false),
        "-mfentry" | "-mrecord-mcount" | "-mnop-mcount" | "-finstrument-functions" => ("instrument", true, false),
        _ if val("-mstack-alignment=").is_some() => ("stack-alignment", val("-mstack-alignment=") != Some("16"), true),
        _ if val("-mpreferred-stack-boundary=").is_some() => ("stack-alignment", val("-mpreferred-stack-boundary=") != Some("4"), true),
        _ if i386 && val("-mregparm=").is_some() => ("regparm", val("-mregparm=") != Some("0"), false),
        "-mrtd" if i386 => ("rtd", true, false),
        _ => return None,
    })
}

/// The mitigation options in effect: the last of each kind (see
/// [`mitigation_option`]), as (option, asks, a back end with mitigations does it).
fn mitigation_options(args: &Args) -> Vec<(&str, bool, bool)> {
    let mut last: Vec<(&'static str, &str, bool, bool)> = Vec::new();
    for a in &args.given {
        let Some((kind, on, done)) = mitigation_option(a) else { continue };
        last.retain(|(k, ..)| *k != kind);
        last.push((kind, a, on, done));
    }
    last.into_iter().map(|(_, a, on, done)| (a, on, done)).collect()
}

/// What the mitigation options ask the back end for.
fn mitigations(args: &Args) -> sic_ir::Mitigations {
    let mut m = sic_ir::Mitigations::default();
    for (a, on, _) in mitigation_options(args) {
        if !on { continue; }
        let val = |p: &str| a.strip_prefix(p);
        match a {
            "-fstack-protector" => m.stack_protector = sic_ir::StackProtector::On,
            "-fstack-protector-strong" => m.stack_protector = sic_ir::StackProtector::Strong,
            "-fstack-protector-all" => m.stack_protector = sic_ir::StackProtector::All,
            "-mfunction-return=thunk-extern" => m.return_thunk = true,
            "-mindirect-branch=thunk-extern" | "-mretpoline-external-thunk" => m.retpoline_external = true,
            "-mindirect-branch=thunk" | "-mindirect-branch=thunk-inline" | "-mretpoline" => m.retpoline = true,
            "-mindirect-branch-cs-prefix" => m.indirect_branch_cs_prefix = true,
            "-fcf-protection" | "-fcf-protection=full" => { m.cf_branch = true; m.cf_return = true; }
            "-fcf-protection=branch" => m.cf_branch = true,
            "-fcf-protection=return" => m.cf_return = true,
            _ if val("-mharden-sls=").is_some() => {
                let v = val("-mharden-sls=").unwrap();
                m.harden_sls_ret = matches!(v, "all" | "return");
                m.harden_sls_ijmp = matches!(v, "all" | "indirect-jmp");
            }
            _ if val("-fpatchable-function-entry=").is_some() => {
                let v = val("-fpatchable-function-entry=").unwrap();
                let mut it = v.split(',').map(|n| n.parse::<u32>().unwrap_or(0));
                m.patchable_entry = Some((it.next().unwrap_or(0), it.next().unwrap_or(0)));
            }
            _ if val("-fzero-call-used-regs=").is_some() => m.zero_call_used_regs = val("-fzero-call-used-regs=").map(String::from),
            _ if val("-mstack-alignment=").is_some() => m.stack_alignment = val("-mstack-alignment=").and_then(|v| v.parse().ok()),
            _ if val("-mpreferred-stack-boundary=").is_some() =>
                m.stack_alignment = val("-mpreferred-stack-boundary=").and_then(|v| v.parse::<u32>().ok()).map(|k| 1 << k.min(12)),
            _ => {}
        }
    }
    // Where the stack protector's guard is (no kind of their own: the last wins).
    for a in &args.given {
        if let Some(v) = a.strip_prefix("-mstack-protector-guard=") { m.stack_guard = Some(v.to_string()); }
        if let Some(v) = a.strip_prefix("-mstack-protector-guard-reg=") { m.stack_guard_reg = Some(v.to_string()); }
        if let Some(v) = a.strip_prefix("-mstack-protector-guard-symbol=") { m.stack_guard_symbol = Some(v.to_string()); }
        if let Some(v) = a.strip_prefix("-mstack-protector-guard-offset=") { m.stack_guard_offset = v.parse().ok(); }
    }
    m
}

/// Warn about the options sic accepts without doing what they ask (kernel
/// mitigations on Cranelift, sanitizers, …).
fn warn_ignored_options(args: &Args) {
    let backend = select_backend(args).ok();
    let does = backend.as_ref().is_some_and(|b| b.mitigations());
    // One warning for them all: a kernel build passes several to every file.
    let ignored: Vec<String> = mitigation_options(args).into_iter()
        .filter(|(_, on, done)| *on && !(does && *done))
        .map(|(a, _, _)| format!("`{}`", a)).collect();
    if !ignored.is_empty() {
        let what = if ignored.len() == 1 { "is" } else { "are" };
        let by = match &backend { Some(b) if b.name() != "llvm" => format!("the {} back end does not implement", b.name()), _ => "sic does not implement".to_string() };
        sic_frontend::diag::warn_driver("ignored-option",
            &format!("{} {} ignored: {} {}", ignored.join(", "), what, by, if ignored.len() == 1 { "it" } else { "them" }));
    }
}

/// Apply a folder module's `module.conf` cflags (incl. pkg-config `--cflags`) to
/// a copy of the driver arguments used to compile its sources. Preprocessor,
/// language, optimization, debug and warning flags are understood; anything
/// else is an error rather than silently ignored. A relative include path is
/// taken relative to the module dir `dir`, so the module builds from anywhere.
fn apply_module_cflags(args: &Args, cflags: &[String], dir: &std::path::Path) -> Result<Args, String> {
    let abs = |p: &str| -> String {
        let pb = std::path::Path::new(p);
        if pb.is_absolute() { p.to_string() } else { dir.join(pb).to_string_lossy().into_owned() }
    };
    let mut a = args.clone();
    let mut warnings_changed = false;
    let mut it = cflags.iter();
    while let Some(f) = it.next() {
        let mut value = |opt: &str| -> Result<String, String> {
            it.next().cloned().ok_or_else(|| format!("{}: cflag '{}' needs a value", module_conf::FILE_NAME, opt))
        };
        if let Some(v) = f.strip_prefix("-D") {
            a.defines.push(if v.is_empty() { value(f)? } else { v.to_string() });
        } else if let Some(v) = f.strip_prefix("-I") {
            a.includes.push(abs(&if v.is_empty() { value(f)? } else { v.to_string() }));
        } else if f == "-U" {
            let v = value(f)?;
            a.cpp_include_flags.push(format!("-U{}", v));
        } else if matches!(f.as_str(), "-isystem" | "-iquote" | "-idirafter" | "-include" | "-imacros") {
            let v = value(f)?;
            a.cpp_include_flags.push(f.clone());
            a.cpp_include_flags.push(abs(&v));
        } else if f.starts_with("-U") {
            a.cpp_include_flags.push(f.clone());
        } else if let Some((opt, p)) = ["-isystem", "-iquote", "-idirafter"].iter()
            .find_map(|o| f.strip_prefix(o).map(|p| (*o, p))) {
            a.cpp_include_flags.push(format!("{}{}", opt, abs(p)));
        } else if f == "-pthread" || f == "-pthreads" {
            a.pthread = true;
        } else if let Some(s) = f.strip_prefix("-std=") {
            a.std = s.to_string();
        } else if let Some(o) = f.strip_prefix("-O") {
            a.opt = if o.is_empty() { "1".to_string() } else { o.to_string() };
        } else if f.starts_with("-g") {
            a.debug_info = true;
        } else if f.starts_with("-W") && !f.starts_with("-Wl,") && !f.starts_with("-Wp,") && !f.starts_with("-Wa,") {
            a.warnings.push(f[2..].to_string());
            warnings_changed = true;
        } else if f == "-w" {
            a.no_warnings = true;
            warnings_changed = true;
        } else if f.starts_with("-f") && f.len() > 2 {
            if let Some((name, v)) = parse_f_option(f) { a.f_options.insert(name, v); }
        } else if f.starts_with("-m") && f.len() > 2 {
            // CPU tuning hints: accepted and ignored, as on the command line.
        } else {
            return Err(format!(
                "{}: unsupported cflag '{}' (supported: -D -U -I -isystem -iquote -idirafter \
                 -include -imacros -std= -O -g -pthread -W -w -f -m)", module_conf::FILE_NAME, f));
        }
    }
    if warnings_changed { configure_warnings(&a); }
    Ok(a)
}

/// The link tokens of a folder module's `module.conf` ldflags (incl. pkg-config
/// `--libs`): `-l`, `-L`, `-Wl,…`, `-Xlinker x`, `-pthread`, and library/object
/// paths. A relative `-L` dir or file path is taken relative to the module dir,
/// so the manifest works from any consumer's directory.
fn module_link_tokens(ldflags: &[String], dir: &std::path::Path) -> Result<Vec<String>, String> {
    let abs = |p: &str| -> String {
        let pb = std::path::Path::new(p);
        if pb.is_absolute() { p.to_string() } else { dir.join(pb).to_string_lossy().into_owned() }
    };
    let mut out = Vec::new();
    let mut it = ldflags.iter();
    while let Some(f) = it.next() {
        let mut value = |opt: &str| -> Result<String, String> {
            it.next().cloned().ok_or_else(|| format!("{}: ldflag '{}' needs a value", module_conf::FILE_NAME, opt))
        };
        if f == "-l" {
            out.push(format!("-l{}", value(f)?));
        } else if f.starts_with("-l") {
            out.push(f.clone());
        } else if f == "-L" {
            out.push(format!("-L{}", abs(&value(f)?)));
        } else if let Some(d) = f.strip_prefix("-L") {
            out.push(format!("-L{}", abs(d)));
        } else if f.starts_with("-Wl,") || f == "-pthread" {
            out.push(f.clone());
        } else if f == "-Xlinker" {
            out.push(format!("-Wl,{}", value(f)?));
        } else if !f.starts_with('-') && (f.ends_with(".a") || f.ends_with(".o") || f.ends_with(".so") || f.contains(".so.")) {
            out.push(abs(f));
        } else {
            return Err(format!(
                "{}: unsupported ldflag '{}' (supported: -l -L -Wl, -Xlinker -pthread, \
                 library/object paths)", module_conf::FILE_NAME, f));
        }
    }
    Ok(out)
}

fn run(args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    configure_warnings(args);
    if args.debug && !args.f_options.is_empty() {
        eprintln!("-f options: {:?}", args.f_options);
    }
    // sic struct reordering: surface the build's random seed so a `random` layout
    // can be reproduced later with `-fstruct-order-seed=<N>` (sic.md §"Struct reordering").
    if args.debug && matches!(struct_order_default(args), sic_frontend::ast::StructOrder::Random(_)) {
        eprintln!("struct-order: random, build seed = {}", struct_order_seed(args));
    }

    // ── Build a folder module (--emit-module DIR) ───────────────────────────────
    if let Some(dir) = args.emit_module.clone() {
        return emit_folder_module(&dir, args);
    }
    if let Some(dir) = args.emit_crate.clone() {
        emit_folder_module(&dir, args)?;
        return emit_crate::emit(&dir, 8);
    }

    // Split inputs into C sources (compiled) and object files (linked as-is).
    let sources: Vec<&String> = args.filenames.iter().filter(|f| !is_link_input(f, args)).collect();
    let objects: Vec<&String> = args.filenames.iter().filter(|f| is_link_input(f, args)).collect();

    // ── Preprocess only (-E / -dM ...) or dependency-only (-M / -MM) ────────────
    if args.preprocess_only || args.deps_only || args.dump_flag.is_some() {
        // Forward a `-d<letters>` dump flag and any dependency-generation flags
        // (`-M`, `-MF <file>`, `-MT`, ...) to cpp verbatim.
        let dep_owned = effective_dep_flags(args);
        let mut extra: Vec<&str> = args.dump_flag.as_deref().into_iter().collect();
        extra.extend(dep_owned.iter().map(|s| s.as_str()));
        // Preserve `-iquote`/`-isystem` search semantics for `-E` too (meson's
        // configure probes preprocess with these).
        extra.extend(args.cpp_include_flags.iter().map(|s| s.as_str()));
        if args.pthread { extra.push("-D_REENTRANT"); }
        let isa_defs = isa_defines(args);
        extra.extend(isa_defs.iter().map(|s| s.as_str()));
        if freestanding(args) { extra.push("-ffreestanding"); }
        let mut out_text = String::new();
        for src in &sources {
            // Assembler source with the C preprocessor (`.S`): GCC defines
            // `__ASSEMBLER__` (Linux's headers hide their C behind it; its
            // `vdso64.lds.S` came out with all of it).
            let mut ex = extra.clone();
            if src.ends_with(".S") || src.ends_with(".sx") { ex.push("-D__ASSEMBLER__=1"); }
            out_text.push_str(&preprocess_ex(src, &args.defines, &args.includes, &args.std, &ex)
                .map_err(|e| format!("{}", e))?);
        }
        // With `-MF`/`-o` cpp writes to that file itself; otherwise emit here.
        match &args.output {
            Some(o) if o != "-" => fs::write(o, out_text)?,
            _ => print!("{}", out_text),
        }
        return Ok(());
    }

    // ── Dump tokens (-dump-tokens) ─────────────────────────────────────────────
    if args.dump_tokens {
        let mut out: Box<dyn IoWrite> = match &args.output {
            Some(o) if o != "-" => Box::new(fs::File::create(o)?),
            _ => Box::new(std::io::stdout().lock()),
        };
        let mut out = std::io::BufWriter::new(&mut out);
        for src in &sources {
            let (tokens, _, _) = lex_source(src, args)?;
            write_tokens(&mut out, &tokens)?;
        }
        out.flush()?;
        return Ok(());
    }

    // ── Emit assembler text (-S) ───────────────────────────────────────────────
    if args.emit_asm {
        for src in &sources {
            let ir_module = build_ir(src, args)?;
            let (out, is_text) = compile_ir_output(&ir_module, args, true)?;
            let text = if is_text { String::from_utf8(out)? }
                else { asm_out::object_to_asm(&out, &ir_module, src, function_sections(args))? };
            let out = match &args.output {
                Some(o) if sources.len() == 1 => o.clone(),
                _ => PathBuf::from(src).with_extension("s").to_string_lossy().into_owned(),
            };
            if out == "-" { print!("{}", text); } else { fs::write(&out, text)?; }
        }
        return Ok(());
    }

    // ── Show a .sir file's CBOR (--dump-sir) ───────────────────────────────────
    if args.dump_sir {
        for src in &sources {
            let bytes = fs::read(src).map_err(|e| format!("{}: {}", src, e))?;
            let text = sic_sir::dump(&bytes).map_err(|e| format!("{}: {}", src, e))?;
            match &args.output {
                Some(out) if sources.len() == 1 && out != "-" => fs::write(out, &text)?,
                _ => print!("{}", text),
            }
        }
        return Ok(());
    }

    // ── Emit serialized IR (--emit-sir) ────────────────────────────────────────
    if args.emit_sir {
        for src in &sources {
            let ir_module = build_ir(src, args)?;
            let bytes = sic_sir::write(&ir_module, &sir_target(), &sir_producer());
            let out = match &args.output {
                Some(o) if sources.len() == 1 => o.clone(),
                _ => PathBuf::from(src).with_extension("sir").to_string_lossy().into_owned(),
            };
            if out == "-" { std::io::stdout().write_all(&bytes)?; } else { fs::write(&out, &bytes)?; }
        }
        return Ok(());
    }

    // ── Emit IR (--emit-ir) ────────────────────────────────────────────────────
    if args.emit_ir {
        for src in &sources {
            let ir_module = build_ir(src, args)?;
            let ir_text = print_module(&ir_module);
            match &args.output {
                Some(out) if sources.len() == 1 && out != "-" => fs::write(out, &ir_text)?,
                _ => print!("{}", ir_text),
            }
        }
        return Ok(());
    }

    // ── Emit object (-c) ───────────────────────────────────────────────────────
    if args.emit_obj {
        if args.output.is_some() && sources.len() > 1 {
            return Err("cannot specify -o with -c and multiple source files".into());
        }
        for src in &sources {
            let obj_path = match &args.output {
                Some(out) => out.clone(),
                // default: foo.c → foo.o
                None => PathBuf::from(src).with_extension("o").to_string_lossy().into_owned(),
            };
            if is_assembly(src, args) {
                assemble_source(src, &obj_path, args)?;
                continue;
            }
            let ir_module = build_ir(src, args)?;
            let obj_bytes = compile_ir(&ir_module, args, src)?;
            fs::write(&obj_path, &obj_bytes)?;
            // sic module: alongside the object, emit its portable manifest so
            // consumers can `import` it (sic.md §"Imports").
            if let Some(modname) = &ir_module.sic_module {
                emit_module_manifest(&ir_module, modname, &obj_path, args)?;
            }
            // The process is about to end: freeing every node takes time for nothing.
            std::mem::forget(ir_module);
        }
        return Ok(());
    }

    // ── Link ───────────────────────────────────────────────────────────────────
    let cc = resolve_linker();

    // No input files: this is a linker query/utility invocation such as
    // `-Wl,--version` (which asks the linker to print its version and exit).
    // Forward the linker flags to the driver and let it respond, like gcc/clang.
    if sources.is_empty() && objects.is_empty() {
        if args.link_order.is_empty() {
            return Err("no input files".into());
        }
        if legacy_link_driver().is_none() {
            return sic_link::run_linker(&sic_link::query_args(&args.link_order)).map_err(|e| e.into());
        }
        let status = Command::new(&cc).args(&args.link_order).status()?;
        return if status.success() {
            Ok(())
        } else {
            Err(format!("linker failed with exit code {:?}", status.code()).into())
        };
    }

    // Compile each source to a temp object; keep the handles alive until linking.
    // sic modules: collect link flags pulled in from any imported manifests so
    // they can be folded into the final link line (sic.md §"Imports").
    let mut tmp_objs: Vec<tempfile::NamedTempFile> = Vec::new();
    let mut module_link_flags: Vec<String> = Vec::new();
    for src in &sources {
        let mut tmp = tempfile::Builder::new().suffix(".o").tempfile()?;
        if is_assembly(src, args) {
            assemble_source(src, &tmp.path().to_string_lossy(), args)?;
        } else {
            let ir_module = build_ir(src, args)?;
            let obj_bytes = compile_ir(&ir_module, args, src)?;
            tmp.write_all(&obj_bytes)?;
            for l in &ir_module.imported_links {
                if !module_link_flags.contains(l) { module_link_flags.push(l.clone()); }
            }
        }
        tmp_objs.push(tmp);
    }

    let out_path = args.output.as_deref().unwrap_or("a.out");

    // i386: the system C driver links (`-m32`), as it knows the 32-bit start
    // files and libraries.
    if sic_frontend::target::is_i386() {
        let Some(cc) = system_compiler() else {
            return Err("linking -m32 code needs clang or gcc on PATH".into());
        };
        let mut link = Command::new(&cc);
        link.arg("-m32");
        if args.shared { link.arg("-shared"); }
        if args.static_link { link.arg("-static"); }
        match args.pie {
            Some(true) if args.static_link => { link.arg("-static-pie"); }
            Some(true) => { link.arg("-pie"); }
            Some(false) => { link.arg("-no-pie"); }
            None => {}
        }
        if !args.shared { link.arg("-Wl,--gc-sections"); }
        link.arg("-o").arg(out_path);
        let src_obj: std::collections::HashMap<&str, std::path::PathBuf> = sources.iter()
            .zip(&tmp_objs)
            .map(|(s, t)| (s.as_str(), t.path().to_path_buf()))
            .collect();
        for tok in &args.link_order {
            match src_obj.get(tok.as_str()) {
                Some(obj) => { link.arg(obj); }
                None => { link.arg(tok); }
            }
        }
        let status = link.status()?;
        return if status.success() { Ok(()) }
            else { Err(format!("linker failed with exit code {:?}", status.code()).into()) };
    }

    // sic as the driver (default): the same inputs, in the same order, handed to
    // sic-link, which adds the system part (start files, loader, libc, …).
    if legacy_link_driver().is_none() {
        let src_obj: std::collections::HashMap<&str, std::path::PathBuf> = sources.iter()
            .zip(&tmp_objs)
            .map(|(s, t)| (s.as_str(), t.path().to_path_buf()))
            .collect();
        let mut inputs: Vec<String> = Vec::new();
        for tok in &args.link_order {
            match src_obj.get(tok.as_str()) {
                Some(obj) => inputs.push(obj.to_string_lossy().into_owned()),
                None => inputs.push(tok.clone()),
            }
        }
        for dir in module_search_dirs() {
            inputs.push(format!("-L{}", dir));
            if !args.static_link { inputs.push(format!("-Wl,-rpath,{}", dir)); }
        }
        inputs.extend(module_link_flags.iter().cloned());
        return link_with_driver(out_path, inputs, args.shared, args.static_link, args.pie, !args.shared);
    }

    let mut link = Command::new(&cc);
    match args.pie {
        Some(true) if args.static_link => { link.arg("-static-pie"); }
        Some(true) => { link.arg("-pie"); }
        Some(false) => { link.arg("-no-pie"); }
        None => {}
    }

    // Map each source path to the temp object it compiled to, so we can splice
    // compiled sources back into the link line at their original position.
    let src_obj: std::collections::HashMap<&str, std::path::PathBuf> = sources.iter()
        .zip(&tmp_objs)
        .map(|(s, t)| (s.as_str(), t.path().to_path_buf()))
        .collect();

    link.arg("-o").arg(out_path);

    // Garbage-collect unreferenced sections. sic emits one section per function
    // (`-ffunction-sections`), so this drops functions that were pulled in from an
    // archive member for a sibling symbol but are themselves unused — matching
    // GCC's behavior and avoiding dangling references to symbols not linked in
    // this configuration (e.g. QEMU user-mode's pci-stub → monitor_printf).
    // `.init_array` and `--dynamic-list` symbols are roots the GC preserves.
    if !args.shared {
        link.arg("-Wl,--gc-sections");
    }

    // Emit all link inputs (objects, archives, `-l`/`-L`/`-Wl,`/`-pthread`) in
    // their ORIGINAL order — the linker is order-sensitive, and archives must
    // stay inside their `-Wl,--start-group ... -Wl,--end-group`. Compiled sources
    // are substituted with their temp object at the same position.
    for tok in &args.link_order {
        match src_obj.get(tok.as_str()) {
            Some(obj) => { link.arg(obj); }
            None => { link.arg(tok); }
        }
    }

    // Point the linker at every default module dir ($SIC_MODULE_PATH + the
    // exe-relative sysroot) so a module found there (e.g. `import std;`) links
    // against the `lib<name>.{so,a}` sitting next to its manifest, regardless of
    // the absolute path baked into the manifest. For dynamic linking also embed an
    // rpath so the produced binary finds the `.so` at run time; `-static` skips
    // the rpath and resolves against the `.a` instead.
    for dir in module_search_dirs() {
        link.arg(format!("-L{}", dir));
        if !args.static_link {
            link.arg(format!("-Wl,-rpath,{}", dir));
        }
    }

    // Fold in link flags recorded by imported module manifests (e.g. a module
    // built with `-lm` makes its consumers link `-lm`). Appended after the
    // objects so the archive/library symbols they name resolve.
    for flag in &module_link_flags {
        link.arg(flag);
    }

    // Produce a shared object rather than an executable.
    if args.shared {
        link.arg("-shared");
    }

    // Preserve debug info through the link step when `-g` was requested.
    if args.debug_info {
        link.arg("-g");
    }

    let status = link.status()?;
    if !status.success() {
        return Err(format!("linker failed with exit code {:?}", status.code()).into());
    }

    Ok(())
}
