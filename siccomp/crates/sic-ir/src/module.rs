use crate::{Type, FunctionType, Val, ValId, BlockId, FuncRef, GlobalRef, Instr, Terminator, Constant, RelocTarget};

/// Linkage for globals and functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linkage {
    External,    // visible outside the module (default for functions)
    Internal,    // static, not exported
    Private,     // not even named in object
    Import,      // declared here but defined elsewhere (e.g. libc `stdout`)
    Weak,        // `__attribute__((weak))`: definition that merges with others
}

/// A global variable.
#[derive(Debug, Clone)]
pub struct Global {
    pub name: String,
    pub ty: Type,
    pub init: Option<Constant>,
    pub linkage: Linkage,
    pub constant: bool,   // true for const globals
    /// `aligned` / `_Alignas` / a typedef's: the object is at least this aligned.
    pub align: Option<u32>,
    pub thread_local: bool, // `__thread` / `_Thread_local`: per-thread storage
}

/// A function parameter.
#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub ty: Type,
}

/// A basic block inside a function.
#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub id: BlockId,
    pub label: Option<String>,          // named label (for goto targets)
    pub instrs: Vec<Instr>,
    pub terminator: Terminator,
}

impl BasicBlock {
    pub fn new(id: BlockId) -> Self {
        BasicBlock { id, label: None, instrs: Vec::new(), terminator: Terminator::Unreachable }
    }
}

/// A function definition.
/// When a function runs on its own, with its priority (lower runs earlier;
/// 65535 is GCC's default): `Startup` before `main` (`__attribute__((constructor))`),
/// `Exit` after it returns (`__attribute__((destructor))`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunAt {
    Startup(i32),
    Exit(i32),
}

#[derive(Debug, Clone)]
pub struct Function {
    pub name: String,
    pub sig: FunctionType,
    pub params: Vec<Param>,
    pub blocks: Vec<BasicBlock>,
    pub linkage: Linkage,
    /// `__attribute__((constructor[(prio)]))` / `destructor[(prio)]`: the C
    /// runtime calls it before `main` / at exit (see `RunAt`).
    pub constructor: Option<RunAt>,
    /// Never inline this function (a cold failure path such as
    /// `__sic_bounds_fail`: inlined, its `write` + `abort` and their constant
    /// arguments land in every hot loop, which the back end then hoists into
    /// registers — spilling the loop's own variables).
    pub noinline: bool,
    /// Always inline this function when optimizing (`always_inline`; GCC's
    /// intrinsics), whatever its size.
    pub always_inline: bool,
    /// Slots of `volatile` variables: what they hold is not for passes to know.
    pub volatile_slots: Vec<ValId>,
    /// Name of the next-id counter for values inside this function.
    next_val_id: u32,
    next_block_id: u32,
}

impl Function {
    /// Every stack object of the function, wherever its `Alloca` is: an alloca
    /// is a fixed slot of the frame, also in a non-entry block or a loop.
    pub fn allocas(&self) -> impl Iterator<Item = (ValId, &Type, Option<u32>)> {
        self.blocks.iter().flat_map(|b| b.instrs.iter()).filter_map(|i| match i {
            Instr::Alloca { dest, ty, align } => Some((*dest, ty, *align)),
            _ => None,
        })
    }

    pub fn new(name: String, sig: FunctionType, params: Vec<Param>, linkage: Linkage) -> Self {
        Function {
            name, sig, params, blocks: Vec::new(), linkage,
            constructor: None,
            noinline: false,
            always_inline: false,
            volatile_slots: Vec::new(),
            next_val_id: 0, next_block_id: 0,
        }
    }

    /// The next value and block ids `alloc_val` / `alloc_block` hand out: what a
    /// serialized function keeps (`.sir`), so passes after reading it allocate
    /// fresh ids.
    pub fn next_ids(&self) -> (u32, u32) { (self.next_val_id, self.next_block_id) }

    /// Restore [`Function::next_ids`] (reading `.sir`).
    pub fn set_next_ids(&mut self, val: u32, block: u32) {
        self.next_val_id = val;
        self.next_block_id = block;
    }

    pub fn alloc_val(&mut self) -> ValId {
        let id = self.next_val_id;
        self.next_val_id += 1;
        ValId(id)
    }

    pub fn alloc_block(&mut self) -> BlockId {
        let id = self.next_block_id;
        self.next_block_id += 1;
        BlockId(id)
    }

    pub fn add_block(&mut self, block: BasicBlock) -> usize {
        let idx = self.blocks.len();
        self.blocks.push(block);
        idx
    }

    pub fn entry_block(&self) -> BlockId {
        self.blocks.first().expect("function has no blocks").id
    }

    /// Find block by id.
    pub fn block_mut(&mut self, id: BlockId) -> &mut BasicBlock {
        self.blocks.iter_mut().find(|b| b.id == id).expect("block not found")
    }

    pub fn block(&self, id: BlockId) -> &BasicBlock {
        self.blocks.iter().find(|b| b.id == id).expect("block not found")
    }

    pub fn is_variadic(&self) -> bool {
        self.sig.variadic
    }
}

/// A declaration of an external function (no body).
#[derive(Debug, Clone)]
pub struct ExternFunc {
    pub name: String,
    pub sig: FunctionType,
}

/// An inline-asm text helper (in `asm_text_helpers`) with `"i"` operands the
/// frontend could not evaluate. Each call passes them as trailing arguments,
/// from index `first_imm`, and the body holds a placeholder per operand:
/// `\u{1}K M\u{1}` (operand K, modifier M: `$` none, `c`, `n` or `a`). After
/// optimization (inlining makes an `always_inline` function's parameter a
/// constant), `sic_opt::asm_imm` prints each call's values into a copy of the
/// body and calls that copy without the extra arguments; a value that is still
/// not a constant or `symbol + offset` is an error, as in GCC.
#[derive(Debug, Clone)]
pub struct AsmDeferred {
    pub helper: String,
    pub first_imm: usize,
    /// Per operand: `true` for `"n"` (an integer is required).
    pub int_only: Vec<bool>,
    pub file: Option<String>,
    pub line: u32,
    pub col: u32,
}

/// The top-level compilation unit.
#[derive(Debug, Clone)]
pub struct Module {
    pub name: String,
    pub globals: Vec<Global>,
    pub functions: Vec<Function>,
    pub externs: Vec<ExternFunc>,
    /// Named struct/union types registered in this module.
    pub type_defs: Vec<(String, Type)>,
    /// sic module type aliases: `(alias, exported type)` for a public `typedef`
    /// of an exported struct (`typedef geo::Point Point;` — a re-export).
    pub sic_type_aliases: Vec<(String, String)>,
    /// Source file path this module was compiled from (for DWARF debug info).
    pub source_file: Option<String>,
    /// Producer identification written into the object: the ELF `.comment`
    /// section and, with `-g`, DWARF `DW_AT_producer` — e.g.
    /// `sic 0.4.0-dev (preprocessor: sic-cpp)`. `None` = the backend's default.
    pub producer: Option<String>,
    /// sic module system (sic.md §"Imports"): `Some(name)` when this unit declared
    /// `module name;` — the driver emits a `module_<name>.smod` manifest for it.
    pub sic_module: Option<String>,
    /// Link flags gathered from imported modules' manifests, to be folded into the
    /// final link order by the driver.
    pub imported_links: Vec<String>,
    /// Names of variadic extern functions (e.g. `printf`) called with a
    /// floating-point argument. On x86-64 the backend routes these through a tiny
    /// trampoline that sets the SysV `AL` vector-arg count, which Cranelift never
    /// emits for variadic calls (see cg_clif's `adjust_call_for_c_variadic`).
    pub float_vararg_externs: Vec<String>,
    /// The text of each file-scope `asm("…");`, for the assembler as is.
    pub file_asm: Vec<String>,
    /// Externs declared weak: undefined at link time resolves to address 0.
    pub weak_externs: Vec<String>,
    /// Symbols of hidden visibility: in this linkage unit wherever they are defined,
    /// so reached directly, and no GOT or PLT entry is needed for them.
    pub hidden_symbols: crate::fast_hash::HashSet<String>,
    /// Symbols with an explicit `visibility("default")`.
    pub visible_symbols: crate::fast_hash::HashSet<String>,
    /// Inline-assembly helpers given as assembler text (symbol, body): a C
    /// `asm` statement whose operands are all constants becomes a call of one.
    /// The driver assembles them with the system assembler (`-S` writes the
    /// text as is); each body ends in `ret`.
    pub asm_text_helpers: Vec<(String, String)>,
    /// Text helpers whose `"i"` operands are known only after optimization
    /// (an `always_inline` function's parameter, a local initialized with a
    /// constant): see [`AsmDeferred`].
    pub asm_deferred: Vec<AsmDeferred>,
    /// `section("…")` placements: (global symbol, section) and (function, section).
    pub data_sections: Vec<(String, String)>,
    pub fn_sections: Vec<(String, String)>,
    /// Functions that do not return (`noreturn`): a back end emits nothing after
    /// a call of one (Linux's objtool checks that `panic()` is not followed).
    pub noreturn: Vec<String>,
    /// `-g`: every named struct and union, for the debug information of a pointer
    /// whose pointee the IR keeps by name.
    pub debug_types: Vec<(String, Type)>,
    /// Functions that get no stack protector (`no_stack_protector`).
    pub no_stack_protector: Vec<String>,
    /// Per-function patchable entry padding: (function, N bytes, M of them before
    /// the entry), over `-fpatchable-function-entry=`.
    pub patchable_entry: Vec<(String, u32, u32)>,
    /// `__attribute__((target("…")))` per function: GCC's option string
    /// (`avx2,no-sse4.1,arch=haswell`).
    pub fn_targets: Vec<(String, String)>,
    /// Internal functions to emit even when nothing calls them (`used`).
    pub used_functions: Vec<String>,
    /// sic module enum export (sic.md §"Namespace"): public payload-less enums this
    /// module defines — `(enum name, [(variant, discriminant)])` — for the manifest.
    pub sic_enum_exports: Vec<(String, Vec<(String, i64)>)>,
    /// sic module tagged-enum export (sic.md §"Namespace"): public tagged enums —
    /// `(name, [(variant, tag, payload type)])` — so a consumer can construct/match
    /// `mod::Enum::Variant`. A payload of `None` is a bare variant.
    pub sic_tagenum_exports: Vec<(String, Vec<(String, i64, Option<Type>)>)>,
    /// sic module generic-function export (sic.md §"Generics"): the exact source
    /// text of each public generic function template, so a consumer re-instantiates
    /// its monomorphs locally (there is no single symbol to import).
    pub sic_generic_fn_exports: Vec<String>,
    /// sic module struct constructor/destructor export (sic.md §"Memory safety"):
    /// `(struct name, ctor/dtor linker symbol)`, so a consumer's `new S()` / `del p`
    /// / scope-exit cleanup calls the module's `S()` / `~S()`.
    pub sic_struct_ctors: Vec<(String, String)>,
    pub sic_struct_dtors: Vec<(String, String)>,
    /// `(struct, fields its destructor `del`s)`: the owned fields a consumer's copy
    /// of the struct must retain (written as extra tokens on the `dtor` line).
    pub sic_struct_owned: Vec<(String, Vec<String>)>,
    /// sic module struct methods: `(struct, method, symbol)` of each exported
    /// method, so a consumer's `obj.method()` calls the module's code.
    pub sic_struct_methods: Vec<(String, String, String)>,
    /// sic module dependencies (sic.md §"Imports"): the other modules THIS module
    /// `import`s. A consumer chain-loads these so a dependency's types/enums/dtors
    /// and link flags come along automatically (`import extra` pulls in `std`).
    pub sic_module_deps: Vec<String>,
    /// sic module default-argument export (sic.md §"Default parameters"): for each
    /// exported function that has defaults, `(fn name, param names [fixed prefix],
    /// default int literals per param — `None` = required)`. Carries enough for a
    /// consumer's `mod::f(...)` to fill omitted defaults (and bind keyword-only
    /// defaults when the function also has a `va` sink). Only integer-literal
    /// defaults cross a module boundary.
    pub sic_fn_defaults: Vec<(String, Vec<String>, Vec<Option<i64>>)>,
}

impl Module {
    pub fn new(name: String) -> Self {
        Module {
            name,
            globals: Vec::new(),
            functions: Vec::new(),
            externs: Vec::new(),
            type_defs: Vec::new(),
            sic_type_aliases: Vec::new(),
            source_file: None,
            producer: None,
            sic_module: None,
            imported_links: Vec::new(),
            float_vararg_externs: Vec::new(),
            weak_externs: Vec::new(),
            hidden_symbols: Default::default(),
            visible_symbols: Default::default(),
            file_asm: Vec::new(),
            asm_text_helpers: Vec::new(),
            asm_deferred: Vec::new(),
            data_sections: Vec::new(),
            fn_sections: Vec::new(),
            no_stack_protector: Vec::new(),
            debug_types: Vec::new(),
            noreturn: Vec::new(),
            patchable_entry: Vec::new(),
            fn_targets: Vec::new(),
            used_functions: Vec::new(),
            sic_enum_exports: Vec::new(),
            sic_tagenum_exports: Vec::new(),
            sic_generic_fn_exports: Vec::new(),
            sic_struct_ctors: Vec::new(),
            sic_struct_dtors: Vec::new(),
            sic_struct_owned: Vec::new(),
            sic_struct_methods: Vec::new(),
            sic_module_deps: Vec::new(),
            sic_fn_defaults: Vec::new(),
        }
    }

    pub fn add_global(&mut self, g: Global) -> GlobalRef {
        let idx = self.globals.len();
        self.globals.push(g);
        GlobalRef(idx as u32)
    }

    pub fn add_function(&mut self, f: Function) -> FuncRef {
        let idx = self.functions.len();
        self.functions.push(f);
        FuncRef::defined(idx)
    }

    pub fn add_extern(&mut self, e: ExternFunc) -> FuncRef {
        // Externs live in a separate list and are encoded with EXTERN_BIT so the
        // ref stays stable no matter how many functions are added later.
        let idx = self.externs.len();
        self.externs.push(e);
        FuncRef::extern_(idx)
    }

    /// Look up a function by name — searches functions then externs.
    pub fn func_ref_by_name(&self, name: &str) -> Option<FuncRef> {
        for (i, f) in self.functions.iter().enumerate() {
            if f.name == name { return Some(FuncRef::defined(i)); }
        }
        for (i, e) in self.externs.iter().enumerate() {
            if e.name == name { return Some(FuncRef::extern_(i)); }
        }
        None
    }

    /// Resolve a FuncRef to either a defined function or an extern.
    pub fn resolve_func(&self, r: FuncRef) -> FuncDecl<'_> {
        if r.is_extern() {
            FuncDecl::Extern(&self.externs[r.index()])
        } else {
            FuncDecl::Defined(&self.functions[r.index()])
        }
    }

    pub fn func_sig(&self, r: FuncRef) -> &FunctionType {
        match self.resolve_func(r) {
            FuncDecl::Defined(f) => &f.sig,
            FuncDecl::Extern(e) => &e.sig,
        }
    }

    pub fn func_name(&self, r: FuncRef) -> &str {
        match self.resolve_func(r) {
            FuncDecl::Defined(f) => &f.name,
            FuncDecl::Extern(e) => &e.name,
        }
    }

    /// Indices (into `externs`) of externs actually referenced by some function
    /// — as a call target or as a function-address value. System headers
    /// declare hundreds of prototypes that are never used; emitting an undefined
    /// symbol for each pollutes the object and can leave unresolvable references
    /// (e.g. glibc's internal `__asinhf`), so only referenced externs matter.
    pub fn used_externs(&self) -> crate::fast_hash::HashSet<usize> {
        // Only scan functions that will actually be emitted; an extern referenced
        // solely by a dead (unemitted) internal function must not be declared, or
        // it becomes an undefined symbol that pulls archive members.
        let (reachable, live) = self.live_items();
        let mut used = crate::fast_hash::HashSet::default();
        let note_val = |v: &Val, used: &mut crate::fast_hash::HashSet<usize>| {
            if let Val::Func(fr) = v {
                if fr.is_extern() { used.insert(fr.index()); }
            }
        };
        for (i, f) in self.functions.iter().enumerate() {
            if f.linkage == Linkage::Internal && !reachable.contains(&(i as u32)) {
                continue;
            }
            for bb in &f.blocks {
                for instr in &bb.instrs {
                    match instr {
                        Instr::Call { func, .. } | Instr::VlaAlloc { calloc: func, .. }
                        | Instr::VlaFree { free: func, .. } | Instr::DynAlloca { malloc: func, .. } => {
                            if func.is_extern() { used.insert(func.index()); }
                        }
                        _ => {}
                    }
                    instr.for_each_val(|v| note_val(v, &mut used));
                }
                bb.terminator.for_each_val(|v| note_val(v, &mut used));
            }
        }
        // Extern functions referenced only via a static aggregate initializer
        // (e.g. a function-pointer table pointing at an extern).
        for (i, g) in self.globals.iter().enumerate() {
            if !live.contains(&(i as u32)) { continue; }
            if let Some(Constant::Aggregate { relocs, .. }) = &g.init {
                for (_, target) in relocs {
                    if let RelocTarget::Func(fr) = target {
                        if fr.is_extern() { used.insert(fr.index()); }
                    }
                }
            }
        }
        used
    }

    /// Indices of globals actually referenced somewhere (an instruction operand,
    /// a terminator, or another global's initializer relocation). An `extern`
    /// (Import) global that a header declared but nothing uses must NOT be emitted
    /// as an undefined symbol, or the linker pulls archive members to satisfy it
    /// — dragging real definitions into conflict with a unit test's stubs
    /// (QEMU's error-report.c declares `global_aio_wait` without using it).
    pub fn used_globals(&self) -> crate::fast_hash::HashSet<u32> {
        self.live_items().1
    }

    /// Indices (into `functions`) of *defined* functions reachable from a root —
    /// an externally-visible function, a constructor, or a function whose address
    /// a global initializer stores — following calls and address-of. An `internal`
    /// (`static`) function unreachable from any root is dead: sic may have emitted
    /// it from a header (e.g. an un-selected `_Generic` branch of QEMU's
    /// `qemu_lockable_*`), and its stray references would otherwise pull archive
    /// members into conflict with unit-test stubs. Not removing them keeps the
    /// object correct but bloated; removing them matches what a real compiler +
    /// `--gc-sections` achieve, without the archive-pull side effect.
    pub fn reachable_functions(&self) -> crate::fast_hash::HashSet<u32> {
        self.live_items().0
    }

    /// The identifiers in assembler text of this unit: what it names is used,
    /// whatever the IR says. The text is file-scope asm, the out-of-line asm
    /// helpers, and the templates of inline asm a back end assembles itself.
    pub fn asm_names(&self) -> crate::fast_hash::HashSet<&str> {
        let mut names = crate::fast_hash::HashSet::default();
        let inline = self.functions.iter().flat_map(|f| &f.blocks).flat_map(|b| &b.instrs)
            .filter_map(|i| match i { crate::Instr::InlineAsm { template, .. } => Some(template), _ => None });
        let texts = self.asm_text_helpers.iter().map(|(_, t)| t).chain(&self.file_asm).chain(inline);
        for t in texts {
            names.extend(t.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '$')).filter(|w| !w.is_empty()));
        }
        names
    }

    /// The defined functions and the globals a root reaches. Roots: what is
    /// visible outside (not `static`), constructors, `used`, what is placed in a
    /// named section, and what assembler text names. A `static` table nothing
    /// refers to keeps nothing alive (Linux's `dm_dax_ops`, whose users a disabled
    /// config removes, points at functions calling what that config lacks).
    pub fn live_items(&self) -> (crate::fast_hash::HashSet<u32>, crate::fast_hash::HashSet<u32>) {
        use crate::fast_hash::HashSet;
        enum Item { Func(u32), Global(u32) }
        let asm = self.asm_names();
        let sections: HashSet<&str> = self.data_sections.iter().map(|(n, _)| n.as_str()).collect();
        let mut funcs: HashSet<u32> = HashSet::default();
        let mut globals: HashSet<u32> = HashSet::default();
        let mut work: Vec<Item> = Vec::new();
        for (i, f) in self.functions.iter().enumerate() {
            if f.linkage != Linkage::Internal || f.constructor.is_some()
                || self.used_functions.contains(&f.name) || asm.contains(f.name.as_str()) {
                funcs.insert(i as u32);
                work.push(Item::Func(i as u32));
            }
        }
        for (i, g) in self.globals.iter().enumerate() {
            let hidden = matches!(g.linkage, Linkage::Internal | Linkage::Private | Linkage::Import);
            if !hidden || sections.contains(g.name.as_str()) || self.used_functions.contains(&g.name)
                || asm.contains(g.name.as_str()) {
                globals.insert(i as u32);
                work.push(Item::Global(i as u32));
            }
        }
        while let Some(item) = work.pop() {
            let mut fs: Vec<u32> = Vec::new();
            let mut gs: Vec<u32> = Vec::new();
            let note = |v: &Val, fs: &mut Vec<u32>, gs: &mut Vec<u32>| match v {
                Val::Func(fr) if !fr.is_extern() => fs.push(fr.index() as u32),
                Val::Global(g) | Val::Const(Constant::GlobalAddr(g)) => gs.push(g.0),
                _ => {}
            };
            match item {
                Item::Func(fi) => {
                    let Some(f) = self.functions.get(fi as usize) else { continue };
                    for bb in &f.blocks {
                        for instr in &bb.instrs {
                            match instr {
                                Instr::Call { func, .. } | Instr::VlaAlloc { calloc: func, .. }
                                | Instr::VlaFree { free: func, .. } | Instr::DynAlloca { malloc: func, .. } => {
                                    if !func.is_extern() { fs.push(func.index() as u32); }
                                }
                                _ => {}
                            }
                            instr.for_each_val(|v| note(v, &mut fs, &mut gs));
                        }
                        bb.terminator.for_each_val(|v| note(v, &mut fs, &mut gs));
                    }
                }
                Item::Global(gi) => match self.globals.get(gi as usize).and_then(|g| g.init.as_ref()) {
                    Some(Constant::Aggregate { relocs, .. }) => {
                        for (_, target) in relocs {
                            match target {
                                RelocTarget::Func(fr) => if !fr.is_extern() { fs.push(fr.index() as u32); },
                                RelocTarget::Global(g, _) => gs.push(g.0),
                            }
                        }
                    }
                    Some(Constant::GlobalAddr(g)) => gs.push(g.0),
                    _ => {}
                },
            }
            for r in fs { if funcs.insert(r) { work.push(Item::Func(r)); } }
            for r in gs { if globals.insert(r) { work.push(Item::Global(r)); } }
        }
        (funcs, globals)
    }
}

pub enum FuncDecl<'a> {
    Defined(&'a Function),
    Extern(&'a ExternFunc),
}
