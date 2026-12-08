use sic_ir::fast_hash::{HashMap, HashSet};
use crate::ast::*;
use crate::lexer::{Lang, Token, TokenKind, Span};
use crate::{Result, CompileError};

mod macros;
use macros::{MacroDef, MacroPos};

/// A `static inline` body not parsed yet (see `parse_lazy_bodies`).
struct LazyBody {
    name: String,
    span: Span,
    /// The whole definition and its `{`, as token positions.
    decl_start: usize,
    body_start: usize,
    end: usize,
    params: HashSet<String>,
}

pub struct Parser {
    lazy_bodies: Vec<LazyBody>,
    tokens: Vec<Token>,
    pos: usize,
    typedefs: HashSet<String>,
    /// sic: struct names only forward-declared (`struct X;`), never defined
    /// in the unit or its folder module: a bare `X` is the tag reference
    /// `struct X` (an opaque type), as C's.
    forward_structs: HashSet<String>,
    /// sic generic-enum names (`enum Option<T> {…}`), so `Option<int>` in a type
    /// position parses as an instantiation rather than a `<` comparison.
    generic_enums: HashSet<String>,
    /// sic generic functions (sic.md §"Generics"): names of functions declared with
    /// a `<T,…>` type-parameter list, discovered in a pre-scan so a later call can
    /// be recognized as a generic instantiation.
    generic_fns: HashSet<String>,
    /// Type-parameter list captured while parsing the current function declarator,
    /// consumed when the `Decl::Func` is built.
    pending_type_params: Vec<String>,
    /// Types named inside expressions (`TranslationUnit::expr_types`).
    expr_types: Vec<QualType>,
    /// sic: how many `namespace { … }` bodies enclose the current declaration.
    /// Inside one, `new(` may name a function (`ns::new`); outside, `new` is
    /// only the allocation keyword.
    ns_depth: usize,
    /// The namespaces around the declaration being parsed, outermost first: a
    /// function's attributes are recorded under its flattened name (`A__B__f`).
    ns_path: Vec<String>,
    /// sic: this unit is a module (`module m;`) — its top level is the module's
    /// namespace, so a keyword may name a function there (`m::new`).
    in_module: bool,
    /// sic: the next declarator may be named by a keyword followed by `(`
    /// (`default(…)`, `union(…)`): set for a namespace/module member or a struct
    /// method, consumed by the first declarator (parameters never see it).
    kw_names: bool,
    /// GNU `__label__` declarations of the enclosing blocks: written name →
    /// the function-wide name that makes it local to its block.
    local_labels: Vec<HashMap<String, String>>,
    /// In a function body: the labels `&&name` took so far (`Stmt::AddrLabels`).
    addr_labels: Option<Vec<(String, Span)>>,
    local_label_count: usize,
    /// Source characters, for recovering the exact text of a construct (a generic
    /// function template exported to a module manifest). Empty if not provided.
    src_chars: Vec<char>,
    source_file: String,
    lang: Lang,
    /// `vector_size(N)` seen in the most recent `skip_attributes` run (GCC/Clang
    /// SIMD vector typedefs). Applied to the declared type as an N-byte array.
    pending_vector_size: Option<u32>,
    /// `__attribute__((constructor[(prio)]))` seen while parsing the current
    /// declaration's specifiers; the function runs before `main` via `.init_array`.
    pending_constructor: Option<sic_ir::RunAt>,
    /// `__attribute__((always_inline))` seen for the current declaration.
    pending_always_inline: bool,
    /// `__attribute__((noinline))` seen for the current declaration.
    pending_noinline: bool,
    /// A calling-convention attribute sic does not implement (i386 `regparm`,
    /// `stdcall`, `fastcall`): its warning, given when a function DEFINITION
    /// has it (a type that only mentions it is not compiled code).
    pending_cc: Option<(String, Span)>,
    noinline: Vec<String>,
    weak_fns: Vec<String>,
    /// `visibility("…")` seen for the current declaration: hidden or not.
    pending_visibility: Option<bool>,
    /// The first token of the current declaration is in a hidden pragma scope.
    decl_hidden: bool,
    hidden: HashSet<String>,
    visible: HashSet<String>,
    file_asm: Vec<String>,
    /// `__attribute__((used))` / `section("…")` seen for the current declaration.
    pending_used: bool,
    pending_section: Option<String>,
    /// `__attribute__((gnu_inline))` seen for the current declaration.
    pending_gnu_inline: bool,
    /// Functions with it: `inline` alone then defines an external function.
    gnu_inline: Vec<String>,
    /// `__attribute__((alias("target")))` seen for the current declarator.
    pending_alias: Option<String>,
    used_fns: Vec<String>,
    /// The `asm("name")` label after the last declarator (see `skip_decl_tail`).
    pending_asm_label: Option<String>,
    /// Register variables with a register name (see `TranslationUnit::reg_vars`).
    reg_vars: Vec<(String, String)>,
    fn_sections: Vec<(String, String)>,
    pending_no_ssp: bool,
    no_stack_protector: Vec<String>,
    pending_patchable: Option<(u32, u32)>,
    patchable_entry: Vec<(String, u32, u32)>,
    /// `__attribute__((target("avx2,popcnt")))`: GCC's option string.
    pending_target: Option<String>,
    fn_targets: Vec<(String, String)>,
    pending_noreturn: bool,
    noreturn: Vec<String>,
    /// `__attribute__((ms_abi))` seen and not yet given to a function type
    /// (see `parse_declarator_suffix` / `parse_decl_specifiers`).
    pending_ms_abi: bool,
    /// `ms_abi` written inside a declarator (after `*`, or opening a group:
    /// `(__efiapi *f)(…)`): the function type its suffix makes.
    decl_ms_abi: bool,
    ms_abi_fns: Vec<String>,
    /// The functions so declared.
    always_inline: Vec<String>,
    /// `__attribute__((weak))` seen while parsing the current declaration; the
    /// declared symbols get weak linkage so duplicate definitions merge.
    pending_weak: bool,
    /// sic `async` (sic.md §"Async"): a leading `async` on the function being parsed.
    pending_async: bool,
    /// `__attribute__((cleanup(fn)))` function name seen in the most recent
    /// `skip_attributes`/`skip_decl_tail` run, applied to the next declarator.
    pending_cleanup: Option<String>,
    /// `unused` / `maybe_unused` attribute seen (suppresses -Wunused-variable).
    pending_unused: bool,
    /// Locals declared in the function body being parsed, for -Wunused-variable:
    /// `(name, span)`; deduplicated by span (speculative parses may revisit one).
    local_decls: Vec<(String, Span)>,
    /// `__thread`/`_Thread_local` seen in the current declaration's specifiers.
    pending_thread_local: bool,
    /// `__attribute__((packed))` seen in the most recent attribute scan — used to
    /// size a `packed` enum's underlying type to the smallest that fits.
    pending_packed: bool,
    /// sic struct-ordering attribute seen in the most recent attribute scan
    /// (`order_sic` / `order_c` / bare `__order__` / `order_random[(N)]` /
    /// `order(a,b,c)`). `None` when no `order_*` attribute was present.
    pending_order: Option<crate::ast::StructOrder>,
    /// `__attribute__((aligned(N)))` seen in the most recent attribute scan — the
    /// largest N. Applied to the next struct/union member to raise its (and the
    /// aggregate's) alignment (QEMU's `FPReg` union → 16-aligned `CPUX86State`).
    pending_aligned: Option<u32>,
    /// An `aligned(EXPR)` the parser cannot evaluate (it needs type sizes):
    /// taken together with `pending_aligned`.
    pending_aligned_expr: Option<BoxExpr>,
    /// Typedef names with an alignment of their own (`typedef long long q
    /// __attribute__((aligned(4)))`), inherited by a typedef of one.
    typedef_aligns: HashMap<String, TypeQual>,
    /// A statement began with attributes, kept for a declaration.
    stmt_attrs: bool,
    /// Typedef names that are volatile: `typedef volatile int vint;`.
    volatile_typedefs: HashSet<String>,
    /// Typedefs of an array (not a vector), with the element type: a parameter of
    /// such a type is a pointer, as one written `T a[N]`.
    array_typedefs: HashMap<String, QualType>,
    /// Typedef names whose type involves `_Complex`: a typedef alone (glibc's
    /// `__cfloat128`) is no use of a complex type, a declaration with one is.
    complex_typedefs: HashSet<String>,
    /// sic `private struct`/`union`/`enum` (sic.md §"Namespace"): set while the
    /// `private` keyword has been consumed and applies to the next aggregate.
    pending_private: bool,
    /// Names declared as variables (params + locals) in the function currently
    /// being parsed. A name here shadows a like-named typedef, so `(name)` is a
    /// parenthesized variable, not a cast — QEMU's `vaddr`/`entry`/… parameters
    /// shadow the `typedef uintptr_t vaddr;` etc.
    func_vars: HashSet<String>,
    /// Further declarations from one external declaration (`int f(int), g(int),
    /// a;` declares two functions and a variable): returned after it.
    pending_decls: Vec<Decl>,
    /// sic `macro_rules` definitions seen so far (sic.md §"Macros").
    macros: HashMap<String, MacroDef>,
    /// Matching a fragment by speculative parsing: no expansion inside.
    macro_matching: bool,
    /// Expansions so far (limit against runaway recursion) / hygiene tags.
    macro_expansions: usize,
    macro_counter: usize,
    /// Functions declared so far: a macro whose rules do not match falls back
    /// to calling a like-named function.
    declared_fns: HashSet<String>,
    /// The statement being parsed is a block item (a statement macro may then
    /// expand to several statements without braces).
    stmt_block_item: bool,
    /// Expansion nesting depth, and the macro expanded last (for diagnostics).
    macro_depth: usize,
    last_macro: String,
    /// Built-in (prelude) macros not yet replaced by a user declaration.
    prelude_macros: HashSet<String>,
    /// `m[args]` expands to `…`, for a diagnostic inside the expansion.
    last_expansion: String,
    /// Files that said `using strict;` (sic.md §"Strict mode").
    strict_files: Vec<String>,
    /// The declaration being parsed is a file-scope (or namespace) one: the
    /// specifiers may start with `private`.
    decl_external: bool,
    /// It said `private`: its names go to `private_syms`.
    private_decl: bool,
    private_syms: Vec<String>,
}

impl Parser {
    pub fn new(tokens: Vec<Token>, source_file: String) -> Self {
        Self::new_lang(tokens, source_file, Lang::C)
    }

    pub fn new_lang(tokens: Vec<Token>, source_file: String, lang: Lang) -> Self {
        let mut typedefs = HashSet::default();
        let mut forward_structs = HashSet::default();
        let mut generic_enums = HashSet::default();
        // sic prelude (sic.md §"Match"): `Option`/`Result` are always available as
        // generic enums, so `Option<int>` parses as an instantiation and the names
        // are usable as types without a user declaration. A user `enum Option<T>`
        // still overrides (its variants win at lowering).
        if lang == Lang::Sic {
            for n in ["Option", "Result", "Iterator"] {
                typedefs.insert(n.to_string());
                generic_enums.insert(n.to_string());
            }
        }
        // sic generic functions (sic.md §"Generics"): pre-scan for `name<T,…>(`
        // headers so their type parameters parse as types (the `<T>` list follows
        // the return type / name in the source) and calls can be recognized later.
        let mut generic_fns = HashSet::default();
        let mut generic_type_params = HashSet::default();
        if lang == Lang::Sic {
            scan_generic_fns(&tokens, &mut generic_fns, &mut generic_type_params);
            // Make each type parameter parse as a type name everywhere in the unit,
            // so `T` in the return/parameter types (written before the `<T>` list)
            // is recognized. All existing type checks consult `typedefs`.
            for p in &generic_type_params { typedefs.insert(p.clone()); }
            // A SIC struct/union/enum names a type in the whole unit, also above
            // its definition (`S f(void);` … `struct S { … };`), as a SIC type
            // name needs no `struct` keyword. Only SIC sources: a C header keeps
            // C's rules.
            let mut defined = HashSet::default();
            scan_type_names(&tokens, &mut defined, &mut forward_structs);
            forward_structs.retain(|n| !defined.contains(n));
            typedefs.extend(defined);
            typedefs.extend(forward_structs.iter().cloned());
        }
        let mut p = Parser { forward_structs, complex_typedefs: HashSet::default(), typedef_aligns: HashMap::default(), stmt_attrs: false, array_typedefs: HashMap::default(), pending_visibility: None, decl_hidden: false, hidden: HashSet::default(), visible: HashSet::default(), volatile_typedefs: HashSet::default(), lazy_bodies: Vec::new(), tokens, pos: 0, typedefs, generic_enums, generic_fns, pending_type_params: Vec::new(), expr_types: Vec::new(), ns_depth: 0, ns_path: Vec::new(), in_module: false, kw_names: false, local_labels: Vec::new(), addr_labels: None, local_label_count: 0, src_chars: Vec::new(), source_file, lang, pending_vector_size: None, pending_constructor: None, pending_always_inline: false, always_inline: Vec::new(), pending_noinline: false, pending_cc: None, noinline: Vec::new(), weak_fns: Vec::new(), file_asm: Vec::new(), pending_alias: None, pending_gnu_inline: false, gnu_inline: Vec::new(), pending_used: false, pending_section: None, used_fns: Vec::new(), pending_asm_label: None, reg_vars: Vec::new(), fn_sections: Vec::new(), pending_no_ssp: false, no_stack_protector: Vec::new(), pending_patchable: None, patchable_entry: Vec::new(), pending_target: None, fn_targets: Vec::new(), pending_noreturn: false, noreturn: Vec::new(), pending_ms_abi: false, decl_ms_abi: false, ms_abi_fns: Vec::new(), pending_weak: false, pending_cleanup: None, pending_unused: false, local_decls: Vec::new(), pending_thread_local: false, pending_packed: false, pending_order: None, pending_aligned: None, pending_aligned_expr: None, pending_private: false, pending_async: false, func_vars: HashSet::default(), pending_decls: Vec::new(), macros: HashMap::default(), macro_matching: false, macro_expansions: 0, macro_counter: 0, declared_fns: HashSet::default(), stmt_block_item: false, macro_depth: 0, last_macro: String::new(), prelude_macros: HashSet::default(), last_expansion: String::new(), strict_files: Vec::new(), decl_external: false, private_decl: false, private_syms: Vec::new() };
        if lang == Lang::Sic { p.load_prelude_macros(); }
        p
    }

    pub fn add_typedef(&mut self, name: &str) {
        self.typedefs.insert(name.to_string());
    }

    pub fn is_typedef(&self, name: &str) -> bool {
        self.typedefs.contains(name)
    }

    /// Provide the source characters so exact source text can be recovered for
    /// generic-function templates (see [`Parser::src_between`]).
    /// At `private`, followed by what starts a function's or global's
    /// specifiers (an aggregate's `private` is handled with the aggregate).
    fn private_decl_ahead(&self) -> bool {
        self.tokens.get(self.pos + 1).map_or(false, |t| matches!(t.kind,
            TokenKind::Ident | TokenKind::TypeName | TokenKind::Const | TokenKind::Volatile
            | TokenKind::Inline | TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
            | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
            | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Atomic | TokenKind::Tuple
            | TokenKind::ThreadLocal | TokenKind::Typeof))
    }

    /// What the module's other files declare (a folder module, parsed file by
    /// file): their types, generic functions and macros are this file's too.
    pub fn set_module_scope(&mut self, scope: &ModuleScope) {
        self.typedefs.extend(scope.types.iter().cloned());
        self.typedefs.extend(scope.forward.iter().cloned());
        // Forward here but defined by a sibling: a named type after all.
        self.forward_structs.retain(|n| !scope.types.contains(n));
        self.forward_structs.extend(scope.forward.iter().cloned());
        self.generic_fns.extend(scope.generic_fns.iter().cloned());
        for (n, m) in &scope.macros { self.macros.insert(n.clone(), m.clone()); }
    }

    pub fn set_source_chars(&mut self, chars: &[char]) {
        self.src_chars = chars.to_vec();
    }

    /// The exact source text spanning tokens `[start_tok, end_tok]` (inclusive),
    /// using their char-index ranges. Empty if source wasn't provided.
    fn src_between(&self, start_tok: usize, end_tok: usize) -> Option<String> {
        if self.src_chars.is_empty() { return None; }
        let s = self.tokens.get(start_tok)?.start as usize;
        let e = self.tokens.get(end_tok)?.end as usize;
        if s <= e && e <= self.src_chars.len() {
            Some(self.src_chars[s..e].iter().collect())
        } else {
            None
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_kind(&self) -> TokenKind {
        self.peek().kind
    }

    fn advance(&mut self) -> &Token {
        let t = &self.tokens[self.pos.min(self.tokens.len() - 1)];
        if self.pos < self.tokens.len() - 1 { self.pos += 1; }
        t
    }

    fn expect(&mut self, kind: TokenKind) -> Result<Token> {
        let t = self.peek().clone();
        if t.kind == kind {
            self.advance();
            Ok(t)
        } else {
            Err(CompileError::at(
                format!("expected {}, found {}", kind_spelling(kind), tok_desc(&t)),
                t.span.file.clone(), t.span.line, t.span.col,
            ))
        }
    }

    fn at(&self, kind: TokenKind) -> bool { self.peek_kind() == kind }

    /// The `;` ending `what` (C requires it; it was silently optional, so
    /// `int x = 1` followed by `return x;` compiled). Reported just after the
    /// previous token, like gcc's "expected ';' before …".
    fn expect_semi(&mut self, what: &str) -> Result<()> {
        if self.eat(TokenKind::Semi) { return Ok(()); }
        let next = self.peek().clone();
        let (file, line, col) = match self.pos.checked_sub(1).and_then(|p| self.tokens.get(p)) {
            Some(prev) => (prev.span.file.clone(), prev.span.line,
                prev.span.col + (prev.end.saturating_sub(prev.start)).max(prev.text.chars().count() as u32)),
            None => (next.span.file.clone(), next.span.line, next.span.col),
        };
        Err(CompileError::at(format!("expected `;` after {}, found {}", what, tok_desc(&next)), file, line, col))
    }

    /// Expect a name in an ordinary-identifier position (member/enum/label/goto
    /// name). Besides a plain identifier, this also accepts a built-in type-alias
    /// token (`u64`, `i32`, `usize`, ...): those aliases collide with common C
    /// identifiers, so a program is free to use them as names.
    /// A `match` arm pattern name: an identifier/typedef name (enum variant), or a
    /// built-in type keyword (`int`, `bool`, `float`, `void`, `char`, `struct`, …)
    /// used as a type/kind category in `match (type(x))`. Other type spellings
    /// (`string`, `bigint`, `i32`, `f64`, `uint`, `ptr`, …) already lex as
    /// TypeName/Ident.
    fn parse_match_pattern_name(&mut self) -> Result<String> {
        use TokenKind::*;
        match self.peek().kind {
            Ident | TypeName | Bool | Int | Char | Float | Double | Void
            | Long | Short | Signed | Unsigned | Struct | Union | Enum =>
                Ok(self.advance().text.clone()),
            _ => {
                let t = self.peek().clone();
                Err(CompileError::at(
                    format!("expected a match pattern but got {:?} ('{}')", t.kind, t.text),
                    t.span.file.clone(), t.span.line, t.span.col))
            }
        }
    }

    fn expect_name(&mut self) -> Result<String> {
        if self.at(TokenKind::Ident) || self.at(TokenKind::TypeName) {
            Ok(self.advance().text.clone())
        } else {
            let t = self.peek().clone();
            Err(CompileError::at(
                format!("expected identifier but got {:?} ('{}')", t.kind, t.text),
                t.span.file.clone(), t.span.line, t.span.col,
            ))
        }
    }
    /// A name after `::`: an identifier, or any keyword — `ns::new`,
    /// `m::default` are always members (a keyword never follows `::`).
    fn expect_member_name(&mut self) -> Result<String> {
        if self.lang == Lang::Sic && is_kw_word(self.peek()) {
            return Ok(self.advance().text.clone());
        }
        self.expect_name()
    }

    fn eat(&mut self, kind: TokenKind) -> bool {
        if self.at(kind) { self.advance(); true } else { false }
    }

    fn span(&self) -> Span { self.peek().span.clone() }

    pub fn parse(&mut self) -> Result<TranslationUnit> {
        // Pre-register __builtin_va_list as a type name
        self.typedefs.insert("__builtin_va_list".to_string());
        self.typedefs.insert("__builtin_ms_va_list".to_string());

        let mut decls = Vec::new();
        while !self.at(TokenKind::Eof) {
            // Handle stray semicolons
            if self.eat(TokenKind::Semi) { continue; }
            // Handle GCC __extension__
            if self.at(TokenKind::Extension) { self.advance(); continue; }
            let before = self.pos;
            let before_exp = self.macro_expansions;
            let d = self.parse_external_decl()?;
            decls.push(d);
            decls.append(&mut self.pending_decls);
            // Never spin: a top-level declaration that consumed no tokens would
            // otherwise loop forever (e.g. an unparseable construct that yields an
            // empty expression-statement). Fail with a diagnostic instead. (A macro
            // expansion replaces tokens in place: progress without moving.)
            if self.pos == before && self.macro_expansions == before_exp {
                let t = self.peek().clone();
                return Err(CompileError::at(
                    format!("unexpected token {:?} ('{}') at top level", t.kind, t.text),
                    t.span.file.clone(), t.span.line, t.span.col,
                ));
            }
        }
        self.parse_lazy_bodies(&mut decls)?;
        if self.lang != Lang::Sic { self.external_inlines(&mut decls); }
        Ok(TranslationUnit { decls, source_file: self.source_file.clone(), expr_types: std::mem::take(&mut self.expr_types),
            strict_files: std::mem::take(&mut self.strict_files), always_inline: std::mem::take(&mut self.always_inline),
            noinline: std::mem::take(&mut self.noinline),
            weak_fns: std::mem::take(&mut self.weak_fns),
            hidden: std::mem::take(&mut self.hidden).into_iter().collect(),
            visible: std::mem::take(&mut self.visible).into_iter().collect(),
            file_asm: std::mem::take(&mut self.file_asm),
            used_fns: std::mem::take(&mut self.used_fns), fn_sections: std::mem::take(&mut self.fn_sections),
            no_stack_protector: std::mem::take(&mut self.no_stack_protector),
            patchable_entry: std::mem::take(&mut self.patchable_entry),
            fn_targets: std::mem::take(&mut self.fn_targets),
            noreturn: std::mem::take(&mut self.noreturn),
            ms_abi_fns: std::mem::take(&mut self.ms_abi_fns),
            reg_vars: std::mem::take(&mut self.reg_vars),
            private_syms: std::mem::take(&mut self.private_syms) })
    }

    /// What attributes left for the declaration they belong to.
    fn reset_decl_attrs(&mut self) {
        self.pending_constructor = None;
        self.pending_always_inline = false;
        self.pending_noinline = false;
        self.pending_cc = None;
        self.pending_no_ssp = false;
        self.pending_patchable = None;
        self.pending_target = None;
        self.pending_noreturn = false;
        self.pending_ms_abi = false;
        self.decl_ms_abi = false;
        self.pending_used = false;
        self.pending_section = None;
        self.pending_alias = None;
        self.pending_gnu_inline = false;
        self.pending_weak = false;
        self.pending_thread_local = false;
        self.pending_visibility = None;
        self.pending_aligned = None;
        self.pending_aligned_expr = None;
    }

    /// Past the balanced `{ ... }` the parser is at.
    fn skip_balanced_braces(&mut self) {
        let mut depth = 0usize;
        loop {
            match self.peek().kind {
                TokenKind::LBrace => depth += 1,
                TokenKind::RBrace => depth -= 1,
                TokenKind::Eof => return,
                _ => {}
            }
            self.advance();
            if depth == 0 { return; }
        }
    }

    /// Headers define thousands of `static inline` functions and a file uses few.
    /// Their bodies were skipped: parse the ones some code names, and those they
    /// name in turn. A name counts anywhere: an operand, or inside a string (`asm`
    /// text, `alias("f")`). The rest stay prototypes, as nothing can reach them.
    fn parse_lazy_bodies(&mut self, decls: &mut [Decl]) -> Result<()> {
        if self.lazy_bodies.is_empty() { return Ok(()); }
        let lazy = std::mem::take(&mut self.lazy_bodies);
        let index: HashMap<&str, usize> = lazy.iter().enumerate().map(|(i, b)| (b.name.as_str(), i)).collect();
        let mut wanted = vec![false; lazy.len()];
        let mut work: Vec<usize> = Vec::new();
        let scan = |tokens: &[Token], wanted: &mut Vec<bool>, work: &mut Vec<usize>| {
            let mut mark = |name: &str| {
                if let Some(&i) = index.get(name) {
                    if !wanted[i] { wanted[i] = true; work.push(i); }
                }
            };
            for t in tokens {
                match t.kind {
                    TokenKind::Ident => mark(&t.text),
                    TokenKind::StringLit => {
                        // By byte: a C string holds any bytes, so it need not be
                        // valid UTF-8, whatever the `String` it is carried in says.
                        for w in t.text.as_bytes().split(|b| !(b.is_ascii_alphanumeric() || *b == b'_')) {
                            if let Ok(w) = std::str::from_utf8(w) { if !w.is_empty() { mark(w); } }
                        }
                    }
                    _ => {}
                }
            }
        };
        // Everything outside the skipped definitions.
        let mut at = 0;
        for b in &lazy {
            scan(&self.tokens[at..b.decl_start], &mut wanted, &mut work);
            at = b.end;
        }
        scan(&self.tokens[at..], &mut wanted, &mut work);
        let mut bodies: Vec<Option<Vec<Stmt>>> = (0..lazy.len()).map(|_| None).collect();
        let save = self.pos;
        while let Some(i) = work.pop() {
            let b = &lazy[i];
            scan(&self.tokens[b.decl_start..b.end], &mut wanted, &mut work);
            self.pos = b.body_start;
            // What the end of the file left must not reach the body's first variable.
            self.reset_decl_attrs();
            self.func_vars = b.params.clone();
            let body = self.parse_function_body()?;
            self.func_vars.clear();
            bodies[i] = Some(body);
        }
        self.pos = save;
        for d in decls.iter_mut() {
            if let Decl::Func { name, span, body, .. } = d {
                if let Some(&i) = index.get(name.as_str()) {
                    if lazy[i].span.line == span.line && lazy[i].span.col == span.col && lazy[i].span.file == span.file {
                        *body = bodies[i].take();
                    }
                }
            }
        }
        Ok(())
    }

    // ─── External declarations ────────────────────────────────────────────────

    fn parse_external_decl(&mut self) -> Result<Decl> {
        // sic macros (sic.md §"Macros"): a definition, or an invocation that
        // expands to declarations (parsed by the caller's next iteration).
        let sp = self.span();
        if self.try_macro_definition()? || self.try_expand_macro(MacroPos::Item)? {
            return Ok(Decl::TypeDef { names: vec![], span: sp });
        }
        self.kw_names = self.lang == Lang::Sic && (self.ns_depth > 0 || self.in_module);
        self.decl_external = true;
        let d = self.parse_external_decl_inner();
        self.kw_names = false;
        self.decl_external = false;
        let d = d?;
        if std::mem::take(&mut self.private_decl) {
            match &d {
                Decl::Func { name, .. } => self.private_syms.push(name.clone()),
                Decl::Var { declarators, .. } => self.private_syms.extend(declarators.iter().map(|d| d.name.clone())),
                _ => {}
            }
        }
        self.note_declared_fns(&d);
        for p in &self.pending_decls.clone() { self.note_declared_fns(p); }
        Ok(d)
    }

    /// Record the visibility of the declared `name`: its attribute, or the pragma in
    /// force. A later plain declaration does not undo an earlier hidden one.
    fn note_visibility(&mut self, name: &str) {
        match self.pending_visibility {
            Some(true) => { self.hidden.insert(name.to_string()); }
            Some(false) => { self.hidden.remove(name); self.visible.insert(name.to_string()); }
            None if self.decl_hidden => { self.hidden.insert(name.to_string()); }
            None => {}
        }
    }

    fn parse_external_decl_inner(&mut self) -> Result<Decl> {
        let sp = self.span();
        self.decl_hidden = self.peek().hidden;

        // Reset per-declaration attribute state, then parse a leading
        // `__attribute__((constructor))` (captured by `skip_attributes`).
        self.reset_decl_attrs();
        // sic strict mode (sic.md §"Strict mode"): `using strict;` makes every
        // function this file defines strict.
        if self.lang == Lang::Sic && self.at(TokenKind::Ident) && self.peek().text == "using"
            && self.tokens.get(self.pos + 1).map_or(false, |t| t.kind == TokenKind::Ident && t.text == "strict")
            && self.tokens.get(self.pos + 2).map(|t| t.kind) == Some(TokenKind::Semi)
        {
            self.pos += 3;
            let f = sp.file.as_deref().unwrap_or_default().to_string();
            if !self.strict_files.contains(&f) { self.strict_files.push(f); }
            return Ok(Decl::TypeDef { names: vec![], span: sp });
        }
        // sic `async` (sic.md §"Async"): a leading `async` marks the function.
        self.pending_async = self.lang == Lang::Sic && self.at(TokenKind::Ident) && self.peek().text == "async";
        if self.pending_async { self.advance(); }
        self.skip_attributes();
        // Start of this declaration in the token stream, for recovering a generic
        // template's exact source text (exported to the module manifest).
        let decl_start_tok = self.pos;

        if self.at(TokenKind::StaticAssert) {
            return self.parse_static_assert();
        }

        // File-scope `asm("…");` goes to the assembler as is.
        if self.at(TokenKind::Asm) {
            self.parse_file_asm()?;
            return Ok(Decl::ExprStmt(Expr::new(ExprKind::IntLit(0, false), sp.clone()), sp));
        }

        // sic namespace (sic.md §"Namespace"): `namespace N { decls }`. `namespace`
        // is a contextual keyword (a plain identifier elsewhere).
        if self.lang == Lang::Sic && self.at(TokenKind::Ident) && self.peek().text == "namespace" {
            self.advance(); // `namespace`
            let name = self.expect_name()?;
            self.expect(TokenKind::LBrace)?;
            let mut decls = Vec::new();
            self.ns_depth += 1;
            self.ns_path.push(name.clone());
            let body = (|| -> Result<()> {
            while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
                if self.eat(TokenKind::Semi) { continue; }
                let before = self.pos;
                let before_exp = self.macro_expansions;
                decls.push(self.parse_external_decl()?);
                decls.append(&mut self.pending_decls);
                if self.pos == before && self.macro_expansions == before_exp {
                    let t = self.peek().clone();
                    return Err(CompileError::at(
                        format!("unexpected token {:?} ('{}') in namespace body", t.kind, t.text),
                        t.span.file.clone(), t.span.line, t.span.col));
                }
            }
            Ok(())
            })();
            self.ns_depth -= 1;
            self.ns_path.pop();
            body?;
            self.expect(TokenKind::RBrace)?;
            self.eat(TokenKind::Semi); // optional trailing `;`
            return Ok(Decl::Namespace { name, decls, span: sp });
        }

        // sic module system (sic.md §"Imports").
        if self.at(TokenKind::Module) {
            self.advance();
            self.in_module = true;
            let name = self.expect_name()?;
            self.eat(TokenKind::Semi);
            return Ok(Decl::Module(name, sp));
        }
        if self.at(TokenKind::Import) {
            self.advance();
            let module = self.expect_name()?;
            // `import module;`            — namespaced only (use `module::sym`)
            // `import module::sym;`       — bring `sym` into the global namespace
            // `import module::sym as g;`  — … under the name `g`
            // `import module::*;`         — bring ALL of the module in globally
            // (`.` is accepted as a legacy separator for the selective forms.)
            let sym = if self.eat(TokenKind::ColonColon) || self.eat(TokenKind::Dot) {
                if self.eat(TokenKind::Star) { Some("*".to_string()) }
                else { Some(self.expect_name()?) }
            } else { None };
            let alias = if matches!(sym.as_deref(), Some(s) if s != "*")
                && self.peek_kind() == TokenKind::Ident && self.peek().text == "as"
            {
                self.advance(); // `as`
                Some(self.expect_name()?)
            } else {
                None
            };
            self.eat(TokenKind::Semi);
            return Ok(Decl::Import { module, sym, alias, span: sp });
        }

        // Check for a bare expression statement (SIC mode: top-level expressions).
        // Heuristic: if it starts with something that can't be a declaration specifier,
        // treat it as an expression statement.
        if self.is_expr_start_not_decl() {
            let expr = self.parse_expr()?;
            self.expect_semi("the expression")?;
            return Ok(Decl::ExprStmt(expr, sp));
        }

        // Parse declaration specifiers
        let (base_ty, storage) = self.parse_decl_specifiers()?;
        let is_inline = base_ty.qualifiers.contains(&TypeQual::Inline);

        // Check for ';' — bare type declaration (struct/enum definition, typedef)
        if self.at(TokenKind::Semi) {
            self.advance();
            if let Some(StorageClass::Typedef) = storage {
                return Ok(Decl::TypeDef { names: vec![], span: sp });
            }
            return Ok(Decl::Var { base_ty, declarators: vec![], weak: self.pending_weak, thread_local: self.pending_thread_local, span: sp });
        }

        // sic (sic.md §"Structs"): a struct/union/enum DEFINITION may omit the
        // trailing `;` (the form used throughout the guide, e.g. `struct test {
        // ... }` with no semicolon). If the body is followed by something that
        // begins a NEW declaration — another type specifier, EOF, or a closing
        // `}` — rather than a declarator naming a variable of this type, the
        // definition stands on its own. (A following identifier / `*` / `(` is
        // still a declarator, so `struct S {..} v;` and `struct S {..} f(){..}`
        // are unaffected, as is C mode.)
        if self.lang == Lang::Sic
            && !matches!(storage, Some(StorageClass::Typedef))
            && is_aggregate_definition(&base_ty.ty)
            && (self.at(TokenKind::Eof) || self.at(TokenKind::RBrace) || self.starts_decl_specifier())
        {
            return Ok(Decl::Var { base_ty, declarators: vec![], weak: self.pending_weak, thread_local: self.pending_thread_local, span: sp });
        }

        // typedef with declarators
        if let Some(StorageClass::Typedef) = storage {
            return self.parse_typedef(base_ty, sp);
        }

        // `aligned` in the specifiers is for every declarator.
        let group_align = self.pending_aligned.take();
        let group_align_expr = self.pending_aligned_expr.take();

        // Try to parse first declarator
        let (name, ty) = self.parse_declarator(base_ty.clone())?;

        // If `(` follows and it's a function — function definition or prototype
        if let AstType::Function { ref params, variadic, ref ret } = ty.ty.clone() {
            let mut params = params.clone();
            let variadic = variadic;
            let ret_ty = *ret.clone();

            self.skip_decl_tail();
            // The function's attributes are kept under the name the namespace
            // flattening gives it (`ns__f`; outside a namespace, `name`).
            let flat = self.ns_path.iter().map(|n| format!("{}__", n)).collect::<String>() + &name;
            // `ms_abi` after the declarator (`void f(void) __attribute__((ms_abi));`).
            if std::mem::take(&mut self.pending_ms_abi) || ty.qualifiers.contains(&TypeQual::MsAbi) {
                if !self.ms_abi_fns.contains(&flat) { self.ms_abi_fns.push(flat.clone()); }
            }
            // `__attribute__((constructor))` may appear before the specifiers or
            // after the declarator; take whichever was captured for this function.
            let ctor = self.pending_constructor.take();
            if std::mem::take(&mut self.pending_always_inline) {
                self.always_inline.push(flat.clone());
            }
            if std::mem::take(&mut self.pending_noinline) { self.noinline.push(flat.clone()); }
            if self.pending_weak { self.weak_fns.push(flat.clone()); }
            self.note_visibility(&flat);
            if self.pending_gnu_inline { self.gnu_inline.push(flat.clone()); }
            self.take_alias(&name, &storage);
            let used = std::mem::take(&mut self.pending_used);
            if used { self.used_fns.push(flat.clone()); }
            if let Some(sec) = self.pending_section.take() { self.fn_sections.push((flat.clone(), sec)); }
            if std::mem::take(&mut self.pending_no_ssp) { self.no_stack_protector.push(flat.clone()); }
            if let Some((n, m)) = self.pending_patchable.take() { self.patchable_entry.push((flat.clone(), n, m)); }
            if let Some(t) = self.pending_target.take() { self.fn_targets.push((flat.clone(), t)); }
            if std::mem::take(&mut self.pending_noreturn) && !self.noreturn.contains(&flat) { self.noreturn.push(flat.clone()); }
            if let Some((what, at)) = self.pending_cc.take() {
                if !self.at(TokenKind::Semi) && !self.at(TokenKind::Comma) && !self.at(TokenKind::Eof) {
                    crate::diag::warn("unsupported-attribute", at.file.as_deref(), at.line, at.col, &what);
                }
            }

            // K&R (old-style) definition: the parameter list held only names,
            // and their declarations follow before the `{` body, e.g.
            //   int main(argc, argv) int argc; char *argv[]; { ... }
            if !self.at(TokenKind::LBrace) && !self.at(TokenKind::Semi)
                && !self.at(TokenKind::Eof) && self.starts_decl_specifier()
            {
                self.parse_kr_param_decls(&mut params)?;
                self.func_vars = params.iter().filter_map(|p| p.name.clone()).collect();
                let body = self.parse_function_body()?;
                self.func_vars.clear();
                let type_params = std::mem::take(&mut self.pending_type_params);
                let template_src = if type_params.is_empty() { None }
                    else { self.src_between(decl_start_tok, self.pos.saturating_sub(1)) };
                return Ok(Decl::Func {
                    name, ret_ty, params, variadic, type_params, template_src,
                    body: Some(body), storage, inline: is_inline, constructor: ctor, is_async: std::mem::take(&mut self.pending_async), span: sp,
                });
            }

            if self.lang == Lang::C && self.at(TokenKind::LBrace) && is_inline && !used && ctor.is_none()
                && matches!(storage, Some(StorageClass::Static)) && self.pending_type_params.is_empty()
            {
                let body_start = self.pos;
                self.skip_balanced_braces();
                self.lazy_bodies.push(LazyBody {
                    name: name.clone(), span: sp.clone(), decl_start: decl_start_tok, body_start, end: self.pos,
                    params: params.iter().filter_map(|p| p.name.clone()).collect(),
                });
                return Ok(Decl::Func {
                    name, ret_ty, params, variadic, type_params: Vec::new(), template_src: None,
                    body: None, storage, inline: is_inline, constructor: ctor, is_async: false, span: sp,
                });
            }

            if self.at(TokenKind::LBrace) {
                // Function definition. Seed the shadow set with the parameter names.
                self.func_vars = params.iter().filter_map(|p| p.name.clone()).collect();
                let body = self.parse_function_body()?;
                self.func_vars.clear();
                let type_params = std::mem::take(&mut self.pending_type_params);
                // For a generic template, capture its exact source text (from the
                // decl start through the closing `}`) for module-manifest export.
                let template_src = if type_params.is_empty() { None }
                    else { self.src_between(decl_start_tok, self.pos.saturating_sub(1)) };
                return Ok(Decl::Func {
                    name, ret_ty, params, variadic, type_params, template_src,
                    body: Some(body), storage, inline: is_inline, constructor: ctor, is_async: std::mem::take(&mut self.pending_async), span: sp,
                });
            } else {
                // Prototype — possibly the first of several declarators sharing
                // the specifiers (`int f(int a), g(int a), a;`).
                while self.eat(TokenKind::Comma) {
                    let more = self.parse_more_declarator(&base_ty, &storage, is_inline, sp.clone())?;
                    self.pending_decls.push(more);
                }
                self.expect_semi("the declaration")?;
                self.pending_type_params.clear();
                return Ok(Decl::Func {
                    name, ret_ty, params, variadic,
                    type_params: Vec::new(), template_src: None,
                    body: None, storage, inline: is_inline, constructor: ctor, is_async: false, span: sp,
                });
            }
        }

        // Variable declaration(s)
        let mut declarators = Vec::new();
        // Trailing `__asm__("name")` rename and/or `__attribute__((...))`
        // (including `vector_size`) before the initializer.
        let mut ty = ty;
        self.pending_asm_label = None;
        self.skip_decl_tail();
        if let (Some(StorageClass::Register), Some(reg)) = (&storage, self.pending_asm_label.take()) {
            self.reg_vars.push((name.clone(), reg.trim_start_matches('%').to_string()));
        }
        if let Some(n) = self.pending_vector_size.take() { ty = self.apply_vector_size(ty, n); }
        // An alias has no storage of its own: a reference to the name, which the
        // assembler binds to the target.
        let aliased = self.take_alias(&name, &storage);
        if std::mem::take(&mut self.pending_used) { self.used_fns.push(name.clone()); }
        let mut base_ty = base_ty;
        if aliased { base_ty.storage = Some(StorageClass::Extern); }
        let init = if self.eat(TokenKind::Eq) {
            Some(self.parse_initializer()?)
        } else {
            None
        };
        if !matches!(ty.ty, AstType::Function { .. }) { self.check_not_macro(&name, &sp)?; }
        let align = self.pending_aligned.take().max(group_align);
        let align_expr = self.pending_aligned_expr.take().or_else(|| group_align_expr.clone());
        self.note_visibility(&name);
        // A `section` attribute in the specifiers applies to every declarator.
        declarators.push(Declarator { name, ty, init, cleanup: None, align, align_expr, unused: false, section: self.pending_section.clone(), reg: None, span: sp.clone() });

        while self.eat(TokenKind::Comma) {
            self.skip_attributes();
            self.pending_vector_size = None;
            let (n, mut t) = self.parse_declarator(base_ty.clone())?;
            self.skip_decl_tail();
            if let Some(vs) = self.pending_vector_size.take() { t = self.apply_vector_size(t, vs); }
            let align = self.pending_aligned.take().max(group_align);
            let align_expr = self.pending_aligned_expr.take().or_else(|| group_align_expr.clone());
            self.note_visibility(&n);
            let init = if self.eat(TokenKind::Eq) { Some(self.parse_initializer()?) } else { None };
            if !matches!(t.ty, AstType::Function { .. }) { self.check_not_macro(&n, &self.span())?; }
            declarators.push(Declarator { name: n, ty: t, init, cleanup: None, align, align_expr, unused: false, section: self.pending_section.clone(), reg: None, span: self.span() });
        }
        self.expect_semi("the declaration")?;

        Ok(Decl::Var { base_ty, declarators, weak: self.pending_weak, thread_local: self.pending_thread_local, span: sp })
    }

    fn is_expr_start_not_decl(&self) -> bool {
        // If the current token cannot start a declaration, it's a top-level expr.
        // sic strict mode: `mut int g;` / `strict int f()` are declarations.
        if self.at_mut_strict_modifier() { return false; }
        // sic `tuple <name>` is a declaration (not an expression start); `tuple(`
        // is the pack/unpack expression.
        if self.peek_kind() == TokenKind::Tuple {
            return self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::LParen);
        }
        if matches!(self.peek_kind(),
            TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
            | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
            | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Complex | TokenKind::Atomic
            | TokenKind::Struct | TokenKind::Union | TokenKind::Enum | TokenKind::Bitfield | TokenKind::Typedef
            | TokenKind::Extern | TokenKind::Static | TokenKind::Auto | TokenKind::Register
            | TokenKind::Inline | TokenKind::Noreturn | TokenKind::Const | TokenKind::Volatile | TokenKind::Restrict
            | TokenKind::TypeName | TokenKind::Typeof | TokenKind::Alignas | TokenKind::ThreadLocal
            | TokenKind::Eof | TokenKind::LBrace
        ) { return false; }
        // Ident that's a typedef name also starts a declaration
        if self.peek_kind() == TokenKind::Ident && self.typedefs.contains(self.peek().text.as_str()) {
            return false;
        }
        // sic scope-qualified type then a declarator name — `ns::Status run(…)`,
        // `std::file::Status *p;` — is a declaration (a function definition with a
        // qualified return type was parsed as a top-level expression).
        if self.qualified_scope_decl() { return false; }
        // sic `private int f()` / `private T g;` is a declaration.
        if self.lang == Lang::Sic && self.peek_kind() == TokenKind::Ident
            && self.peek().text == "private" && self.private_decl_ahead() { return false; }
        // sic `private struct/union/enum` is a declaration (sic.md §"Namespace").
        if self.lang == Lang::Sic && self.peek_kind() == TokenKind::Ident
            && self.peek().text == "private"
            && self.tokens.get(self.pos + 1).map_or(false, |t|
                matches!(t.kind, TokenKind::Struct | TokenKind::Union | TokenKind::Enum | TokenKind::Bitfield)) {
            return false;
        }
        // sic `@T` / `@mut T` reference type at the head of a declaration (e.g. a
        // `@char* f()` return type) starts a declaration, not an expression.
        if self.peek_kind() == TokenKind::At {
            let mut j = self.pos + 1;
            if self.tokens.get(j).map(|t| t.kind) == Some(TokenKind::Ident)
                && self.tokens.get(j).map(|t| t.text.as_str()) == Some("mut")
            {
                j += 1;
            }
            if matches!(self.tokens.get(j).map(|t| t.kind), Some(
                TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
                | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
                | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Struct | TokenKind::Union
                | TokenKind::Enum | TokenKind::Const | TokenKind::TypeName)) {
                return false;
            }
        }
        true
    }

    // ─── Typedef ──────────────────────────────────────────────────────────────

    fn parse_typedef(&mut self, base_ty: QualType, sp: Span) -> Result<Decl> {
        let mut names = Vec::new();
        // `aligned` in the specifiers is for every name.
        let group_align = self.pending_aligned.take();
        let group_align_expr = self.pending_aligned_expr.take();
        loop {
            // A trailing `__attribute__((vector_size(N)))` turns the typedef into
            // an N-byte SIMD vector (represented as an array — see apply_vector_size).
            // The attribute may be consumed inside `parse_declarator`, so clear the
            // capture slot first and read it afterward.
            self.pending_vector_size = None;
            self.pending_aligned = None;
            self.pending_aligned_expr = None;
            let (name, mut ty) = self.parse_declarator(base_ty.clone())?;
            self.skip_attributes();
            if let Some(n) = self.pending_vector_size.take() {
                ty = self.apply_vector_size(ty, n);
            }
            // `typedef struct {...} Name QEMU_ALIGNED(N)`: the alignment attaches
            // to the aliased struct/union type (QEMU's CPUTLBDescFast etc.).
            // Any other type has no alignment of its own: the name keeps it.
            let mut own = None;
            let mut own_expr = None;
            if let Some(n) = self.pending_aligned.take().or(group_align) {
                match &mut ty.ty {
                    AstType::Struct(sd) => sd.align = Some(sd.align.unwrap_or(0).max(n)),
                    AstType::Union(ud)  => ud.align = Some(ud.align.unwrap_or(0).max(n)),
                    _ => own = Some(TypeQual::TypeAlign(n)),
                }
            }
            if let Some(e) = self.pending_aligned_expr.take().or_else(|| group_align_expr.clone()) {
                match &mut ty.ty {
                    AstType::Struct(sd) => sd.align_expr = Some(e),
                    AstType::Union(ud)  => ud.align_expr = Some(e),
                    _ => own_expr = Some(TypeQual::TypeAlignExpr(crate::ast::AlignExpr(e))),
                }
            }
            if ty.qualifiers.contains(&TypeQual::Volatile) { self.volatile_typedefs.insert(name.clone()); }
            else { self.volatile_typedefs.remove(&name); }
            match own_expr.or(own).or_else(|| ty.type_align().cloned()) {
                Some(a) => { self.typedef_aligns.insert(name.clone(), a); }
                None => { self.typedef_aligns.remove(&name); }
            }
            let elem = match &ty.ty {
                AstType::Array { base, vector: false, .. } => Some((**base).clone()),
                AstType::Named(n) => self.array_typedefs.get(n).cloned(),
                _ => None,
            };
            match elem {
                Some(e) => { self.array_typedefs.insert(name.clone(), e); }
                None => { self.array_typedefs.remove(&name); }
            }
            if self.mentions_complex(&ty.ty) { self.complex_typedefs.insert(name.clone()); }
            else { self.complex_typedefs.remove(&name); }
            self.typedefs.insert(name.clone());
            names.push((name, ty));
            if !self.eat(TokenKind::Comma) { break; }
        }
        self.expect_semi("the typedef")?;
        Ok(Decl::TypeDef { names, span: sp })
    }

    // ─── Declaration specifiers ───────────────────────────────────────────────

    /// Consume a contextual `mut` (only right after `@`), returning whether it
    /// was present. `mut` is not a reserved keyword, so ordinary code may still
    /// use it as an identifier.
    fn eat_contextual_mut(&mut self) -> bool {
        if self.peek_kind() == TokenKind::Ident && self.peek().text == "mut" {
            self.advance();
            true
        } else {
            false
        }
    }

    fn parse_decl_specifiers(&mut self) -> Result<(QualType, Option<StorageClass>)> {
        // A nested type (`list<u64>`, `Option<T>`) parses its own declarator,
        // which would consume `kw_names`: keep it for this declaration's name.
        let kw = self.kw_names;
        let prev_ms = std::mem::replace(&mut self.pending_ms_abi, false);
        let mut r = self.parse_decl_specifiers_inner(kw);
        self.kw_names = kw;
        // `ms_abi` among the specifiers (or just before them) belongs to the
        // type they name — the function a declarator makes of it, or a
        // typedef'd function type (`efi_get_time_t __efiapi *get_time;`) —
        // not to the first function type built after it (a parameter's).
        if std::mem::take(&mut self.pending_ms_abi) | prev_ms {
            if let Ok((qt, _)) = &mut r { qt.qualifiers.push(TypeQual::MsAbi); }
        }
        r
    }

    fn parse_decl_specifiers_inner(&mut self, kw_names: bool) -> Result<(QualType, Option<StorageClass>)> {
        // Only a declaration's own specifiers, not its members' or parameters'.
        let external = std::mem::take(&mut self.decl_external);
        let mut storage: Option<StorageClass> = None;
        let mut quals: Vec<TypeQual> = Vec::new();
        let mut signed: Option<bool> = None;
        let mut base: Option<AstType> = None;
        let mut long_count = 0u32;
        let mut long_span: Option<Span> = None;
        let mut complex = false;

        // sic `@T` / `@mut T` reference type (sic.md §"References"): a leading `@`
        // marks the whole declared type as a scoped reference.
        if self.at(TokenKind::At) {
            self.advance();
            let mutable = self.eat_contextual_mut();
            quals.push(TypeQual::Reference { mutable });
        }

        loop {
            self.skip_attributes();
            // sic member name (`Set union(…)`, `string string(…)`): once a type is
            // seen, a keyword followed by `(` is the declarator's name, not
            // another type specifier — where a member may be named by one.
            if kw_names && base.is_some() && is_kw_word(self.peek())
                && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::LParen)
            {
                break;
            }
            // sic (sic.md §"Structs"): an aggregate DEFINITION may omit its `;`.
            // Once its body has closed, a storage class or a base-type keyword
            // starts the NEXT declaration — without this, `struct S {..}` followed
            // by `extern int f(..);` folded into one declaration whose type was `S`
            // (the `int` silently dropped), so `f` was called as if it returned `S`.
            if self.lang == Lang::Sic
                && base.as_ref().is_some_and(is_aggregate_definition)
                && (matches!(self.peek_kind(),
                        TokenKind::Extern | TokenKind::Static | TokenKind::Typedef
                        | TokenKind::Auto | TokenKind::Register | TokenKind::Inline | TokenKind::Noreturn
                        | TokenKind::TypeName)
                    || self.at_base_type_kw())
            {
                break;
            }
            match self.peek_kind() {
                // GCC `__extension__` is a transparent prefix on a declaration
                // (used e.g. on `long long` struct members in glibc headers).
                // Skip it; not consuming it here made struct-member parsing spin.
                TokenKind::Extension => { self.advance(); }
                // `__thread`/`_Thread_local`: per-thread storage. Orthogonal to
                // the storage class, so it doesn't set `storage`.
                TokenKind::ThreadLocal => { self.pending_thread_local = true; self.advance(); }
                // sic strict mode (sic.md §"Strict mode"): `mut` (a variable that
                // may change, in strict code) and `strict` (a strict function).
                TokenKind::Ident if self.at_mut_strict_modifier() =>
                {
                    quals.push(if self.peek().text == "mut" { TypeQual::Mut } else { TypeQual::Strict });
                    self.advance();
                }
                // Storage classes
                TokenKind::Auto     => { storage = Some(StorageClass::Auto);     self.advance(); }
                TokenKind::Register => { storage = Some(StorageClass::Register); self.advance(); }
                TokenKind::Static   => { storage = Some(StorageClass::Static);   self.advance(); }
                TokenKind::Extern   => { storage = Some(StorageClass::Extern);   self.advance(); }
                TokenKind::Typedef  => { storage = Some(StorageClass::Typedef);  self.advance(); }
                // Qualifiers
                TokenKind::Const    => { quals.push(TypeQual::Const);    self.advance(); }
                TokenKind::Volatile => { quals.push(TypeQual::Volatile); self.advance(); }
                TokenKind::Restrict => { quals.push(TypeQual::Restrict); self.advance(); }
                TokenKind::Atomic   => {
                    self.advance();
                    if self.at(TokenKind::LParen) {
                        // C11 `_Atomic(type-name)` / sic `atomic(T)`: the whole
                        // type sits inside the parens and is marked atomic. This
                        // is how an atomic *pointer* is spelled unambiguously —
                        // `atomic(int*)` (the pointer is atomic), vs `atomic int*`
                        // (pointer to an atomic int).
                        self.advance(); // (
                        let (inner_base, _) = self.parse_decl_specifiers()?;
                        let (_, inner_qt) = self.parse_declarator(inner_base)?;
                        self.expect(TokenKind::RParen)?;
                        base = Some(inner_qt.ty);
                        quals.extend(inner_qt.qualifiers);
                        quals.push(TypeQual::Atomic);
                    } else {
                        quals.push(TypeQual::Atomic);
                    }
                }
                // `_Alignas(N)` / `alignas(N)` / `_Alignas(type)`.
                TokenKind::Alignas  => {
                    self.advance();
                    self.expect(TokenKind::LParen)?;
                    let align = if self.starts_decl_specifier() {
                        // Alignment of a type.
                        let (base, _) = self.parse_decl_specifiers()?;
                        let (_, qt) = self.parse_declarator(base)?;
                        ast_type_alignment(&qt.ty)
                    } else {
                        // Constant alignment expression.
                        let e = self.parse_assign_expr()?;
                        crate::lower::eval_const_expr(&e, &sic_ir::fast_hash::HashMap::default())
                            .map_err(|_| CompileError::at("this `_Alignas` expression is not supported (it needs type sizes)".to_string(),
                                e.span.file.clone(), e.span.line, e.span.col))?
                            .max(0) as u32
                    };
                    self.expect(TokenKind::RParen)?;
                    if align > 0 { quals.push(TypeQual::Align(align)); }
                }
                // `inline` function specifier: recorded so definitions can be
                // omitted when unreferenced (GNU inline semantics).
                TokenKind::Inline   => { quals.push(TypeQual::Inline); self.advance(); }
                // C11 `_Noreturn` function specifier: like GNU
                // `__attribute__((noreturn))`, a promise with no codegen effect.
                TokenKind::Noreturn => { self.pending_noreturn = true; self.advance(); }
                // signedness
                TokenKind::Signed   => { signed = Some(true);  self.advance(); }
                TokenKind::Unsigned => { signed = Some(false); self.advance(); }
                // Basic types
                TokenKind::Void     => { base = Some(AstType::Void); self.advance(); }
                TokenKind::Char     => { base = Some(AstType::Char { signed }); self.advance(); }
                TokenKind::Short    => { base = Some(AstType::Short { signed: signed.unwrap_or(true) }); self.advance(); }
                TokenKind::Int      => {
                    // `int` is redundant in `short int` / `long int` /
                    // `long long int`: only establish `int` as the base when no
                    // width keyword (short/long) has been seen yet, otherwise it
                    // would clobber `short` back to a 4-byte `int`.
                    if base.is_none() {
                        base = Some(AstType::Int { signed: signed.unwrap_or(true) });
                    }
                    self.advance();
                }
                TokenKind::Long     => {
                    long_count += 1;
                    if long_span.is_none() { long_span = Some(self.span()); }
                    self.advance();
                    // Don't set base yet — may accumulate 'long long'
                }
                TokenKind::Float    => { base = Some(AstType::Float); self.advance(); }
                TokenKind::Double   => { base = Some(AstType::Double); self.advance(); }
                TokenKind::Bool     => { base = Some(AstType::Bool); self.advance(); }
                TokenKind::Complex  => { complex = true; self.advance(); }
                // sic `private struct/union/enum` (sic.md §"Namespace"): withhold
                // the following aggregate type from the module manifest.
                TokenKind::Ident if self.lang == Lang::Sic && self.peek().text == "private"
                    && self.tokens.get(self.pos + 1).map_or(false, |t|
                        matches!(t.kind, TokenKind::Struct | TokenKind::Union | TokenKind::Enum | TokenKind::Bitfield)) => {
                    self.advance();
                    self.pending_private = true;
                }
                // sic `private` function or global (sic.md §"Imports"): `static`
                // to the module, but shared by its files.
                TokenKind::Ident if external && self.lang == Lang::Sic && self.peek().text == "private"
                    && storage.is_none() && base.is_none() && self.private_decl_ahead() => {
                    self.advance();
                    storage = Some(StorageClass::Static);
                    self.private_decl = true;
                }
                // A struct/union/enum is a COMPLETE base type — it can never
                // combine with a following base-type keyword. If one follows (e.g.
                // `struct T { ... } int main()`, a SIC definition with no trailing
                // `;`), stop here so it is parsed as the next declaration rather
                // than swallowed. (Qualifiers like `const` may still follow.)
                TokenKind::Struct   => { base = Some(self.parse_struct_or_union(false)?); if self.at_base_type_kw() { break; } }
                TokenKind::Union    => { base = Some(self.parse_struct_or_union(true)?);  if self.at_base_type_kw() { break; } }
                TokenKind::Enum     => { base = Some(self.parse_enum()?); if self.at_base_type_kw() { break; } }
                // sic bitfield type (sic.md §"Bitfields").
                TokenKind::Bitfield if base.is_none() => { base = Some(self.parse_bitfield()?); }
                // sic `tuple` type (sic.md §"Tuples"). `tuple(` is instead the
                // pack/unpack expression, handled in primary-expression parsing.
                TokenKind::Tuple if base.is_none()
                    && self.tokens.get(self.pos + 1).map(|t| t.kind) != Some(TokenKind::LParen) =>
                {
                    self.advance();
                    // `tuple<T0, T1, …>`: a statically typed tuple (sic.md §"Tuples").
                    if self.lang == Lang::Sic && self.at(TokenKind::Lt) {
                        self.advance();
                        let mut args = Vec::new();
                        while !self.at(TokenKind::Gt) && !self.at(TokenKind::Shr) && !self.at(TokenKind::RotR) && !self.at(TokenKind::Eof) {
                            args.push(self.parse_type_name()?);
                            if !self.eat(TokenKind::Comma) { break; }
                        }
                        self.eat_generic_gt()?;
                        base = Some(AstType::Generic { name: "tuple".to_string(), args });
                    } else {
                        base = Some(AstType::Tuple);
                    }
                }
                // `__int128` is a base integer type that combines with
                // signed/unsigned (`unsigned __int128`, `__signed__ __int128`),
                // unlike ordinary typedef names.
                TokenKind::TypeName if base.is_none()
                    && matches!(self.peek().text.as_str(), "__int128" | "__int128_t" | "__uint128_t") =>
                {
                    let name = self.advance().text.clone();
                    base = Some(AstType::Named(
                        if name == "__uint128_t" || signed == Some(false) { "__uint128_t" } else { "__int128" }
                            .to_string()));
                }
                // sic `fixed` / `fixed<integral,fraction>` (sic.md §"Built-in fixed
                // point"). A `fixed` value is an exact rational; the `<I,F>` are
                // number of digits of each part. Either dimension may be omitted —
                // `fixed<,F>` (open integral, F decimals), `fixed<I,>` / bare `fixed`
                // (default decimals) — an open dimension has no digit limit.
                TokenKind::TypeName if base.is_none() && signed.is_none() && long_count == 0
                    && self.lang == Lang::Sic && self.peek().text == "fixed" =>
                {
                    self.advance();
                    let (integral, fraction) = if self.at(TokenKind::Lt) {
                        self.advance();
                        let i = if self.at(TokenKind::Comma) { None } else { Some(self.parse_fixed_dim()?) };
                        self.expect(TokenKind::Comma)?;
                        // The closing `>` may be the first of a `>>` / `>>>` that
                        // also closes an enclosing generic (`list<fixed<10,2>>`).
                        let closes = matches!(self.peek_kind(), TokenKind::Gt | TokenKind::Shr | TokenKind::RotR);
                        let f = if closes { None } else { Some(self.parse_fixed_dim()?) };
                        self.eat_generic_gt()?;
                        (i, f)
                    } else {
                        (None, None)
                    };
                    base = Some(AstType::Fixed { integral, fraction });
                }
                // sic closure type `Fn<ret(params)>` (sic.md §"Lambdas"): a nameable
                // type for a capturing closure with the given callable signature.
                TokenKind::TypeName if base.is_none() && self.lang == Lang::Sic
                    && self.peek().text == "Fn" =>
                {
                    self.advance(); // Fn
                    self.expect(TokenKind::Lt)?;
                    // Return type: base specifiers + any pointer stars (stops at `(`).
                    let (mut ret, _) = self.parse_decl_specifiers()?;
                    while self.eat(TokenKind::Star) {
                        ret = QualType::new(AstType::Pointer { base: Box::new(ret), quals: vec![] });
                    }
                    self.expect(TokenKind::LParen)?;
                    let mut params = Vec::new();
                    if !self.at(TokenKind::RParen) {
                        loop {
                            if self.at(TokenKind::Void)
                                && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::RParen)
                            { self.advance(); break; }
                            params.push(self.parse_type_name()?);
                            if !self.eat(TokenKind::Comma) { break; }
                        }
                    }
                    self.expect(TokenKind::RParen)?;
                    self.eat_generic_gt()?;   // splits a trailing `>>` (`list<Fn<int()>>`)
                    base = Some(AstType::Closure { ret: Box::new(ret), params });
                }
                // sic weak reference `weak<T>` (sic.md §"Weak").
                TokenKind::TypeName if base.is_none() && self.lang == Lang::Sic
                    && self.peek().text == "weak" =>
                {
                    self.advance(); // weak
                    self.expect(TokenKind::Lt)?;
                    let inner = self.parse_type_name()?;
                    self.eat_generic_gt()?;   // handles a nested `>>` (`weak<list<int>>`)
                    base = Some(AstType::Weak(Box::new(inner)));
                }
                // A type-name (typedef or sic alias like `u32`) is only a type
                // specifier when no other type info has been seen yet. Otherwise
                // it is the declarator name — e.g. `uint32_t u32;` where the
                // second token is a field/variable named `u32`, not a type.
                // sic scope-qualified type `A::B::Name` (sic.md §"Namespace") in a
                // type-specifier position — e.g. a `Buffer::Data *buf` parameter.
                // The full path is kept: lowering resolves it to the type's registry
                // key (`Thread::Status` → `Thread__Status`, so equally named types
                // of two namespaces stay distinct; hoisted types by last segment).
                // A generic (`m::Option<int>`) names its template by the last segment.
                TokenKind::Ident | TokenKind::TypeName if base.is_none() && signed.is_none()
                    && long_count == 0 && self.lang == Lang::Sic
                    && self.tokens.get(self.pos + 1).map_or(false, |t| t.kind == TokenKind::ColonColon) => {
                    let mut segs = vec![self.advance().text.clone()];
                    while self.at(TokenKind::ColonColon) {
                        self.advance();
                        segs.push(self.expect_member_name()?);
                    }
                    // `string::builder` is the type `stringbuilder`.
                    if segs.len() == 2 && segs[0] == "string" && segs[1] == "builder" {
                        segs = vec!["stringbuilder".to_string()];
                    }
                    let last = segs.last().cloned().unwrap_or_default();
                    let builtin_generic = self.generic_enums.contains(&last)
                        || matches!(last.as_str(), "dict" | "Task" | "set" | "list");
                    base = Some(if self.at(TokenKind::Lt) && builtin_generic {
                        self.maybe_generic_type(last)?
                    } else if self.at(TokenKind::Lt) {
                        // A module's generic type (a Rust `hashbrown::HashMap<K, V>`):
                        // keep the whole path; lowering makes it concrete.
                        AstType::Generic { name: segs.join("::"), args: self.parse_generic_args()? }
                    } else {
                        AstType::Named(segs.join("::"))
                    });
                }
                TokenKind::TypeName if base.is_none() && signed.is_none() && long_count == 0 => {
                    let name = self.advance().text.clone();
                    base = Some(self.maybe_generic_type(name)?);
                }
                // A bare `list` or `set` is a type here too (`Fn<void(list)>`), not
                // an implicit `int` with a declarator.
                TokenKind::Ident if base.is_none() && signed.is_none() && long_count == 0
                    && (self.typedefs.contains(self.peek().text.as_str())
                        || (self.lang == Lang::Sic && matches!(self.peek().text.as_str(), "list" | "set"))) => {
                    let name = self.advance().text.clone();
                    base = Some(self.maybe_generic_type(name)?);
                }
                // typeof(type-name) / typeof(expr) — GNU / C23.
                TokenKind::Typeof if base.is_none() => {
                    self.advance();
                    self.expect(TokenKind::LParen)?;
                    if self.starts_decl_specifier() {
                        // typeof(type-name): use the named type directly.
                        let (ty, _) = self.parse_decl_specifiers()?;
                        let (_, ty) = self.parse_declarator(ty)?;
                        base = Some(ty.ty);
                    } else {
                        // typeof(expr): resolved to the operand's type later.
                        let e = self.parse_expr()?;
                        base = Some(AstType::Typeof(Box::new(e)));
                    }
                    self.expect(TokenKind::RParen)?;
                }
                _ => break,
            }
        }

        // Resolve long combinations. With NO specifier at all (`static x;`,
        // `const y = 1;`, C23 `auto z = e;`) leave `base` unset here: implicit int
        // (or `auto` inference) is decided below — this used to fall through to
        // `long long`, silently making implicit-int variables 8 bytes.
        if base.is_none() && (long_count > 0 || signed.is_some()) {
            let s = signed.unwrap_or(true);
            base = Some(match long_count {
                0 if signed.is_some() => AstType::Int { signed: s },
                1 => AstType::Long { signed: s },
                _ => AstType::LongLong { signed: s },
            });
        } else if long_count > 0 {
            if let Some(AstType::Double) = &base {
                base = Some(AstType::LongDouble);
                // Deprecated: sic keeps the x87 80-bit format in memory and at C
                // boundaries (sic_ir::f80) but computes with double precision.
                let sp = long_span.clone().unwrap_or_default();
                crate::diag::warn("long-double", sp.file.as_deref(), sp.line, sp.col,
                    "'long double' is deprecated; sic computes it with 'double' (64-bit) precision");
            } else if let Some(AstType::Int { .. }) = &base {
                let s = signed.unwrap_or(true);
                base = Some(if long_count >= 2 { AstType::LongLong { signed: s } }
                            else { AstType::Long { signed: s } });
            } else {
                // long + something else: just use long
                let s = signed.unwrap_or(true);
                base = Some(AstType::Long { signed: s });
            }
        } else if let Some(AstType::Char { .. }) = &base {
            base = Some(AstType::Char { signed });
        } else if let Some(AstType::Short { .. }) = &base {
            base = Some(AstType::Short { signed: signed.unwrap_or(true) });
        } else if let Some(AstType::Int { .. }) = &base {
            base = Some(AstType::Int { signed: signed.unwrap_or(true) });
        }

        // C23 `auto x = init;` / GNU `__auto_type x = init;`: `auto` with NO type
        // specifier infers the type from the initializer (sic defaults to C23).
        // `auto int x;` keeps the old storage-class meaning. SIC has its own
        // `auto` inference (storage Auto + implicit int), left as is.
        if self.lang != Lang::Sic && base.is_none() && signed.is_none() && long_count == 0
            && matches!(storage, Some(StorageClass::Auto))
        {
            let mut qt = QualType::new(AstType::Auto);
            qt.qualifiers = quals;
            return Ok((qt, None));
        }
        // `_Complex T` (alone, `_Complex double`, as GCC).
        if complex {
            base = Some(AstType::Complex(Box::new(base.unwrap_or(AstType::Double))));
        }
        // A complex type in anything but a typedef: complex operations may follow.
        if !matches!(storage, Some(StorageClass::Typedef)) && base.as_ref().map_or(false, |b| self.mentions_complex(b)) {
            crate::lower::types::note_complex();
        }
        let ty = base.unwrap_or(AstType::Int { signed: true });
        let mut qt = QualType::new(ty);
        qt.qualifiers = quals;
        qt.storage = storage.clone();

        let mut qt = qt;
        if let AstType::Named(n) = &qt.ty {
            if let Some(a) = self.typedef_aligns.get(n) { qt.qualifiers.push(a.clone()); }
            if self.volatile_typedefs.contains(n) { qt.qualifiers.push(TypeQual::Volatile); }
        }
        Ok((qt, storage))
    }

    /// Whether `t` is or reaches a `_Complex` type (through pointers, arrays,
    /// functions, and typedef names).
    fn mentions_complex(&self, t: &AstType) -> bool {
        match t {
            AstType::Complex(_) => true,
            AstType::Named(n) => self.complex_typedefs.contains(n),
            AstType::Pointer { base, .. } | AstType::Array { base, .. } => self.mentions_complex(&base.ty),
            AstType::Function { ret, params, .. } =>
                self.mentions_complex(&ret.ty) || params.iter().any(|p| self.mentions_complex(&p.ty.ty)),
            _ => false,
        }
    }

    // ─── Struct / union / enum ────────────────────────────────────────────────

    /// Parse a `::`-separated scope path whose first segment is `first` (with the
    /// leading `::` still pending). The last segment is the member; the rest join
    /// with `::` as the scope. Two segments = an enum variant (`Option::Some`);
    /// three or more = a nested namespace / module path (`std::Buffer::Create`).
    fn parse_scope_path(&mut self, first: String, sp: crate::lexer::Span) -> Result<Expr> {
        let mut segs = vec![first];
        // `ns::Map<i64, string>::new`: a generic type made concrete in the path.
        let mut type_args: Option<(usize, Vec<QualType>)> = None;
        loop {
            if self.lang == Lang::Sic && self.at(TokenKind::Lt) && type_args.is_none() && segs.len() > 1 {
                if let Some(args) = self.try_parse_scope_type_args() { type_args = Some((segs.len(), args)); }
            }
            if !self.at(TokenKind::ColonColon) { break; }
            self.advance();
            segs.push(self.expect_member_name()?);
        }
        let variant = segs.pop().unwrap();
        if let Some((n, args)) = type_args {
            if n != segs.len() {
                return Err(CompileError::at(
                    format!("`{}<…>::{}::…`: only a member of the generic type itself can follow its type arguments",
                        segs[..n].join("::"), segs[n..].join("::")),
                    sp.file.clone(), sp.line, sp.col));
            }
            let ty = QualType::new(AstType::Generic { name: segs.join("::"), args });
            self.expr_types.push(ty.clone());
            return Ok(Expr::new(ExprKind::TypeMember { ty, member: variant }, sp));
        }
        let enum_name = segs.join("::");
        Ok(Expr::new(ExprKind::EnumVariant { enum_name, variant }, sp))
    }

    /// One further declarator after a function prototype in the same
    /// declaration: another prototype, or a variable (with an initializer).
    fn parse_more_declarator(&mut self, base_ty: &QualType, storage: &Option<StorageClass>,
                             is_inline: bool, sp: crate::lexer::Span) -> Result<Decl> {
        self.skip_attributes();
        let (name, ty) = self.parse_declarator(base_ty.clone())?;
        self.skip_decl_tail();
        if let AstType::Function { params, variadic, ret } = ty.ty.clone() {
            if self.pending_weak { self.weak_fns.push(name.clone()); }
            self.note_visibility(&name);
            self.take_alias(&name, storage);
            return Ok(Decl::Func {
                name, ret_ty: *ret, params, variadic,
                type_params: Vec::new(), template_src: None,
                body: None, storage: storage.clone(), inline: is_inline, constructor: None, is_async: false, span: sp,
            });
        }
        let init = if self.eat(TokenKind::Eq) { Some(self.parse_initializer()?) } else { None };
        Ok(Decl::Var {
            base_ty: base_ty.clone(),
            declarators: vec![Declarator { name, ty, init, cleanup: None, align: None, align_expr: None, unused: false, section: None, reg: None, span: sp.clone() }],
            weak: self.pending_weak, thread_local: self.pending_thread_local, span: sp,
        })
    }

    /// The run of adjacent string literals starting here holds a wide one.
    fn string_run_is_wide(&self) -> bool {
        let mut i = self.pos;
        while let Some(t) = self.tokens.get(i) {
            match t.kind {
                TokenKind::WideStringLit => return true,
                TokenKind::StringLit => i += 1,
                _ => return false,
            }
        }
        false
    }

    /// Adjacent string literals of which at least one is wide (`L"a" "b"`): one
    /// wide literal of the first wide prefix; a narrow piece contributes its
    /// characters as code units.
    fn parse_wide_string_run(&mut self, sp: crate::lexer::Span) -> Result<Expr> {
        let mut units: Vec<u32> = Vec::new();
        let mut prefix: Option<char> = None;
        let mut narrow: Vec<String> = Vec::new();
        while self.at(TokenKind::StringLit) || self.at(TokenKind::WideStringLit) {
            let t = self.advance().clone();
            if t.kind == TokenKind::WideStringLit {
                let mut chars = t.text.chars();
                let p = chars.next().unwrap_or('L');
                let p = *prefix.get_or_insert(p);
                for piece in std::mem::take(&mut narrow) { push_units(&mut units, &piece, p); }
                let rest: String = chars.collect();
                units.extend(rest.split(',').filter(|h| !h.is_empty())
                    .map(|h| u32::from_str_radix(h, 16).unwrap_or(0)));
            } else if let Some(p) = prefix {
                push_units(&mut units, &t.text, p);
            } else {
                narrow.push(t.text.clone());
            }
        }
        let p = prefix.unwrap_or('L');
        for piece in narrow { push_units(&mut units, &piece, p); }
        Ok(Expr::new(ExprKind::WideStringLit(units, p), sp))
    }

    fn parse_struct_or_union(&mut self, is_union: bool) -> Result<AstType> {
        let sp = self.span();
        self.advance(); // consume 'struct'/'union'
        // Track packed / `order_*` for THIS struct only (sic reordering control).
        self.pending_packed = false;
        self.pending_order = None;
        // A leading `struct __attribute__((aligned(N))) Tag {...}` raises the whole
        // type's alignment. Capture N here, before member parsing clears the slot.
        self.pending_aligned = None;
        self.pending_aligned_expr = None;
        self.skip_attributes();
        let mut type_align = self.pending_aligned.take();
        let mut align_expr = self.pending_aligned_expr.take();

        let name = if self.at(TokenKind::Ident) || self.at(TokenKind::TypeName) {
            Some(self.advance().text.clone())
        } else {
            None
        };
        // Attributes may also sit between the tag and the body:
        // `struct Tag __attribute__((aligned(N))) {...}`.
        self.pending_aligned = None;
        self.skip_attributes();
        type_align = type_align.or(self.pending_aligned.take());
        align_expr = align_expr.or(self.pending_aligned_expr.take());
        // The type's own `packed`, kept apart from the members' (a member's
        // attribute or a nested definition sets and resets the shared flag).
        let mut packed = std::mem::take(&mut self.pending_packed);
        // `#pragma pack` in force at the definition.
        let mut pack = None;
        if self.at(TokenKind::LBrace) {
            if self.peek().pack != 0 { pack = Some(self.peek().pack as u32); }
        }

        let mut methods: Vec<StructMethod> = Vec::new();
        let fields = if self.at(TokenKind::LBrace) {
            // sic: the tag is a bare type name inside its own body too, so a
            // self-referential member `Node *next;` names the struct (it parsed
            // as an implicit-int `int *next`).
            if self.lang == Lang::Sic {
                if let Some(n) = &name { self.typedefs.insert(n.clone()); }
            }
            self.advance();
            let mut fields = Vec::new();
            while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
                let before = self.pos;
                // An empty member declaration (GNU C: a stray `;`, as Linux's
                // `seqcount_t seqcount; __SEQ_LOCK(...);` leaves when the lock
                // member compiles away) declares nothing.
                if self.at(TokenKind::Semi) { self.advance(); continue; }
                // sic member functions (sic.md §"Memory safety"): a constructor
                // `S()`, destructor `~S()`, or method `Ret m(S* self){…}` in the
                // body. C structs never have these.
                if !is_union && self.lang == Lang::Sic {
                    if let Some(m) = self.try_parse_struct_method(name.as_deref())? {
                        methods.push(m);
                        continue;
                    }
                }
                fields.extend(self.parse_struct_field()?);
                if !self.at(TokenKind::RBrace) { self.expect_semi("the member declaration")?; } // gcc: last member may omit it (warning)
                // Safety: never spin (and allocate unboundedly) if some construct
                // failed to consume any tokens.
                if self.pos == before {
                    return Err(CompileError::at(
                        "unexpected token in struct/union member",
                        self.span().file.clone(), self.span().line, self.span().col,
                    ));
                }
            }
            self.expect(TokenKind::RBrace)?;
            // sic has no overloading: a second one silently replaced the first.
            for (i, m) in methods.iter().enumerate() {
                if let Some(first) = methods[..i].iter().find(|p| p.kind == m.kind && p.name == m.name) {
                    let what = match m.kind {
                        MethodKind::Ctor => "constructor".to_string(),
                        MethodKind::Dtor => "destructor".to_string(),
                        MethodKind::Method => format!("method `{}`", m.name),
                    };
                    return Err(CompileError::at(
                        format!("a second {} (the first is at line {}): a struct has no overloads", what, first.span.line),
                        m.span.file.clone(), m.span.line, m.span.col));
                }
            }
            if methods.iter().any(|m| m.kind == MethodKind::Dtor) {
                let count = QualType::new(AstType::Long { signed: false });
                fields.push(FieldDecl { name: Some(crate::ast::STRUCT_RC_FIELD.to_string()),
                    ty: QualType::new(AstType::Pointer { base: Box::new(count), quals: vec![] }),
                    bit_width: None, align: None, align_expr: None, packed: false, span: self.span() });
            }
            // Trailing `struct T {...} __attribute__((packed/__order__/aligned))`;
            // an alignment there raises the type's (Linux's struct page
            // `} _struct_page_alignment;`).
            self.pending_packed = false;
            self.pending_aligned_expr = None;
            self.skip_attributes();
            if let Some(n) = self.pending_aligned.take() {
                type_align = Some(type_align.unwrap_or(0).max(n));
            }
            align_expr = self.pending_aligned_expr.take().or(align_expr);
            packed |= std::mem::take(&mut self.pending_packed);
            Some(fields)
        } else {
            None
        };
        // `packed` pins the C layout (declaration order) and wins over any
        // `order_*` attribute; otherwise use the requested mode, or `Default`
        // (follow the global `-fstruct-order`) when none was given.
        let order = if packed {
            crate::ast::StructOrder::C
        } else {
            self.pending_order.take().unwrap_or(crate::ast::StructOrder::Default)
        };

        // sic (C++-style): a `struct`/`union` *definition* also makes its tag usable
        // as a bare type name (`BufferData *p`, not just `struct BufferData *p`), so
        // register it. C keeps tags and typedefs in separate namespaces, so this is
        // sic-only; a body is required. (A forward declaration `struct X;` names a
        // type too: `scan_type_names` and `forward_structs`.)
        if self.lang == Lang::Sic && fields.is_some() {
            if let Some(n) = &name { self.typedefs.insert(n.clone()); }
        }

        let private = std::mem::take(&mut self.pending_private);
        if is_union {
            Ok(AstType::Union(UnionDef { name, pack, fields, align: type_align, align_expr, packed, private, span: sp }))
        } else {
            Ok(AstType::Struct(StructDef { name, pack, fields, align: type_align, align_expr, packed, order, methods, private, span: sp }))
        }
    }

    /// sic (sic.md §"Memory safety"): try to parse a struct member function at the
    /// current position — a destructor `~S(){…}`, constructor `S(){…}`, or method
    /// `Ret m(S* self){…}`. Returns `None` (leaving the position untouched) when the
    /// member is an ordinary field, so the caller falls back to `parse_struct_field`.
    fn try_parse_struct_method(&mut self, struct_name: Option<&str>) -> Result<Option<StructMethod>> {
        let sp = self.span();
        // Destructor: `~S() { … }`.
        if self.at(TokenKind::Tilde) {
            self.advance();
            let name = self.expect_name()?;
            // A destructor must name its own struct: `~S()` in `struct S`.
            if let Some(sn) = struct_name {
                if name != sn {
                    return Err(CompileError::at(
                        format!("destructor '~{}' does not match its struct '{}' (did you mean '~{}'?)", name, sn, sn),
                        sp.file.clone(), sp.line, sp.col));
                }
            }
            let (params, variadic) = self.parse_params()?;
            self.skip_attributes();
            let body = self.parse_compound_stmt_as_stmts()?;
            self.eat(TokenKind::Semi);
            return Ok(Some(StructMethod { kind: MethodKind::Dtor, name, ret_ty: QualType::new(AstType::Void), params, variadic, body, is_async: false, noinline: false, always_inline: false, span: sp }));
        }
        let start = self.pos;
        // Speculatively parsing a ctor/method rewinds `pos` on failure, but parsing a
        // type can *mutate* tokens in place (`eat_generic_gt` splits `>>`→`>`), which
        // a `pos`-only rewind wouldn't undo — corrupting a later re-parse of a nested
        // generic field type (`weak<list<int>>`). Snapshot the tokens too.
        let toks_save = self.tokens.clone();
        // Constructor: `S( … ) { … }` — a bare struct-name followed by `(`.
        if let Some(sname) = struct_name {
            if (self.at(TokenKind::Ident) || self.at(TokenKind::TypeName)) && self.peek().text == sname {
                let save = self.pos;
                self.advance(); // the name
                if self.at(TokenKind::LParen) {
                    let (params, variadic) = self.parse_params()?;
                    if self.at(TokenKind::LBrace) {
                        self.skip_attributes();
                        let body = self.parse_compound_stmt_as_stmts()?;
                        self.eat(TokenKind::Semi);
                        return Ok(Some(StructMethod { kind: MethodKind::Ctor, name: sname.to_string(), ret_ty: QualType::new(AstType::Void), params, variadic, body, is_async: false, noinline: false, always_inline: false, span: sp }));
                    }
                }
                self.pos = save; // not a constructor — rewind
                self.tokens = toks_save.clone();
            }
        }
        // Method: `Ret name( … ) { … }`. Parse a full declarator; if it is a
        // function declarator immediately followed by a `{`, it is a method body.
        // `async Ret name(…) { … }` (sic.md §"Async").
        let is_async = self.lang == Lang::Sic && self.at(TokenKind::Ident) && self.peek().text == "async"
            && self.tokens.get(self.pos + 1).is_some_and(|t| !matches!(t.kind,
                TokenKind::Semi | TokenKind::Comma | TokenKind::LBracket | TokenKind::Colon | TokenKind::Eq));
        if is_async { self.advance(); }
        let parsed = (|| -> Result<Option<StructMethod>> {
            self.kw_names = self.lang == Lang::Sic;
            let (base_ty, _) = match self.parse_decl_specifiers() {
                Ok(v) => v,
                Err(e) => { self.kw_names = false; return Err(e); }
            };
            self.kw_names = self.lang == Lang::Sic;
            let r = self.parse_declarator(base_ty);
            self.kw_names = false;
            let (name, ty) = r?;
            if let AstType::Function { params, variadic, ret } = ty.ty {
                if self.at(TokenKind::LBrace) {
                    self.skip_attributes();
                    let body = self.parse_compound_stmt_as_stmts()?;
                    self.eat(TokenKind::Semi);
                    // The attributes before the method (`__attribute__((noinline))
                    // void m(S *self)`) are its own.
                    let noinline = std::mem::take(&mut self.pending_noinline);
                    let always_inline = std::mem::take(&mut self.pending_always_inline);
                    return Ok(Some(StructMethod { kind: MethodKind::Method, name, ret_ty: *ret, params, variadic, body, is_async, noinline, always_inline, span: sp.clone() }));
                }
            }
            Ok(None)
        })();
        match parsed {
            Ok(Some(m)) => Ok(Some(m)),
            _ => { self.pos = start; self.tokens = toks_save; Ok(None) }  // field: rewind for parse_struct_field
        }
    }

    /// `_Static_assert ( constant-expression [, string-literal] ) ;`
    fn parse_static_assert(&mut self) -> Result<Decl> {
        let d = self.parse_static_assert_no_semi()?;
        self.expect_semi("the static assertion")?;
        Ok(d)
    }

    /// A static assertion without its `;` (a struct member's is the member
    /// list's to consume).
    fn parse_static_assert_no_semi(&mut self) -> Result<Decl> {
        let sp = self.span();
        self.expect(TokenKind::StaticAssert)?;
        self.expect(TokenKind::LParen)?;
        let cond = self.parse_constant_expr()?;
        let mut msg = None;
        if self.eat(TokenKind::Comma) {
            let mut text = String::new();
            while self.at(TokenKind::StringLit) { text.push_str(&self.advance().text); }
            msg = Some(text);
        }
        self.expect(TokenKind::RParen)?;
        Ok(Decl::StaticAssert { cond, msg, span: sp })
    }

    /// An expression that must be a constant before the fold pass runs: it is in a
    /// type, or checked as it is parsed.
    fn parse_constant_expr(&mut self) -> Result<Expr> {
        let mut e = self.parse_assign_expr()?;
        if self.lang == Lang::Sic { crate::ast::fold::fold_strings(&mut e); }
        Ok(e)
    }

    fn parse_struct_field(&mut self) -> Result<Vec<FieldDecl>> {
        let sp = self.span();
        // A static assertion among the members is checked at file scope once
        // the enclosing declaration is done.
        if self.at(TokenKind::StaticAssert) {
            let d = self.parse_static_assert_no_semi()?;
            self.pending_decls.push(d);
            return Ok(Vec::new());
        }
        // Clear any `aligned(N)` left over from a preceding declaration (a file-
        // scope `int g __attribute__((aligned(64)))`, a typedef, etc.) so it can't
        // leak onto this member and corrupt an unrelated struct's layout.
        self.pending_aligned = None;
        self.pending_aligned_expr = None;
        self.pending_packed = false;
        let (base_ty, _) = self.parse_decl_specifiers()?;
        let mut fields = Vec::new();

        if self.at(TokenKind::Semi) {
            // Anonymous struct/union member
            fields.push(FieldDecl { name: None, ty: base_ty, bit_width: None, align: None, align_expr: None, packed: false, span: sp });
            return Ok(fields);
        }

        // A member's `packed` before the declarators applies to all of them;
        // one after a declarator, to that member.
        let group_packed = std::mem::take(&mut self.pending_packed);
        loop {
            // Alignment may be attached to the base type (before the declarator,
            // applying to every declarator in the group) or trail an individual
            // member; capture both. `parse_declarator` runs `skip_attributes`
            // for the trailing form.
            let alignas = base_ty.qualifiers.iter().find_map(|q| match q { TypeQual::Align(n) => Some(*n), _ => None });
            let group_align = self.pending_aligned.take().max(alignas);
            let group_align_expr = self.pending_aligned_expr.take();
            let (name, ty) = self.parse_declarator(base_ty.clone())?;
            let bit_width = if self.eat(TokenKind::Colon) {
                Some(Box::new(self.parse_constant_expr()?))
            } else {
                None
            };
            // Trailing field attribute, e.g. `int x __attribute__((aligned(8)));`.
            self.skip_attributes();
            let align = self.pending_aligned.take().max(group_align);
            let align_expr = self.pending_aligned_expr.take().or_else(|| group_align_expr.clone());
            let packed = std::mem::take(&mut self.pending_packed) || group_packed;
            fields.push(FieldDecl { name: Some(name), ty, bit_width, align, align_expr, packed, span: sp.clone() });
            if !self.eat(TokenKind::Comma) { break; }
        }
        Ok(fields)
    }

    /// Parse a type-name (abstract declarator), e.g. the `int`/`char*`/`string`
    /// inside a sic enum variant payload `Name<T>` / `Name(T)`.
    /// Parse a `fixed<...>` dimension — a small non-negative integer literal.
    fn parse_fixed_dim(&mut self) -> Result<u32> {
        if self.at(TokenKind::IntLit) {
            let t = self.advance().text.clone();
            let digits = t.trim_end_matches(|c| matches!(c, 'u'|'U'|'l'|'L'));
            return digits.parse::<u32>().map_err(|_| CompileError::at(
                format!("invalid fixed-point precision '{}'", t),
                self.span().file.clone(), self.span().line, self.span().col));
        }
        Err(CompileError::at(
            "expected an integer precision in `fixed<...>`".to_string(),
            self.span().file.clone(), self.span().line, self.span().col))
    }

    fn parse_type_name(&mut self) -> Result<QualType> {
        let (base, _) = self.parse_decl_specifiers()?;
        let (_, ty) = self.parse_declarator(base)?;
        Ok(ty)
    }

    /// Parse one function-call argument, recognizing a sic named argument
    /// `name = value` (sic.md §"Named parameters"): an identifier immediately
    /// followed by a single `=` (never `==`). To pass an assignment expression as an
    /// argument instead, parenthesize it — `f((a = b))`.
    fn parse_call_arg(&mut self) -> Result<Expr> {
        // The name may be a plain identifier or a language keyword whose lexeme is a
        // valid identifier (`else = 42`) — useful for a `va_dict` sink, where the
        // name is arbitrary. It must be immediately followed by a single `=`.
        if self.lang == Lang::Sic
            && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::Eq)
        {
            let tok = self.peek();
            let is_name = matches!(tok.kind, TokenKind::Ident | TokenKind::TypeName)
                || (!tok.text.is_empty()
                    && tok.text.chars().next().map_or(false, |c| c.is_ascii_alphabetic() || c == '_')
                    && tok.text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
            if is_name {
                let sp = self.span();
                let name = self.advance().text.clone();
                self.advance(); // `=`
                let value = self.parse_assign_expr()?;
                return Ok(Expr::new(ExprKind::NamedArg { name, value: Box::new(value) }, sp));
            }
        }
        self.parse_assign_expr()
    }

    /// sic generic functions (sic.md §"Generics"): try to parse a turbofish type
    /// argument list `<T, U>` that is immediately followed by a `(` call. Positioned
    /// at the `<`. Returns the type arguments and leaves the cursor at the `(` on
    /// success; on any mismatch it fully restores the cursor and returns `None`, so
    /// an ordinary comparison chain (`a < b > (c)`) is never consumed as a turbofish.
    fn try_parse_turbofish(&mut self) -> Option<Vec<QualType>> {
        let save = self.pos;
        self.eat(TokenKind::Lt);
        let mut args = Vec::new();
        loop {
            // The first token of each argument must actually begin a type; otherwise
            // this `<` is the less-than operator.
            if !self.starts_decl_specifier() { self.pos = save; return None; }
            match self.parse_type_name() {
                Ok(t) => args.push(t),
                Err(_) => { self.pos = save; return None; }
            }
            if self.eat(TokenKind::Comma) { continue; }
            break;
        }
        if args.is_empty() || !self.eat(TokenKind::Gt) || !self.at(TokenKind::LParen) {
            self.pos = save;
            return None;
        }
        Some(args)
    }

    /// After reading a type name, parse a generic-enum instantiation `Name<A, …>`
    /// (sic.md §"Match") — e.g. `Option<int>`. A non-generic name stays `Named`.
    /// Consume the closing `>` of a generic type-argument list, splitting a `>>`
    /// (lexed as a single shift token) so nested generics like `dict<K, list<V>>`
    /// close correctly (the C++ `>>` problem). A `>>` is rewritten in place to a
    /// single `>` — one level consumes one `>`, leaving the other for the enclosing
    /// level (works for any nesting depth).
    fn eat_generic_gt(&mut self) -> Result<()> {
        if self.eat(TokenKind::Gt) {
            return Ok(());
        }
        if self.peek_kind() == TokenKind::Shr {
            self.tokens[self.pos].kind = TokenKind::Gt;
            self.tokens[self.pos].text = ">".to_string();
            return Ok(());
        }
        // `>>>` (the rotate-right operator) closes three generic levels: peel one `>`
        // off, leaving `>>` for the enclosing levels.
        if self.peek_kind() == TokenKind::RotR {
            self.tokens[self.pos].kind = TokenKind::Shr;
            self.tokens[self.pos].text = ">>".to_string();
            return Ok(());
        }
        self.expect(TokenKind::Gt).map(|_| ())
    }

    /// `<A, B, …>` type arguments (at the `<`).
    fn parse_generic_args(&mut self) -> Result<Vec<QualType>> {
        self.expect(TokenKind::Lt)?;
        let mut args = Vec::new();
        while !self.at(TokenKind::Gt) && !self.at(TokenKind::Shr) && !self.at(TokenKind::RotR) && !self.at(TokenKind::Eof) {
            args.push(self.parse_type_name()?);
            if !self.eat(TokenKind::Comma) { break; }
        }
        self.eat_generic_gt()?;
        Ok(args)
    }

    /// At `<`: `<types…>` directly followed by `::` — the type arguments of a
    /// generic type in a scope path (`ns::Map<i64, string>::new`). Restores the
    /// position (and tokens) when it is not.
    fn try_parse_scope_type_args(&mut self) -> Option<Vec<QualType>> {
        let save = self.pos;
        let toks = self.tokens.clone();
        self.advance(); // `<`
        let mut args = Vec::new();
        loop {
            if !self.starts_decl_specifier() { break; }
            match self.parse_type_name() {
                Ok(t) => args.push(t),
                Err(_) => break,
            }
            if self.eat(TokenKind::Comma) { continue; }
            if self.eat_generic_gt().is_ok() && self.at(TokenKind::ColonColon) && !args.is_empty() {
                return Some(args);
            }
            break;
        }
        self.pos = save;
        self.tokens = toks;
        None
    }

    fn maybe_generic_type(&mut self, name: String) -> Result<AstType> {
        // sic built-in `dict<K,V>` (sic.md §"Dict") parses its type arguments like a
        // generic enum; plain `dict` (no `<`) stays `Named("dict")` = `dict<any,any>`.
        let is_generic = self.generic_enums.contains(&name) || name == "dict" || name == "Task" || name == "set" || name == "list";
        if self.lang == Lang::Sic && is_generic && self.at(TokenKind::Lt) {
            self.advance(); // `<`
            let mut args = Vec::new();
            while !self.at(TokenKind::Gt) && !self.at(TokenKind::Shr) && !self.at(TokenKind::RotR) && !self.at(TokenKind::Eof) {
                args.push(self.parse_type_name()?);
                if !self.eat(TokenKind::Comma) { break; }
            }
            self.eat_generic_gt()?;
            return Ok(AstType::Generic { name, args });
        }
        // Only forward-declared: the tag `struct X`, incomplete (an opaque type).
        if self.lang == Lang::Sic && self.forward_structs.contains(&name) {
            return Ok(AstType::Struct(StructDef { name: Some(name), pack: None, fields: None, align: None,
                align_expr: None, packed: false, order: crate::ast::StructOrder::Default, methods: Vec::new(),
                private: false, span: self.span() }));
        }
        Ok(AstType::Named(name))
    }

    fn parse_enum(&mut self) -> Result<AstType> {
        let sp = self.span();
        self.advance(); // 'enum'
        // `enum __attribute__((packed)) { ... }` — a packed enum uses the smallest
        // integer type that fits its enumerators (1 byte for small values), which
        // affects the size/layout of any struct containing it (QEMU's FloatClass /
        // FloatParts128 in softfloat).
        self.pending_packed = false;
        self.skip_attributes();
        let name = if self.at(TokenKind::Ident) || self.at(TokenKind::TypeName) {
            Some(self.advance().text.clone())
        } else {
            None
        };
        // sic generic enum (sic.md §"Match"): `enum Option<T> { … }` — parse the
        // type-parameter list. Their names are ordinary identifiers usable as types
        // inside the variant payloads.
        let mut type_params = Vec::new();
        if self.lang == Lang::Sic && self.at(TokenKind::Lt) {
            self.advance(); // `<`
            while !self.at(TokenKind::Gt) && !self.at(TokenKind::Eof) {
                let p = self.expect_name()?;
                self.typedefs.insert(p.clone()); // a type-param spells a type
                type_params.push(p);
                if !self.eat(TokenKind::Comma) { break; }
            }
            self.expect(TokenKind::Gt)?;
        }
        self.skip_attributes();
        let variants = if self.at(TokenKind::LBrace) {
            self.advance();
            let mut vs = Vec::new();
            while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
                let vsp = self.span();
                let vname = self.expect_name()?;
                // sic tagged-enum payload (sic.md §"Match"): `Name<T>` or `Name(T)`
                // attaches a value type to the variant. C enumerators have neither.
                let payload = if self.lang == Lang::Sic && self.at(TokenKind::Lt) {
                    self.advance();
                    let ty = self.parse_type_name()?;
                    self.eat_generic_gt()?;   // `Some<list<int>>`
                    Some(ty)
                } else if self.lang == Lang::Sic && self.at(TokenKind::LParen) {
                    self.advance();
                    let ty = self.parse_type_name()?;
                    self.expect(TokenKind::RParen)?;
                    Some(ty)
                } else {
                    None
                };
                // Enumerator attributes (`NAME __attribute__((...)) = val`), e.g.
                // glib's `GLIB_AVAILABLE_ENUMERATOR_IN_*` deprecation markers.
                self.skip_attributes();
                let value = if self.eat(TokenKind::Eq) { Some(Box::new(self.parse_constant_expr()?)) } else { None };
                vs.push(EnumVariant { name: vname, value, payload, span: vsp });
                if !self.eat(TokenKind::Comma) { break; }
            }
            self.expect(TokenKind::RBrace)?;
            // A trailing attribute (`enum E { … } __packed;`) applies to the enum.
            if self.at(TokenKind::Attribute) { self.skip_attributes(); }
            Some(vs)
        } else {
            None
        };
        // sic tagged enum (sic.md §"Match"): register the name as a type so it can
        // be used bare (`Option a;`) like Rust, not only as `enum Option a;`.
        if self.lang == Lang::Sic {
            if let (Some(n), Some(_)) = (&name, &variants) {
                // Any named enum's tag is usable as a bare type name (`OpenMode m`,
                // not only `enum OpenMode m`) — tagged and plain C enums alike.
                self.typedefs.insert(n.clone());
                // A generic enum name is remembered so `Option<int>` in a later type
                // position parses as an instantiation rather than a `<` comparison.
                if !type_params.is_empty() {
                    self.generic_enums.insert(n.clone());
                }
            }
        }
        let private = std::mem::take(&mut self.pending_private);
        Ok(AstType::Enum(EnumDef { name, variants, packed: self.pending_packed, type_params, private, span: sp }))
    }

    /// sic bitfield (sic.md §"Bitfields"): `bitfield Name { A, B, _, C }`. Each
    /// listed member `i` implicitly has value `1 << i`; a `_` placeholder skips
    /// that bit position (leaving `1 << i` undefined) but still advances the
    /// index, so a later member keeps its higher power of two.
    fn parse_bitfield(&mut self) -> Result<AstType> {
        let sp = self.span();
        self.advance(); // 'bitfield'
        self.skip_attributes();
        let name = self.expect_name()?;
        self.skip_attributes();
        self.expect(TokenKind::LBrace)?;
        let mut members = Vec::new();
        while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
            // `_` is a hole: it occupies a bit position without naming a flag.
            let m = if self.at(TokenKind::Ident) && self.peek().text == "_" {
                self.advance();
                "_".to_string()
            } else {
                self.expect_name()?
            };
            members.push(m);
            if !self.eat(TokenKind::Comma) { break; }
        }
        self.expect(TokenKind::RBrace)?;
        // Register the name as a type so `Data a;` parses (like a tagged enum).
        self.typedefs.insert(name.clone());
        let private = std::mem::take(&mut self.pending_private);
        Ok(AstType::Bitfield(BitfieldDef { name, members, private, span: sp }))
    }

    // ─── Declarators ──────────────────────────────────────────────────────────

    /// With the current token at `(`, decide whether it opens a *grouped
    /// declarator* `( declarator )` rather than a function parameter list.
    /// A grouped declarator's first inner token is `*`, another `(`, or an
    /// identifier that is a declarator name (not a typedef/type). A `(` that is
    /// immediately followed by a type, `)`, or `void` is a function suffix and
    /// is handled by `parse_declarator_suffix` instead.
    fn grouped_declarator_ahead(&self) -> bool {
        // Attributes may open the group: `int (__attribute__((ms_abi)) *f)(void)`.
        let mut i = self.pos + 1;
        while self.tokens.get(i).map(|t| t.kind) == Some(TokenKind::Attribute) {
            i += 1;
            let mut depth = 0;
            while let Some(t) = self.tokens.get(i) {
                match t.kind {
                    TokenKind::LParen => depth += 1,
                    TokenKind::RParen => depth -= 1,
                    _ => {}
                }
                i += 1;
                if depth == 0 { break; }
            }
        }
        let next = &self.tokens[i.min(self.tokens.len() - 1)];
        match next.kind {
            TokenKind::Star | TokenKind::LParen | TokenKind::LBracket => true,
            TokenKind::Ident => !self.typedefs.contains(next.text.as_str()),
            _ => false,
        }
    }

    /// Parse a declarator, returning (name, fully-qualified type).
    /// sic generic functions (sic.md §"Generics"): consume a `<T, U>` type-parameter
    /// list (positioned at the opening `<`) and return the parameter names.
    fn parse_type_param_list(&mut self) -> Vec<String> {
        let mut names = Vec::new();
        self.eat(TokenKind::Lt);
        loop {
            if self.at(TokenKind::Ident) || self.at(TokenKind::TypeName) {
                names.push(self.advance().text.clone());
            } else { break; }
            if !self.eat(TokenKind::Comma) { break; }
        }
        self.eat(TokenKind::Gt);
        names
    }

    fn parse_declarator(&mut self, base: QualType) -> Result<(String, QualType)> {
        // Collect pointer levels and apply them to the base type immediately (forward order).
        // This ensures T *f(params) produces Function{ret:Pointer(T), params} rather than
        // Pointer(Function{ret:T, params}), matching C's right-left declarator rule where
        // postfix () and [] bind tighter than prefix *.
        let mut new_base = base;
        while self.eat(TokenKind::Star) {
            let mut pq = Vec::new();
            loop {
                match self.peek_kind() {
                    TokenKind::Const    => { pq.push(TypeQual::Const);    self.advance(); }
                    TokenKind::Volatile => { pq.push(TypeQual::Volatile); self.advance(); }
                    TokenKind::Restrict => { pq.push(TypeQual::Restrict); self.advance(); }
                    // `int * __attribute__((...)) p` — pointer attribute.
                    TokenKind::Attribute => {
                        self.skip_attributes();
                        self.decl_ms_abi |= std::mem::take(&mut self.pending_ms_abi);
                    }
                    _ => break,
                }
            }
            new_base = QualType {
                ty: AstType::Pointer { base: Box::new(new_base), quals: pq },
                qualifiers: vec![],
                storage: None,
            };
        }

        self.skip_attributes();
        self.decl_ms_abi |= std::mem::take(&mut self.pending_ms_abi);

        // sic: a keyword followed by `(` names a function when it is a member —
        // of a namespace or module (`ns::new(…)`, `m::default(…)`) or a struct
        // (`a.union(b)`) — always reached qualified, so bare it stays the
        // keyword. At file scope `new` is only the allocation keyword.
        let kw_ok = std::mem::replace(&mut self.kw_names, false);
        if self.lang == Lang::Sic && is_kw_word(self.peek())
            && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::LParen)
            && (kw_ok || self.peek_kind() != TokenKind::TypeName)
            && self.peek().span.file.as_deref().map_or(true, |f| f.ends_with(".sic"))
        {
            if !kw_ok {
                let t = self.peek().clone();
                return Err(CompileError::at(
                    format!("`{0}` is a keyword: a function named `{0}` must be declared in a namespace \
                     (`namespace n {{ … {0}(…) … }}`) and called as `n::{0}(…)`", t.text),
                    t.span.file.clone(), t.span.line, t.span.col));
            }
            let name = self.advance().text.clone();
            let ty = self.parse_declarator_suffix(new_base)?;
            return Ok((name, ty));
        }

        // Direct declarator: name, grouped, or abstract
        if self.at(TokenKind::Ident) || self.at(TokenKind::TypeName) {
            // sic: a built-in type word (`fixed`, `string`, `i32`, `any`, …) cannot
            // name a variable/parameter/function — every later use of the name
            // resolves to the TYPE, so `i32 fixed = n - 1;` silently compiled into
            // a garbage value. (The contextual words `list`/`set`/`Fn`/`weak` are
            // already plain identifiers here unless followed by `<`.)
            if self.lang == Lang::Sic && self.at(TokenKind::TypeName)
                && matches!(self.peek().text.as_str(),
                    "i8" | "i16" | "i32" | "i64" | "i128" | "u8" | "u16" | "u32" | "u64" | "u128"
                    | "f32" | "f64" | "f80" | "f128" | "isize" | "usize"
                    | "string" | "bigint" | "fixed" | "any" | "u8char"
                    | "dict" | "va_dict" | "va_array")
                // Only in SIC sources: a C header `#include`d from SIC is still C,
                // where these are ordinary names (SDL3: `wchar_t *string`).
                && self.peek().span.file.as_deref().map_or(true, |f| f.ends_with(".sic"))
            {
                let t = self.peek().clone();
                return Err(CompileError::at(
                    format!("`{}` is a built-in type name and cannot be used as a declaration name", t.text),
                    t.span.file.clone(), t.span.line, t.span.col));
            }
            let name = self.advance().text.clone();
            // sic generic functions (sic.md §"Generics"): a `<T, U>` type-parameter
            // list between the function name and its `(` parameter list. Captured
            // into `pending_type_params` and consumed when the `Decl::Func` is built.
            if self.lang == Lang::Sic && self.at(TokenKind::Lt) && self.generic_fns.contains(&name) {
                self.pending_type_params = self.parse_type_param_list();
            }
            let ty = self.parse_declarator_suffix(new_base)?;
            return Ok((name, ty));
        } else if self.at(TokenKind::LParen) && self.grouped_declarator_ahead() {
            // Grouped declarator: `( declarator )` followed by array/function
            // suffixes. Handles arbitrary nesting, e.g. a function pointer that
            // returns a function pointer: `void (*(*f)(A))(B)`.
            //
            // The C rule is that the trailing suffixes apply to `new_base`
            // *first*, then the inner declarator wraps that. We parse the inner
            // declarator against a fresh sentinel leaf, then splice the suffixed
            // base into the sentinel's place.
            let sentinel = format!("\0decl{}", self.pos);
            self.advance(); // (
            self.skip_attributes();
            self.decl_ms_abi |= std::mem::take(&mut self.pending_ms_abi);
            let sent_qt = QualType::new(AstType::Named(sentinel.clone()));
            let (name, inner_ty) = self.parse_declarator(sent_qt)?;
            self.expect(TokenKind::RParen)?;
            let outer_base = self.parse_declarator_suffix(new_base)?;
            let ty = subst_sentinel(inner_ty, &sentinel, &outer_base);
            return Ok((name, ty));
        }

        // Abstract declarator (no name)
        let ty = self.parse_declarator_suffix(new_base)?;
        Ok((String::new(), ty))
    }

    fn parse_declarator_suffix(&mut self, mut ty: QualType) -> Result<QualType> {
        // Postfix declarator operators bind left-to-right: the *leftmost* suffix
        // is the *outermost* type constructor. E.g. `int a[2][3]` is "array-2 of
        // array-3 of int", so `[2]` must wrap `[3]`. Collect the whole suffix run
        // in source order, then apply it inside-out (last suffix innermost).
        enum Suffix { Array(Option<Box<Expr>>), Func(Vec<Param>, bool) }
        let mut suffixes = Vec::new();
        loop {
            match self.peek_kind() {
                TokenKind::LBracket => {
                    self.advance();
                    // C99 array-parameter qualifiers inside the brackets:
                    // `arr[static N]`, `arr[const]`, `arr[restrict]` (glibc's
                    // `__restrict_arr`), `arr[*]` (unspecified VLA).
                    loop {
                        match self.peek_kind() {
                            TokenKind::Static | TokenKind::Const
                            | TokenKind::Volatile | TokenKind::Restrict => { self.advance(); }
                            _ => break,
                        }
                    }
                    let size = if self.at(TokenKind::RBracket) {
                        None
                    } else if self.at(TokenKind::Star)
                        && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::RBracket)
                    {
                        self.advance(); // `[*]`
                        None
                    } else {
                        Some(Box::new(self.parse_constant_expr()?))
                    };
                    self.expect(TokenKind::RBracket)?;
                    suffixes.push(Suffix::Array(size));
                }
                TokenKind::LParen => {
                    // The parameters' declarators are their own.
                    let ms = std::mem::take(&mut self.decl_ms_abi);
                    let r = self.parse_params();
                    self.decl_ms_abi = ms;
                    let (params, variadic) = r?;
                    suffixes.push(Suffix::Func(params, variadic));
                }
                _ => break,
            }
        }
        for suf in suffixes.into_iter().rev() {
            ty = match suf {
                Suffix::Array(size) => QualType::new(AstType::Array { base: Box::new(ty), size, vector: false }),
                Suffix::Func(params, variadic) => {
                    // `ms_abi` given inside the declarator (`(__efiapi *f)(…)`),
                    // or among the specifiers (on the result type here): this
                    // function's.
                    let ms = std::mem::take(&mut self.decl_ms_abi) | take_ms_abi(&mut ty);
                    let mut q = QualType::new(AstType::Function { ret: Box::new(ty), params, variadic });
                    if ms { q.qualifiers.push(TypeQual::MsAbi); }
                    q
                }
            };
        }
        Ok(ty)
    }

    fn parse_params(&mut self) -> Result<(Vec<Param>, bool)> {
        self.kw_names = false;
        self.expect(TokenKind::LParen)?;
        let mut params = Vec::new();
        let mut variadic = false;
        let mut seen_default = false;
        let mut seen_va = false;

        if self.eat(TokenKind::RParen) { return Ok((params, variadic)); }

        // (void) means no params
        if self.at(TokenKind::Void) {
            // peek ahead — if next is ')' then it's `(void)`
            let save = self.pos;
            self.advance();
            if self.eat(TokenKind::RParen) { return Ok((params, false)); }
            self.pos = save;
        }

        loop {
            if self.at(TokenKind::Ellipsis) {
                self.advance();
                variadic = true;
                break;
            }
            let psp = self.span();
            // `Name *p` / `Name p` where `Name` is no type: if the parameter fails
            // to parse, say "unknown type name" instead of "expected RParen but got
            // Star" (only on failure, so builtin type identifiers still work).
            let first = self.peek().clone();
            let looks_typed = first.kind == TokenKind::Ident
                && matches!(self.tokens.get(self.pos + 1).map(|t| t.kind), Some(TokenKind::Star) | Some(TokenKind::Ident));
            let parsed = self.parse_decl_specifiers()
                .and_then(|(base_ty, _)| self.parse_declarator(base_ty))
                .and_then(|r| if looks_typed && !self.at(TokenKind::Comma) && !self.at(TokenKind::RParen)
                    && !self.at(TokenKind::Eq) && !self.at(TokenKind::Attribute) && !self.at(TokenKind::Ellipsis)
                    { Err(CompileError::new("")) } else { Ok(r) });
            let (name, ty) = match parsed {
                Ok(r) => r,
                Err(e) if looks_typed => {
                    let hint = if self.lang == Lang::Sic {
                        " (a type from an imported module is named with its module path, e.g. `mod::Type`)"
                    } else { "" };
                    let _ = e;
                    return Err(CompileError::at(
                        format!("unknown type name '{}'{}", first.text, hint),
                        first.span.file.clone(), first.span.line, first.span.col));
                }
                Err(e) => return Err(e),
            };
            let mut ty = ty;
            if let AstType::Named(n) = &ty.ty {
                if let Some(elem) = self.array_typedefs.get(n) {
                    ty.ty = AstType::Pointer { base: Box::new(elem.clone()), quals: Vec::new() };
                }
            }
            typeof_earlier_param(&mut ty, &params);
            if !name.is_empty() { self.check_not_macro(&name, &first.span)?; }
            // Parameter attribute, e.g. `f(const T *cfg __attribute__((unused)))`.
            self.skip_attributes();
            // sic default argument (sic.md §"Default parameters"): `int b = 5`. The
            // default is a single assignment-expression (no top-level comma, which
            // separates parameters).
            let default = if self.lang == Lang::Sic && self.eat(TokenKind::Eq) {
                Some(self.parse_assign_expr()?)
            } else { None };
            // Parameter order must be [required] [defaulted] [va_array/va_dict]:
            //   * a `va_array`/`va_dict` sink may follow defaults (it collects the
            //     rest), but a default may not follow it;
            //   * a required (non-default, non-va) parameter may not follow a default.
            let is_va = matches!(&ty.ty, AstType::Named(n) if n == "va_array" || n == "va_dict");
            if default.is_some() {
                if seen_va {
                    return Err(CompileError::at(
                        "a default parameter cannot follow a `va_array`/`va_dict`".to_string(),
                        psp.file.clone(), psp.line, psp.col));
                }
                seen_default = true;
            } else if is_va {
                seen_va = true;
            } else if seen_default {
                return Err(CompileError::at(
                    "a required parameter cannot follow one with a default value".to_string(),
                    psp.file.clone(), psp.line, psp.col));
            }
            params.push(Param { name: if name.is_empty() { None } else { Some(name) }, ty, default, span: psp });
            if !self.eat(TokenKind::Comma) { break; }
            if self.at(TokenKind::Ellipsis) { self.advance(); variadic = true; break; }
        }
        self.expect(TokenKind::RParen)?;
        Ok((params, variadic))
    }

    /// True if the current token can begin a declaration specifier (a type
    /// keyword/name, qualifier, or storage class). Used to detect K&R-style
    /// parameter declarations following an old-style function header.
    /// sic RTTI: whether the current token begins a bare type used as a `type`
    /// value (sic.md §"RTTI"). Primitive-type keywords and sic `TypeName` aliases
    /// only — deliberately NOT typedef `Ident`s, so `myTypedef * x` stays a
    /// multiply and existing expressions are unaffected.
    fn at_type_value_start(&self) -> bool {
        if self.lang != Lang::Sic { return false; }
        matches!(self.peek_kind(),
            TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
            | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
            | TokenKind::Unsigned | TokenKind::Bool | TokenKind::TypeName)
    }

    /// True if the next token is a base-type keyword (one that establishes the
    /// fundamental type). Such a token can never follow an already-complete base
    /// type, so it must begin a new declaration.
    fn at_base_type_kw(&self) -> bool {
        matches!(self.peek_kind(),
            TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
            | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
            | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Complex
            | TokenKind::Struct | TokenKind::Union | TokenKind::Enum)
    }

    /// sic strict mode's contextual `mut` / `strict` (sic.md §"Strict mode"): a
    /// declaration modifier only when what follows can continue a declaration
    /// (`mut int x`, `strict int f()`, `mut x`). Followed by an operator, a `)`,
    /// … it is an ordinary identifier — `if (strict && x)` uses a variable.
    fn at_mut_strict_modifier(&self) -> bool {
        if self.lang != Lang::Sic || self.peek_kind() != TokenKind::Ident { return false; }
        if self.peek().text != "mut" && self.peek().text != "strict" { return false; }
        matches!(self.tokens.get(self.pos + 1).map(|t| t.kind),
            Some(TokenKind::Ident | TokenKind::TypeName | TokenKind::At
                | TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
                | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
                | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Complex
                | TokenKind::Struct | TokenKind::Union | TokenKind::Enum | TokenKind::Tuple
                | TokenKind::Const | TokenKind::Volatile | TokenKind::Restrict | TokenKind::Atomic
                | TokenKind::Static | TokenKind::Extern | TokenKind::Auto | TokenKind::Register
                | TokenKind::Inline | TokenKind::Noreturn | TokenKind::Typedef | TokenKind::ThreadLocal | TokenKind::Extension))
    }

    fn starts_decl_specifier(&self) -> bool {
        // sic strict mode (sic.md §"Strict mode"): a leading `mut`/`strict` begins a
        // declaration (`mut int x`, `strict int f()`).
        if self.at_mut_strict_modifier() {
            return true;
        }
        // sic `tuple <name>` starts a declaration; `tuple(` is a pack/unpack expr.
        if self.peek_kind() == TokenKind::Tuple {
            return self.tokens.get(self.pos + 1).map(|t| t.kind) != Some(TokenKind::LParen);
        }
        if matches!(self.peek_kind(),
            TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
            | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
            | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Complex | TokenKind::Atomic
            | TokenKind::Struct | TokenKind::Union | TokenKind::Enum | TokenKind::Bitfield | TokenKind::Typedef
            | TokenKind::Extern | TokenKind::Static | TokenKind::Auto | TokenKind::Register
            | TokenKind::Inline | TokenKind::Noreturn | TokenKind::Const | TokenKind::Volatile | TokenKind::Restrict
            | TokenKind::Typeof | TokenKind::Alignas | TokenKind::ThreadLocal)
        {
            return true;
        }
        self.typename_starts_decl()
    }

    /// Parse the K&R parameter declaration list that sits between an old-style
    /// function header's `)` and its `{` body, applying the declared types back
    /// onto the (name-only) parameters parsed from the header.
    fn parse_kr_param_decls(&mut self, params: &mut [Param]) -> Result<()> {
        while !self.at(TokenKind::LBrace) && !self.at(TokenKind::Eof)
            && self.starts_decl_specifier()
        {
            let (base_ty, _) = self.parse_decl_specifiers()?;
            loop {
                let (pname, pty) = self.parse_declarator(base_ty.clone())?;
                if !pname.is_empty() {
                    if let Some(p) = params.iter_mut().find(|p| p.name.as_deref() == Some(&pname)) {
                        p.ty = pty;
                    }
                }
                if !self.eat(TokenKind::Comma) { break; }
            }
            self.expect_semi("the parameter declarations")?;
        }
        Ok(())
    }

    // ─── Initializer ──────────────────────────────────────────────────────────

    fn parse_initializer(&mut self) -> Result<Initializer> {
        if self.at(TokenKind::LBrace) {
            self.advance();
            let mut list = Vec::new();
            while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
                // Designator chain: any run of `.field` / `[index]`, then `=`.
                // e.g. `.payload.area = ...`, `[3].x = ...`.
                let mut designators = Vec::new();
                loop {
                    if self.at(TokenKind::LBracket) {
                        self.advance();
                        let idx = self.parse_assign_expr()?;
                        if self.eat(TokenKind::Ellipsis) {
                            // GNU range designator `[lo ... hi]`.
                            let hi = self.parse_assign_expr()?;
                            self.expect(TokenKind::RBracket)?;
                            designators.push(Designator::IndexRange(Box::new(idx), Box::new(hi)));
                        } else {
                            self.expect(TokenKind::RBracket)?;
                            designators.push(Designator::Index(Box::new(idx)));
                        }
                    } else if self.at(TokenKind::Dot) {
                        self.advance();
                        let name = self.expect_name()?;
                        designators.push(Designator::Field(name));
                    } else {
                        break;
                    }
                }
                if !designators.is_empty() {
                    self.expect(TokenKind::Eq)?;
                }
                let init = self.parse_initializer()?;
                list.push(InitItem { designators, init });
                if !self.eat(TokenKind::Comma) { break; }
            }
            self.expect(TokenKind::RBrace)?;
            Ok(Initializer::List(list))
        } else {
            Ok(Initializer::Expr(self.parse_assign_expr()?))
        }
    }

    // ─── Statements ───────────────────────────────────────────────────────────

    pub fn parse_stmt(&mut self) -> Result<Stmt> {
        let sp = self.span();
        if self.at(TokenKind::StaticAssert) {
            return Ok(Stmt::Decl(self.parse_static_assert()?));
        }
        // sic macros (sic.md §"Macros"): a local definition, or a statement /
        // expression invocation expanded in place before parsing on.
        let block_item = std::mem::take(&mut self.stmt_block_item);
        if self.lang == Lang::Sic {
            if self.try_macro_definition()? { return Ok(Stmt::Null(sp)); }
            // The bare statement `unreachable;` is the prelude macro's `unreachable()`.
            if self.peek().kind == TokenKind::Ident && self.peek().text == "unreachable"
                && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::Semi)
                && self.macros.contains_key("unreachable")
            {
                let s = self.peek().span.clone();
                self.tokens.insert(self.pos + 1, Token::new(TokenKind::RParen, ")".to_string(), s.clone()));
                self.tokens.insert(self.pos + 1, Token::new(TokenKind::LParen, "(".to_string(), s));
            }
            if self.try_expand_macro(MacroPos::Stmt { block_item })? {
                self.stmt_block_item = block_item;
                return self.parse_expanded(|p| p.parse_stmt());
            }
        }
        match self.peek_kind() {
            TokenKind::Semi => { self.advance(); Ok(Stmt::Null(sp)) }
            TokenKind::LBrace => Ok(Stmt::Block(self.parse_compound_stmt_as_stmts()?, sp)),
            TokenKind::If => self.parse_if(),
            TokenKind::While => self.parse_while(),
            TokenKind::Do => self.parse_do_while(),
            TokenKind::For => self.parse_for(),
            TokenKind::Return => self.parse_return(),
            TokenKind::Break => { self.advance(); self.expect_semi("`break`")?; Ok(Stmt::Break(sp)) }
            TokenKind::Continue => { self.advance(); self.expect_semi("`continue`")?; Ok(Stmt::Continue(sp)) }
            TokenKind::Fallthrough => { self.advance(); self.expect_semi("`fallthrough`")?; Ok(Stmt::Fallthrough(sp)) }
            TokenKind::Defer => {
                self.advance();
                let inner = Box::new(self.parse_stmt()?);
                Ok(Stmt::Defer(inner, sp))
            }
            TokenKind::Del => {
                self.advance();
                let e = self.parse_expr()?;
                self.expect_semi("`del`")?;
                Ok(Stmt::Delete(e, sp))
            }
            TokenKind::Goto => self.parse_goto(),
            TokenKind::Switch => self.parse_switch(),
            TokenKind::Match => self.parse_match(),
            // sic `unsafe { … }` (sic.md §"Integer overflow") — contextual: only a
            // block-keyword when immediately followed by `{`; else an identifier.
            TokenKind::Ident if self.lang == Lang::Sic && self.peek().text == "unsafe"
                && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::LBrace) =>
            {
                self.advance();
                let body = self.parse_compound_stmt_as_stmts()?;
                Ok(Stmt::Unsafe(body, sp))
            }
            // label: `ident :`
            TokenKind::Ident | TokenKind::TypeName if self.is_label() => self.parse_label(),
            TokenKind::Case => self.parse_case(),
            TokenKind::Default => self.parse_default(),
            // GNU inline asm statement
            TokenKind::Asm => self.parse_asm_stmt(sp),
            // sic memory barriers `fence;` / `barrier;` — contextual keywords: only
            // a whole statement, so `fence` stays usable as an identifier.
            TokenKind::Ident if self.lang == Lang::Sic
                && matches!(self.peek().text.as_str(), "fence" | "barrier")
                && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::Semi) =>
            {
                let full = self.advance().text == "fence";
                self.advance(); // ;
                Ok(Stmt::Fence { full, span: sp })
            }
            // __extension__ — skip
            TokenKind::Extension => { self.advance(); self.parse_stmt() }
            // Statement attribute, e.g. `__attribute__((fallthrough));`.
            TokenKind::Attribute => {
                self.pending_aligned = None;
                self.pending_aligned_expr = None;
                self.skip_attributes();
                if self.eat(TokenKind::Semi) { return Ok(Stmt::Null(sp)); }
                // `__attribute__((aligned(N))) T x;`: it stays for the declaration.
                self.stmt_attrs = true;
                self.parse_stmt()
            }
            // sic guard `… else <stmt>` (sic.md §"Match"): a bind (`auto x = opt
            // else …`) or boolean (`cond else …`) early-exit. Detected by an `else`
            // at depth 0 before the statement's `;`.
            _ if self.lang == Lang::Sic && self.stmt_has_guard_else() => self.parse_guard(sp),
            _ if self.is_decl_start() => {
                if !std::mem::take(&mut self.stmt_attrs) {
                    self.pending_aligned = None;
                    self.pending_aligned_expr = None;
                }
                let d = self.parse_local_decl()?;
                Ok(Stmt::Decl(d))
            }
            _ => {
                let e = self.parse_expr()?;
                // `Counter c;` with `Counter` not a type: a declaration with an
                // unknown type name (lowering reports it, with a module-path hint).
                if let ExprKind::Ident(n) = &e.kind {
                    if self.at(TokenKind::Ident) && !self.func_vars.contains(n) {
                        return Ok(Stmt::UnknownType(n.clone(), e.span.clone()));
                    }
                }
                self.expect_semi("the expression")?;
                Ok(Stmt::Expr(e, sp))
            }
        }
    }

    /// Whether the statement starting here is a guard — an `else` at bracket depth
    /// 0 before the terminating `;` (sic.md §"Match"). `if`/`while`/blocks are
    /// dispatched earlier, so a depth-0 `else` here can only be a guard.
    fn stmt_has_guard_else(&self) -> bool {
        let mut depth = 0i32;
        let mut i = self.pos;
        while i < self.tokens.len() {
            match self.tokens[i].kind {
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    if depth == 0 { return false; }
                    depth -= 1;
                }
                TokenKind::Semi if depth == 0 => return false,
                TokenKind::Else if depth == 0 => return true,
                TokenKind::Eof => return false,
                _ => {}
            }
            i += 1;
        }
        false
    }

    /// Parse a guard `… else <stmt>` (sic.md §"Match"): `auto x = expr else …` /
    /// `T x = expr else …` (bind) or `cond else …` (boolean).
    fn parse_guard(&mut self, sp: Span) -> Result<Stmt> {
        let binding;
        let cond;
        if self.is_decl_start() {
            // Bind form: `auto`/type + name + `=` + expr.
            let ty = if self.at(TokenKind::Auto) {
                self.advance();
                None // inferred from the payload
            } else {
                let (base, _) = self.parse_decl_specifiers()?;
                let (name, full) = self.parse_declarator(base)?;
                // We already have the name from the declarator — stash and reuse.
                self.expect(TokenKind::Eq)?;
                let e = self.parse_assign_expr()?;
                self.expect(TokenKind::Else)?;
                let else_body = Box::new(self.parse_stmt()?);
                return Ok(Stmt::Guard { binding: Some((Some(full), name)), cond: e, else_body, span: sp });
            };
            let name = self.expect_name()?;
            self.expect(TokenKind::Eq)?;
            cond = self.parse_assign_expr()?;
            binding = Some((ty, name));
        } else {
            // Boolean form: `cond else …`.
            cond = self.parse_expr()?;
            binding = None;
        }
        self.expect(TokenKind::Else)?;
        let else_body = Box::new(self.parse_stmt()?);
        Ok(Stmt::Guard { binding, cond, else_body, span: sp })
    }

    fn is_label(&self) -> bool {
        if self.pos + 1 >= self.tokens.len() { return false; }
        self.tokens[self.pos + 1].kind == TokenKind::Colon
    }

    fn is_decl_start(&self) -> bool {
        // sic strict mode (sic.md §"Strict mode"): a local `mut int x` / `strict …`.
        if self.at_mut_strict_modifier() {
            return true;
        }
        // sic `tuple <name>` is a declaration; `tuple(` is a pack/unpack expression.
        if self.peek_kind() == TokenKind::Tuple {
            return self.tokens.get(self.pos + 1).map(|t| t.kind) != Some(TokenKind::LParen);
        }
        if matches!(self.peek_kind(),
            TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
            | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
            | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Complex | TokenKind::Atomic
            | TokenKind::Struct | TokenKind::Union | TokenKind::Enum | TokenKind::Bitfield | TokenKind::Typedef
            | TokenKind::Extern | TokenKind::Static | TokenKind::Auto | TokenKind::Register
            | TokenKind::Inline | TokenKind::Noreturn | TokenKind::Const | TokenKind::Volatile | TokenKind::Restrict
            | TokenKind::Typeof | TokenKind::Alignas | TokenKind::ThreadLocal
            // A declaration may lead with attributes, e.g. glib's g_autoptr /
            // QEMU's RCU_READ_LOCK_GUARD: `__attribute__((cleanup(f))) T v = ...`.
            | TokenKind::Attribute)
        {
            return true;
        }
        // sic `@T` / `@mut T` local declaration: a leading `@` followed (past an
        // optional contextual `mut`) by a type token. `@expr;` as a bare statement
        // stays an expression (its next token isn't a type).
        if self.peek_kind() == TokenKind::At {
            let mut j = self.pos + 1;
            if self.tokens.get(j).map(|t| t.kind) == Some(TokenKind::Ident)
                && self.tokens.get(j).map(|t| t.text.as_str()) == Some("mut")
            {
                j += 1;
            }
            return matches!(self.tokens.get(j).map(|t| t.kind), Some(
                TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
                | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
                | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Struct | TokenKind::Union
                | TokenKind::Enum | TokenKind::Const | TokenKind::TypeName));
        }
        if self.qualified_scope_decl() { return true; }
        self.typename_starts_decl()
    }

    /// sic (sic.md §"Namespace"): does the statement begin with a scope-qualified
    /// *type* used in a declaration — `A::B::Name` followed by a declarator (`*`…
    /// then a name)? A `(` after the path means a call (`std::Open(…)`), not a decl.
    fn qualified_scope_decl(&self) -> bool {
        if self.lang == Lang::Sic && self.peek().text == "string"
            && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::ColonColon)
            && self.tokens.get(self.pos + 2).is_some_and(|t| t.text == "builder")
        {
            return true;
        }
        if self.lang != Lang::Sic || self.peek_kind() != TokenKind::Ident { return false; }
        let is_seg = |k: Option<TokenKind>| matches!(k, Some(TokenKind::Ident | TokenKind::TypeName));
        // `Ident (:: Ident)+`
        if self.tokens.get(self.pos + 1).map(|t| t.kind) != Some(TokenKind::ColonColon) { return false; }
        let mut j = self.pos + 1; // at the first `::`
        while self.tokens.get(j).map(|t| t.kind) == Some(TokenKind::ColonColon) {
            if !is_seg(self.tokens.get(j + 1).map(|t| t.kind)) { return false; }
            j += 2;
        }
        // Generic type arguments (`m::Map<i64, string> x`): skip the balanced `<…>`.
        if self.tokens.get(j).map(|t| t.kind) == Some(TokenKind::Lt) {
            let mut depth: i32 = 0;
            loop {
                match self.tokens.get(j).map(|t| t.kind) {
                    Some(TokenKind::Lt) => depth += 1,
                    Some(TokenKind::Gt) => depth -= 1,
                    Some(TokenKind::Shr) => depth -= 2,
                    Some(TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace | TokenKind::Eof) | None => return false,
                    _ => {}
                }
                j += 1;
                if depth <= 0 { break; }
            }
            if depth < 0 { return false; }
        }
        // Past the path: skip `*` and pointer qualifiers, then require a name.
        while matches!(self.tokens.get(j).map(|t| t.kind),
            Some(TokenKind::Star | TokenKind::Const | TokenKind::Volatile | TokenKind::Restrict)) {
            j += 1;
        }
        // The name — or, for a member declaration, a keyword naming a function
        // (`geo::Point new(…)` in a namespace).
        is_seg(self.tokens.get(j).map(|t| t.kind))
            || (self.kw_names && self.tokens.get(j).map_or(false, is_kw_word)
                && self.tokens.get(j + 1).map(|t| t.kind) == Some(TokenKind::LParen))
    }

    /// Whether the current `TypeName`/typedef token begins a declaration rather
    /// than being a variable that shadows the type (see `starts_decl_specifier`).
    /// At `at`: `( *… name )` or `( *… name [`, whose closing `)` is followed by
    /// `(`, `[`, `=`, `;` or `,` — the parenthesized declarator of a function
    /// pointer / pointer to array, as in `u32 (*fns[4])(u32, u32) = {…};`.
    fn paren_ptr_declarator_at(&self, at: usize) -> bool {
        let kind = |i: usize| self.tokens.get(i).map(|t| t.kind);
        if kind(at) != Some(TokenKind::LParen) { return false; }
        let mut i = at + 1;
        if kind(i) != Some(TokenKind::Star) { return false; }
        while kind(i) == Some(TokenKind::Star) { i += 1; }
        if kind(i) != Some(TokenKind::Ident) { return false; }
        i += 1;
        if !matches!(kind(i), Some(TokenKind::RParen) | Some(TokenKind::LBracket)) { return false; }
        // Skip to the `)` matching the opening one.
        let mut depth = 1usize;
        while depth > 0 {
            match kind(i) {
                Some(TokenKind::LParen) => depth += 1,
                Some(TokenKind::RParen) => depth -= 1,
                None => return false,
                _ => {}
            }
            i += 1;
        }
        matches!(kind(i), Some(TokenKind::LParen) | Some(TokenKind::LBracket)
            | Some(TokenKind::Eq) | Some(TokenKind::Semi) | Some(TokenKind::Comma))
    }

    fn typename_starts_decl(&self) -> bool {
        let is_typename = self.peek_kind() == TokenKind::TypeName
            || (self.peek_kind() == TokenKind::Ident
                && self.typedefs.contains(self.peek().text.as_str()));
        if !is_typename {
            return false;
        }
        // `Type::…` is a qualified path (`Enum::Variant`, `mod::Type`):
        // `qualified_scope_decl` already decided whether it declares something;
        // as an operand (`if (Status::Read != a)`) it is an expression.
        if self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::ColonColon) {
            return false;
        }
        if self.lang == Lang::Sic {
            // `T (*name)(…)` / `T (*name[N])(…)`: a parenthesized pointer
            // declarator (function pointer, pointer to array) declares.
            if self.paren_ptr_declarator_at(self.pos + 1) {
                return true;
            }
            // A `(` after the typename is a function call or cast expression,
            // not a declaration start (`if let` pattern).  Also exclude
            // assignment/member operators (value context, not a declaration).
            return !matches!(self.tokens.get(self.pos + 1).map(|t| t.kind),
                Some(TokenKind::LParen)
                | Some(TokenKind::Eq) | Some(TokenKind::PlusAssign) | Some(TokenKind::MinusAssign)
                | Some(TokenKind::StarAssign) | Some(TokenKind::SlashAssign) | Some(TokenKind::PercentAssign)
                | Some(TokenKind::AndAssign) | Some(TokenKind::OrAssign) | Some(TokenKind::XorAssign)
                | Some(TokenKind::ShlAssign) | Some(TokenKind::ShrAssign)
                | Some(TokenKind::Dot) | Some(TokenKind::Arrow));
        }
        // A following assignment/member operator means the name is being used as
        // a value (`vaddr &= x`, `entry->f`), so it's an expression, not a decl.
        !matches!(self.tokens.get(self.pos + 1).map(|t| t.kind),
            Some(TokenKind::Eq) | Some(TokenKind::PlusAssign) | Some(TokenKind::MinusAssign)
            | Some(TokenKind::StarAssign) | Some(TokenKind::SlashAssign) | Some(TokenKind::PercentAssign)
            | Some(TokenKind::AndAssign) | Some(TokenKind::OrAssign) | Some(TokenKind::XorAssign)
            | Some(TokenKind::ShlAssign) | Some(TokenKind::ShrAssign)
            | Some(TokenKind::Dot) | Some(TokenKind::Arrow))
    }

    /// A function definition's `{ … }` body, then -Wunused-variable for its
    /// locals. A local counts as used when its name appears as an identifier
    /// anywhere in the body's (preprocessed) tokens besides its declarations —
    /// so uses inside `sizeof`, `typeof`, asm operands and macro expansions all
    /// count. Scopes are ignored: a shadowed name counts as used, never the
    /// other way round (no false warnings; QEMU builds with -Wall -Werror).
    fn parse_function_body(&mut self) -> Result<Vec<Stmt>> {
        let saved = std::mem::take(&mut self.local_decls);
        let start = self.pos;
        let saved_labels = self.addr_labels.replace(Vec::new());
        let mut body = self.parse_compound_stmt_as_stmts();
        let labels = std::mem::replace(&mut self.addr_labels, saved_labels).unwrap_or_default();
        if let (Ok(b), false) = (&mut body, labels.is_empty()) { b.insert(0, Stmt::AddrLabels(labels)); }
        let decls = std::mem::replace(&mut self.local_decls, saved);
        if body.is_ok() && !decls.is_empty() && crate::diag::enabled("unused-variable") {
            self.warn_unused_locals(start, self.pos, decls);
        }
        body
    }

    fn warn_unused_locals(&self, start: usize, end: usize, mut decls: Vec<(String, Span)>) {
        decls.sort_by(|a, b| (a.1.line, a.1.col, &a.0).cmp(&(b.1.line, b.1.col, &b.0)));
        decls.dedup_by(|a, b| a.0 == b.0 && a.1.line == b.1.line && a.1.col == b.1.col);
        let mut seen: HashMap<&str, usize> = HashMap::default();
        for t in &self.tokens[start..end.min(self.tokens.len())] {
            if t.kind == TokenKind::Ident { *seen.entry(t.text.as_str()).or_default() += 1; }
        }
        let mut declared: HashMap<&str, usize> = HashMap::default();
        for (n, _) in &decls { *declared.entry(n.as_str()).or_default() += 1; }
        for (name, sp) in &decls {
            if name.starts_with("__sicm") { continue; } // macro-hygienic local
            let uses = seen.get(name.as_str()).copied().unwrap_or(0)
                .saturating_sub(declared[name.as_str()]);
            if uses == 0 {
                crate::diag::warn("unused-variable", sp.file.as_deref(), sp.line, sp.col,
                    &format!("unused variable '{}'", name));
            }
        }
    }

    fn parse_compound_stmt_as_stmts(&mut self) -> Result<Vec<Stmt>> {
        self.kw_names = false;
        self.expect(TokenKind::LBrace)?;
        // A stale `unused` attribute (e.g. on a parameter) must not reach a local.
        self.pending_unused = false;
        let scopes = self.local_labels.len();
        while self.at(TokenKind::Ident) && self.peek().text == "__label__" { self.parse_local_labels()?; }
        let mut stmts = Vec::new();
        while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
            if self.eat(TokenKind::Semi) { continue; }
            self.stmt_block_item = true;
            stmts.push(self.parse_stmt()?);
        }
        self.local_labels.truncate(scopes);
        self.expect(TokenKind::RBrace)?;
        Ok(stmts)
    }

    /// GNU `__label__ a, b;` at the start of a block: those labels belong to
    /// the block, so a macro can use its label each time it expands in one
    /// function. Each gets a name of its own here (`a.N`: no identifier has a
    /// dot), and everything after the parser sees ordinary labels.
    fn parse_local_labels(&mut self) -> Result<()> {
        self.advance();
        let mut scope = HashMap::default();
        loop {
            let name = self.expect_name()?;
            self.local_label_count += 1;
            let unique = format!("{}.{}", name, self.local_label_count);
            scope.insert(name, unique);
            if !self.eat(TokenKind::Comma) { break; }
        }
        self.expect_semi("`__label__`")?;
        self.local_labels.push(scope);
        Ok(())
    }

    /// The label a written name refers to here (see `parse_local_labels`).
    fn scoped_label(&self, name: String) -> String {
        self.local_labels.iter().rev().find_map(|s| s.get(&name).cloned()).unwrap_or(name)
    }

    /// sic forbids a bare assignment as a controlling expression, because
    /// `if (x = y)` is a common typo for `if (x == y)`. An extra pair of
    /// parentheses (`if ((x = y))`) documents the intent and is accepted
    /// (sic.md §"Assignment and equals"). `wrapped` says whether the condition
    /// text began with `(`, i.e. the assignment is parenthesised.
    fn reject_bare_assign_cond(&self, cond: &Expr, wrapped: bool) -> Result<()> {
        if self.lang == Lang::Sic && !wrapped
            && matches!(cond.kind, ExprKind::Assign { .. })
        {
            return Err(CompileError::at(
                "assignment used directly as a condition is ambiguous with `==`; \
                 wrap it in an extra pair of parentheses, e.g. `if ((x = y))`"
                    .to_string(),
                cond.span.file.clone(), cond.span.line, cond.span.col,
            ));
        }
        Ok(())
    }

    fn parse_if(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance(); // 'if'
        self.expect(TokenKind::LParen)?;
        // sic guarded unwrap `if (T v = Enum::VARIANT(inst)) { .. } else { .. }`
        // (sic.md §"Match"): a non-throwing unwrap. Desugars to a `match`.
        if self.lang == Lang::Sic && self.is_decl_start() {
            return self.parse_if_let(sp);
        }
        let wrapped = self.at(TokenKind::LParen);
        let cond = self.parse_expr()?;
        self.reject_bare_assign_cond(&cond, wrapped)?;
        self.expect(TokenKind::RParen)?;
        let then = Box::new(self.parse_stmt()?);
        // Dangling else: an unbraced inner `if` that carries its own `else` is
        // ambiguous to read; require braces (sic.md §"Dangling else").
        if self.lang == Lang::Sic {
            if let Stmt::If { else_: Some(_), .. } = then.as_ref() {
                return Err(CompileError::at(
                    "ambiguous dangling `else`: put braces around the inner `if`"
                        .to_string(),
                    sp.file.clone(), sp.line, sp.col,
                ));
            }
        }
        let else_ = if self.eat(TokenKind::Else) { Some(Box::new(self.parse_stmt()?)) } else { None };
        Ok(Stmt::If { cond, then, else_, span: sp })
    }

    /// sic `if (T name = Enum::VARIANT(inst)) then [else]` — a non-throwing enum
    /// unwrap that binds `name` to the payload in the `then` branch when `inst` is
    /// that variant (sic.md §"Match"). Desugared to an equivalent `match`: the
    /// declared type is syntactic (the payload type is authoritative).
    fn parse_if_let(&mut self, sp: Span) -> Result<Stmt> {
        let (base, _) = self.parse_decl_specifiers()?;
        let (name, _ty) = self.parse_declarator(base)?;
        self.expect(TokenKind::Eq)?;
        let init = self.parse_assign_expr()?;
        self.expect(TokenKind::RParen)?;

        // The initializer must be an enum unwrap `Enum::Variant(value)`.
        let (variant, inst) = match &init.kind {
            ExprKind::Call { func, args }
                if args.len() == 1 && matches!(&func.kind, ExprKind::EnumVariant { .. }) =>
            {
                let ExprKind::EnumVariant { variant, .. } = &func.kind else { unreachable!() };
                (variant.clone(), args[0].clone())
            }
            _ => return Err(CompileError::at(
                "sic `if (T v = ...)` requires an enum unwrap `Enum::Variant(value)`".to_string(),
                sp.file.clone(), sp.line, sp.col)),
        };

        let then = Box::new(self.parse_stmt()?);
        let else_body = if self.eat(TokenKind::Else) {
            Box::new(self.parse_stmt()?)
        } else {
            // No `else`: a non-matching variant is simply skipped (no abort).
            Box::new(Stmt::Null(sp.clone()))
        };
        let arms = vec![
            MatchArm { variant: Some(variant), binding: Some(name), body: then, span: sp.clone() },
            MatchArm { variant: None, binding: None, body: else_body, span: sp.clone() },
        ];
        Ok(Stmt::Match { scrutinee: inst, arms, span: sp })
    }

    fn parse_while(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance();
        self.expect(TokenKind::LParen)?;
        let wrapped = self.at(TokenKind::LParen);
        let cond = self.parse_expr()?;
        self.reject_bare_assign_cond(&cond, wrapped)?;
        self.expect(TokenKind::RParen)?;
        let body = Box::new(self.parse_stmt()?);
        Ok(Stmt::While { cond, body, span: sp })
    }

    fn parse_do_while(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance(); // 'do'
        let body = Box::new(self.parse_stmt()?);
        self.expect(TokenKind::While)?;
        self.expect(TokenKind::LParen)?;
        let wrapped = self.at(TokenKind::LParen);
        let cond = self.parse_expr()?;
        self.reject_bare_assign_cond(&cond, wrapped)?;
        self.expect(TokenKind::RParen)?;
        self.expect_semi("`do … while (…)`")?;
        Ok(Stmt::DoWhile { body, cond, span: sp })
    }

    fn parse_for(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance(); // 'for'
        self.expect(TokenKind::LParen)?;

        // sic range-`for` (sic.md §"Iterators"): `for (binding : iterable) body`.
        // Detect the colon form by trial-parsing a binding `T name` and checking for
        // `:`; on any mismatch, rewind to the classic three-clause `for`.
        if self.lang == Lang::Sic && self.is_decl_start() {
            let save = self.pos;
            if let Ok((ty, name)) = (|| -> Result<(QualType, String)> {
                let (base, _) = self.parse_decl_specifiers()?;
                let (name, ty) = self.parse_declarator(base)?;
                Ok((ty, name))
            })() {
                if self.at(TokenKind::Colon) {
                    self.advance(); // ':'
                    let iterable = self.parse_expr()?;
                    self.expect(TokenKind::RParen)?;
                    let body = Box::new(self.parse_stmt()?);
                    return Ok(Stmt::ForEach { ty, name, iterable, body, span: sp });
                }
            }
            self.pos = save;
        }

        let init = if self.at(TokenKind::Semi) {
            self.advance(); None
        } else if self.is_decl_start() {
            self.pending_aligned = None;
            self.pending_aligned_expr = None;
            let d = self.parse_local_decl()?;
            Some(ForInit::Decl(d))
        } else {
            let e = self.parse_expr()?;
            self.expect_semi("the `for` initializer")?;
            Some(ForInit::Expr(e))
        };

        let cond = if self.at(TokenKind::Semi) {
            None
        } else {
            let wrapped = self.at(TokenKind::LParen);
            let c = self.parse_expr()?;
            self.reject_bare_assign_cond(&c, wrapped)?;
            Some(c)
        };
        self.expect_semi("the `for` condition")?;

        let post = if self.at(TokenKind::RParen) { None } else { Some(self.parse_expr()?) };
        self.expect(TokenKind::RParen)?;

        let body = Box::new(self.parse_stmt()?);
        Ok(Stmt::For { init, cond, post, body, span: sp })
    }

    fn parse_return(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance();
        let val = if self.at(TokenKind::Semi) { None } else { Some(self.parse_expr()?) };
        self.expect_semi("`return`")?;
        Ok(Stmt::Return(val, sp))
    }

    fn parse_goto(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance();
        if self.lang != Lang::Sic && self.at(TokenKind::Star) {
            self.advance();
            let e = self.parse_expr()?;
            self.expect_semi("`goto`")?;
            return Ok(Stmt::GotoIndirect(e, sp));
        }
        let name = self.expect_name()?;
        self.expect_semi("`goto`")?;
        Ok(Stmt::Goto(self.scoped_label(name), sp))
    }

    fn parse_switch(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance();
        self.expect(TokenKind::LParen)?;
        let val = self.parse_expr()?;
        self.expect(TokenKind::RParen)?;
        let body = Box::new(self.parse_stmt()?);
        // sic makes every case terminator mandatory (sic.md §"Switch - case").
        if self.lang == Lang::Sic {
            self.check_switch_terminators(&body)?;
        }
        Ok(Stmt::Switch { val, body, span: sp })
    }

    /// sic `match (e) { Variant(bind): stmt; _: stmt }` (sic.md §"Match"). An arm
    /// is `Pattern : Statement`; the pattern is a variant name with an optional
    /// `(binding)`, or `_` for the wildcard. Arms are not comma-separated.
    fn parse_match(&mut self) -> Result<Stmt> {
        let (scrutinee, arms, sp) = self.parse_match_common()?;
        Ok(Stmt::Match { scrutinee, arms, span: sp })
    }

    /// Parse `match (scrut) { pattern: body; … }` — the shared shape of the
    /// statement and expression forms. Arm bodies are ordinary statements; in an
    /// expression `match` an arm's value is its trailing expression.
    fn parse_match_common(&mut self) -> Result<(Expr, Vec<MatchArm>, crate::lexer::Span)> {
        let sp = self.span();
        self.advance(); // 'match'
        self.expect(TokenKind::LParen)?;
        let scrutinee = self.parse_expr()?;
        self.expect(TokenKind::RParen)?;
        self.expect(TokenKind::LBrace)?;
        let mut arms = Vec::new();
        while !self.at(TokenKind::RBrace) && !self.at(TokenKind::Eof) {
            let asp = self.span();
            // A match arm's pattern is either an enum variant name (`Some`) or, for
            // a `match (type(x))`, a type / kind category (`string`, `int`, `float`).
            // Type keywords lex as their own token, so accept them here too.
            let mut name = self.parse_match_pattern_name()?;
            // Accept a qualified pattern path `Mod::Enum::Variant` (or
            // `Enum::Variant`) — the final segment is the variant/kind matched
            // against the scrutinee, matching the bare-variant form.
            while self.at(TokenKind::ColonColon) {
                self.advance(); // `::`
                name = self.parse_match_pattern_name()?;
            }
            // `_` is the wildcard (any remaining variant).
            let variant = if name == "_" { None } else { Some(name) };
            let binding = if variant.is_some() && self.eat(TokenKind::LParen) {
                let b = self.expect_name()?;
                self.expect(TokenKind::RParen)?;
                Some(b)
            } else {
                None
            };
            self.expect(TokenKind::Colon)?;
            let body = Box::new(self.parse_stmt()?);
            self.eat(TokenKind::Semi); // optional trailing `;` after a non-block arm
            arms.push(MatchArm { variant, binding, body, span: asp });
        }
        self.expect(TokenKind::RBrace)?;
        Ok((scrutinee, arms, sp))
    }

    /// sic requires every switch case to end explicitly with `break` or
    /// `fallthrough`; implicit fallthrough (or code after a terminator) is a
    /// compile error (sic.md §"Switch - case").
    fn check_switch_terminators(&self, body: &Stmt) -> Result<()> {
        // Flatten the switch body into a stream of case-label boundaries and the
        // plain statements that follow them, expanding nested labels
        // (`case 1: case 2:`) and goto-label bodies so each case's region is
        // a contiguous run of statements.
        enum Item<'a> { Label(&'a Span), Plain(&'a Stmt) }
        fn flatten<'a>(s: &'a Stmt, out: &mut Vec<Item<'a>>) {
            match s {
                Stmt::Case(_, b, sp) | Stmt::CaseRange(_, _, b, sp) | Stmt::Default(b, sp) => {
                    out.push(Item::Label(sp));
                    flatten(b, out);
                }
                Stmt::Label(_, b, _) => flatten(b, out),
                other => out.push(Item::Plain(other)),
            }
        }

        let mut stream = Vec::new();
        match body {
            Stmt::Block(ss, _) => for s in ss { flatten(s, &mut stream); },
            other => flatten(other, &mut stream),
        }

        // Split the stream into per-case regions and validate each one.
        let mut i = 0;
        while i < stream.len() && !matches!(stream[i], Item::Label(_)) { i += 1; }
        while i < stream.len() {
            let label_span = match &stream[i] { Item::Label(sp) => *sp, _ => unreachable!() };
            i += 1;
            let start = i;
            while i < stream.len() && !matches!(stream[i], Item::Label(_)) { i += 1; }
            let region: Vec<&Stmt> = stream[start..i].iter()
                .filter_map(|it| if let Item::Plain(s) = it { Some(*s) } else { None })
                .collect();

            let err = |msg: &str| CompileError::at(
                msg.to_string(), label_span.file.clone(), label_span.line, label_span.col,
            );
            let last = match region.last() {
                None => return Err(err("empty case: end it with `break` or `fallthrough`")),
                Some(s) => *s,
            };
            if !stmt_terminates_case(last) {
                return Err(err("case must end with `break` or `fallthrough`"));
            }
            for s in &region[..region.len() - 1] {
                if matches!(s, Stmt::Break(_) | Stmt::Fallthrough(_)) {
                    return Err(err("no code is allowed after `break` or `fallthrough`"));
                }
            }
        }
        Ok(())
    }

    fn parse_label(&mut self) -> Result<Stmt> {
        let sp = self.span();
        let name = self.advance().text.clone();
        let name = self.scoped_label(name);
        self.advance(); // ':'
        let stmt = Box::new(self.parse_stmt()?);
        Ok(Stmt::Label(name, stmt, sp))
    }

    fn parse_case(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance();
        let val = self.parse_assign_expr()?;
        // GCC case-range extension: `case LOW ... HIGH:`.
        if self.eat(TokenKind::Ellipsis) {
            let high = self.parse_assign_expr()?;
            self.expect(TokenKind::Colon)?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(Stmt::CaseRange(val, high, body, sp));
        }
        self.expect(TokenKind::Colon)?;
        let body = Box::new(self.parse_stmt()?);
        Ok(Stmt::Case(val, body, sp))
    }

    fn parse_default(&mut self) -> Result<Stmt> {
        let sp = self.span();
        self.advance();
        self.expect(TokenKind::Colon)?;
        let body = Box::new(self.parse_stmt()?);
        Ok(Stmt::Default(body, sp))
    }

    fn parse_local_decl(&mut self) -> Result<Decl> {
        let sp = self.span();
        let (base_ty, storage) = self.parse_decl_specifiers()?;
        // `static __thread` / `_Thread_local` (it was dropped: one variable for
        // every thread).
        let thread_local = std::mem::take(&mut self.pending_thread_local);

        if let Some(StorageClass::Typedef) = storage {
            return self.parse_typedef(base_ty, sp);
        }

        if self.at(TokenKind::Semi) {
            self.advance();
            return Ok(Decl::Var { base_ty, declarators: vec![], weak: false, thread_local: false, span: sp });
        }

        // `g_autoptr(T)`/`QEMU_LOCK_GUARD` put `__attribute__((cleanup(fn)))` in
        // the leading specifiers; it was captured by `parse_decl_specifiers` and
        // applies to the first declarator.
        let spec_cleanup = self.pending_cleanup.take();
        // An `unused` attribute among the specifiers applies to every declarator.
        let spec_unused = std::mem::take(&mut self.pending_unused);
        let spec_section = self.pending_section.take();
        // So does `aligned`.
        let group_align = self.pending_aligned.take();
        let group_align_expr = self.pending_aligned_expr.take();
        let mut declarators = Vec::new();
        let mut first = true;
        loop {
            let dsp = self.span();
            self.pending_vector_size = None;
            self.pending_cleanup = None;
            let (name, mut ty) = self.parse_declarator(base_ty.clone())?;
            // Trailing `__asm__`/`__attribute__` before the initializer, e.g.
            // glib g_autoptr / QEMU RCU_READ_LOCK_GUARD cleanup locals.
            self.pending_asm_label = None;
            self.skip_decl_tail();
            let reg = match (&storage, self.pending_asm_label.take()) {
                (Some(StorageClass::Register), Some(reg)) => Some(reg.trim_start_matches('%').to_string()),
                _ => None,
            };
            if let Some(n) = self.pending_vector_size.take() { ty = self.apply_vector_size(ty, n); }
            let align = self.pending_aligned.take().max(group_align);
            let align_expr = self.pending_aligned_expr.take().or_else(|| group_align_expr.clone());
            let cleanup = self.pending_cleanup.take()
                .or_else(|| if first { spec_cleanup.clone() } else { None });
            let unused = std::mem::take(&mut self.pending_unused) || spec_unused;
            first = false;
            if !name.is_empty() {
                if !matches!(ty.ty, AstType::Function { .. }) { self.check_not_macro(&name, &dsp)?; }
                self.func_vars.insert(name.clone());
            }
            let init = if self.eat(TokenKind::Eq) { Some(self.parse_initializer()?) } else { None };
            // sic rejects an empty-bracket array declaration like `char test[];`
            // — the size must come from a bound or an initializer (sic.md
            // §"Empty brackets pointer"). `extern` decls (unknown-bound arrays)
            // and function parameters (parsed elsewhere) are unaffected.
            if self.lang == Lang::Sic && init.is_none()
                && !matches!(storage, Some(StorageClass::Extern))
                && matches!(ty.ty, AstType::Array { size: None, .. })
            {
                return Err(CompileError::at(
                    format!("array `{}` has no size; give it a bound or an initializer", name),
                    dsp.file.clone(), dsp.line, dsp.col,
                ));
            }
            if !name.is_empty() {
                // -Wunused-variable candidates: not `extern`, not a function
                // prototype, no `unused`/`cleanup` attribute (a cleanup runs code).
                if !unused && cleanup.is_none() && !matches!(storage, Some(StorageClass::Extern))
                    && !matches!(ty.ty, AstType::Function { .. })
                {
                    self.local_decls.push((name.clone(), dsp.clone()));
                }
                let section = self.pending_section.take().or_else(|| spec_section.clone());
                declarators.push(Declarator { name, ty, init, cleanup, align, align_expr, unused, section, reg, span: dsp });
            }
            if !self.eat(TokenKind::Comma) { break; }
        }
        self.expect_semi("the declaration")?;
        Ok(Decl::Var { base_ty, declarators, weak: false, thread_local, span: sp })
    }

    // ─── Expressions ──────────────────────────────────────────────────────────

    fn parse_expr(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_assign_expr()?;
        while self.at(TokenKind::Comma) {
            self.advance();
            let rhs = self.parse_assign_expr()?;
            e = Expr::new(ExprKind::Comma(Box::new(e), Box::new(rhs)), sp.clone());
        }
        Ok(e)
    }

    fn parse_assign_expr(&mut self) -> Result<Expr> {
        let sp = self.span();
        let lhs = self.parse_ternary()?;

        // SIC swap operator `a <> b` (sic.md §"Swap"): exchange two lvalues.
        // Right-associative like assignment, and only recognised in sic mode.
        if self.peek_kind() == TokenKind::Swap {
            self.advance();
            let rhs = self.parse_assign_expr()?;
            return Ok(Expr::new(ExprKind::Swap { lhs: Box::new(lhs), rhs: Box::new(rhs) }, sp));
        }

        let op = match self.peek_kind() {
            TokenKind::Eq           => { self.advance(); None }
            TokenKind::PlusAssign   => { self.advance(); Some(BinOpKind::Add) }
            TokenKind::MinusAssign  => { self.advance(); Some(BinOpKind::Sub) }
            TokenKind::StarAssign   => { self.advance(); Some(BinOpKind::Mul) }
            TokenKind::SlashAssign  => { self.advance(); Some(BinOpKind::Div) }
            TokenKind::PercentAssign => { self.advance(); Some(BinOpKind::Rem) }
            TokenKind::ShlAssign    => { self.advance(); Some(BinOpKind::Shl) }
            TokenKind::ShrAssign    => { self.advance(); Some(BinOpKind::Shr) }
            TokenKind::AndAssign    => { self.advance(); Some(BinOpKind::BitAnd) }
            TokenKind::OrAssign     => { self.advance(); Some(BinOpKind::BitOr) }
            TokenKind::XorAssign    => { self.advance(); Some(BinOpKind::BitXor) }
            _ => return Ok(lhs),
        };

        let rhs = self.parse_assign_expr()?;
        Ok(Expr::new(ExprKind::Assign { op, lhs: Box::new(lhs), rhs: Box::new(rhs) }, sp))
    }

    fn parse_ternary(&mut self) -> Result<Expr> {
        let sp = self.span();
        let cond = self.parse_logor()?;
        if self.eat(TokenKind::Question) {
            // GNU `a ?: b`: omitted middle operand — the value is the condition
            // (evaluated once). Whitespace between `?` and `:` changes nothing:
            // they are two tokens either way (SIC's elvis, sic.md §"Safe access").
            if self.eat(TokenKind::Colon) {
                crate::diag::warn("pedantic", sp.file.as_deref(), sp.line, sp.col,
                    "ISO C forbids omitting the middle term of a '?:' expression");
                let else_ = self.parse_assign_expr()?;
                return Ok(Expr::new(ExprKind::Elvis {
                    cond: Box::new(cond), else_: Box::new(else_),
                }, sp));
            }
            let then = self.parse_expr()?;
            self.expect(TokenKind::Colon)?;
            let else_ = self.parse_assign_expr()?;
            Ok(Expr::new(ExprKind::Ternary {
                cond: Box::new(cond), then: Box::new(then), else_: Box::new(else_),
            }, sp))
        } else {
            Ok(cond)
        }
    }

    fn parse_logor(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_logand()?;
        while self.at(TokenKind::PipePipe) {
            self.advance();
            let r = self.parse_logand()?;
            e = Expr::new(ExprKind::BinOp { op: BinOpKind::LogOr, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_logand(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_bitor()?;
        while self.at(TokenKind::AmpAmp) {
            self.advance();
            let r = self.parse_bitor()?;
            e = Expr::new(ExprKind::BinOp { op: BinOpKind::LogAnd, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_bitor(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_bitxor()?;
        while self.at(TokenKind::Pipe) {
            self.advance();
            let r = self.parse_bitxor()?;
            e = Expr::new(ExprKind::BinOp { op: BinOpKind::BitOr, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_bitxor(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_bitand()?;
        while self.at(TokenKind::Caret) {
            self.advance();
            let r = self.parse_bitand()?;
            e = Expr::new(ExprKind::BinOp { op: BinOpKind::BitXor, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_bitand(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_equality()?;
        while self.at(TokenKind::Amp) {
            self.advance();
            let r = self.parse_equality()?;
            e = Expr::new(ExprKind::BinOp { op: BinOpKind::BitAnd, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_equality(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_relational()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::EqEq  => BinOpKind::Eq,
                TokenKind::BangEq => BinOpKind::Ne,
                _ => break,
            };
            self.advance();
            let r = self.parse_relational()?;
            e = Expr::new(ExprKind::BinOp { op, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_relational(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_shift()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Lt   => BinOpKind::Lt,
                TokenKind::Gt   => BinOpKind::Gt,
                TokenKind::LtEq => BinOpKind::Le,
                TokenKind::GtEq => BinOpKind::Ge,
                _ => break,
            };
            self.advance();
            let r = self.parse_shift()?;
            e = Expr::new(ExprKind::BinOp { op, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_shift(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_additive()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Shl => BinOpKind::Shl,
                TokenKind::Shr => BinOpKind::Shr,
                TokenKind::RotL => BinOpKind::RotL,
                TokenKind::RotR => BinOpKind::RotR,
                _ => break,
            };
            self.advance();
            let r = self.parse_additive()?;
            e = Expr::new(ExprKind::BinOp { op, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_additive(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_multiplicative()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Plus  => BinOpKind::Add,
                TokenKind::Minus => BinOpKind::Sub,
                _ => break,
            };
            self.advance();
            let r = self.parse_multiplicative()?;
            e = Expr::new(ExprKind::BinOp { op, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr> {
        let sp = self.span();
        let mut e = self.parse_cast()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Star    => BinOpKind::Mul,
                TokenKind::Slash   => BinOpKind::Div,
                TokenKind::Percent => BinOpKind::Rem,
                _ => break,
            };
            self.advance();
            let r = self.parse_cast()?;
            e = Expr::new(ExprKind::BinOp { op, lhs: Box::new(e), rhs: Box::new(r) }, sp.clone());
        }
        Ok(e)
    }

    fn parse_cast(&mut self) -> Result<Expr> {
        // `(type) expr` or `(type){ init }` (compound literal)
        if self.at(TokenKind::LParen) && self.is_cast() {
            let sp = self.span();
            self.advance(); // (
            self.pending_vector_size = None;
            let (ty, _) = self.parse_decl_specifiers()?;
            let (_, mut ty) = self.parse_declarator(ty)?;
            // `(__attribute__((vector_size(N))) T){...}` — apply a captured vector size.
            if let Some(n) = self.pending_vector_size.take() { ty = self.apply_vector_size(ty, n); }
            self.expect(TokenKind::RParen)?;
            if self.at(TokenKind::LBrace) {
                // Compound literal: (type){ initializer-list }. Reuse the normal
                // brace-initializer parser so designated initializers (`.field =`
                // / `[i] =`) are accepted the same way they are in declarations.
                let init = self.parse_initializer()?;
                let inits = match init {
                    Initializer::List(v) => v,
                    other => vec![InitItem { designators: vec![], init: other }],
                };
                let mut e = Expr::new(ExprKind::CompoundLiteral { ty, init: inits }, sp.clone());
                e = self.parse_postfix_ops(e)?;
                return Ok(e);
            }
            let expr = self.parse_cast()?;
            return Ok(Expr::new(ExprKind::Cast { ty, expr: Box::new(expr) }, sp));
        }
        self.parse_unary()
    }

    fn is_cast(&self) -> bool {
        // Look ahead: `( type-specifier ...`
        if self.pos + 1 >= self.tokens.len() { return false; }
        let tok = &self.tokens[self.pos + 1];
        // Keyword type-specifiers (and a leading `__attribute__`, e.g. the
        // `(__attribute__((vector_size(16))) int){...}` compound literals in
        // <xmmintrin.h>) unambiguously begin a type.
        if matches!(tok.kind,
            TokenKind::Void | TokenKind::Char | TokenKind::Short | TokenKind::Int
            | TokenKind::Long | TokenKind::Float | TokenKind::Double | TokenKind::Signed
            | TokenKind::Unsigned | TokenKind::Bool | TokenKind::Struct | TokenKind::Union
            | TokenKind::Enum | TokenKind::Bitfield | TokenKind::Const | TokenKind::Volatile
            | TokenKind::Typeof | TokenKind::Alignas | TokenKind::Attribute | TokenKind::Complex)
        {
            return true;
        }
        let is_typename = tok.kind == TokenKind::TypeName
            || (tok.kind == TokenKind::Ident && self.typedefs.contains(tok.text.as_str()));
        if !is_typename {
            return false;
        }
        // A parameter or local of the same name shadows the typedef, so `(name)`
        // is a parenthesized variable, not a cast (`(vaddr) & MASK` is an AND).
        // Only in C mode: in sic-lang the aliases are reserved and cannot shadow.
        if self.lang == Lang::C && self.func_vars.contains(tok.text.as_str()) {
            return false;
        }
        // A `TypeName` is ambiguous with a variable of the same name. In C this
        // is common — code often shadows a typedef (`vaddr`, `entry`, …) with a
        // local — so treat `(T …)` as a cast only when the type is followed by a
        // token that continues/closes a type-name (`)`, `*`, `[`, `(`, or a
        // qualifier), not a binary operator (`(vaddr | x)` is OR, not a cast).
        // In sic-lang the aliases are reserved types, so stay strict there.
        if self.lang == Lang::Sic {
            return true;
        }
        match self.tokens.get(self.pos + 2) {
            Some(t2) => matches!(t2.kind,
                TokenKind::RParen | TokenKind::Star | TokenKind::LBracket | TokenKind::LParen
                | TokenKind::Const | TokenKind::Volatile | TokenKind::Restrict | TokenKind::Complex),
            None => true,
        }
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        let sp = self.span();
        // sic `await expr` (sic.md §"Async"): a call of the compiler's
        // `__sic_await(task)`, so that its result is owned and handed on as any
        // function's result is.
        if self.lang == Lang::Sic && self.at(TokenKind::Ident) && self.peek().text == "await" {
            self.advance();
            let inner = self.parse_unary()?;
            let f = Expr::new(ExprKind::Ident(crate::ast::AWAIT_FN.to_string()), sp.clone());
            return Ok(Expr::new(ExprKind::Call { func: Box::new(f), args: vec![inner] }, sp));
        }
        match self.peek_kind() {
            TokenKind::PlusPlus => {
                self.advance();
                let e = self.parse_unary()?;
                Ok(Expr::new(ExprKind::PreInc { inc: true, expr: Box::new(e) }, sp))
            }
            TokenKind::MinusMinus => {
                self.advance();
                let e = self.parse_unary()?;
                Ok(Expr::new(ExprKind::PreInc { inc: false, expr: Box::new(e) }, sp))
            }
            TokenKind::Amp => {
                self.advance();
                let e = self.parse_cast()?;
                Ok(Expr::new(ExprKind::Unary { op: UnOpKind::Addr, expr: Box::new(e) }, sp))
            }
            TokenKind::AmpAmp if self.lang != Lang::Sic => {
                self.advance();
                let name = self.expect_name()?;
                let label = self.scoped_label(name);
                let Some(labels) = &mut self.addr_labels else {
                    return Err(CompileError::at("the address of a label outside a function".to_string(),
                        sp.file.clone(), sp.line, sp.col));
                };
                let k = labels.iter().position(|(l, _)| *l == label).unwrap_or_else(|| {
                    labels.push((label, sp.clone()));
                    labels.len() - 1
                });
                Ok(Expr::new(ExprKind::LabelAddr(k as i64 + 1), sp))
            }
            TokenKind::Star => {
                self.advance();
                let e = self.parse_cast()?;
                Ok(Expr::new(ExprKind::Unary { op: UnOpKind::Deref, expr: Box::new(e) }, sp))
            }
            TokenKind::Plus => {
                self.advance();
                let e = self.parse_cast()?;
                // C unary plus applies the integer promotions (`sizeof(+c)` is
                // sizeof(int) for a char): `-(-e)` has exactly that type and value,
                // a negative zero's sign and a NaN's too (`0 + e` made `+(-0.0)`
                // positive: musl's cimag(z) lost the sign of a zero part).
                // sic keeps it a no-op.
                if self.lang == Lang::Sic { return Ok(e); }
                let neg = |e: Expr| Expr::new(ExprKind::Unary { op: UnOpKind::Neg, expr: Box::new(e) }, sp.clone());
                Ok(neg(neg(e)))
            }
            TokenKind::Minus => {
                self.advance();
                let e = self.parse_cast()?;
                Ok(Expr::new(ExprKind::Unary { op: UnOpKind::Neg, expr: Box::new(e) }, sp))
            }
            TokenKind::Bang => {
                self.advance();
                let e = self.parse_cast()?;
                Ok(Expr::new(ExprKind::Unary { op: UnOpKind::Not, expr: Box::new(e) }, sp))
            }
            TokenKind::Tilde => {
                self.advance();
                let e = self.parse_cast()?;
                Ok(Expr::new(ExprKind::Unary { op: UnOpKind::BitNot, expr: Box::new(e) }, sp))
            }
            // sic `@expr` / `@mut expr` — form a scoped reference (sic.md §"References").
            TokenKind::At => {
                self.advance();
                let mutable = self.eat_contextual_mut();
                let e = self.parse_cast()?;
                Ok(Expr::new(ExprKind::Ref { mutable, expr: Box::new(e) }, sp))
            }
            // sic `new T` / `new T(count)` (sic.md §"Scopes and automatic release").
            // sic `match` as an expression (sic.md §"Match"): `x = match (s) { … }`.
            TokenKind::Match if self.lang == Lang::Sic => {
                let (scrutinee, arms, sp) = self.parse_match_common()?;
                Ok(Expr::new(ExprKind::Match { scrutinee: Box::new(scrutinee), arms }, sp))
            }
            TokenKind::New => {
                self.advance();
                // `new set` / `new list` (bare, no `<…>`): the lexer only makes
                // `set`/`list` a type when followed by `<`/`*`/ident, so after `new`
                // they arrive as plain idents — recognize them as the any-element
                // container type here (sic.md §"Set"/§"List").
                // (`set`/`list` followed by `<` lex as TypeName, so an *Ident* here
                // is always the bare, any-element form.)
                let (mut ty, _storage) = if self.lang == Lang::Sic
                    && matches!(self.peek_kind(), TokenKind::Ident)
                    && (self.peek().text == "set" || self.peek().text == "list")
                {
                    let name = self.peek().text.clone();
                    self.advance();
                    (QualType::new(AstType::Named(name)), None)
                } else {
                    self.parse_decl_specifiers()?
                };
                // Pointer suffixes (`new char*`); qualifiers after `*` are ignored.
                while self.eat(TokenKind::Star) {
                    while matches!(self.peek_kind(),
                        TokenKind::Const | TokenKind::Volatile | TokenKind::Restrict) {
                        self.advance();
                    }
                    ty = QualType::new(AstType::Pointer { base: Box::new(ty), quals: vec![] });
                }
                // `new T[count]`: a heap array of `count` elements (always a count,
                // never a constructor call — the C++/idiomatic array-allocation form).
                if self.at(TokenKind::LBracket) {
                    self.advance();
                    let count = self.parse_expr()?;
                    self.expect(TokenKind::RBracket)?;
                    return Ok(Expr::new(ExprKind::New { ty, args: vec![count], array: true }, sp));
                }
                // Optional `(…)`: an element count `(n)`, constructor arguments, or
                // empty `()`. Parsed as a comma-separated list; the meaning is
                // resolved at lowering from whether `T` has a constructor.
                let args = if self.eat(TokenKind::LParen) {
                    let mut args = Vec::new();
                    while !self.at(TokenKind::RParen) && !self.at(TokenKind::Eof) {
                        args.push(self.parse_assign_expr()?);
                        if !self.eat(TokenKind::Comma) { break; }
                    }
                    self.expect(TokenKind::RParen)?;
                    args
                } else {
                    Vec::new()
                };
                Ok(Expr::new(ExprKind::New { ty, args, array: false }, sp))
            }
            TokenKind::Sizeof => {
                self.advance();
                if self.at(TokenKind::LParen) && self.is_cast() {
                    self.advance();
                    let (ty, _) = self.parse_decl_specifiers()?;
                    let (_, ty) = self.parse_declarator(ty)?;
                    self.expect(TokenKind::RParen)?;
                    Ok(Expr::new(ExprKind::SizeofType(ty), sp))
                } else {
                    let e = self.parse_unary()?;
                    Ok(Expr::new(ExprKind::SizeofExpr(Box::new(e)), sp))
                }
            }
            TokenKind::Generic => {
                // C11 `_Generic(controlling, T1: e1, ..., default: eN)`.
                self.advance();
                self.expect(TokenKind::LParen)?;
                let controlling = Box::new(self.parse_assign_expr()?);
                let mut assocs = Vec::new();
                while self.eat(TokenKind::Comma) {
                    let ty = if self.eat(TokenKind::Default) {
                        None
                    } else {
                        let (base, _) = self.parse_decl_specifiers()?;
                        let (_, qt) = self.parse_declarator(base)?;
                        Some(qt)
                    };
                    self.expect(TokenKind::Colon)?;
                    let e = Box::new(self.parse_assign_expr()?);
                    assocs.push((ty, e));
                }
                self.expect(TokenKind::RParen)?;
                // A `_Generic(...)` selection is a primary expression and can be
                // followed by postfix operators — most importantly a call, as in
                // `_Generic(x, int: f, long: g)(x)` (QEMU's bswap macros).
                let e = Expr::new(ExprKind::Generic { controlling, assocs }, sp);
                self.parse_postfix_ops(e)
            }
            // GCC `__extension__` is a transparent prefix in expression context
            // too (e.g. `__extension__ ({ ... })` statement expressions in glib
            // macros). Skip it and parse the operand.
            TokenKind::Extension => {
                self.advance();
                // Parse at the cast level so `__extension__ (T)(V){...}` (glibc
                // SIMD intrinsic bodies) handles the leading cast / compound literal.
                self.parse_cast()
            }
            // GNU `__real__ z` / `__imag__ z`: a unary operator, lowered as a
            // builtin of that name.
            TokenKind::Ident if self.lang != Lang::Sic
                && matches!(self.peek().text.as_str(), "__real__" | "__real" | "__imag__" | "__imag") =>
            {
                let sp = self.span();
                let name = if self.advance().text.starts_with("__real") { "__real__" } else { "__imag__" };
                let operand = self.parse_cast()?;
                crate::lower::types::note_complex();
                let f = Expr::new(ExprKind::Ident(name.to_string()), sp.clone());
                Ok(Expr::new(ExprKind::Call { func: Box::new(f), args: vec![operand] }, sp))
            }
            _ => self.parse_postfix()
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let sp = self.span();

        // Compound literal: (Type){ ... }
        if self.at(TokenKind::LParen) && self.is_cast() {
            // Could be compound literal or cast
            let save = self.pos;
            self.advance(); // (
            if let Ok((ty, _)) = self.parse_decl_specifiers() {
                if let Ok((_, ty)) = self.parse_declarator(ty) {
                    if self.eat(TokenKind::RParen) && self.at(TokenKind::LBrace) {
                        // Compound literal — parse the brace body as an
                        // initializer (handles designators).
                        let init = self.parse_initializer()?;
                        let inits = match init {
                            Initializer::List(v) => v,
                            other => vec![InitItem { designators: vec![], init: other }],
                        };
                        let mut e = Expr::new(ExprKind::CompoundLiteral { ty, init: inits }, sp.clone());
                        e = self.parse_postfix_ops(e)?;
                        return Ok(e);
                    }
                }
            }
            // Not a compound literal — backtrack
            self.pos = save;
        }

        let mut e = self.parse_primary()?;
        e = self.parse_postfix_ops(e)?;
        Ok(e)
    }

    fn parse_postfix_ops(&mut self, mut e: Expr) -> Result<Expr> {
        let sp = self.span();
        loop {
            match self.peek_kind() {
                TokenKind::LBracket => {
                    self.advance();
                    // sic substring slice `base[lo:hi]` with optional bounds
                    // (sic.md §"Built-in string"). A leading `:` means no `lo`.
                    let lo = if self.lang == Lang::Sic && self.at(TokenKind::Colon) {
                        None
                    } else {
                        Some(Box::new(self.parse_expr()?))
                    };
                    if self.lang == Lang::Sic && self.eat(TokenKind::Colon) {
                        let hi = if self.at(TokenKind::RBracket) { None } else { Some(Box::new(self.parse_expr()?)) };
                        self.expect(TokenKind::RBracket)?;
                        e = Expr::new(ExprKind::Slice { base: Box::new(e), lo, hi }, sp.clone());
                    } else {
                        self.expect(TokenKind::RBracket)?;
                        e = Expr::new(ExprKind::Index { base: Box::new(e), index: lo.unwrap() }, sp.clone());
                    }
                }
                TokenKind::LParen => {
                    self.advance();
                    let mut args = Vec::new();
                    while !self.at(TokenKind::RParen) && !self.at(TokenKind::Eof) {
                        args.push(self.parse_call_arg()?);
                        if !self.eat(TokenKind::Comma) { break; }
                    }
                    self.expect(TokenKind::RParen)?;
                    e = Expr::new(ExprKind::Call { func: Box::new(e), args }, sp.clone());
                }
                // sic none/null-safe access `base?.field` (sic.md §"Match"): if
                // `base` is a present Option/Result or a non-null pointer, the
                // field; else a zero value. Chains (`a?.b?.c`) via zero-propagation
                // and pairs with `?:`. Only `? .` (question immediately before dot).
                TokenKind::Question if self.lang == Lang::Sic
                    && self.tokens.get(self.pos + 1).map(|t| t.kind) == Some(TokenKind::Dot) =>
                {
                    self.advance(); // `?`
                    self.advance(); // `.`
                    let name = self.advance().text.clone();
                    e = Expr::new(ExprKind::OptField { base: Box::new(e), name }, sp.clone());
                }
                TokenKind::Dot => {
                    self.advance();
                    let name = self.advance().text.clone();
                    e = Expr::new(ExprKind::Field { base: Box::new(e), name }, sp.clone());
                }
                TokenKind::Arrow => {
                    self.advance();
                    let name = self.advance().text.clone();
                    e = Expr::new(ExprKind::Arrow { base: Box::new(e), name }, sp.clone());
                }
                TokenKind::PlusPlus => {
                    self.advance();
                    e = Expr::new(ExprKind::PostInc { inc: true, expr: Box::new(e) }, sp.clone());
                }
                TokenKind::MinusMinus => {
                    self.advance();
                    e = Expr::new(ExprKind::PostInc { inc: false, expr: Box::new(e) }, sp.clone());
                }
                _ => break,
            }
        }
        Ok(e)
    }

    /// sic lambda (sic.md §"Lambdas"): `[captures](params) [-> ret] { body }` or the
    /// `=> expr` expression-body sugar (normalized to a single `return`). Captures
    /// are `x` (by value), `@x` (shared borrow) or `@mut x` (mutable borrow).
    fn parse_lambda(&mut self) -> Result<Expr> {
        let sp = self.span();
        self.expect(TokenKind::LBracket)?;
        let mut captures = Vec::new();
        while !self.at(TokenKind::RBracket) && !self.at(TokenKind::Eof) {
            let csp = self.span();
            let mut by_ref = false;
            let mut mutable = false;
            let mut weak = false;
            if self.at(TokenKind::At) {
                self.advance();
                by_ref = true;
                if self.at(TokenKind::Ident) && self.peek().text == "mut" { self.advance(); mutable = true; }
            } else if (self.at(TokenKind::Ident) || self.at(TokenKind::TypeName))
                && self.peek().text == "weak" {
                // `[weak x]` — a non-owning capture (sic.md §"Weak").
                self.advance();
                weak = true;
            }
            let name = self.expect_name()?;
            captures.push(LambdaCapture { name, by_ref, mutable, weak, span: csp });
            if !self.eat(TokenKind::Comma) { break; }
        }
        self.expect(TokenKind::RBracket)?;
        let (params, _variadic) = self.parse_params()?;
        let ret = if self.eat(TokenKind::Arrow) { Some(self.parse_type_name()?) } else { None };
        let body = if self.eat(TokenKind::FatArrow) {
            // `=> expr` — the value is the returned result.
            let e = self.parse_assign_expr()?;
            let esp = e.span.clone();
            vec![Stmt::Return(Some(e), esp)]
        } else {
            self.parse_compound_stmt_as_stmts()?
        };
        Ok(Expr::new(ExprKind::Lambda { captures, params, ret, body }, sp))
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        // sic macro invocation (sic.md §"Macros"): expands to `( … )` in place.
        if self.try_expand_macro(MacroPos::Expr)? { return self.parse_expanded(|p| p.parse_primary()); }
        let sp = self.span();
        // sic RTTI (sic.md §"RTTI"): a bare type name in value position is its
        // `type` value, so `type(x) == i64` and `switch (type(x)) { case string: }`
        // work. Gated to primitive-type keywords + sic type-name aliases (`i64`,
        // `string`, `fixed<…>`, …) — NOT typedef identifiers — so `foo * bar`
        // (a typedef times a var) is still a multiply, not a pointer type.
        if self.at_type_value_start() {
            let (ty, _) = self.parse_decl_specifiers()?;
            let (_, ty) = self.parse_declarator(ty)?;
            return Ok(Expr::new(ExprKind::TypeIdOf(ty), sp));
        }
        // A GNU imaginary constant (`1.0fi`): `__sic_imaginary` of the real one.
        if matches!(self.peek_kind(), TokenKind::IntLit | TokenKind::FloatLit) {
            if let Some(text) = imaginary_real_text(&self.peek().text) {
                self.tokens[self.pos].text = text;
                let lit = self.parse_primary()?;
                crate::lower::types::note_complex();
                let f = Expr::new(ExprKind::Ident("__sic_imaginary".to_string()), sp.clone());
                return Ok(Expr::new(ExprKind::Call { func: Box::new(f), args: vec![lit] }, sp));
            }
        }
        match self.peek_kind() {
            // sic lambda `[captures](params) { … }` / `=> expr` (sic.md §"Lambdas").
            // `[` never starts a C primary expression, so this is unambiguous.
            TokenKind::LBracket if self.lang == Lang::Sic => self.parse_lambda(),
            TokenKind::Nullptr => {
                self.advance();
                Ok(Expr::new(ExprKind::Nullptr, sp))
            }
            // sic tuple pack/unpack `tuple(e0, e1, …)` (sic.md §"Tuples").
            TokenKind::Tuple => {
                self.advance();
                self.expect(TokenKind::LParen)?;
                let mut elems = Vec::new();
                while !self.at(TokenKind::RParen) && !self.at(TokenKind::Eof) {
                    elems.push(self.parse_assign_expr()?);
                    if !self.eat(TokenKind::Comma) { break; }
                }
                self.expect(TokenKind::RParen)?;
                Ok(Expr::new(ExprKind::TupleExpr(elems), sp))
            }
            TokenKind::IntLit => {
                let text = self.advance().text.clone();
                // sic `bigint` (sic.md §"Integer sizes"): a plain decimal literal
                // that overflows `u64` becomes a `BigIntLit` carrying its digits,
                // so nothing is lost before it reaches a bigint context.
                if self.lang == Lang::Sic {
                    let digits = text.trim_end_matches(|c| matches!(c, 'u'|'U'|'l'|'L'));
                    let is_plain_decimal = digits.bytes().all(|b| b.is_ascii_digit())
                        && !digits.starts_with('0'); // not hex/oct/binary, not a leading-zero form
                    if is_plain_decimal && digits.parse::<u64>().is_err() {
                        return Ok(Expr::new(ExprKind::BigIntLit(digits.to_string()), sp));
                    }
                    // Past `long`, it still fits `u64`, and a bigint wants its value.
                    if is_plain_decimal && digits.parse::<i64>().is_err() {
                        if let Ok(v) = digits.parse::<u64>() { return Ok(Expr::new(ExprKind::UIntLit(v, true), sp)); }
                    }
                }
                let (val, is_u, is_64) = parse_int_literal(&text);
                let kind = if is_u { ExprKind::UIntLit(val as u64, is_64) } else { ExprKind::IntLit(val, is_64) };
                Ok(Expr::new(kind, sp))
            }
            TokenKind::FloatLit => {
                let text = self.advance().text.clone();
                // sic: keep a PLAIN decimal-point literal (no exponent, no hex, no
                // suffix) as its exact text so a `fixed` binding can build it
                // precisely (sic.md §"Built-in fixed point"); it still acts as a
                // `double` in any float context. Suffixed/exponent/hex floats stay
                // ordinary `FloatLit`.
                if self.lang == Lang::Sic {
                    let plain = text.contains('.')
                        && text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                        && text.bytes().filter(|&b| b == b'.').count() == 1;
                    if plain {
                        return Ok(Expr::new(ExprKind::DecimalLit(text), sp));
                    }
                }
                let body = strip_float_suffix(&text);
                let v = parse_c_float(body);
                // `1.5f` / `1.5F` is a `float` constant (C 6.4.4.2): its value
                // rounded to float precision and its type `float` — it was a
                // `double` (`sizeof(1.0f)` was 8; `double d = 0.1f;` not rounded).
                if is_float_suffix(&text[body.len()..]) {
                    let lit = Expr::new(ExprKind::FloatLit((v as f32) as f64), sp.clone());
                    return Ok(Expr::new(ExprKind::Cast { ty: QualType::new(AstType::Float), expr: Box::new(lit) }, sp));
                }
                // `1.5L` is a `long double` constant, kept exactly (the LLVM back
                // end computes `long double` in x87 precision).
                if matches!(&text[body.len()..], "l" | "L") {
                    let x = sic_ir::f80::parse(body).unwrap_or_else(|| sic_ir::f80::from_f64(v));
                    return Ok(Expr::new(ExprKind::F80Lit(x), sp));
                }
                Ok(Expr::new(ExprKind::FloatLit(v), sp))
            }
            TokenKind::StringLit | TokenKind::WideStringLit
                if self.string_run_is_wide() => self.parse_wide_string_run(sp),
            TokenKind::StringLit => {
                let mut s = self.advance().text.clone();
                // Concatenate adjacent string literals. The token text holds raw
                // C-string bytes and may be invalid UTF-8, so append at the byte
                // level rather than via `&str`.
                while self.at(TokenKind::StringLit) {
                    let next = self.advance().text.as_bytes().to_vec();
                    unsafe { s.as_mut_vec().extend_from_slice(&next); }
                }
                Ok(Expr::new(ExprKind::StringLit(s), sp))
            }
            TokenKind::CharLit => {
                let text = self.advance().text.clone();
                // `u'x'` is a char16_t, `U'x'` a char32_t, `L'x'` a wchar_t
                // (`unsigned short` with -fshort-wchar, else `int`).
                let (ty, digits) = match text.chars().next() {
                    Some('u') => (Some(AstType::Short { signed: false }), &text[1..]),
                    Some('U') => (Some(AstType::Int { signed: false }), &text[1..]),
                    Some('L') if crate::target::short_wchar() => (Some(AstType::Short { signed: false }), &text[1..]),
                    Some('L') => (None, &text[1..]),
                    _ => (None, &text[..]),
                };
                let v: i64 = digits.parse().unwrap_or(0);
                let lit = Expr::new(ExprKind::CharLit(v as i32), sp.clone());
                Ok(match ty {
                    Some(ty) => Expr::new(ExprKind::Cast { ty: QualType::new(ty), expr: Box::new(lit) }, sp),
                    None => lit,
                })
            }
            TokenKind::BoolLit => {
                // sic `true`/`false` — lexed as text "1"/"0", typed `bool`.
                let text = self.advance().text.clone();
                Ok(Expr::new(ExprKind::BoolLit(text == "1"), sp))
            }
            TokenKind::Ident => {
                let name = self.advance().text.clone();
                // Handle va builtins
                match name.as_str() {
                    // The Microsoft x64 ones (`__builtin_ms_va_list`) are told
                    // apart by the list's type when lowering.
                    "__builtin_va_start" | "__builtin_ms_va_start" => return self.parse_va_builtin_start(sp),
                    "__builtin_ms_va_end"    => return self.parse_va_builtin_end(sp),
                    "__builtin_ms_va_copy"   => return self.parse_va_builtin_copy(sp),
                    "__builtin_c23_va_start" => return self.parse_va_builtin_c23_start(sp),
                    "__builtin_va_arg"       => return self.parse_va_builtin_arg(sp),
                    "__builtin_va_end"       => return self.parse_va_builtin_end(sp),
                    "__builtin_va_copy"      => return self.parse_va_builtin_copy(sp),
                    "__builtin_offsetof"     => return self.parse_offsetof(sp),
                    "__alignof__" | "__alignof" | "_Alignof"
                                             => return self.parse_alignof(sp),
                    "__builtin_choose_expr"  => return self.parse_choose_expr(sp),
                    "__builtin_types_compatible_p"
                                             => return self.parse_types_compatible(sp),
                    "__builtin_convertvector" if self.at(TokenKind::LParen)
                                             => return self.parse_convertvector(sp),
                    // sic RTTI (sic.md §"RTTI"): `typeid(x)` / `type(x)` → a `type`
                    // value. The argument may be a type (`typeid(int)`) or an
                    // expression (`type(x)`), like `sizeof`.
                    "typeid" | "type" if self.lang == Lang::Sic && self.at(TokenKind::LParen) => {
                        self.advance(); // consume `(`
                        let node = if self.starts_decl_specifier() {
                            let (ty, _) = self.parse_decl_specifiers()?;
                            let (_, ty) = self.parse_declarator(ty)?;
                            ExprKind::TypeIdOf(ty)
                        } else {
                            let e = self.parse_assign_expr()?;
                            ExprKind::TypeId(Box::new(e))
                        };
                        self.expect(TokenKind::RParen)?;
                        return Ok(Expr::new(node, sp));
                    }
                    // sic exception-guard blocks (sic.md §"Integer overflow",
                    // §"Errors and exceptions") — contextual: `<kw> { … }` only when
                    // immediately followed by `{`; else an ordinary identifier.
                    "overflow" | "divide_by_zero" | "exception"
                        if self.lang == Lang::Sic && self.at(TokenKind::LBrace) =>
                    {
                        let kind = match name.as_str() {
                            "overflow" => GuardKind::Overflow,
                            "divide_by_zero" => GuardKind::DivZero,
                            _ => GuardKind::Exception,
                        };
                        let body = self.parse_compound_stmt_as_stmts()?;
                        return Ok(Expr::new(ExprKind::Guard { kind, body }, sp));
                    }
                    _ => {}
                }
                // sic scope path `A::B::…::member` (sic.md §"Match", §"Namespace").
                if self.at(TokenKind::ColonColon) {
                    return self.parse_scope_path(name, sp);
                }
                // sic generic call with explicit type arguments (turbofish),
                // `add<int>(…)` (sic.md §"Generics"). Recognized by the strict shape
                // `<type,…>(` (which fully backtracks, so `a < b > (c)` stays a
                // comparison) — not gated on a locally-known generic name, so a
                // turbofish call to an *imported* module template also parses.
                if self.lang == Lang::Sic && self.at(TokenKind::Lt) {
                    if let Some(type_args) = self.try_parse_turbofish() {
                        return Ok(Expr::new(ExprKind::GenericRef { name, type_args }, sp));
                    }
                }
                Ok(Expr::new(ExprKind::Ident(name), sp))
            }
            TokenKind::TypeName => {
                // typedef name used as an expression (shouldn't be common, but handle gracefully)
                let name = self.advance().text.clone();
                // sic scope path where the first segment is a type name.
                if self.at(TokenKind::ColonColon) {
                    return self.parse_scope_path(name, sp);
                }
                Ok(Expr::new(ExprKind::Ident(name), sp))
            }
            TokenKind::LParen => {
                self.advance();
                // GCC statement expression: ({ stmts... })
                if self.at(TokenKind::LBrace) {
                    let stmts = self.parse_compound_stmt_as_stmts()?;
                    self.expect(TokenKind::RParen)?;
                    return Ok(Expr::new(ExprKind::StmtExpr(stmts), sp));
                }
                let e = self.parse_expr()?;
                self.expect(TokenKind::RParen)?;
                Ok(e)
            }
            _ => {
                let t = self.peek().clone();
                let after = match self.pos.checked_sub(1).and_then(|p| self.tokens.get(p)) {
                    Some(prev) if self.pos > 0 => format!(" after {}", tok_desc(prev)),
                    _ => String::new(),
                };
                Err(CompileError::at(
                    format!("expected an expression{}, found {}", after, tok_desc(&t)),
                    t.span.file, t.span.line, t.span.col,
                ))
            }
        }
    }

    /// `__builtin_offsetof(type-name, member-designator)` where the designator
    /// is `identifier ( .identifier | [ expr ] )*`.
    /// `__builtin_choose_expr(const_cond, then_expr, else_expr)`.
    fn parse_choose_expr(&mut self, sp: Span) -> Result<Expr> {
        self.expect(TokenKind::LParen)?;
        let cond = Box::new(self.parse_assign_expr()?);
        self.expect(TokenKind::Comma)?;
        let then = Box::new(self.parse_assign_expr()?);
        self.expect(TokenKind::Comma)?;
        let else_ = Box::new(self.parse_assign_expr()?);
        self.expect(TokenKind::RParen)?;
        Ok(Expr::new(ExprKind::ChooseExpr { cond, then, else_ }, sp))
    }

    /// `__builtin_convertvector(expr, type)`: a call whose second argument is
    /// the type (as `type(T)` carries one).
    fn parse_convertvector(&mut self, sp: Span) -> Result<Expr> {
        self.expect(TokenKind::LParen)?;
        let e = self.parse_assign_expr()?;
        self.expect(TokenKind::Comma)?;
        let tsp = self.span();
        let (b, _) = self.parse_decl_specifiers()?;
        let (_, t) = self.parse_declarator(b)?;
        self.expect(TokenKind::RParen)?;
        let func = Expr::new(ExprKind::Ident("__builtin_convertvector".to_string()), sp.clone());
        Ok(Expr::new(ExprKind::Call { func: Box::new(func), args: vec![e, Expr::new(ExprKind::TypeIdOf(t), tsp)] }, sp))
    }

    /// `__builtin_types_compatible_p(type1, type2)`.
    fn parse_types_compatible(&mut self, sp: Span) -> Result<Expr> {
        self.expect(TokenKind::LParen)?;
        let (b1, _) = self.parse_decl_specifiers()?;
        let (_, t1) = self.parse_declarator(b1)?;
        self.expect(TokenKind::Comma)?;
        let (b2, _) = self.parse_decl_specifiers()?;
        let (_, t2) = self.parse_declarator(b2)?;
        self.expect(TokenKind::RParen)?;
        Ok(Expr::new(ExprKind::TypesCompatible(t1, t2), sp))
    }

    /// `__alignof__(type)` / `_Alignof(type)` / `__alignof__ expr`. The keyword
    /// has already been consumed.
    fn parse_alignof(&mut self, sp: Span) -> Result<Expr> {
        if self.at(TokenKind::LParen) && self.is_cast() {
            self.advance(); // (
            let (ty, _) = self.parse_decl_specifiers()?;
            let (_, ty) = self.parse_declarator(ty)?;
            self.expect(TokenKind::RParen)?;
            Ok(Expr::new(ExprKind::AlignofType(ty), sp))
        } else {
            let e = self.parse_unary()?;
            Ok(Expr::new(ExprKind::AlignofExpr(Box::new(e)), sp))
        }
    }

    fn parse_offsetof(&mut self, sp: Span) -> Result<Expr> {
        use crate::ast::OffsetDesignator;
        self.expect(TokenKind::LParen)?;
        let (base, _) = self.parse_decl_specifiers()?;
        let (_, ty) = self.parse_declarator(base)?;
        self.expect(TokenKind::Comma)?;
        let mut designators = Vec::new();
        // First member is a bare identifier.
        designators.push(OffsetDesignator::Field(self.expect_name()?));
        loop {
            if self.eat(TokenKind::Dot) {
                designators.push(OffsetDesignator::Field(self.expect_name()?));
            } else if self.eat(TokenKind::LBracket) {
                let idx = self.parse_assign_expr()?;
                self.expect(TokenKind::RBracket)?;
                designators.push(OffsetDesignator::Index(Box::new(idx)));
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen)?;
        Ok(Expr::new(ExprKind::OffsetOf { ty, designators }, sp))
    }

    fn parse_va_builtin_start(&mut self, sp: Span) -> Result<Expr> {
        self.expect(TokenKind::LParen)?;
        let list = self.parse_assign_expr()?;
        self.expect(TokenKind::Comma)?;
        let last = self.parse_assign_expr()?;
        self.expect(TokenKind::RParen)?;
        Ok(Expr::new(ExprKind::VaStart { list: Box::new(list), last: Box::new(last) }, sp))
    }

    /// C23 `__builtin_c23_va_start(ap, ...)`: the last named-parameter argument
    /// is optional (and, on this target, unused). Accept `(ap)` or `(ap, ...)`
    /// and discard any trailing arguments.
    fn parse_va_builtin_c23_start(&mut self, sp: Span) -> Result<Expr> {
        self.expect(TokenKind::LParen)?;
        let list = self.parse_assign_expr()?;
        let mut last: Option<Expr> = None;
        while self.eat(TokenKind::Comma) {
            let e = self.parse_assign_expr()?;
            if last.is_none() { last = Some(e); }
        }
        self.expect(TokenKind::RParen)?;
        let last = last.unwrap_or_else(|| Expr::new(ExprKind::IntLit(0, false), sp.clone()));
        Ok(Expr::new(ExprKind::VaStart { list: Box::new(list), last: Box::new(last) }, sp))
    }

    fn parse_va_builtin_copy(&mut self, sp: Span) -> Result<Expr> {
        self.expect(TokenKind::LParen)?;
        let dst = self.parse_assign_expr()?;
        self.expect(TokenKind::Comma)?;
        let src = self.parse_assign_expr()?;
        self.expect(TokenKind::RParen)?;
        Ok(Expr::new(ExprKind::VaCopy { dst: Box::new(dst), src: Box::new(src) }, sp))
    }

    fn parse_va_builtin_arg(&mut self, sp: Span) -> Result<Expr> {
        self.expect(TokenKind::LParen)?;
        let list = self.parse_assign_expr()?;
        self.expect(TokenKind::Comma)?;
        let (ty, _) = self.parse_decl_specifiers()?;
        let (_, ty) = self.parse_declarator(ty)?;
        self.expect(TokenKind::RParen)?;
        Ok(Expr::new(ExprKind::VaArg { list: Box::new(list), ty }, sp))
    }

    fn parse_va_builtin_end(&mut self, sp: Span) -> Result<Expr> {
        self.expect(TokenKind::LParen)?;
        let list = self.parse_assign_expr()?;
        self.expect(TokenKind::RParen)?;
        Ok(Expr::new(ExprKind::VaEnd { list: Box::new(list) }, sp))
    }

    // ─── GCC extensions ───────────────────────────────────────────────────────

    fn skip_attributes(&mut self) {
        while self.at(TokenKind::Attribute) {
            self.advance();
            if self.at(TokenKind::LParen) {
                self.capture_vector_size();
                self.skip_balanced_parens();
            }
        }
    }

    /// Skip the tail that can follow a declarator before `;`/`=`/`{`/`,`: an
    /// `__asm__("label")` rename (glibc's `__REDIRECT`) and/or trailing
    /// `__attribute__((...))`, in any order. Needed now that `__attribute__` is
    /// no longer stripped by the preprocessor.
    fn skip_decl_tail(&mut self) {
        loop {
            if self.at(TokenKind::Attribute) {
                self.advance();
                if self.at(TokenKind::LParen) {
                    self.capture_vector_size();
                    self.skip_balanced_parens();
                }
            } else if self.at(TokenKind::Asm) {
                self.advance();
                if self.at(TokenKind::LParen) {
                    // `asm("name")`: a symbol rename, or a register variable's register.
                    // Adjacent strings concatenate: Linux's `asm("%"_ASM_AX)`.
                    let mut label = String::new();
                    let mut k = self.pos + 1;
                    while matches!(self.tokens.get(k).map(|t| t.kind), Some(TokenKind::StringLit)) {
                        label.push_str(&self.tokens[k].text);
                        k += 1;
                    }
                    if k > self.pos + 1 && matches!(self.tokens.get(k).map(|t| t.kind), Some(TokenKind::RParen)) {
                        self.pending_asm_label = Some(label);
                    }
                    self.skip_balanced_parens();
                }
            } else {
                break;
            }
        }
    }

    /// Peek inside an attribute list (positioned at its opening `(`) for a
    /// `vector_size(N)` / `__vector_size__(N)` attribute and record `N` in
    /// `pending_vector_size`. Non-consuming.
    fn capture_vector_size(&mut self) {
        let mut i = self.pos;
        let mut depth = 0i32;
        while i < self.tokens.len() {
            match self.tokens[i].kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => { depth -= 1; if depth <= 0 { break; } }
                TokenKind::Ident => {
                    let name = self.tokens[i].text.as_str();
                    if name == "vector_size" || name == "__vector_size__" {
                        if matches!(self.tokens.get(i + 1).map(|t| t.kind), Some(TokenKind::LParen))
                            && matches!(self.tokens.get(i + 2).map(|t| t.kind), Some(TokenKind::IntLit))
                        {
                            if let Ok(n) = self.tokens[i + 2].text
                                .trim_end_matches(|c: char| c.is_ascii_alphabetic())
                                .parse::<u32>()
                            {
                                self.pending_vector_size = Some(n);
                            }
                        }
                    } else if name == "cleanup" || name == "__cleanup__" {
                        // `cleanup(fn)`: the following token inside the parens is
                        // the cleanup function's name (possibly parenthesized).
                        let mut j = i + 1;
                        while matches!(self.tokens.get(j).map(|t| t.kind), Some(TokenKind::LParen)) { j += 1; }
                        if let Some(t) = self.tokens.get(j) {
                            if t.kind == TokenKind::Ident {
                                self.pending_cleanup = Some(t.text.clone());
                            }
                        }
                    } else if matches!(name, "unused" | "__unused__" | "maybe_unused" | "__maybe_unused__"
                                              | "used" | "__used__") {
                        // `used`: referenced from outside the C code (Linux's
                        // `__ADDRESSABLE`, initcall tables), so never "unused";
                        // a function is emitted even if uncalled.
                        self.pending_unused = true;
                        if name.contains("used") && !name.contains("unused") { self.pending_used = true; }
                    } else if name == "gnu_inline" || name == "__gnu_inline__" {
                        self.pending_gnu_inline = true;
                    } else if name == "alias" || name == "__alias__" {
                        let mut j = i + 2;
                        let mut target = String::new();
                        while let Some(t) = self.tokens.get(j) {
                            if t.kind != TokenKind::StringLit { break; }
                            target.push_str(&t.text);
                            j += 1;
                        }
                        if !target.is_empty() { self.pending_alias = Some(target); }
                    } else if name == "visibility" || name == "__visibility__" {
                        // `protected` is visible to the linker's output as `default`
                        // is; only a hidden symbol changes how it is reached.
                        if let Some(t) = self.tokens.get(i + 2).filter(|t| t.kind == TokenKind::StringLit) {
                            self.pending_visibility = Some(matches!(t.text.as_str(), "hidden" | "internal"));
                        }
                    } else if name == "section" || name == "__section__" {
                        // `section("name")` (adjacent string literals concatenate).
                        if matches!(self.tokens.get(i + 1).map(|t| t.kind), Some(TokenKind::LParen)) {
                            let mut j = i + 2;
                            let mut sec = String::new();
                            while let Some(t) = self.tokens.get(j) {
                                if t.kind != TokenKind::StringLit { break; }
                                sec.push_str(&t.text);
                                j += 1;
                            }
                            if !sec.is_empty() { self.pending_section = Some(sec); }
                        }
                    } else if name == "packed" || name == "__packed__" {
                        self.pending_packed = true;
                    } else if name == "order_sic" || name == "__order_sic__" {
                        self.pending_order = Some(crate::ast::StructOrder::Sic);
                    } else if name == "order_c" || name == "__order_c__" {
                        self.pending_order = Some(crate::ast::StructOrder::C);
                    } else if name == "order_random" || name == "__order_random__" {
                        // Optional numeric seed pins the shuffle: `order_random(42)`.
                        let seed = if matches!(self.tokens.get(i + 1).map(|t| t.kind), Some(TokenKind::LParen)) {
                            self.tokens.get(i + 2).and_then(|t| {
                                let s = t.text.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '_');
                                match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                                    Some(h) => u64::from_str_radix(h, 16).ok(),
                                    None => s.parse::<u64>().ok(),
                                }
                            })
                        } else { None };
                        self.pending_order = Some(crate::ast::StructOrder::Random(seed));
                    } else if name == "order" || name == "__order__" {
                        // `order(a, b, c)` = explicit field-name order; bare `order`
                        // (or an empty list) = keep the declaration (C) order.
                        let mut mode = crate::ast::StructOrder::C;
                        if matches!(self.tokens.get(i + 1).map(|t| t.kind), Some(TokenKind::LParen)) {
                            if let Some(rp) = self.matching_rparen(i + 1) {
                                let mut names = Vec::new();
                                for k in (i + 2)..rp {
                                    if matches!(self.tokens[k].kind, TokenKind::Ident | TokenKind::TypeName) {
                                        names.push(self.tokens[k].text.clone());
                                    }
                                }
                                if !names.is_empty() {
                                    mode = crate::ast::StructOrder::Custom(names);
                                }
                            }
                        }
                        self.pending_order = Some(mode);
                    } else if name == "aligned" || name == "__aligned__" {
                        // `aligned(EXPR)`: force alignment to the constant EXPR
                        // (e.g. `16`, `sizeof(void*)`, `2 * sizeof(void *)` as in
                        // QEMU_ALIGNED). Bare `aligned` is the largest alignment of
                        // any type (`__BIGGEST_ALIGNMENT__`).
                        if !matches!(self.tokens.get(i + 1).map(|t| t.kind), Some(TokenKind::LParen)) {
                            self.pending_aligned = Some(self.pending_aligned.unwrap_or(0).max(16));
                        } else {
                            if let Some(rp) = self.matching_rparen(i + 1) {
                                if let Some(n) = self.eval_align_tokens(i + 2, rp) {
                                    self.pending_aligned =
                                        Some(self.pending_aligned.unwrap_or(0).max(n));
                                } else if let Some(e) = self.parse_tokens_as_expr(i + 2, rp) {
                                    // Needs type sizes: evaluated when lowering.
                                    self.pending_aligned_expr = Some(Box::new(e));
                                }
                            }
                        }
                    } else if matches!(name, "ms_abi" | "__ms_abi__") {
                        // The Microsoft x64 convention, for the function type
                        // this attribute belongs to.
                        self.pending_ms_abi = true;
                    } else if matches!(name, "sysv_abi" | "__sysv_abi__") {
                        // System V: the default here.
                    } else if let Some(what) = unsupported_attribute(name, || {
                        // `regparm(0)` asks for the default.
                        self.tokens.get(i + 2).map(|t| t.text.clone())
                    }) {
                        self.pending_cc = Some((what, self.tokens[i].span.clone()));
                    } else if name == "weak" || name == "__weak__" {
                        self.pending_weak = true;
                    } else if name == "always_inline" || name == "__always_inline__" {
                        self.pending_always_inline = true;
                    } else if name == "noinline" || name == "__noinline__" {
                        self.pending_noinline = true;
                    } else if name == "noreturn" || name == "__noreturn__" {
                        self.pending_noreturn = true;
                    } else if name == "no_stack_protector" || name == "__no_stack_protector__" {
                        self.pending_no_ssp = true;
                    } else if name == "patchable_function_entry" || name == "__patchable_function_entry__" {
                        // `(N)` or `(N, M)`.
                        let num = |k: usize| self.tokens.get(k).filter(|t| t.kind == TokenKind::IntLit)
                            .and_then(|t| t.text.trim_end_matches(|c: char| c.is_ascii_alphabetic()).parse::<u32>().ok());
                        if let Some(n) = num(i + 2) {
                            let m = if self.tokens.get(i + 3).map(|t| t.kind) == Some(TokenKind::Comma) { num(i + 4).unwrap_or(0) } else { 0 };
                            self.pending_patchable = Some((n, m));
                        }
                    } else if name == "target" || name == "__target__" {
                        // `("avx2")`, `("avx2,bmi2")` or `("avx2", "bmi2")`.
                        let mut parts = Vec::new();
                        let mut k = i + 2;
                        while let Some(t) = self.tokens.get(k).filter(|t| t.kind == TokenKind::StringLit) {
                            parts.push(t.text.clone());
                            k += 1;
                            if self.tokens.get(k).map(|t| t.kind) == Some(TokenKind::Comma) { k += 1; }
                        }
                        if !parts.is_empty() { self.pending_target = Some(parts.join(",")); }
                    } else if name == "constructor" || name == "__constructor__" {
                        // Optional priority: `constructor(101)`. Default 65535
                        // (GCC's default, run after all prioritized constructors).
                        let prio = if matches!(self.tokens.get(i + 1).map(|t| t.kind), Some(TokenKind::LParen)) {
                            self.tokens.get(i + 2)
                                .and_then(|t| t.text.parse::<i32>().ok())
                                .unwrap_or(65535)
                        } else { 65535 };
                        self.pending_constructor = Some(sic_ir::RunAt::Startup(prio));
                    } else if name == "destructor" || name == "__destructor__" {
                        // `destructor(N)`: run at exit.
                        let prio = if matches!(self.tokens.get(i + 1).map(|t| t.kind), Some(TokenKind::LParen)) {
                            self.tokens.get(i + 2)
                                .and_then(|t| t.text.parse::<i32>().ok())
                                .unwrap_or(65535)
                        } else { 65535 };
                        self.pending_constructor = Some(sic_ir::RunAt::Exit(prio));
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    /// Index of the `)` matching the `(` at `lparen_idx`, or None.
    fn matching_rparen(&self, lparen_idx: usize) -> Option<usize> {
        let mut depth = 0i32;
        let mut i = lparen_idx;
        while i < self.tokens.len() {
            match self.tokens[i].kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => { depth -= 1; if depth == 0 { return Some(i); } }
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// Evaluate the constant expression in an `aligned(...)` argument over the
    /// token range `[lo, hi)`. Handles the forms that appear in alignment
    /// attributes: integer literals, `sizeof(...)` (taken as the 8-byte machine
    /// word — sic targets 64-bit), parentheses, and `<<`, `+`, `*`. Returns None
    /// for anything it doesn't understand (the attribute is then ignored, as
    /// before). Operators are handled at the outermost (depth-0) level, splitting
    /// at the last occurrence for left-associativity; precedence low→high is
    /// `<<`, `+`, `*`.
    /// The size of `( built-in type )` in `tokens[lo..hi]`: `char`, `short`,
    /// `int`, `long` (+ `long long`), `float`, `double`, `_Bool`, `__int128`,
    /// with signedness words, or any pointer. None for anything else.
    fn builtin_sizeof_tokens(&self, lo: usize, hi: usize) -> Option<u32> {
        if hi < lo + 3 || self.tokens[lo].kind != TokenKind::LParen || self.matching_rparen(lo) != Some(hi - 1) {
            return None;
        }
        let toks = &self.tokens[lo + 1..hi - 1];
        // The target's sizes (`-m32`: 4-byte pointers and `long`, Linux's
        // `__aligned(2 * sizeof(unsigned long))` on struct page).
        let ptr = crate::target::ptr_size() as u32;
        if toks.iter().any(|t| t.kind == TokenKind::Star) { return Some(ptr); }
        let mut longs = 0;
        let mut base: Option<u32> = None;
        for t in toks {
            match t.kind {
                TokenKind::Signed | TokenKind::Unsigned | TokenKind::Const | TokenKind::Volatile => {}
                TokenKind::Long => longs += 1,
                TokenKind::Char | TokenKind::Bool => base = Some(1),
                TokenKind::Short => base = Some(2),
                TokenKind::Int => { if base.is_none() { base = Some(4); } }
                TokenKind::Float => base = Some(4),
                TokenKind::Double => base = Some(8),
                TokenKind::TypeName if t.text == "__int128" || t.text == "__int128_t" || t.text == "__uint128_t" => base = Some(16),
                _ => return None,
            }
        }
        Some(match (base, longs) {
            (Some(8), 1) => if ptr == 4 { 12 } else { 16 }, // long double
            (Some(4) | None, 1) => ptr,  // long
            (Some(4) | None, 2..) => 8,  // long long
            (Some(b), _) => b,
            (None, _) => 4,              // `unsigned` alone
        })
    }

    /// `tokens[lo..hi]` parsed as one expression (the position is restored);
    /// None unless it is exactly one expression.
    fn parse_tokens_as_expr(&mut self, lo: usize, hi: usize) -> Option<Expr> {
        if lo >= hi { return None; }
        let save = self.pos;
        self.pos = lo;
        let e = self.parse_constant_expr();
        let end = self.pos;
        self.pos = save;
        match e { Ok(e) if end == hi => Some(e), _ => None }
    }

    fn eval_align_tokens(&self, lo: usize, hi: usize) -> Option<u32> {
        if lo >= hi { return None; }
        // Strip a fully-enclosing paren pair.
        if self.tokens[lo].kind == TokenKind::LParen
            && self.matching_rparen(lo) == Some(hi - 1)
        {
            return self.eval_align_tokens(lo + 1, hi - 1);
        }
        // Scan for a top-level (depth 0) split operator, lowest precedence first.
        for op in [TokenKind::Shl, TokenKind::Plus, TokenKind::Star] {
            let mut depth = 0i32;
            let mut split = None;
            for i in lo..hi {
                match self.tokens[i].kind {
                    TokenKind::LParen => depth += 1,
                    TokenKind::RParen => depth -= 1,
                    k if depth == 0 && k == op => split = Some(i), // last occurrence
                    _ => {}
                }
            }
            if let Some(s) = split {
                let l = self.eval_align_tokens(lo, s)?;
                let r = self.eval_align_tokens(s + 1, hi)?;
                return Some(match op {
                    TokenKind::Shl => l.wrapping_shl(r),
                    TokenKind::Plus => l.wrapping_add(r),
                    _ => l.wrapping_mul(r),
                });
            }
        }
        // Atom: a bare integer literal, or `sizeof(T)` of a built-in type
        // (`aligned(sizeof(int))` is Linux's atomic_t, `sizeof(void *)` QEMU's
        // QEMU_ALIGNED). A typedef or struct operand is unknown here (None:
        // the attribute is not applied) rather than guessed.
        if self.tokens[lo].kind == TokenKind::Sizeof {
            return self.builtin_sizeof_tokens(lo + 1, hi);
        }
        if hi - lo == 1 && self.tokens[lo].kind == TokenKind::IntLit {
            return self.tokens[lo].text
                .trim_end_matches(|c: char| c.is_ascii_alphabetic())
                .parse::<u32>()
                .ok();
        }
        None
    }

    /// Wrap `ty` as a `vector_size(n)` vector: an array of `n / sizeof(elem)`
    /// elements (a sized aggregate, so `sizeof`/lane-indexing/`|`/`&` work).
    fn apply_vector_size(&self, ty: QualType, n: u32) -> QualType {
        let span = Span::default();
        // The parser knows only typedef NAMES, not their sizes: for a typedef
        // element (`int64_t __attribute__((vector_size(16)))`) the lane count is
        // left as `n / sizeof(elem)` for type lowering to fold. (Assuming size 1
        // gave 16 lanes = a 128-byte "vector".)
        let size = if matches!(ty.ty, AstType::Named(_)) {
            Expr::new(ExprKind::BinOp {
                op: BinOpKind::Div,
                lhs: Box::new(Expr::new(ExprKind::IntLit(n as i64, false), span.clone())),
                rhs: Box::new(Expr::new(ExprKind::SizeofType(ty.clone()), span.clone())),
            }, span)
        } else {
            let lanes = (n / ast_type_byte_size(&ty.ty).max(1)).max(1);
            Expr::new(ExprKind::IntLit(lanes as i64, false), span)
        };
        QualType::new(AstType::Array { base: Box::new(ty), size: Some(Box::new(size)), vector: true })
    }

    fn skip_balanced_parens(&mut self) {
        if !self.at(TokenKind::LParen) { return; }
        self.advance();
        let mut depth = 1usize;
        while depth > 0 && !self.at(TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::LParen => { depth += 1; self.advance(); }
                TokenKind::RParen => { depth -= 1; self.advance(); }
                _ => { self.advance(); }
            }
        }
    }

    /// `asm [volatile|inline|goto]* ( "tmpl" [: outs [: ins [: clobbers [: labels]]]] );`
    /// A `::` token (sic mode lexes one) counts as two section separators.
    fn parse_asm_stmt(&mut self, sp: Span) -> Result<Stmt> {
        self.advance(); // asm / __asm__
        let mut goto = false;
        loop {
            if self.at(TokenKind::Volatile) || self.at(TokenKind::Inline) { self.advance(); continue; }
            if self.at(TokenKind::Goto) { self.advance(); goto = true; continue; }
            break;
        }
        self.expect(TokenKind::LParen)?;
        let mut template = String::new();
        while self.at(TokenKind::StringLit) {
            let t = self.advance().text.as_bytes().to_vec();
            unsafe { template.as_mut_vec().extend_from_slice(&t); }
        }
        // Section index: 0 = outputs, 1 = inputs, 2 = clobbers, 3 = labels.
        let mut sections: [Vec<AsmOperand>; 2] = [Vec::new(), Vec::new()];
        let mut clobbers = Vec::new();
        let mut labels = Vec::new();
        let mut section: i32 = -1;
        while !self.at(TokenKind::RParen) && !self.at(TokenKind::Eof) {
            if self.eat(TokenKind::ColonColon) { section += 2; continue; }
            if self.eat(TokenKind::Colon) { section += 1; continue; }
            if self.eat(TokenKind::Comma) { continue; }
            match section {
                0 | 1 => {
                    let mut name = None;
                    if self.eat(TokenKind::LBracket) {
                        // A symbolic operand name is an identifier (`[1]` is not).
                        if !self.at(TokenKind::Ident) && !self.at(TokenKind::TypeName) {
                            let sp = self.span();
                            return Err(CompileError::at("expected identifier as the asm operand name",
                                sp.file.clone(), sp.line, sp.col));
                        }
                        name = Some(self.advance().text.clone());
                        self.expect(TokenKind::RBracket)?;
                    }
                    let mut constraint = String::new();
                    while self.at(TokenKind::StringLit) { constraint.push_str(&self.advance().text.clone()); }
                    self.expect(TokenKind::LParen)?;
                    let expr = self.parse_expr()?;
                    self.expect(TokenKind::RParen)?;
                    sections[section as usize].push(AsmOperand { name, constraint, expr });
                }
                2 => {
                    let mut c = String::new();
                    while self.at(TokenKind::StringLit) { c.push_str(&self.advance().text.clone()); }
                    if c.is_empty() { self.advance(); } else { clobbers.push(c); }
                }
                _ => {
                    let name = self.advance().text.clone();
                    labels.push(self.scoped_label(name));
                    goto = true;
                }
            }
        }
        self.expect(TokenKind::RParen)?;
        self.eat(TokenKind::Semi);
        // Basic asm (no colon at all) is emitted as written: `%` is not operand
        // syntax there (Linux's `asm volatile ("outb %al, $0x80")`).
        if section < 0 { template = template.replace('%', "%%"); }
        let [outputs, inputs] = sections;
        Ok(Stmt::Asm(Box::new(AsmStmt { template, outputs, inputs, clobbers, goto, labels, span: sp })))
    }

    /// An `inline` definition without `static`/`extern` that is an external
    /// definition after all: it has `gnu_inline` (Linux's `inline`), or the unit
    /// also declares it without `inline` (C11 6.7.4p7; EXPORT_SYMBOL's
    /// `extern typeof(sym) sym;`).
    fn external_inlines(&self, decls: &mut [Decl]) {
        let mut external: sic_ir::fast_hash::HashSet<String> = self.gnu_inline.iter().cloned().collect();
        for d in decls.iter() {
            match d {
                Decl::Func { name, body: None, inline: false, storage, .. }
                    if !matches!(storage, Some(StorageClass::Static)) => { external.insert(name.clone()); }
                Decl::Var { base_ty, declarators, .. } if matches!(base_ty.storage, Some(StorageClass::Extern)) => {
                    for v in declarators {
                        if let AstType::Typeof(e) = &v.ty.ty {
                            if matches!(&e.kind, ExprKind::Ident(n) if *n == v.name) { external.insert(v.name.clone()); }
                        }
                    }
                }
                _ => {}
            }
        }
        for d in decls.iter_mut() {
            if let Decl::Func { name, body: Some(_), inline, storage: None, .. } = d {
                if *inline && external.contains(name.as_str()) { *inline = false; }
            }
        }
    }

    /// Bind `name` to the alias target just parsed, if any, in the unit's
    /// assembler text; the target stays in the object however little C uses it.
    fn take_alias(&mut self, name: &str, storage: &Option<StorageClass>) -> bool {
        let Some(target) = self.pending_alias.take() else { return false };
        let bind = if self.pending_weak { format!("\t.weak\t{}\n", name) }
            else if matches!(storage, Some(StorageClass::Static)) { String::new() }
            else { format!("\t.globl\t{}\n", name) };
        self.file_asm.push(format!("{}\t.set\t{}, {}\n", bind, name, target));
        self.used_fns.push(target);
        true
    }

    fn parse_file_asm(&mut self) -> Result<()> {
        self.advance(); // asm / __asm__
        if self.at(TokenKind::Volatile) { self.advance(); }
        self.expect(TokenKind::LParen)?;
        let mut text = String::new();
        while self.at(TokenKind::StringLit) {
            let t = self.advance().text.as_bytes().to_vec();
            unsafe { text.as_mut_vec().extend_from_slice(&t); }
        }
        self.expect(TokenKind::RParen)?;
        self.eat(TokenKind::Semi);
        self.file_asm.push(text);
        Ok(())
    }
}

// ─── Integer literal parsing ──────────────────────────────────────────────────

/// Parse an integer literal into `(value, is_unsigned, is_64bit)`. `is_unsigned`
/// comes from a `u`/`U` suffix. A literal is 64-bit when it carries an `l`/`L`
/// suffix (on LP64 both `long` and `long long` are 64-bit) or its value doesn't
/// fit in *any* 32-bit type — so a bare `0xFFFFFFFF` (a 32-bit `unsigned int`
/// in C) stays 32-bit.
/// Natural alignment (bytes) of a type, for `_Alignas(type)`. Covers scalars
/// and pointers exactly; aggregates/typedefs fall back to a conservative value.
/// True if `ty` is a struct/union/enum *definition* (carries a body), as opposed
/// to a bare reference like `struct P`. Used to allow a trailing-`;`-less
/// definition in SIC mode.
fn is_aggregate_definition(ty: &AstType) -> bool {
    match ty {
        AstType::Struct(sd) => sd.fields.is_some(),
        AstType::Union(ud) => ud.fields.is_some(),
        AstType::Enum(ed) => ed.variants.is_some(),
        _ => false,
    }
}

/// `int f(int n, typeof(n) m)`: an earlier parameter's type. Parameters have no
/// scope when they are lowered, so it is resolved here.
fn typeof_earlier_param(qt: &mut QualType, earlier: &[Param]) {
    match &mut qt.ty {
        AstType::Pointer { base, .. } | AstType::Array { base, .. } => typeof_earlier_param(base, earlier),
        AstType::Typeof(e) => {
            let ExprKind::Ident(n) = &e.kind else { return };
            let Some(p) = earlier.iter().find(|p| p.name.as_deref() == Some(n.as_str())) else { return };
            let quals = std::mem::take(&mut qt.qualifiers);
            *qt = p.ty.clone();
            qt.qualifiers.extend(quals);
        }
        _ => {}
    }
}

fn ast_type_alignment(ty: &AstType) -> u32 {
    match ty {
        AstType::Char { .. } | AstType::Bool => 1,
        AstType::Short { .. } => 2,
        AstType::Int { .. } | AstType::Float => 4,
        AstType::Long { .. } | AstType::LongLong { .. }
        | AstType::Double | AstType::Pointer { .. } => 8,
        AstType::LongDouble => 16,
        AstType::Array { base, .. } => ast_type_alignment(&base.ty),
        _ => 8,
    }
}

/// Replace the sentinel leaf type (a `Named` placeholder) inside a declarator
/// type with `repl`. Used to splice a grouped declarator's suffixed base into
/// the position occupied by its inner declarator's placeholder leaf.
fn subst_sentinel(ty: QualType, sentinel: &str, repl: &QualType) -> QualType {
    match ty.ty {
        AstType::Named(ref n) if n == sentinel => repl.clone(),
        AstType::Pointer { base, quals } => QualType {
            ty: AstType::Pointer { base: Box::new(subst_sentinel(*base, sentinel, repl)), quals },
            qualifiers: ty.qualifiers, storage: ty.storage,
        },
        AstType::Function { ret, params, variadic } => QualType {
            ty: AstType::Function { ret: Box::new(subst_sentinel(*ret, sentinel, repl)), params, variadic },
            qualifiers: ty.qualifiers, storage: ty.storage,
        },
        AstType::Array { base, size, vector } => QualType {
            ty: AstType::Array { base: Box::new(subst_sentinel(*base, sentinel, repl)), size, vector },
            qualifiers: ty.qualifiers, storage: ty.storage,
        },
        _ => ty,
    }
}

fn parse_int_literal(text: &str) -> (i64, bool, bool) {
    let s = text.trim_end_matches(|c| matches!(c, 'u'|'U'|'l'|'L'));
    let lower = text.to_lowercase();
    let suffix_u = lower.contains('u');
    let suffix_l = lower.contains('l');

    let (raw, hex_oct): (u64, bool) = if s.starts_with("0x") || s.starts_with("0X") {
        (u64::from_str_radix(&s[2..], 16).unwrap_or(0), true)
    } else if s.starts_with("0b") || s.starts_with("0B") {
        // Binary literal (C23 / GNU extension).
        (u64::from_str_radix(&s[2..], 2).unwrap_or(0), true)
    } else if s.len() > 1 && s.starts_with('0') {
        (u64::from_str_radix(&s[1..], 8).unwrap_or(0), true)
    } else {
        (s.parse::<u64>().unwrap_or(0), false)
    };

    // C integer-literal type (C11 6.4.4.1): walk the candidate types in order and
    // pick the first that holds the value. A DECIMAL literal without a `u` suffix
    // only ever picks SIGNED types (`int`→`long`→`long long`); a HEX/OCTAL/BINARY
    // literal without `u` may fall through to an UNSIGNED type when the value does
    // not fit the signed one (so `0xFFFFFFFF` is `unsigned int`, not a signed -1).
    // A `u` suffix forces unsigned; an `l` suffix forces at least `long` (64 bits,
    // 32 on i386), `ll` 64 bits.
    let suffix_l = if sic_ir::target::is_i386() { lower.contains("ll") } else { suffix_l };
    let (is_u, is_64) = if suffix_u {
        (true, suffix_l || raw > u32::MAX as u64)
    } else if !suffix_l && raw <= i32::MAX as u64 {
        (false, false)                                   // int
    } else if hex_oct && !suffix_l && raw <= u32::MAX as u64 {
        (true, false)                                    // unsigned int (hex/oct only)
    } else if raw <= i64::MAX as u64 {
        (false, true)                                    // long
    } else {
        // Doesn't fit signed 64-bit: hex/oct → unsigned long; a decimal here is
        // technically `unsigned long long` in C too (a would-be-negative bare
        // decimal), so treat both as unsigned 64-bit rather than a negative value.
        (true, true)
    };
    (raw as i64, is_u, is_64)
}

/// Parse a C floating-point literal body (suffix already stripped) into an
/// `f64`. Handles decimal floats via the standard parser and C99 hex floats
/// (`0x1p64`, `0x1.8p-3`) which Rust's `str::parse` rejects.
/// Strip a floating-point literal's suffix, including C23 `_FloatN` widths
/// (`f16`/`f32`/`f64`/`f128`, `bf16`) and the plain `f`/`F`/`l`/`L`.
/// Byte size of a primitive `AstType` (on the target), used to size a
/// `vector_size(N)` vector as an array of `N / size` elements. Non-primitive
/// bases default to 1 (byte granularity), which still gives the right total size.
fn ast_type_byte_size(ty: &AstType) -> u32 {
    match ty {
        AstType::Char { .. } | AstType::Bool => 1,
        AstType::Short { .. } => 2,
        AstType::Int { .. } | AstType::Float => 4,
        AstType::LongLong { .. } | AstType::Double => 8,
        AstType::Long { .. } | AstType::Pointer { .. } => crate::target::ptr_size() as u32,
        AstType::Named(n) => match n.as_str() {
            "int8" | "i8" | "uint8" | "u8" => 1,
            "int16" | "i16" | "uint16" | "u16" | "_Float16" | "__bf16" | "__fp16" => 2,
            "int32" | "i32" | "uint32" | "u32" | "_Float32" => 4,
            "int64" | "i64" | "uint64" | "u64" | "isize" | "usize" | "_Float64" => 8,
            "int128" | "i128" | "uint128" | "u128" => 16,
            _ => 1,
        },
        _ => 1,
    }
}

/// Whether a statement transfers control out of its switch case, so that the
/// case does not fall through implicitly. `break`/`fallthrough` are the explicit
/// sic terminators; `return`/`goto`/`continue` also leave the case. A braced
/// block terminates iff its last statement does, and an `if/else` terminates iff
/// both arms do.
fn stmt_terminates_case(s: &Stmt) -> bool {
    match s {
        Stmt::Break(_) | Stmt::Fallthrough(_) | Stmt::Return(..)
        | Stmt::Goto(..) | Stmt::Continue(_) => true,
        Stmt::Block(ss, _) => ss.last().map_or(false, stmt_terminates_case),
        Stmt::If { then, else_: Some(e), .. } => {
            stmt_terminates_case(then) && stmt_terminates_case(e)
        }
        _ => false,
    }
}

/// A token as a diagnostic shows it: `)`, `foo`, number `12`, end of input.
pub(crate) fn tok_desc(t: &Token) -> String {
    match t.kind {
        TokenKind::Eof => "end of input".to_string(),
        TokenKind::IntLit | TokenKind::FloatLit => format!("number `{}`", t.text),
        TokenKind::StringLit | TokenKind::WideStringLit => "a string literal".to_string(),
        TokenKind::CharLit => "a character literal".to_string(),
        _ if !t.text.is_empty() => format!("`{}`", t.text),
        k => kind_spelling(k),
    }
}

/// How an expected token kind is written in source.
pub(crate) fn kind_spelling(k: TokenKind) -> String {
    use TokenKind::*;
    let s = match k {
        LParen => "(", RParen => ")", LBrace => "{", RBrace => "}", LBracket => "[", RBracket => "]",
        Semi => ";", Comma => ",", Colon => ":", ColonColon => "::", Dot => ".", Arrow => "->",
        Eq => "=", FatArrow => "=>", Lt => "<", Gt => ">", Star => "*", Question => "?",
        Ident => return "an identifier".to_string(),
        IntLit => return "a number".to_string(),
        StringLit => return "a string literal".to_string(),
        Eof => return "end of input".to_string(),
        other => return format!("`{}`", format!("{:?}", other).to_lowercase()),
    };
    format!("`{}`", s)
}

/// The suffix makes a `float` (not `double`/`long double`) constant.
/// The warning for an attribute sic accepts but does not implement, if `name` is
/// one: on i386 the calling conventions that pass arguments in registers or pop
/// them (`arg` is the attribute's first argument token, for `regparm(N)`).
fn unsupported_attribute(name: &str, arg: impl FnOnce() -> Option<String>) -> Option<String> {
    let name = name.trim_start_matches("__").trim_end_matches("__");
    let i386 = crate::target::is_i386();
    match name {
        "regparm" if i386 && arg().as_deref() != Some("0") =>
            Some("`regparm` is not implemented: all arguments are passed on the stack".into()),
        "stdcall" | "fastcall" | "thiscall" | "vectorcall" if i386 =>
            Some(format!("the `{}` calling convention is not implemented: the function uses cdecl", name)),
        _ => None,
    }
}

/// A number token with an imaginary suffix (`i`/`j`, GNU) without it, else None.
fn imaginary_real_text(text: &str) -> Option<String> {
    let hex = text.starts_with("0x") || text.starts_with("0X");
    let digits_end = text.char_indices()
        .find(|&(_, c)| !(c.is_ascii_hexdigit() && hex || c.is_ascii_digit() || matches!(c, '.' | 'x' | 'X' | 'p' | 'P' | '+' | '-')
            || (!hex && matches!(c, 'e' | 'E'))))
        .map_or(text.len(), |(i, _)| i);
    let suffix = &text[digits_end..];
    let pos = suffix.find(|c| matches!(c, 'i' | 'j' | 'I' | 'J'))?;
    let mut t = text.to_string();
    t.remove(digits_end + pos);
    Some(t)
}

fn is_float_suffix(suf: &str) -> bool {
    matches!(suf, "f" | "F" | "f32" | "F32")
}

fn strip_float_suffix(text: &str) -> &str {
    for suf in ["bf16", "BF16", "f128", "F128", "f64", "F64", "f32", "F32",
                "f16", "F16", "f", "F", "l", "L"] {
        if let Some(b) = text.strip_suffix(suf) {
            return b;
        }
    }
    text
}

fn parse_c_float(body: &str) -> f64 {
    let lower = body.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("0x") {
        // rest = <hexint>[.<hexfrac>]p[+-]<decexp>
        let (mantissa, exp) = match rest.split_once('p') {
            Some((m, e)) => (m, e.parse::<i32>().unwrap_or(0)),
            None => (rest, 0),
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((i, f)) => (i, f),
            None => (mantissa, ""),
        };
        let mut value = 0.0f64;
        for c in int_part.chars() {
            if let Some(d) = c.to_digit(16) { value = value * 16.0 + d as f64; }
        }
        let mut scale = 1.0f64 / 16.0;
        for c in frac_part.chars() {
            if let Some(d) = c.to_digit(16) { value += d as f64 * scale; scale /= 16.0; }
        }
        value * 2f64.powi(exp)
    } else {
        body.parse().unwrap_or(0.0)
    }
}

/// sic generic functions (sic.md §"Generics"): pre-scan the token stream for
/// `name<T, U>(` headers. The `<…>` list is written *after* the return type and
/// function name, so we must learn the type-parameter identifiers up front for the
/// return/parameter types that mention them to parse as types. Records the function
/// name in `fns` and every type-parameter identifier in `params`.
///
/// The recognized shape is strict — an identifier, then `<`, then a comma-separated
/// list of *plain identifiers* (no operators), then `>`, then `(` — so an ordinary
/// comparison chain like `a < b > (c)` is not mistaken for a generic header.
/// A keyword or built-in type word (`new`, `default`, `union`, `string`): a
/// word token other than a plain identifier.
fn is_kw_word(t: &Token) -> bool {
    t.kind != TokenKind::Ident
        && t.text.chars().next().map_or(false, |c| c.is_ascii_alphabetic() || c == '_')
        && t.text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What every file of a folder module declares that the parser must know
/// before it meets it: the names of types (a SIC struct, union, enum or
/// bitfield, a typedef), generic functions, and macros. The files are parsed one
/// by one, then lowered together, so without it a file could call a sibling's
/// functions but not name its types.
#[derive(Default, Clone)]
pub struct ModuleScope {
    types: HashSet<String>,
    /// Struct names forward-declared in some file and defined in none.
    forward: HashSet<String>,
    generic_fns: HashSet<String>,
    macros: HashMap<String, MacroDef>,
}

impl ModuleScope {
    /// The scope of the files given as (tokens, characters, path), SIC sources.
    pub fn of(files: &[(&[Token], &[char], &str)]) -> Result<ModuleScope> {
        let mut scope = ModuleScope::default();
        for (tokens, chars, path) in files {
            scan_type_names(tokens, &mut scope.types, &mut scope.forward);
            let mut params = HashSet::default();
            scan_generic_fns(tokens, &mut scope.generic_fns, &mut params);
            // The macro definitions, parsed where they stand.
            let at: Vec<usize> = (0..tokens.len()).filter(|&i| tokens[i].kind == TokenKind::Ident
                && tokens[i].text == "macro_rules"
                && matches!(tokens.get(i + 1).map(|t| t.kind), Some(TokenKind::Ident) | Some(TokenKind::TypeName)))
                .collect();
            if at.is_empty() { continue; }
            let mut p = Parser::new_lang(tokens.to_vec(), path.to_string(), Lang::Sic);
            p.set_source_chars(chars);
            for i in at {
                p.pos = i;
                p.try_macro_definition()?;
            }
            for (n, m) in p.macros.drain() {
                if !p.prelude_macros.contains(&n) { scope.macros.insert(n, m); }
            }
        }
        scope.forward.retain(|n| !scope.types.contains(n));
        Ok(scope)
    }
}

/// The type names a SIC unit declares, wherever they stand: a SIC type name
/// needs no `struct` keyword, so `S f(void);` may come before `struct S {…}`.
/// Only SIC sources: a C header keeps C's rules. A typedef's names are the
/// identifiers before a `;`, `,` or `[`, or in `(*name)`, outside its braces.
/// The type names a SIC unit defines (`struct S {`, typedefs), and in
/// `forward` the structs it forward-declares (`struct S;`).
fn scan_type_names(tokens: &[Token], types: &mut HashSet<String>, forward: &mut HashSet<String>) {
    let sic = |t: &Token| t.span.file.as_deref().map_or(true, |f| f.ends_with(".sic"));
    for (i, w) in tokens.windows(3).enumerate() {
        if matches!(w[0].kind, TokenKind::Struct | TokenKind::Union | TokenKind::Enum | TokenKind::Bitfield)
            && w[1].kind == TokenKind::Ident && w[2].kind == TokenKind::LBrace && sic(&w[1])
        {
            types.insert(w[1].text.clone());
        }
        // `struct S;` as a declaration of its own (not `x = struct S;`-like
        // fragments: it starts a statement).
        let starts = i == 0 || matches!(tokens[i - 1].kind, TokenKind::Semi | TokenKind::RBrace | TokenKind::LBrace);
        if w[0].kind == TokenKind::Struct && w[1].kind == TokenKind::Ident && w[2].kind == TokenKind::Semi
            && starts && sic(&w[1])
        {
            forward.insert(w[1].text.clone());
        }
    }
    let mut depth = 0i32;
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i].kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => depth -= 1,
            TokenKind::Typedef if depth == 0 && sic(&tokens[i]) => {
                let (mut braces, mut parens) = (0i32, 0i32);
                let mut j = i + 1;
                while j < tokens.len() {
                    let t = &tokens[j];
                    match t.kind {
                        TokenKind::LBrace => braces += 1,
                        TokenKind::RBrace => braces -= 1,
                        TokenKind::LParen => parens += 1,
                        TokenKind::RParen => parens -= 1,
                        TokenKind::Semi if braces == 0 => break,
                        TokenKind::Ident if braces == 0 => {
                            let next = tokens.get(j + 1).map(|t| t.kind);
                            let prev = tokens.get(j - 1).map(|t| t.kind);
                            let named = (parens == 0 && matches!(next, Some(TokenKind::Semi | TokenKind::Comma | TokenKind::LBracket)))
                                || (prev == Some(TokenKind::Star) && next == Some(TokenKind::RParen)
                                    && tokens.get(j - 2).map(|t| t.kind) == Some(TokenKind::LParen));
                            if named { types.insert(t.text.clone()); }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                i = j;
            }
            _ => {}
        }
        i += 1;
    }
}

fn scan_generic_fns(tokens: &[Token], fns: &mut HashSet<String>, params: &mut HashSet<String>) {
    let mut i = 0;
    while i + 2 < tokens.len() {
        if tokens[i].kind == TokenKind::Ident && tokens[i + 1].kind == TokenKind::Lt {
            let mut j = i + 2;
            let mut names = Vec::new();
            let mut expect_ident = true;
            let ok = loop {
                match tokens.get(j).map(|t| t.kind) {
                    Some(TokenKind::Ident) if expect_ident => {
                        names.push(tokens[j].text.clone());
                        expect_ident = false;
                        j += 1;
                    }
                    Some(TokenKind::Comma) if !expect_ident => { expect_ident = true; j += 1; }
                    Some(TokenKind::Gt) if !expect_ident && !names.is_empty() => { j += 1; break true; }
                    _ => break false,
                }
            };
            if ok && tokens.get(j).map(|t| t.kind) == Some(TokenKind::LParen) {
                fns.insert(tokens[i].text.clone());
                for n in names { params.insert(n); }
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

/// Append the characters of a narrow literal piece as wide code units.
fn push_units(units: &mut Vec<u32>, piece: &str, prefix: char) {
    for c in String::from_utf8_lossy(piece.as_bytes()).chars() {
        if crate::lower::types::wide_is_utf16(prefix) {
            let mut buf = [0u16; 2];
            units.extend(c.encode_utf16(&mut buf).iter().map(|&u| u as u32));
        } else {
            units.push(c as u32);
        }
    }
}

/// Take an `ms_abi` qualifier off the result type `ty` of a function being
/// built, or off the type a chain of pointers ends in (`T __efiapi *f(…)` puts
/// it on `T`): it is the function's, as a result type cannot be a function.
/// (On a typedef of a function type in a declaration of no function —
/// `efi_get_time_t __efiapi *get_time;` — it stays, for the type.)
fn take_ms_abi(ty: &mut QualType) -> bool {
    if let Some(i) = ty.qualifiers.iter().position(|q| *q == TypeQual::MsAbi) {
        ty.qualifiers.remove(i);
        return true;
    }
    match &mut ty.ty {
        AstType::Pointer { base, .. } => take_ms_abi(base),
        _ => false,
    }
}
