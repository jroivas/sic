//! `sic --dump-sir`: a `.sir` file as CBOR diagnostic notation (RFC 8949 §8),
//! one table entry, instruction or field per line, with what its indexes and
//! tags stand for in `#` comments: `[1, 11, 10, 5],  # %11 = Load %10, i32`.
//! It reads any CBOR; the comments come only where the layout is `.sir`'s.

use std::fmt::Debug;

use super::*;

/// Items that fit in this many columns go on one line.
const WIDTH: usize = 100;
/// Comments start at this column, or after the item when it is longer.
const COMMENT_COL: usize = 48;

static NULL: Value = Value::Null;

/// The optional keys that hold string or type indexes (sic/design/sir.md, the
/// module map), and what each entry is: s a string, t a type, . anything else.
/// An empty pattern: the value itself is one string.
const META: [(&str, &str); 24] = [
    ("source_file", ""), ("module_producer", ""), ("sic_module", ""),
    ("imported_links", "s"), ("float_vararg_externs", "s"), ("file_asm", "s"), ("weak_externs", "s"),
    ("hidden_symbols", "s"), ("visible_symbols", "s"), ("noreturn", "s"), ("no_stack_protector", "s"),
    ("used_functions", "s"), ("sic_generic_fn_exports", "s"), ("sic_module_deps", "s"),
    ("type_defs", "st"), ("debug_types", "st"), ("sic_type_aliases", "ss"), ("asm_text_helpers", "ss"),
    ("data_sections", "ss"), ("fn_sections", "ss"), ("fn_targets", "ss"), ("sic_struct_ctors", "ss"),
    ("sic_struct_dtors", "ss"), ("sic_struct_methods", "sss"),
];

/// Operand kinds, one letter per field after the tag: d dest, D dest?, v val,
/// O val?, V [val], t ty, u uint, U uint?, s str, S str?, f funcref, b bool,
/// k block id, B/N/C/P/A/M an operator from BINOPS/UNOPS/CASTOPS/CMPOPS/
/// ATOMICOPS/SIMD, x anything else (shown as `…`).
pub(crate) const INSTRS: [(&str, &str); 37] = [
    ("Alloca", "dtU"), ("Load", "dvt"), ("LoadReadonly", "dvt"), ("Store", "vv"),
    ("VolatileLoad", "dvt"), ("VolatileStore", "vv"), ("BinOp", "dBvvt"), ("UnaryOp", "dNvt"),
    ("Cast", "dCvt"), ("Cmp", "dPvvt"), ("Call", "DfVt"), ("CallIndirect", "DvVtt"),
    ("GetFieldPtr", "dvuSut"), ("GetElemPtr", "dvvut"), ("PtrOffset", "dvv"), ("Select", "dvvvt"),
    ("VecMoveMask", "dvt"), ("Simd", "dMVtt"), ("MemCopy", "vvuu"), ("MemSet", "vvuu"),
    ("VlaAlloc", "dvf"), ("VlaFree", "uvf"), ("DynAlloca", "dvf"), ("InlineAsm", "ssxxs"),
    ("BSwap", "dvt"), ("AtomicLoad", "dvt"), ("AtomicStore", "vvt"), ("Fence", ""),
    ("AtomicRmw", "dAvvt"), ("AtomicCas", "dvvvt"), ("VaStart", "v"), ("VaArg", "dvt"),
    ("VaEnd", "v"), ("ReturnAddress", "d"), ("FrameAddress", "d"), ("SrcLine", "u"),
    ("DbgVar", "stub"),
];
pub(crate) const TERMS: [(&str, &str); 5] = [("Ret", "O"), ("Jump", "k"), ("CondJump", "vkk"), ("Switch", "vkx"), ("Unreachable", "")];
const FN_FIELDS: [&str; 11] = [
    "name", "sig", "params", "blocks", "linkage", "constructor", "noinline", "always_inline",
    "volatile_slots", "next_val_id", "next_block_id",
];

fn ix(v: &Value) -> Option<usize> {
    match v { Value::Integer(n) => usize::try_from(i128::from(*n)).ok(), _ => None }
}

fn at(a: &[Value], n: usize) -> &Value { a.get(n).unwrap_or(&NULL) }

fn op_name<T: Debug>(table: &[T], v: &Value) -> String {
    ix(v).and_then(|i| table.get(i)).map_or("?".to_string(), |t| format!("{:?}", t))
}

/// `s` fit for a one-line comment: control characters escaped, long text cut.
fn short(s: &str) -> String {
    let e: String = s.chars().map(|c| if c.is_control() { c.escape_debug().collect() } else { c.to_string() }).collect();
    if e.chars().count() <= 80 { e } else { format!("{}…", e.chars().take(80).collect::<String>()) }
}

fn quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// `v` on one line.
fn flat(v: &Value) -> String {
    match v {
        Value::Integer(n) => i128::from(*n).to_string(),
        Value::Bytes(b) => format!("h'{}'", b.iter().map(|x| format!("{:02x}", x)).collect::<String>()),
        Value::Float(f) => format!("{:?}", f),
        Value::Text(s) => quote(s),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        Value::Tag(t, v) => format!("{}({})", t, flat(v)),
        Value::Array(a) => format!("[{}]", a.iter().map(flat).collect::<Vec<_>>().join(", ")),
        Value::Map(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("{}: {}", flat(k), flat(v))).collect::<Vec<_>>().join(", ")),
        #[allow(unreachable_patterns)]
        _ => format!("{:?}", v),
    }
}

struct Dump<'a> {
    strings: Vec<&'a str>,
    types: &'a [Value],
    globals: Vec<String>,
    functions: Vec<String>,
    externs: Vec<String>,
    out: String,
}

impl<'a> Dump<'a> {
    fn line(&mut self, ind: usize, text: &str, comment: &str) {
        let start = self.out.len();
        self.out.push_str(&" ".repeat(ind));
        self.out.push_str(text);
        if !comment.is_empty() {
            let len = self.out.len() - start;
            self.out.push_str(&" ".repeat(COMMENT_COL.saturating_sub(len).max(2)));
            self.out.push_str("# ");
            self.out.push_str(comment);
        }
        self.out.push('\n');
    }

    fn s(&self, v: &Value) -> String {
        ix(v).and_then(|i| self.strings.get(i)).map_or("?".to_string(), |s| short(s))
    }

    fn name(names: &[String], v: &Value) -> String {
        ix(v).and_then(|i| names.get(i)).cloned().unwrap_or_else(|| "?".to_string())
    }

    fn ty(&self, v: &Value) -> String { self.ty_at(v, 0) }

    fn ty_at(&self, v: &Value, depth: usize) -> String {
        let Some(Value::Array(e)) = ix(v).and_then(|i| self.types.get(i)) else { return "?".to_string() };
        let sub = |n: usize| self.ty_at(at(e, n), depth + 1);
        match ix(at(e, 0)) {
            Some(0) => "void".to_string(),
            Some(1) => "bool".to_string(),
            Some(2) => format!("{}{}", if *at(e, 2) == Value::Bool(true) { "i" } else { "u" }, flat(at(e, 1))),
            Some(3) => "f32".to_string(),
            Some(4) => "f64".to_string(),
            Some(5) => "f80".to_string(),
            Some(6) => format!("{}*", sub(1)),
            Some(7) => format!("[{}; {}]", sub(1), flat(at(e, 2))),
            Some(k @ (8 | 9)) => {
                let kw = if k == 8 { "struct" } else { "union" };
                if *at(e, 1) != Value::Null { return format!("{}.{}", kw, self.s(at(e, 1))); }
                let Value::Array(fields) = at(e, 3) else { return format!("{}{{?}}", kw) };
                if depth > 1 { return format!("{}{{…}}", kw); }
                let f: Vec<String> = fields.iter().map(|f| match f {
                    Value::Array(p) => self.ty_at(at(p, 1), depth + 1),
                    _ => "?".to_string(),
                }).collect();
                format!("{}{{{}}}", kw, f.join(", "))
            }
            Some(10) => {
                let mut p: Vec<String> = match at(e, 2) {
                    Value::Array(p) => p.iter().map(|t| self.ty_at(t, depth + 1)).collect(),
                    _ => vec!["?".to_string()],
                };
                if *at(e, 3) == Value::Bool(true) { p.push("...".to_string()); }
                format!("fn({}) -> {}", p.join(", "), sub(1))
            }
            _ => "?".to_string(),
        }
    }

    fn funcref(&self, v: &Value) -> String {
        match ix(v) {
            Some(n) if n % 2 == 1 => format!("@{}", Self::name(&self.externs, &uint(n as u64 / 2))),
            Some(n) => format!("@{}", Self::name(&self.functions, &uint(n as u64 / 2))),
            None => "?".to_string(),
        }
    }

    fn val(&self, v: &Value) -> String {
        match v {
            Value::Integer(_) => format!("%{}", flat(v)),
            Value::Array(a) => match ix(at(a, 0)) {
                Some(1) => format!("@{}", Self::name(&self.globals, at(a, 1))),
                Some(2) => self.funcref(at(a, 1)),
                Some(3) => self.constant(at(a, 1)),
                _ => "?".to_string(),
            },
            _ => "?".to_string(),
        }
    }

    fn constant(&self, c: &Value) -> String {
        let Value::Array(c) = c else { return "?".to_string() };
        match ix(at(c, 0)) {
            Some(0 | 1) => flat(at(c, 1)),
            Some(2) => match at(c, 1) {
                Value::Integer(n) => u64::try_from(i128::from(*n)).map_or("?".to_string(), |b| format!("{:?}", f64::from_bits(b))),
                _ => "?".to_string(),
            },
            Some(3) => flat(at(c, 1)),
            Some(4) => "null".to_string(),
            Some(5) => "undef".to_string(),
            Some(6) => match at(c, 1) { Value::Bytes(b) => format!("bytes[{}]", b.len()), _ => "?".to_string() },
            Some(7) => "zeroinit".to_string(),
            Some(8) => format!("&@{}", Self::name(&self.globals, at(c, 1))),
            Some(9) => {
                let n = match at(c, 1) { Value::Bytes(b) => b.len(), _ => 0 };
                let r = match at(c, 2) { Value::Array(r) => r.len(), _ => 0 };
                format!("aggregate[{} bytes, {} relocs]", n, r)
            }
            Some(10) => match at(c, 1) {
                Value::Bytes(b) => match <[u8; 10]>::try_from(b.as_slice()) {
                    Ok(x) => format!("{:?}L", sic_ir::f80::to_f64(&x)),
                    Err(_) => "?".to_string(),
                },
                _ => "?".to_string(),
            },
            _ => "?".to_string(),
        }
    }

    fn simd(&self, v: &Value) -> String {
        let table = simd_ops();
        let (tag, arg) = match v {
            Value::Array(a) => (at(a, 0), Some(at(a, 1))),
            _ => (v, None),
        };
        let Some(op) = ix(tag).and_then(|i| table.get(i)) else { return "?".to_string() };
        let name = format!("{:?}", op);
        let name = name.split('(').next().unwrap_or("?");
        match (op, arg) {
            (SimdOp::ICmp(_), Some(a)) => format!("{}({})", name, op_name(&CMPOPS, a)),
            (SimdOp::FCmp(_), Some(a)) => format!("{}({})", name, op_name(&FCMPS, a)),
            (SimdOp::Extract(_) | SimdOp::Insert(_), Some(a)) => format!("{}({})", name, flat(a)),
            _ => name.to_string(),
        }
    }

    /// An instruction or terminator in words, as `--emit-ir` would say it.
    fn describe(&self, table: &[(&str, &str)], v: &Value) -> String {
        let Value::Array(a) = v else { return String::new() };
        let Some(&(name, kinds)) = ix(at(a, 0)).and_then(|i| table.get(i)) else { return "unknown tag".to_string() };
        let (mut dest, mut head, mut ops) = (String::new(), name.to_string(), Vec::new());
        for (k, v) in kinds.chars().zip(a.iter().skip(1)) {
            let null = *v == Value::Null;
            match k {
                'd' | 'D' if !null => dest = format!("%{} = ", flat(v)),
                'v' => ops.push(self.val(v)),
                'O' if !null => ops.push(self.val(v)),
                'V' => ops.push(match v {
                    Value::Array(l) => format!("({})", l.iter().map(|x| self.val(x)).collect::<Vec<_>>().join(", ")),
                    _ => "?".to_string(),
                }),
                't' => ops.push(self.ty(v)),
                'u' | 'b' => ops.push(flat(v)),
                'U' if !null => ops.push(flat(v)),
                's' => ops.push(format!("\"{}\"", self.s(v))),
                'S' if !null => ops.push(format!("\"{}\"", self.s(v))),
                'f' => ops.push(self.funcref(v)),
                'k' => ops.push(format!("bb{}", flat(v))),
                'B' => head = format!("{} {}", head, op_name(&BINOPS, v)),
                'N' => head = format!("{} {}", head, op_name(&UNOPS, v)),
                'C' => head = format!("{} {}", head, op_name(&CASTOPS, v)),
                'P' => head = format!("{} {}", head, op_name(&CMPOPS, v)),
                'A' => head = format!("{} {}", head, op_name(&ATOMICOPS, v)),
                'M' => head = format!("{} {}", head, self.simd(v)),
                'x' => ops.push("…".to_string()),
                _ => {}
            }
        }
        if ops.is_empty() { format!("{}{}", dest, head) } else { format!("{}{} {}", dest, head, ops.join(", ")) }
    }

    /// `v` at indent `ind`: on one line when it fits, else one item per line.
    fn value(&mut self, ind: usize, prefix: &str, v: &Value, comma: &str, comment: &str) {
        let f = flat(v);
        let (open, close, items): (String, &str, Vec<(String, &Value)>) = match v {
            Value::Array(a) => ("[".to_string(), "]", a.iter().map(|x| (String::new(), x)).collect()),
            Value::Map(m) => ("{".to_string(), "}", m.iter().map(|(k, x)| (format!("{}: ", flat(k)), x)).collect()),
            Value::Tag(t, x) => (format!("{}(", t), ")", vec![(String::new(), &**x)]),
            _ => (String::new(), "", Vec::new()),
        };
        if items.is_empty() || ind + prefix.len() + f.len() + comma.len() <= WIDTH {
            return self.line(ind, &format!("{}{}{}", prefix, f, comma), comment);
        }
        self.line(ind, &format!("{}{}", prefix, open), comment);
        let n = items.len();
        for (i, (p, x)) in items.into_iter().enumerate() {
            self.value(ind + 2, &p, x, if i + 1 < n { "," } else { "" }, "");
        }
        self.line(ind, &format!("{}{}", close, comma), "");
    }

    /// A table: each entry on its own line, `note` saying what entry `i` is.
    fn table(&mut self, ind: usize, prefix: &str, v: &Value, comma: &str, note: impl Fn(&Self, usize, &Value) -> String) {
        let Value::Array(a) = v else { return self.value(ind, prefix, v, comma, "") };
        if a.is_empty() { return self.line(ind, &format!("{}[]{}", prefix, comma), ""); }
        self.line(ind, &format!("{}[", prefix), &format!("{} entries", a.len()));
        for (i, x) in a.iter().enumerate() {
            let c = note(self, i, x);
            self.value(ind + 2, "", x, if i + 1 < a.len() { "," } else { "" }, &c);
        }
        self.line(ind, &format!("]{}", comma), "");
    }

    /// A metadata entry by its pattern (`META`).
    fn entry(&self, pat: &str, v: &Value) -> String {
        let one = |k: char, v: &Value| match k { 's' => self.s(v), 't' => self.ty(v), _ => flat(v) };
        match v {
            Value::Array(a) => pat.chars().zip(a).map(|(k, v)| one(k, v)).collect::<Vec<_>>().join(", "),
            _ => one(pat.chars().next().unwrap_or('.'), v),
        }
    }

    fn function(&mut self, ind: usize, i: usize, f: &Value, comma: &str) {
        let Value::Array(a) = f else { return self.value(ind, "", f, comma, "") };
        self.line(ind, "[", &format!("f{}: {}", i, Self::name(&self.functions, &uint(i as u64))));
        for (n, x) in a.iter().enumerate() {
            let c = if n + 1 < a.len() { "," } else { "" };
            let field = FN_FIELDS.get(n).copied().unwrap_or("?");
            match n {
                1 => { let t = self.ty(x); self.value(ind + 2, "", x, c, &format!("{}: {}", field, t)) }
                2 => {
                    let p = match x {
                        Value::Array(p) => p.iter().map(|p| match p {
                            Value::Array(p) => format!("{}: {}", self.s(at(p, 0)), self.ty(at(p, 1))),
                            _ => "?".to_string(),
                        }).collect::<Vec<_>>().join(", "),
                        _ => "?".to_string(),
                    };
                    let note = if p.is_empty() { field.to_string() } else { format!("{}: {}", field, p) };
                    self.value(ind + 2, "", x, c, &note)
                }
                3 => match x {
                    Value::Array(blocks) if !blocks.is_empty() => {
                        self.line(ind + 2, "[", field);
                        for (b, block) in blocks.iter().enumerate() {
                            self.block(ind + 4, block, if b + 1 < blocks.len() { "," } else { "" });
                        }
                        self.line(ind + 2, &format!("]{}", c), "");
                    }
                    _ => self.value(ind + 2, "", x, c, field),
                },
                0 => { let s = self.s(x); self.value(ind + 2, "", x, c, &format!("{}: {}", field, s)) }
                4 => { let l = op_name(&LINKAGES, x); self.value(ind + 2, "", x, c, &format!("{}: {}", field, l)) }
                _ => self.value(ind + 2, "", x, c, field),
            }
        }
        self.line(ind, &format!("]{}", comma), "");
    }

    fn block(&mut self, ind: usize, b: &Value, comma: &str) {
        let Value::Array(a) = b else { return self.value(ind, "", b, comma, "") };
        let mut head = format!("bb{}", flat(at(a, 0)));
        if *at(a, 1) != Value::Null { head = format!("{} ({})", head, self.s(at(a, 1))); }
        self.line(ind, "[", &head);
        self.line(ind + 2, &format!("{},", flat(at(a, 0))), "id");
        self.line(ind + 2, &format!("{},", flat(at(a, 1))), "label");
        match at(a, 2) {
            Value::Array(instrs) if !instrs.is_empty() => {
                self.line(ind + 2, "[", "instructions");
                for (i, x) in instrs.iter().enumerate() {
                    let d = self.describe(&INSTRS, x);
                    self.value(ind + 4, "", x, if i + 1 < instrs.len() { "," } else { "" }, &d);
                }
                self.line(ind + 2, "],", "");
            }
            x => self.line(ind + 2, &format!("{},", flat(x)), "instructions"),
        }
        let d = self.describe(&TERMS, at(a, 3));
        self.value(ind + 2, "", at(a, 3), "", &d);
        for x in a.iter().skip(4) { self.value(ind + 2, "", x, "", ""); }
        self.line(ind, &format!("]{}", comma), "");
    }
}

/// `data`, a `.sir` file (or any CBOR), as annotated diagnostic notation.
pub fn dump(data: &[u8]) -> R<String> {
    let top: Value = cbor2::from_slice(data).map_err(|e| format!("not CBOR: {}", e))?;
    let map = match &top {
        Value::Tag(SELF_DESCRIBE, m) => match &**m { Value::Map(m) => Some(m), _ => None },
        _ => None,
    };
    let get = |k: &str| map.and_then(|m| m.iter().find(|(x, _)| *x == Value::Text(k.to_string()))).map(|(_, v)| v);
    let list = |k: &str| match get(k) { Some(Value::Array(a)) => a.as_slice(), _ => &[] };
    let strings: Vec<&str> = list("strings").iter().map(|s| match s { Value::Text(t) => t.as_str(), _ => "?" }).collect();
    let mut d = Dump { strings, types: list("types"), globals: Vec::new(), functions: Vec::new(), externs: Vec::new(), out: String::new() };
    let names = |d: &Dump, k: &str| list(k).iter().map(|e| match e {
        Value::Array(e) => d.s(at(e, 0)),
        _ => "?".to_string(),
    }).collect::<Vec<_>>();
    d.globals = names(&d, "globals");
    d.functions = names(&d, "functions");
    d.externs = names(&d, "externs");

    let Some(map) = map else {
        d.value(0, "", &top, "", "not a .sir file: plain CBOR");
        return Ok(d.out);
    };
    d.line(0, &format!("{}({{", SELF_DESCRIBE), "");
    for (n, (k, v)) in map.iter().enumerate() {
        let comma = if n + 1 < map.len() { "," } else { "" };
        let prefix = format!("  {}: ", flat(k));
        let prefix = prefix.trim_start();
        match k {
            Value::Text(k) if k == "strings" => d.table(2, prefix, v, comma, |_, i, _| i.to_string()),
            Value::Text(k) if k == "types" => d.table(2, prefix, v, comma, |d, i, _| format!("{}: {}", i, d.ty(&uint(i as u64)))),
            Value::Text(k) if k == "globals" => d.table(2, prefix, v, comma, |d, i, g| {
                let ty = match g { Value::Array(g) => d.ty(at(g, 1)), _ => "?".to_string() };
                format!("g{}: @{}: {}", i, Dump::name(&d.globals, &uint(i as u64)), ty)
            }),
            Value::Text(k) if k == "externs" => d.table(2, prefix, v, comma, |d, i, e| {
                let ty = match e { Value::Array(e) => d.ty(at(e, 1)), _ => "?".to_string() };
                format!("fe{}: @{}: {}", i, Dump::name(&d.externs, &uint(i as u64)), ty)
            }),
            Value::Text(k) if k == "functions" => match v {
                Value::Array(f) if !f.is_empty() => {
                    d.line(2, &format!("{}[", prefix), &format!("{} entries", f.len()));
                    for (i, x) in f.iter().enumerate() {
                        d.function(4, i, x, if i + 1 < f.len() { "," } else { "" });
                    }
                    d.line(2, &format!("]{}", comma), "");
                }
                _ => d.value(2, prefix, v, comma, ""),
            },
            Value::Text(k) if k == "name" => { let s = d.s(v); d.value(2, prefix, v, comma, &s) }
            Value::Text(k) => match META.iter().find(|(m, _)| m == k) {
                Some((_, "")) => { let s = d.s(v); d.value(2, prefix, v, comma, &s) }
                Some((_, pat)) => d.table(2, prefix, v, comma, |d, _, e| d.entry(pat, e)),
                None => d.value(2, prefix, v, comma, ""),
            },
            _ => d.value(2, prefix, v, comma, ""),
        }
    }
    d.line(0, "})", "");
    Ok(d.out)
}
