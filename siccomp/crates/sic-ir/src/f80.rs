//! `long double` (x86-64 SysV: x87 80-bit extended precision in a 16-byte,
//! 16-aligned slot). sic computes it as a 64-bit `double` but keeps the real
//! 80-bit format in memory and at every C boundary, so structs, pointers,
//! by-value arguments, varargs and `st(0)` returns match gcc bit for bit; only
//! the precision of sic's own arithmetic is that of `double`.
//!
//! The backend converts at those boundaries with four tiny x87 helpers, emitted
//! as module-local machine code (bytes from GNU `as`):
//!
//! ```text
//! __sic_f80_load:  fldt (%rdi); fstpl -8(%rsp); movsd -8(%rsp),%xmm0; ret   double (const void *)
//! __sic_f80_store: movsd %xmm0,-8(%rsp); fldl -8(%rsp); fstpt (%rdi); ret   void (void *, double)
//! __sic_f80_st0:   fstpl -8(%rsp); movsd -8(%rsp),%xmm0; ret                double (): pop st(0)
//! __sic_f80_ret:   movsd %xmm0,-8(%rsp); fldl -8(%rsp); ret                 void (double): push st(0)
//! ```
//!
//! `st0`/`ret` implement the return convention: a call of a function returning
//! `long double` is followed by `__sic_f80_st0` (Cranelift itself never uses
//! the x87 stack, so `st(0)` survives until then), and such a function calls
//! `__sic_f80_ret` right before it returns.

pub const F80_LOAD: &str = "__sic_f80_load";
pub const F80_STORE: &str = "__sic_f80_store";
pub const F80_ST0: &str = "__sic_f80_st0";
pub const F80_RET: &str = "__sic_f80_ret";

/// Machine code of each helper, by symbol name.
pub const F80_HELPERS: &[(&str, &[u8])] = &[
    (F80_LOAD, &[0xdb, 0x2f, 0xdd, 0x5c, 0x24, 0xf8, 0xf2, 0x0f, 0x10, 0x44, 0x24, 0xf8, 0xc3]),
    (F80_STORE, &[0xf2, 0x0f, 0x11, 0x44, 0x24, 0xf8, 0xdd, 0x44, 0x24, 0xf8, 0xdb, 0x3f, 0xc3]),
    (F80_ST0, &[0xdd, 0x5c, 0x24, 0xf8, 0xf2, 0x0f, 0x10, 0x44, 0x24, 0xf8, 0xc3]),
    (F80_RET, &[0xf2, 0x0f, 0x11, 0x44, 0x24, 0xf8, 0xdd, 0x44, 0x24, 0xf8, 0xc3]),
];

/// The 16-byte memory image of `v` as an x87 extended-precision value (10
/// significant bytes, little-endian, then 6 zero padding bytes). Exact: every
/// `double` (including subnormals, infinities and NaNs) is representable.
pub fn f64_to_f80_bytes(v: f64) -> [u8; 16] {
    let bits = v.to_bits();
    let sign = (bits >> 63) as u16;
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    let (e80, mant): (u16, u64) = if exp == 0 {
        if frac == 0 {
            (0, 0)
        } else {
            // Subnormal double = frac * 2^-1074: normalize (explicit integer bit).
            let lz = frac.leading_zeros() as i32;
            ((15372 - lz) as u16, frac << lz)
        }
    } else if exp == 0x7ff {
        (0x7fff, (1u64 << 63) | (frac << 11))
    } else {
        ((exp - 1023 + 16383) as u16, (1u64 << 63) | (frac << 11))
    };
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&mant.to_le_bytes());
    out[8..10].copy_from_slice(&((sign << 15) | e80).to_le_bytes());
    out
}

/// The 10 bytes of an x87 extended value: the 64-bit significand (with its
/// explicit integer bit), then the sign and the 15-bit exponent, little-endian.
pub type F80 = [u8; 10];

/// `v` as an x87 extended value (exact).
pub fn from_f64(v: f64) -> F80 {
    let b = f64_to_f80_bytes(v);
    let mut out = [0u8; 10];
    out.copy_from_slice(&b[..10]);
    out
}

/// The 16-byte memory image of `x` (6 zero padding bytes after it).
pub fn image(x: &F80) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..10].copy_from_slice(x);
    out
}

/// `x` rounded to the nearest `double` (ties to even), as `fstpl` does.
pub fn to_f64(x: &F80) -> f64 {
    let mant = u64::from_le_bytes(x[..8].try_into().unwrap());
    let se = u16::from_le_bytes([x[8], x[9]]);
    let neg = se >> 15 == 1;
    let exp = (se & 0x7fff) as i64;
    let sign = if neg { -1.0 } else { 1.0 };
    if exp == 0x7fff {
        return if mant << 1 == 0 { sign * f64::INFINITY } else { f64::NAN.copysign(sign) };
    }
    if mant == 0 { return if neg { -0.0 } else { 0.0 }; }
    // value = mant * 2^(exp - 16383 - 63); a 0 exponent is 2^(1 - 16383 - 63).
    let s = exp.max(1) - 16446;
    let (m, e) = round(&Big::from_u64(mant), s, false, 53, -1074);
    let bits = if m == 0 {
        0
    } else if m >> 52 == 0 {
        m as u64 // subnormal: e is -1074
    } else {
        let biased = e + 52 + 1023;
        if biased >= 2047 { 0x7ff << 52 } else { ((biased as u64) << 52) | (m as u64 & ((1 << 52) - 1)) }
    };
    f64::from_bits(bits | (neg as u64) << 63)
}

/// The x87 extended value of a C floating literal (`0.1`, `1e-4000`,
/// `0x1.8p3`, an `l`/`L`/`f` suffix allowed), correctly rounded (ties to
/// even) as GCC's: big-integer arithmetic, no floating point. None if `text`
/// is no literal.
pub fn parse(text: &str) -> Option<F80> {
    let t = text.trim_end_matches(['l', 'L', 'f', 'F']);
    let (q, s, sticky) = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        parse_hex(h)?
    } else {
        parse_dec(t)?
    };
    let (m, e) = round(&q, s, sticky, 64, -16445);
    let (mant, exp) = if m == 0 {
        (0u64, 0u16)
    } else if m >> 63 == 0 {
        (m as u64, 0) // subnormal: e is -16445
    } else {
        let biased = e + 63 + 16383;
        if biased >= 0x7fff { (1u64 << 63, 0x7fff) } else { (m as u64, biased as u16) }
    };
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(&mant.to_le_bytes());
    out[8..].copy_from_slice(&exp.to_le_bytes());
    Some(out)
}

/// A finite `x` as (negative, significand, e) with the value significand * 2^e.
/// None for an infinity or a NaN.
fn decode(x: &F80) -> Option<(bool, u64, i64)> {
    let mant = u64::from_le_bytes(x[..8].try_into().unwrap());
    let se = u16::from_le_bytes([x[8], x[9]]);
    let exp = (se & 0x7fff) as i64;
    if exp == 0x7fff { return None; }
    Some((se >> 15 == 1, mant, exp.max(1) - 16446))
}

/// q * 2^s (plus a little when `sticky`), negated if `neg`, rounded to an x87 value.
fn encode(neg: bool, q: &Big, s: i64, sticky: bool) -> F80 {
    let (m, e) = round(q, s, sticky, 64, -16445);
    let (mant, exp) = if m == 0 {
        (0u64, 0u16)
    } else if m >> 63 == 0 {
        (m as u64, 0)
    } else {
        let biased = e + 63 + 16383;
        if biased >= 0x7fff { (1u64 << 63, 0x7fff) } else { (m as u64, biased as u16) }
    };
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(&mant.to_le_bytes());
    out[8..].copy_from_slice(&(exp | (neg as u16) << 15).to_le_bytes());
    out
}

/// An integer, rounded to an x87 value (exact up to 64 bits).
pub fn from_i128(v: i128) -> F80 {
    let a = v.unsigned_abs();
    encode(v < 0, &Big::from_u64(a as u64).plus_high(a >> 64), 0, false)
}

/// `a + b`, rounded as x87 arithmetic does (to nearest, 64-bit significand).
/// None when an operand is an infinity or a NaN.
pub fn add(a: &F80, b: &F80) -> Option<F80> {
    let (na, ma, ea) = decode(a)?;
    let (nb, mb, eb) = decode(b)?;
    let e = ea.min(eb);
    let mut x = Big::from_u64(ma);
    x.shl((ea - e) as u32);
    let mut y = Big::from_u64(mb);
    y.shl((eb - e) as u32);
    if na == nb { 
        let neg = na && (!x.is_zero() || !y.is_zero() || (ma == 0 && mb == 0));
        x.add(&y);
        return Some(encode(neg && !x.is_zero() || (na && nb && x.is_zero()), &x, e, false));
    }
    // Different signs: the larger magnitude's sign; an exact zero is +0.
    match x.cmp(&y) {
        std::cmp::Ordering::Equal => Some(encode(false, &Big::default(), 0, false)),
        std::cmp::Ordering::Greater => { x.sub(&y); Some(encode(na, &x, e, false)) }
        std::cmp::Ordering::Less => { y.sub(&x); Some(encode(nb, &y, e, false)) }
    }
}

/// `a - b` (see `add`).
pub fn sub(a: &F80, b: &F80) -> Option<F80> {
    let mut nb = *b;
    nb[9] ^= 0x80;
    add(a, &nb)
}

/// `a * b` (see `add`).
pub fn mul(a: &F80, b: &F80) -> Option<F80> {
    let (na, ma, ea) = decode(a)?;
    let (nb, mb, eb) = decode(b)?;
    let p = ma as u128 * mb as u128;
    Some(encode(na != nb, &Big::from_u64(p as u64).plus_high(p >> 64), ea + eb, false))
}

/// `a / b` (see `add`); None for a zero divisor too.
pub fn div(a: &F80, b: &F80) -> Option<F80> {
    let (na, ma, ea) = decode(a)?;
    let (nb, mb, eb) = decode(b)?;
    if mb == 0 { return None; }
    let mut num = Big::from_u64(ma);
    num.shl(130);
    let (q, exact) = num.div(&Big::from_u64(mb));
    Some(encode(na != nb, &q, ea - eb - 130, !exact))
}

/// A hex literal's digits after `0x`: q * 2^s exactly.
fn parse_hex(h: &str) -> Option<(Big, i64, bool)> {
    let (digits, exp) = match h.find(['p', 'P']) {
        Some(i) => (&h[..i], h[i + 1..].parse::<i64>().ok()?),
        None => (h, 0),
    };
    let mut q = Big::default();
    let mut frac = 0i64;
    let mut dot = false;
    let mut any = false;
    for c in digits.chars() {
        if c == '.' {
            if dot { return None; }
            dot = true;
            continue;
        }
        let d = c.to_digit(16)?;
        q.mul_add(16, d);
        any = true;
        if dot { frac += 1; }
    }
    if !any { return None; }
    Some((q, exp.clamp(-100_000, 100_000) - 4 * frac, false))
}

/// A decimal literal: D * 10^E as q * 2^s, with `sticky` when bits below q's
/// last were not zero (q has at least 66 bits then).
fn parse_dec(t: &str) -> Option<(Big, i64, bool)> {
    let (digits, exp) = match t.find(['e', 'E']) {
        Some(i) => (&t[..i], t[i + 1..].parse::<i64>().ok()?),
        None => (t, 0),
    };
    let mut d = Big::default();
    let mut frac = 0i64;
    let mut dot = false;
    let mut any = false;
    for c in digits.chars() {
        if c == '.' {
            if dot { return None; }
            dot = true;
            continue;
        }
        let v = c.to_digit(10)?;
        d.mul_add(10, v);
        any = true;
        if dot { frac += 1; }
    }
    if !any { return None; }
    if d.is_zero() { return Some((d, 0, false)); }
    let e10 = exp.clamp(-100_000, 100_000) - frac;
    let digits_len = d.bits() as i64;
    // Far outside the range: infinity or zero, whatever the digits.
    if e10 * 10 + digits_len * 3 > 50_000 { return Some((Big::from_u64(1), 20_000, false)); }
    if e10 * 3 + digits_len < -50_000 { return Some((Big::from_u64(1), -20_000, false)); }
    if e10 >= 0 {
        for _ in 0..e10 { d.mul_add(10, 0); }
        return Some((d, 0, false));
    }
    // D / 10^-E: scale D by 2^k so the quotient has 66 bits or more.
    let mut den = Big::from_u64(1);
    for _ in 0..-e10 { den.mul_add(10, 0); }
    let k = (den.bits() as i64 - d.bits() as i64 + 66).max(0);
    d.shl(k as u32);
    let (q, rem) = d.div(&den);
    Some((q, -k, !rem))
}

/// Rounds q * 2^s (`sticky`: plus a little) to `prec` bits, ties to even,
/// with no unit below 2^min_e (subnormals): (m, e) with the value m * 2^e and
/// m < 2^prec.
fn round(q: &Big, s: i64, sticky: bool, prec: u32, min_e: i64) -> (u128, i64) {
    let len = q.bits() as i64;
    if len == 0 { return (0, min_e); }
    let mut e = (s + len - prec as i64).max(min_e);
    let drop = e - s;
    let mut m: u128;
    if drop <= 0 {
        m = q.low_u128() << (-drop) as u32;
    } else {
        m = q.shr_u128(drop as u32);
        let guard = q.bit(drop as u32 - 1);
        let rest = sticky || q.any_below(drop as u32 - 1);
        if guard && (rest || m & 1 == 1) { m += 1; }
    }
    if m >> prec != 0 {
        m >>= 1;
        e += 1;
    }
    (m, e)
}

/// A little unsigned big integer, enough for literal conversion: 32-bit
/// limbs, least significant first.
#[derive(Default, Clone)]
struct Big(Vec<u32>);

impl Big {
    fn from_u64(v: u64) -> Big { let mut b = Big(vec![v as u32, (v >> 32) as u32]); b.trim(); b }
    fn trim(&mut self) { while self.0.last() == Some(&0) { self.0.pop(); } }
    /// self + v * 2^64.
    fn plus_high(mut self, v: u128) -> Big {
        let mut h = Big::from_u64(v as u64);
        h.shl(64);
        self.add(&h);
        self
    }
    fn add(&mut self, o: &Big) {
        let mut carry = 0u64;
        for i in 0..self.0.len().max(o.0.len()) {
            if i == self.0.len() { self.0.push(0); }
            let v = self.0[i] as u64 + o.0.get(i).copied().unwrap_or(0) as u64 + carry;
            self.0[i] = v as u32;
            carry = v >> 32;
        }
        if carry != 0 { self.0.push(carry as u32); }
        self.trim();
    }
    fn is_zero(&self) -> bool { self.0.is_empty() }
    fn bits(&self) -> u32 { self.0.last().map_or(0, |t| (self.0.len() as u32 - 1) * 32 + 32 - t.leading_zeros()) }
    fn bit(&self, i: u32) -> bool { self.0.get((i / 32) as usize).map_or(false, |l| (l >> (i % 32)) & 1 == 1) }
    fn any_below(&self, n: u32) -> bool { (0..n).any(|i| self.bit(i)) }
    /// self = self * m + a.
    fn mul_add(&mut self, m: u32, a: u32) {
        let mut carry = a as u64;
        for l in self.0.iter_mut() {
            let v = *l as u64 * m as u64 + carry;
            *l = v as u32;
            carry = v >> 32;
        }
        if carry != 0 { self.0.push(carry as u32); }
        self.trim();
    }
    fn shl(&mut self, n: u32) {
        let (words, bits) = ((n / 32) as usize, n % 32);
        if bits != 0 {
            let mut carry = 0u32;
            for l in self.0.iter_mut() {
                let v = (*l << bits) | carry;
                carry = *l >> (32 - bits);
                *l = v;
            }
            if carry != 0 { self.0.push(carry); }
        }
        self.0.splice(0..0, std::iter::repeat(0).take(words));
        self.trim();
    }
    /// The bits from `n` up, as a u128 (they fit: the caller's result is narrower).
    fn shr_u128(&self, n: u32) -> u128 {
        let mut v = 0u128;
        for i in 0..128 { if self.bit(n + i) { v |= 1 << i; } }
        v
    }
    fn low_u128(&self) -> u128 { self.shr_u128(0) }
    fn cmp(&self, o: &Big) -> std::cmp::Ordering {
        self.0.len().cmp(&o.0.len()).then_with(|| self.0.iter().rev().cmp(o.0.iter().rev()))
    }
    fn sub(&mut self, o: &Big) {
        let mut borrow = 0i64;
        for i in 0..self.0.len() {
            let v = self.0[i] as i64 - o.0.get(i).copied().unwrap_or(0) as i64 - borrow;
            borrow = (v < 0) as i64;
            self.0[i] = v.rem_euclid(1 << 32) as u32;
        }
        self.trim();
    }
    /// (self / d, whether the remainder is zero), by shift and subtract: the
    /// quotients here are short.
    fn div(&self, d: &Big) -> (Big, bool) {
        let mut rem = self.clone();
        let mut q = Big::default();
        if rem.cmp(d) == std::cmp::Ordering::Less { return (q, rem.is_zero()); }
        let top = rem.bits() - d.bits();
        let mut sh = d.clone();
        sh.shl(top);
        let mut bits = vec![false; top as usize + 1];
        for i in (0..=top).rev() {
            if rem.cmp(&sh) != std::cmp::Ordering::Less {
                rem.sub(&sh);
                bits[i as usize] = true;
            }
            sh.shr1();
        }
        for i in (0..=top).rev() { q.mul_add(2, bits[i as usize] as u32); }
        (q, rem.is_zero())
    }
    fn shr1(&mut self) {
        let mut carry = 0u32;
        for l in self.0.iter_mut().rev() {
            let v = (*l >> 1) | (carry << 31);
            carry = *l & 1;
            *l = v;
        }
        self.trim();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_images() {
        // gcc: `long double x = 1.0L` → 00..80 ff 3f.
        assert_eq!(f64_to_f80_bytes(1.0)[..10], [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f]);
        assert_eq!(f64_to_f80_bytes(-2.0)[..10], [0, 0, 0, 0, 0, 0, 0, 0x80, 0x00, 0xc0]);
        assert_eq!(f64_to_f80_bytes(0.0), [0u8; 16]);
        // Smallest subnormal double, 2^-1074: exponent 16383-1074.
        let b = f64_to_f80_bytes(f64::from_bits(1));
        assert_eq!(u16::from_le_bytes([b[8], b[9]]), 16383 - 1074);
        assert_eq!(u64::from_le_bytes(b[..8].try_into().unwrap()), 1u64 << 63);
        assert_eq!(f64_to_f80_bytes(f64::INFINITY)[..10], [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x7f]);
    }

    fn img(t: &str) -> String { parse(t).unwrap().iter().rev().map(|b| format!("{:02x}", b)).collect() }

    #[test]
    fn literals() {
        // GCC: `long double x = …L;` images (sign/exponent first).
        assert_eq!(img("1.0L"), "3fff8000000000000000");
        assert_eq!(img("0.1L"), "3ffbcccccccccccccccd");
        assert_eq!(img("3.0"), "4000c000000000000000");
        assert_eq!(img("0x1.8p1L"), "4000c000000000000000");
        assert_eq!(img("1e4933L"), "7fff8000000000000000");
        assert_eq!(img("1e-5000L"), "00000000000000000000");
        assert_eq!(img("0.0"), "00000000000000000000");
        // The smallest subnormal, 2^-16445.
        assert_eq!(img("0x1p-16445L"), "00000000000000000001");
        assert_eq!(to_f64(&parse("0.1L").unwrap()), 0.1);
        assert_eq!(to_f64(&from_f64(-2.5)), -2.5);
        assert!(to_f64(&parse("1e4933L").unwrap()).is_infinite());
        assert_eq!(to_f64(&parse("1e-400L").unwrap()), 0.0);
        assert_eq!(to_f64(&parse("4.9406564584124654e-324L").unwrap()), f64::from_bits(1));
    }

    /// `SIC_F80_LITERALS=file`: each line a literal and GCC's image of it
    /// (strtold, sign/exponent first); every one must match.
    #[test]
    fn against_gcc() {
        let Ok(path) = std::env::var("SIC_F80_LITERALS") else { return };
        let text = std::fs::read_to_string(path).unwrap();
        let mut bad = 0;
        for line in text.lines() {
            let mut parts = line.split(' ');
            let (lit, want) = (parts.next().unwrap(), parts.next().unwrap());
            let mut got = img(lit);
            // A third column: GCC's `(double)` of it, as bits.
            if let Some(d) = parts.next() {
                if format!("{:016x}", to_f64(&parse(lit).unwrap()).to_bits()) != d { got.push_str(" (double differs)"); }
            }
            if got != want {
                bad += 1;
                if bad < 10 { eprintln!("{}: {} not {}", lit, got, want); }
            }
        }
        assert_eq!(bad, 0, "{} of {} differ", bad, text.lines().count());
    }

    #[test]
    fn arithmetic() {
        let p = |t: &str| parse(t).unwrap();
        let hex = |x: F80| x.iter().rev().map(|b| format!("{:02x}", b)).collect::<String>();
        // GCC: 1.0L/3.0L, 0.1L+0.2L, 0.1L*3, 2^64-1.
        assert_eq!(hex(div(&p("1.0"), &p("3.0")).unwrap()), "3ffdaaaaaaaaaaaaaaab");
        assert_eq!(hex(add(&p("0.1"), &p("0.2")).unwrap()), "3ffd999999999999999a");
        assert_eq!(hex(mul(&p("0.1"), &from_i128(3)).unwrap()), "3ffd999999999999999a");
        assert_eq!(hex(from_i128(u64::MAX as i128)), "403effffffffffffffff");
        assert_eq!(hex(sub(&p("1.0"), &p("1.0")).unwrap()), "00000000000000000000");
        assert_eq!(hex(from_i128(-2)), "c0008000000000000000");
        assert!(div(&p("1.0"), &p("0.0")).is_none());
    }

    /// `SIC_F80_OPS=file`: each line two literals and GCC's images of their
    /// sum, difference, product and quotient (0 for a zero divisor). An
    /// infinite or NaN result is skipped: the folds leave those to run time.
    #[test]
    fn ops_against_gcc() {
        let Ok(path) = std::env::var("SIC_F80_OPS") else { return };
        let text = std::fs::read_to_string(path).unwrap();
        let hex = |x: F80| x.iter().rev().map(|b| format!("{:02x}", b)).collect::<String>();
        let (mut bad, mut n) = (0, 0);
        for line in text.lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let (a, b) = (parse(f[0]).unwrap(), parse(f[1]).unwrap());
            for (k, r) in [add(&a, &b), sub(&a, &b), mul(&a, &b), div(&a, &b)].into_iter().enumerate() {
                let Some(r) = r else { continue };
                let got = hex(r);
                if got.starts_with("7fff") || got.starts_with("ffff") { continue; }
                n += 1;
                if got != f[2 + k] {
                    bad += 1;
                    if bad < 10 { eprintln!("{} {} op {}: {} not {}", f[0], f[1], k, got, f[2 + k]); }
                }
            }
        }
        assert_eq!(bad, 0, "{} of {} differ", bad, n);
    }
}
