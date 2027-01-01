// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Prefilters: fast scans for the place a match could begin, used while the
//! DFA sits in its start state. Written in plain safe Rust over fixed-size
//! chunks that the compiler turns into vector compares.

use crate::prog::{Inst, Prog};
use crate::syntax::{BEGIN_TEXT, Op, Regexp};
use crate::unicode::RUNE_ERROR;
use crate::utf8::encode;

/// What a match must begin with.
#[derive(Clone, Debug)]
pub(crate) enum Prefilter {
    /// One of up to three bytes.
    Bytes(u8, Option<u8>, Option<u8>),
    /// A literal string.
    Literal(Needle),
}

/// The widest scan: 32 lanes, two SSE2 compares or one AVX2 compare.
const CHUNK: usize = 32;
/// The narrower scan for inputs too short for a full chunk, which are most
/// of what a WAF sees (the median request field is under 40 bytes).
const HALF: usize = 16;

/// A bit per lane of `c` equal to `a`. Written so that LLVM emits a vector
/// compare and a move-mask, not a loop.
#[inline(always)]
fn eq_mask<const N: usize>(c: &[u8; N], a: u8) -> u32 {
    let mut m = 0u32;
    for (k, &x) in c.iter().enumerate() {
        m |= u32::from(x == a) << k;
    }
    m
}

#[inline(always)]
fn chunk<const N: usize>(h: &[u8], at: usize) -> Option<&[u8; N]> {
    h.get(at..at.checked_add(N)?).and_then(|s| <&[u8; N]>::try_from(s).ok())
}

/// The low `n` bits set (all of them from 32 on).
#[inline(always)]
fn low_bits(n: usize) -> u32 {
    if n >= 32 { u32::MAX } else { (1u32 << n) - 1 }
}

#[inline(always)]
fn any_mask<const N: usize>(arr: &[u8; N], a: u8, b: Option<u8>, c: Option<u8>) -> u32 {
    let mut m = eq_mask(arr, a);
    if let Some(b) = b {
        m |= eq_mask(arr, b);
    }
    if let Some(c) = c {
        m |= eq_mask(arr, c);
    }
    m
}

/// The first index at or after `from` holding one of the bytes.
#[inline]
pub(crate) fn find_bytes(h: &[u8], from: usize, a: u8, b: Option<u8>, c: Option<u8>) -> Option<usize> {
    if let Some(r) = find_bytes_n::<CHUNK>(h, from, a, b, c) {
        return r;
    }
    if let Some(r) = find_bytes_n::<HALF>(h, from, a, b, c) {
        return r;
    }
    let is = |x: u8| x == a || Some(x) == b || Some(x) == c;
    h.get(from..)?.iter().position(|&x| is(x)).map(|k| from + k)
}

/// `find_bytes` with `N`-byte chunks, or `None` when the input is shorter
/// than one chunk.
#[inline(always)]
fn find_bytes_n<const N: usize>(h: &[u8], from: usize, a: u8, b: Option<u8>, c: Option<u8>) -> Option<Option<usize>> {
    let base = h.len().checked_sub(N)?;
    let mut i = from;
    while let Some(arr) = chunk::<N>(h, i) {
        let m = any_mask(arr, a, b, c);
        if m != 0 {
            return Some(Some(i + m.trailing_zeros() as usize));
        }
        i += N;
    }
    // Fewer than a chunk left: re-read the last chunk of the input, with
    // the lanes already searched masked off.
    let Some(skip) = i.checked_sub(base) else { return Some(None) };
    let Some(arr) = chunk::<N>(h, base) else { return Some(None) };
    let m = any_mask(arr, a, b, c) & !low_bits(skip);
    Some((m != 0).then(|| base + m.trailing_zeros() as usize))
}

/// A literal with the two rarest of its bytes picked out, so a scan tests
/// both at once and rarely has to verify a false candidate (the "packed
/// pair" technique). With `fold`, ASCII letters match either case (the
/// needle is stored lower-case) and other bytes match exactly.
#[derive(Clone, Debug)]
pub(crate) struct Needle {
    bytes: Box<[u8]>,
    fold: bool,
    o1: usize,
    b1: (u8, u8),
    o2: usize,
    b2: (u8, u8),
}

/// Lanes equal to the byte, or with `F` (case folding) to either byte of
/// the pair. A const parameter, so the case-sensitive scan carries no test
/// for it.
#[inline(always)]
fn pair_mask<const N: usize, const F: bool>(c: &[u8; N], (x, y): (u8, u8)) -> u32 {
    if F && x != y { eq_mask(c, x) | eq_mask(c, y) } else { eq_mask(c, x) }
}

impl Needle {
    pub(crate) fn new(bytes: Vec<u8>) -> Option<Needle> {
        Needle::with_fold(bytes, false)
    }

    pub(crate) fn with_fold(mut bytes: Vec<u8>, fold: bool) -> Option<Needle> {
        if fold {
            bytes.make_ascii_lowercase();
        }
        let cases = |b: u8| if fold { (b, b.to_ascii_uppercase()) } else { (b, b) };
        let (o1, b1) = bytes.iter().copied().enumerate().min_by_key(|&(_, b)| rank(b))?;
        let (o2, b2) = bytes
            .iter()
            .copied()
            .enumerate()
            .filter(|&(i, _)| i != o1)
            .min_by_key(|&(_, b)| rank(b))
            .unwrap_or((o1, b1));
        Some(Needle { bytes: bytes.into_boxed_slice(), fold, o1, b1: cases(b1), o2, b2: cases(b2) })
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    #[inline(always)]
    fn at<const F: bool>(&self, h: &[u8], k: usize) -> bool {
        match h.get(k..k + self.bytes.len()) {
            Some(w) if F => w.eq_ignore_ascii_case(&self.bytes),
            Some(w) => w == &*self.bytes,
            None => false,
        }
    }

    #[inline(always)]
    fn cand(&self, h: &[u8], s: usize) -> bool {
        let is = |b: Option<&u8>, (x, y): (u8, u8)| b.is_some_and(|&b| b == x || b == y);
        is(h.get(s + self.o1), self.b1) && is(h.get(s + self.o2), self.b2)
    }

    /// The first occurrence at or after `from`.
    #[inline]
    pub(crate) fn find(&self, h: &[u8], from: usize) -> Option<usize> {
        if self.fold { self.find_in::<true>(h, from) } else { self.find_in::<false>(h, from) }
    }

    #[inline(always)]
    fn find_in<const F: bool>(&self, h: &[u8], from: usize) -> Option<usize> {
        if let Some(r) = self.find_n::<CHUNK, F>(h, from) {
            return r;
        }
        if let Some(r) = self.find_n::<HALF, F>(h, from) {
            return r;
        }
        // Fewer candidate starts than the narrow chunk: one by one.
        let last = h.len().checked_sub(self.bytes.len())?;
        (from..=last).find(|&s| self.cand(h, s) && self.at::<F>(h, s))
    }

    /// `find` with `N` candidate starts per step, or `None` when there are
    /// fewer than `N` candidate starts in all.
    #[inline(always)]
    fn find_n<const N: usize, const F: bool>(&self, h: &[u8], from: usize) -> Option<Option<usize>> {
        let last = h.len().checked_sub(self.bytes.len())?;
        // The last chunk of candidate starts, re-read with the ones already
        // tried masked off once fewer than a chunk are left.
        let base = (last + 1).checked_sub(N)?;
        let mut s = from;
        while s <= base {
            let (Some(a), Some(b)) = (chunk::<N>(h, s + self.o1), chunk::<N>(h, s + self.o2)) else { break };
            if let Some(k) = self.verify::<F>(h, s, pair_mask::<N, F>(a, self.b1) & pair_mask::<N, F>(b, self.b2)) {
                return Some(Some(k));
            }
            s += N;
        }
        let Some(skip) = s.checked_sub(base) else { return Some(None) };
        if s > last {
            return Some(None);
        }
        let (Some(a), Some(b)) = (chunk::<N>(h, base + self.o1), chunk::<N>(h, base + self.o2)) else {
            return Some(None);
        };
        let m = pair_mask::<N, F>(a, self.b1) & pair_mask::<N, F>(b, self.b2) & !low_bits(skip);
        Some(self.verify::<F>(h, base, m))
    }

    /// The first candidate in `m` (a bit per start from `s`) that is a match.
    #[inline(always)]
    fn verify<const F: bool>(&self, h: &[u8], s: usize, mut m: u32) -> Option<usize> {
        while m != 0 {
            let k = s + m.trailing_zeros() as usize;
            if self.at::<F>(h, k) {
                return Some(k);
            }
            m &= m - 1;
        }
        None
    }
}

/// A rough rank of how common a byte is in HTTP traffic and text: lower is
/// rarer, so it is the better byte to scan for.
fn rank(b: u8) -> u8 {
    match b {
        b' ' | b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 250,
        b'h' | b'l' | b'd' | b'c' | b'u' | b'm' | b'f' | b'p' | b'g' | b'/' | b'.' | b'=' | b'&' => 200,
        b'0'..=b'9' | b'a'..=b'z' => 150,
        b'A'..=b'Z' | b'-' | b'_' | b'%' | b',' | b':' | b';' => 100,
        0x80..=0xFF => 10,
        _ => 50,
    }
}

impl Prefilter {
    /// The first position at or after `from` where a match could begin, or
    /// `None` when no match can begin anywhere after `from`.
    #[inline]
    pub(crate) fn find(&self, h: &[u8], from: usize) -> Option<usize> {
        match self {
            Prefilter::Bytes(a, b, c) => find_bytes(h, from, *a, *b, *c),
            Prefilter::Literal(n) => n.find(h, from),
        }
    }

    /// Whether it rarely stops on text that cannot match: a literal, or
    /// bytes that are all uncommon in HTTP traffic.
    fn selective(&self) -> bool {
        match *self {
            Prefilter::Literal(_) => true,
            Prefilter::Bytes(a, b, c) => [Some(a), b, c].into_iter().flatten().all(|x| rank(x) < 150),
        }
    }

    /// Builds a prefilter for the forward program, if one would help.
    pub(crate) fn new(prog: &Prog) -> Option<Prefilter> {
        if let Some((lit, _)) = literal_prefix(prog)
            && lit.len() >= 2
        {
            return Needle::new(lit).map(Prefilter::Literal);
        }
        let set = first_bytes(prog)?;
        let bytes: Vec<u8> =
            (0..=255u8).filter(|&b| set.get(b as usize / 64).is_some_and(|w| w >> (b % 64) & 1 == 1)).collect();
        match *bytes.as_slice() {
            [a] => Some(Prefilter::Bytes(a, None, None)),
            [a, b] => Some(Prefilter::Bytes(a, Some(b), None)),
            [a, b, c] => Some(Prefilter::Bytes(a, Some(b), Some(c))),
            _ => None,
        }
    }
}

/// The literal every match is, when the whole pattern is one (no
/// assertions, no alternatives, no case folding): then a search is a
/// substring search and nothing else.
pub(crate) fn whole_literal(prog: &Prog) -> Option<Needle> {
    match literal_prefix(prog)? {
        (lit, true) if !lit.is_empty() && !prog.anchored_start() => Needle::new(lit),
        _ => None,
    }
}

/// The runes every match begins with, as bytes: Go's `Prog.Prefix`, minus
/// any U+FFFD (an invalid byte decodes to it but is not its encoding).
/// The second value says whether the literal is the whole match: what
/// follows it leads to `Match` with nothing else in between.
fn literal_prefix(prog: &Prog) -> Option<(Vec<u8>, bool)> {
    literal_from(prog, prog.start)
}

/// For a pattern anchored at the start of the text, the literal it begins
/// with there: a search is then one comparison before anything else runs.
pub(crate) fn anchored_prefix(prog: &Prog) -> Option<Box<[u8]>> {
    let mut pc = prog.start;
    for _ in 0..prog.insts.len() {
        match prog.inst(pc) {
            Inst::Nop { next } | Inst::Save { next, .. } => pc = next,
            Inst::Look { look: BEGIN_TEXT, next } => {
                let (lit, _) = literal_from(prog, next)?;
                return (!lit.is_empty()).then(|| lit.into_boxed_slice());
            }
            _ => return None,
        }
    }
    None
}

fn literal_from(prog: &Prog, start: u32) -> Option<(Vec<u8>, bool)> {
    let mut pc = start;
    let mut out = Vec::new();
    let mut buf = [0u8; 4];
    loop {
        match prog.inst(pc) {
            Inst::Nop { next } | Inst::Save { next, .. } => pc = next,
            Inst::Rune1 { r, next } if r != RUNE_ERROR => {
                let n = encode(r, &mut buf);
                if n == 0 {
                    break;
                }
                out.extend_from_slice(buf.get(..n)?);
                pc = next;
            }
            _ => break,
        }
    }
    for _ in 0..prog.insts.len() {
        match prog.inst(pc) {
            Inst::Nop { next } | Inst::Save { next, .. } => pc = next,
            Inst::Match => return Some((out, true)),
            _ => break,
        }
    }
    Some((out, false))
}

/// The bytes a match can begin with, as a 256-bit set, or `None` when that
/// is not known (an empty match is possible, or a continuation byte, which
/// is not always a rune boundary, could begin one).
fn first_bytes(prog: &Prog) -> Option<[u64; 4]> {
    let mut set = [0u64; 4];
    let mut add = |b: u32| {
        if let Some(w) = set.get_mut((b / 64) as usize) {
            *w |= 1 << (b % 64);
        }
    };
    let mut seen = vec![false; prog.insts.len()];
    let mut stack = vec![prog.start];
    while let Some(pc) = stack.pop() {
        let Some(s) = seen.get_mut(pc as usize) else { continue };
        if *s || pc == 0 {
            continue;
        }
        *s = true;
        match prog.inst(pc) {
            Inst::Match => return None,
            Inst::Fail => {}
            Inst::Split { x, y } => {
                stack.push(x);
                stack.push(y);
            }
            Inst::Nop { next } | Inst::Save { next, .. } | Inst::Look { next, .. } => stack.push(next),
            Inst::Any { .. } | Inst::AnyNotNl { .. } => return None,
            Inst::Rune1 { r, .. } => lead_bytes(r, r, &mut add),
            Inst::Class { start, len, .. } => {
                for &[lo, hi] in prog.class(start, len).as_chunks::<2>().0 {
                    if (lo..=hi).contains(&RUNE_ERROR) {
                        return None;
                    }
                    lead_bytes(lo, hi, &mut add);
                }
            }
        }
    }
    if set.iter().zip([0u64, 0, u64::MAX, 0]).any(|(w, cont)| w & cont != 0) {
        // 0x80..=0xBF are continuation bytes.
        return None;
    }
    if prog.anchored_start() {
        return None;
    }
    Some(set)
}

/// Adds the first byte of the UTF-8 encoding of every rune in [lo, hi].
fn lead_bytes(lo: u32, hi: u32, add: &mut impl FnMut(u32)) {
    if lo == crate::unicode::RUNE_ERROR {
        // Unreachable through Rune1 (a literal U+FFFD also matches invalid
        // bytes), but treat it as matching any byte to stay safe.
        for b in 0x80..=0xFF {
            add(b);
        }
    }
    let segs: [(u32, u32, u32, u32); 4] =
        [(0, 0x7F, 0, 0), (0x80, 0x7FF, 6, 0xC0), (0x800, 0xFFFF, 12, 0xE0), (0x10000, 0x10FFFF, 18, 0xF0)];
    for (slo, shi, shift, mark) in segs {
        let a = lo.max(slo);
        let z = hi.min(shi);
        if a > z {
            continue;
        }
        for b in (a >> shift)..=(z >> shift) {
            add(if shift == 0 { b } else { b | mark });
        }
    }
}

/// A literal every match contains, found from the syntax tree, for
/// patterns whose matches do not begin with one (such as `\bsk-ant-\w+` or
/// `(?i)union\s+select`): an input without it cannot match, and most inputs
/// a WAF sees do not.
///
/// A case-folded literal compares twice the bytes a case-sensitive one
/// does, and when the text contains it the search reads that text twice. So
/// one is used only where it pays, which the benchmark gate measured on the
/// CRS's rules: not for a pattern anchored at the start, whose search
/// already stops at the first byte that cannot match (twice as slow with
/// it), and not when the search's own prefilter looks for bytes that are
/// rare in traffic, such as the `<` of `(?i)<script` (up to 1.5x slower with
/// it). Where the prefilter's bytes are common, as the `e` and `E` of
/// `(?i)exception`, the literal makes the search three times faster.
pub(crate) fn required_literal(re: &Regexp, prog: &Prog, pre: Option<&Prefilter>) -> Option<Needle> {
    let lit = required(re)?;
    if lit.fold && (prog.anchored_start() || pre.is_some_and(Prefilter::selective)) {
        return None;
    }
    let prefix = literal_prefix(prog).map_or(0, |(p, _)| p.len());
    if lit.bytes.len() < 3 || (!lit.fold && lit.bytes.len() <= prefix) {
        return None;
    }
    Needle::with_fold(lit.bytes, lit.fold)
}

/// A fixed string; with `fold`, matched ASCII-case-insensitively.
struct Lit {
    bytes: Vec<u8>,
    fold: bool,
}

impl Lit {
    fn empty() -> Lit {
        Lit { bytes: Vec::new(), fold: false }
    }

    fn append(&mut self, other: Lit) {
        // A case-sensitive piece inside a case-insensitive run is still
        // required, only checked less strictly.
        self.fold |= other.fold;
        self.bytes.extend(other.bytes);
    }

    /// The better filter: longer, and case-sensitive on a tie.
    fn better(a: Option<Lit>, b: Option<Lit>) -> Option<Lit> {
        match (a, b) {
            (Some(a), Some(b)) => {
                let key = |l: &Lit| (l.bytes.len(), !l.fold);
                Some(if key(&b) > key(&a) { b } else { a })
            }
            (a, b) => a.or(b),
        }
    }
}

/// Whether `r` matches exactly the ASCII bytes an ASCII-case-insensitive
/// compare accepts for it under `(?i)`. Not so for `k` (also U+212A, the
/// Kelvin sign) and `s` (also U+017F, long s), or any non-ASCII rune.
fn ascii_fold_exact(r: u32) -> bool {
    if r >= 0x80 {
        return false;
    }
    let mut f = crate::unicode::simple_fold(r);
    while f != r {
        if f >= 0x80 {
            return false;
        }
        f = crate::unicode::simple_fold(f);
    }
    true
}

/// The UTF-8 of `runes`, or `None` when a rune cannot be matched as fixed
/// bytes (U+FFFD also matches invalid bytes).
fn encode_runes(runes: &[u32]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(runes.len());
    let mut buf = [0u8; 4];
    for &r in runes {
        let n = encode(r, &mut buf);
        if r == RUNE_ERROR || n == 0 {
            return None;
        }
        out.extend_from_slice(buf.get(..n)?);
    }
    Some(out)
}

/// What `re` always matches, when it is a fixed string.
fn exact(re: &Regexp) -> Option<Lit> {
    match &re.op {
        Op::Literal { runes, fold: false } => Some(Lit { bytes: encode_runes(runes)?, fold: false }),
        Op::Literal { runes, fold: true } => {
            if !runes.iter().all(|&r| ascii_fold_exact(r)) {
                return None;
            }
            Some(Lit { bytes: encode_runes(runes)?, fold: true })
        }
        Op::EmptyMatch | Op::Look(_) => Some(Lit::empty()),
        Op::Capture { sub, .. } => exact(sub),
        Op::Concat(subs) => {
            let mut out = Lit::empty();
            for s in subs {
                out.append(exact(s)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// The longest literal that occurs in every match of `re`.
fn required(re: &Regexp) -> Option<Lit> {
    if let Some(e) = exact(re) {
        return (!e.bytes.is_empty()).then_some(e);
    }
    match &re.op {
        Op::Capture { sub, .. } | Op::Plus { sub, .. } => required(sub),
        Op::Repeat { min, sub, .. } if *min >= 1 => required(sub),
        Op::Literal { runes, fold: true } => {
            // The longest stretch of runes that fold within ASCII.
            let best = runes.split(|&r| !ascii_fold_exact(r)).max_by_key(|s| s.len())?;
            Some(Lit { bytes: encode_runes(best)?, fold: true }).filter(|l| !l.bytes.is_empty())
        }
        Op::Concat(subs) => {
            let mut best = None;
            let mut run = Lit::empty();
            for s in subs {
                if let Some(e) = exact(s) {
                    run.append(e);
                    continue;
                }
                if !run.bytes.is_empty() {
                    best = Lit::better(best, Some(core::mem::replace(&mut run, Lit::empty())));
                }
                best = Lit::better(best, required(s));
            }
            if !run.bytes.is_empty() {
                best = Lit::better(best, Some(run));
            }
            best
        }
        _ => None,
    }
}
