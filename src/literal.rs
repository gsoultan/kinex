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

const CHUNK: usize = 32;

/// A bit per lane of `c` equal to `a`. Written so that LLVM emits a vector
/// compare and a move-mask, not a loop.
#[inline(always)]
fn eq_mask(c: &[u8; CHUNK], a: u8) -> u32 {
    let mut m = 0u32;
    for (k, &x) in c.iter().enumerate() {
        m |= u32::from(x == a) << k;
    }
    m
}

#[inline(always)]
fn chunk(h: &[u8], at: usize) -> Option<&[u8; CHUNK]> {
    h.get(at..at.checked_add(CHUNK)?).and_then(|s| <&[u8; CHUNK]>::try_from(s).ok())
}

/// The low `n` bits set (all of them from `CHUNK` on).
#[inline(always)]
fn low_bits(n: usize) -> u32 {
    if n >= CHUNK { u32::MAX } else { (1u32 << n) - 1 }
}

/// The first index at or after `from` holding one of the bytes.
#[inline]
pub(crate) fn find_bytes(h: &[u8], from: usize, a: u8, b: Option<u8>, c: Option<u8>) -> Option<usize> {
    let mut i = from;
    while let Some(arr) = chunk(h, i) {
        let mut m = eq_mask(arr, a);
        if let Some(b) = b {
            m |= eq_mask(arr, b);
        }
        if let Some(c) = c {
            m |= eq_mask(arr, c);
        }
        if m != 0 {
            return Some(i + m.trailing_zeros() as usize);
        }
        i += CHUNK;
    }
    // Fewer than a chunk left: re-read the last chunk of the input, with
    // the lanes already searched masked off, or go byte by byte when the
    // whole input is shorter than a chunk.
    let Some(base) = h.len().checked_sub(CHUNK) else {
        let is = |x: u8| x == a || Some(x) == b || Some(x) == c;
        return h.get(i..)?.iter().position(|&x| is(x)).map(|k| i + k);
    };
    let arr = chunk(h, base)?;
    let mut m = eq_mask(arr, a);
    if let Some(b) = b {
        m |= eq_mask(arr, b);
    }
    if let Some(c) = c {
        m |= eq_mask(arr, c);
    }
    m &= !low_bits(i.checked_sub(base)?);
    (m != 0).then(|| base + m.trailing_zeros() as usize)
}

/// A literal with the two rarest of its bytes picked out, so a scan tests
/// both at once and rarely has to verify a false candidate (the "packed
/// pair" technique).
#[derive(Clone, Debug)]
pub(crate) struct Needle {
    bytes: Box<[u8]>,
    o1: usize,
    b1: u8,
    o2: usize,
    b2: u8,
}

impl Needle {
    pub(crate) fn new(bytes: Vec<u8>) -> Option<Needle> {
        let (o1, b1) = bytes.iter().copied().enumerate().min_by_key(|&(_, b)| rank(b))?;
        let (o2, b2) = bytes
            .iter()
            .copied()
            .enumerate()
            .filter(|&(i, _)| i != o1)
            .min_by_key(|&(_, b)| rank(b))
            .unwrap_or((o1, b1));
        Some(Needle { bytes: bytes.into_boxed_slice(), o1, b1, o2, b2 })
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    /// The first occurrence at or after `from`.
    #[inline]
    pub(crate) fn find(&self, h: &[u8], from: usize) -> Option<usize> {
        let n = self.bytes.len();
        let last = h.len().checked_sub(n)?;
        let mut s = from;
        while s + CHUNK <= last + 1 {
            let (Some(a), Some(b)) = (chunk(h, s + self.o1), chunk(h, s + self.o2)) else { break };
            let mut m = eq_mask(a, self.b1) & eq_mask(b, self.b2);
            while m != 0 {
                let k = s + m.trailing_zeros() as usize;
                if h.get(k..k + n) == Some(&*self.bytes) {
                    return Some(k);
                }
                m &= m - 1;
            }
            s += CHUNK;
        }
        if s > last {
            return None;
        }
        // Fewer than a chunk of candidate starts left: re-read the last
        // chunk of them with the ones already tried masked off, or go one
        // by one when there are fewer than a chunk in all.
        let Some(base) = (last + 1).checked_sub(CHUNK) else {
            while s <= last {
                if h.get(s + self.o1) == Some(&self.b1)
                    && h.get(s + self.o2) == Some(&self.b2)
                    && h.get(s..s + n) == Some(&*self.bytes)
                {
                    return Some(s);
                }
                s += 1;
            }
            return None;
        };
        let (Some(a), Some(b)) = (chunk(h, base + self.o1), chunk(h, base + self.o2)) else { return None };
        let mut m = eq_mask(a, self.b1) & eq_mask(b, self.b2) & !low_bits(s - base);
        while m != 0 {
            let k = base + m.trailing_zeros() as usize;
            if h.get(k..k + n) == Some(&*self.bytes) {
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
/// patterns whose matches do not begin with one (such as `\bsk-ant-\w+`):
/// an input without it cannot match, and most inputs a WAF sees do not.
pub(crate) fn required_literal(re: &Regexp, prog: &Prog) -> Option<Needle> {
    let lit = required(re)?;
    let prefix = literal_prefix(prog).map_or(0, |(p, _)| p.len());
    if lit.len() < 3 || lit.len() <= prefix {
        return None;
    }
    Needle::new(lit)
}

/// The bytes `re` always matches exactly, when it is a fixed string.
fn exact(re: &Regexp) -> Option<Vec<u8>> {
    match &re.op {
        Op::Literal { runes, fold: false } => {
            let mut out = Vec::with_capacity(runes.len());
            let mut buf = [0u8; 4];
            for &r in runes {
                let n = encode(r, &mut buf);
                // An invalid byte also matches U+FFFD, so it is not fixed.
                if r == RUNE_ERROR || n == 0 {
                    return None;
                }
                out.extend_from_slice(buf.get(..n)?);
            }
            Some(out)
        }
        Op::EmptyMatch | Op::Look(_) => Some(Vec::new()),
        Op::Capture { sub, .. } => exact(sub),
        Op::Concat(subs) => {
            let mut out = Vec::new();
            for s in subs {
                out.extend(exact(s)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// The longest literal that occurs in every match of `re`.
fn required(re: &Regexp) -> Option<Vec<u8>> {
    if let Some(e) = exact(re) {
        return (!e.is_empty()).then_some(e);
    }
    let better = |a: Option<Vec<u8>>, b: Option<Vec<u8>>| match (a, b) {
        (Some(a), Some(b)) => Some(if b.len() > a.len() { b } else { a }),
        (a, b) => a.or(b),
    };
    match &re.op {
        Op::Capture { sub, .. } | Op::Plus { sub, .. } => required(sub),
        Op::Repeat { min, sub, .. } if *min >= 1 => required(sub),
        Op::Concat(subs) => {
            let mut best = None;
            let mut run = Vec::new();
            for s in subs {
                if let Some(e) = exact(s) {
                    run.extend(e);
                    continue;
                }
                if !run.is_empty() {
                    best = better(best, Some(core::mem::take(&mut run)));
                }
                best = better(best, required(s));
            }
            if !run.is_empty() {
                best = better(best, Some(run));
            }
            best
        }
        _ => None,
    }
}
