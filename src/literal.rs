// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Prefilters: fast scans for the place a match could begin, used while the
//! DFA sits in its start state. Written in plain safe Rust over fixed-size
//! chunks that the compiler turns into vector compares.

use crate::prog::{Inst, Prog};
use crate::unicode::RUNE_ERROR;
use crate::utf8::encode;

/// What a match must begin with.
#[derive(Clone, Debug)]
pub(crate) enum Prefilter {
    /// One of up to three bytes.
    Bytes(u8, Option<u8>, Option<u8>),
    /// A literal string of two bytes or more.
    Literal(Box<[u8]>),
}

const CHUNK: usize = 32;

#[inline]
fn hit1(c: &[u8; CHUNK], a: u8) -> bool {
    c.iter().fold(0u8, |acc, &b| acc | u8::from(b == a)) != 0
}

#[inline]
fn hit2(c: &[u8; CHUNK], a: u8, b2: u8) -> bool {
    c.iter().fold(0u8, |acc, &b| acc | u8::from(b == a) | u8::from(b == b2)) != 0
}

#[inline]
fn hit3(c: &[u8; CHUNK], a: u8, b2: u8, b3: u8) -> bool {
    c.iter().fold(0u8, |acc, &b| acc | u8::from(b == a) | u8::from(b == b2) | u8::from(b == b3)) != 0
}

/// The first index at or after `from` holding one of the bytes.
pub(crate) fn find_bytes(h: &[u8], from: usize, a: u8, b: Option<u8>, c: Option<u8>) -> Option<usize> {
    let tail = h.get(from..)?;
    let is = |x: u8| x == a || Some(x) == b || Some(x) == c;
    let mut chunks = tail.chunks_exact(CHUNK);
    let mut base = from;
    for chunk in &mut chunks {
        let Ok(arr) = <&[u8; CHUNK]>::try_from(chunk) else { break };
        let hit = match (b, c) {
            (None, _) => hit1(arr, a),
            (Some(b), None) => hit2(arr, a, b),
            (Some(b), Some(c)) => hit3(arr, a, b, c),
        };
        if hit {
            return chunk.iter().position(|&x| is(x)).map(|k| base + k);
        }
        base += CHUNK;
    }
    chunks.remainder().iter().position(|&x| is(x)).map(|k| base + k)
}

/// The first occurrence of `needle` (at least two bytes) at or after `from`.
pub(crate) fn find_literal(h: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    // Scan for the rarest byte of the needle, then verify.
    let (off, rare) = needle.iter().enumerate().min_by_key(|&(_, &b)| rank(b)).map(|(i, &b)| (i, b))?;
    let _ = (first, rest);
    let mut pos = from + off;
    loop {
        let k = find_bytes(h, pos, rare, None, None)?;
        let start = k - off;
        if h.get(start..start + needle.len()) == Some(needle) {
            return Some(start);
        }
        pos = k + 1;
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
            Prefilter::Literal(n) => find_literal(h, from, n),
        }
    }

    /// Builds a prefilter for the forward program, if one would help.
    pub(crate) fn new(prog: &Prog) -> Option<Prefilter> {
        if let Some(lit) = literal_prefix(prog)
            && lit.len() >= 2
        {
            return Some(Prefilter::Literal(lit.into_boxed_slice()));
        }
        let set = first_bytes(prog)?;
        let bytes: Vec<u8> = (0..=255u8).filter(|&b| set[b as usize / 64] >> (b % 64) & 1 == 1).collect();
        match *bytes.as_slice() {
            [a] => Some(Prefilter::Bytes(a, None, None)),
            [a, b] => Some(Prefilter::Bytes(a, Some(b), None)),
            [a, b, c] => Some(Prefilter::Bytes(a, Some(b), Some(c))),
            _ => None,
        }
    }
}

/// The runes every match begins with, as bytes: Go's `Prog.Prefix`, minus
/// any U+FFFD (an invalid byte decodes to it but is not its encoding).
fn literal_prefix(prog: &Prog) -> Option<Vec<u8>> {
    let mut pc = prog.start;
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
    Some(out)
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
                for p in prog.class(start, len).chunks_exact(2) {
                    if let [lo, hi] = *p {
                        if (lo..=hi).contains(&RUNE_ERROR) {
                            return None;
                        }
                        lead_bytes(lo, hi, &mut add);
                    }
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
