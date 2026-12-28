// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Rune equivalence classes: the alphabet the DFA steps over.
//!
//! Two runes are in the same class when every instruction of the program
//! treats them alike and they agree on the two properties the assertions
//! read (an ASCII word character, a newline). The DFA's transition table then
//! has one column per class instead of one per rune. ASCII is a direct table
//! lookup; any other rune is a binary search over the class boundaries.

use crate::prog::{Inst, Prog};
use crate::syntax::{BEGIN_LINE, END_LINE, NO_WORD_BOUNDARY, WORD_BOUNDARY};
use crate::unicode::{MAX_RUNE, RUNE_ERROR};
use std::collections::HashMap;

pub(crate) struct ClassMap {
    ascii: [u16; 128],
    /// Interval starts for runes >= 0x80, sorted; `cls[k]` is the class of
    /// [bounds[k], bounds[k + 1]).
    bounds: Vec<u32>,
    cls: Vec<u16>,
    /// One rune from each class.
    pub rep: Vec<u32>,
    pub is_word: Vec<bool>,
    pub is_nl: Vec<bool>,
    /// The class of U+FFFD, which every invalid byte decodes to.
    pub error_class: u16,
}

impl ClassMap {
    /// Number of rune classes; the end-of-text column is this index.
    pub fn len(&self) -> usize {
        self.rep.len()
    }

    #[inline]
    pub fn ascii(&self, b: u8) -> u16 {
        self.ascii.get(b as usize).copied().unwrap_or(0)
    }

    #[inline]
    pub fn of(&self, r: u32) -> u16 {
        if r < 0x80 {
            return self.ascii(r as u8);
        }
        let k = self.bounds.partition_point(|&b| b <= r);
        self.cls.get(k.wrapping_sub(1)).copied().unwrap_or(self.error_class)
    }

    pub fn new(progs: &[&Prog]) -> ClassMap {
        let mut bounds: Vec<u32> = vec![0, 0x80, MAX_RUNE + 1];
        let mut matchers: Vec<Vec<u32>> = Vec::new();
        let mut seen: HashMap<Vec<u32>, ()> = HashMap::new();
        let mut looks = 0u8;
        let mut any_not_nl = false;
        for prog in progs {
            looks |= prog.looks;
            for inst in &prog.insts {
                let set: Vec<u32> = match *inst {
                    Inst::Class { start, len, .. } => prog.class(start, len).to_vec(),
                    Inst::Rune1 { r, .. } => vec![r, r],
                    Inst::AnyNotNl { .. } => {
                        any_not_nl = true;
                        continue;
                    }
                    _ => continue,
                };
                if seen.insert(set.clone(), ()).is_none() {
                    for p in set.chunks_exact(2) {
                        if let [lo, hi] = *p {
                            bounds.push(lo);
                            bounds.push(hi + 1);
                        }
                    }
                    matchers.push(set);
                }
            }
        }
        let word = looks & (WORD_BOUNDARY | NO_WORD_BOUNDARY) != 0;
        if word {
            bounds.extend_from_slice(&[0x30, 0x3A, 0x41, 0x5B, 0x5F, 0x60, 0x61, 0x7B]);
        }
        if looks & (BEGIN_LINE | END_LINE) != 0 || any_not_nl {
            bounds.extend_from_slice(&[0xA, 0xB]);
        }
        bounds.sort_unstable();
        bounds.dedup();
        bounds.retain(|&b| b <= MAX_RUNE + 1);

        // Signature of each interval: which matchers contain it.
        let nint = bounds.len().saturating_sub(1);
        let words = matchers.len().div_ceil(64).max(1);
        let mut sig = vec![0u64; nint * words];
        for (m, set) in matchers.iter().enumerate() {
            for p in set.chunks_exact(2) {
                let [lo, hi] = *p else { continue };
                let a = bounds.partition_point(|&b| b < lo);
                let z = bounds.partition_point(|&b| b <= hi);
                for k in a..z.min(nint) {
                    if let Some(w) = sig.get_mut(k * words + m / 64) {
                        *w |= 1 << (m % 64);
                    }
                }
            }
        }
        let mut ids: HashMap<(Vec<u64>, bool, bool, bool), u16> = HashMap::new();
        let mut map = ClassMap {
            ascii: [0; 128],
            bounds: Vec::new(),
            cls: Vec::new(),
            rep: Vec::new(),
            is_word: Vec::new(),
            is_nl: Vec::new(),
            error_class: 0,
        };
        let mut interval_class = Vec::with_capacity(nint);
        for k in 0..nint {
            let lo = bounds.get(k).copied().unwrap_or(0);
            let w = word && crate::pikevm::is_word(i64::from(lo));
            let nl = lo == 0xA;
            let s = sig.get(k * words..(k + 1) * words).unwrap_or(&[]).to_vec();
            // ASCII and non-ASCII runes never share a class, so the ASCII
            // table and the boundary search stay independent.
            let key = (s, w, nl, lo < 0x80);
            let next_id = ids.len() as u16;
            let id = *ids.entry(key).or_insert_with(|| {
                map.rep.push(lo);
                map.is_word.push(w);
                map.is_nl.push(nl);
                next_id
            });
            interval_class.push(id);
        }
        for (k, &id) in interval_class.iter().enumerate() {
            let lo = bounds.get(k).copied().unwrap_or(0);
            let hi = bounds.get(k + 1).copied().unwrap_or(MAX_RUNE + 1);
            if lo < 0x80 {
                for b in lo..hi.min(0x80) {
                    if let Some(slot) = map.ascii.get_mut(b as usize) {
                        *slot = id;
                    }
                }
            } else {
                map.bounds.push(lo);
                map.cls.push(id);
            }
        }
        map.error_class = map.of(RUNE_ERROR);
        map
    }
}
