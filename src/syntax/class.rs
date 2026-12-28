// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Character-class arithmetic over flattened (lo, hi) rune pairs, ported from
//! Go's `regexp/syntax` so that folding and negation give the same sets.

use crate::unicode::{MAX_FOLD, MAX_RUNE, MIN_FOLD, simple_fold};

/// Go's `appendRange`: adds [lo, hi], merging with either of the last two
/// ranges when they touch.
pub(crate) fn append_range(r: &mut Vec<u32>, lo: u32, hi: u32) {
    let n = r.len();
    for i in [2usize, 4] {
        if n >= i {
            let (rlo, rhi) = (r[n - i], r[n - i + 1]);
            if lo <= rhi.saturating_add(1) && rlo <= hi.saturating_add(1) {
                if lo < rlo {
                    r[n - i] = lo;
                }
                if hi > rhi {
                    r[n - i + 1] = hi;
                }
                return;
            }
        }
    }
    r.push(lo);
    r.push(hi);
}

/// Go's `appendFoldedRange`: adds [lo, hi] and every rune that folds into it.
pub(crate) fn append_folded_range(r: &mut Vec<u32>, mut lo: u32, mut hi: u32) {
    if lo <= MIN_FOLD && hi >= MAX_FOLD {
        // Range is full: folding can't add more.
        append_range(r, lo, hi);
        return;
    }
    if hi < MIN_FOLD || lo > MAX_FOLD {
        // Range is outside folding possibilities.
        append_range(r, lo, hi);
        return;
    }
    if lo < MIN_FOLD {
        append_range(r, lo, MIN_FOLD - 1);
        lo = MIN_FOLD;
    }
    if hi > MAX_FOLD {
        append_range(r, MAX_FOLD + 1, hi);
        hi = MAX_FOLD;
    }
    for c in lo..=hi {
        append_range(r, c, c);
        let mut f = simple_fold(c);
        while f != c {
            append_range(r, f, f);
            f = simple_fold(f);
        }
    }
}

pub(crate) fn append_literal(r: &mut Vec<u32>, x: u32, fold: bool) {
    if fold { append_folded_range(r, x, x) } else { append_range(r, x, x) }
}

pub(crate) fn append_class(r: &mut Vec<u32>, x: &[u32]) {
    for p in x.chunks_exact(2) {
        append_range(r, p[0], p[1]);
    }
}

pub(crate) fn append_folded_class(r: &mut Vec<u32>, x: &[u32]) {
    for p in x.chunks_exact(2) {
        append_folded_range(r, p[0], p[1]);
    }
}

/// Go's `appendNegatedClass`: adds the complement of the sorted class `x`.
pub(crate) fn append_negated_class(r: &mut Vec<u32>, x: &[u32]) {
    let mut next_lo = 0u32;
    for p in x.chunks_exact(2) {
        let (lo, hi) = (p[0], p[1]);
        if lo > 0 && next_lo < lo {
            append_range(r, next_lo, lo - 1);
        }
        next_lo = hi + 1;
    }
    if next_lo <= MAX_RUNE {
        append_range(r, next_lo, MAX_RUNE);
    }
}

/// Go's `appendTable`.
pub(crate) fn append_table(r: &mut Vec<u32>, t: &[(u32, u32, u32)]) {
    for &(lo, hi, stride) in t {
        if stride == 1 {
            append_range(r, lo, hi);
            continue;
        }
        let mut c = lo;
        while c <= hi {
            append_range(r, c, c);
            c += stride;
        }
    }
}

/// Go's `appendNegatedTable`.
pub(crate) fn append_negated_table(r: &mut Vec<u32>, t: &[(u32, u32, u32)]) {
    let mut next_lo = 0u32;
    for &(lo, hi, stride) in t {
        if stride == 1 {
            if lo > 0 && next_lo < lo {
                append_range(r, next_lo, lo - 1);
            }
            next_lo = hi + 1;
            continue;
        }
        let mut c = lo;
        while c <= hi {
            if c > 0 && next_lo < c {
                append_range(r, next_lo, c - 1);
            }
            next_lo = c + 1;
            c += stride;
        }
    }
    if next_lo <= MAX_RUNE {
        append_range(r, next_lo, MAX_RUNE);
    }
}

/// Go's `cleanClass`: sorts the ranges and merges the ones that touch.
pub(crate) fn clean_class(r: &mut Vec<u32>) {
    let mut pairs: Vec<(u32, u32)> = r.chunks_exact(2).map(|p| (p[0], p[1])).collect();
    // Go sorts by lo, then by hi descending.
    pairs.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    r.clear();
    for (lo, hi) in pairs {
        if let Some(last) = r.last_mut()
            && lo <= last.saturating_add(1)
        {
            if hi > *last {
                *last = hi;
            }
            continue;
        }
        r.push(lo);
        r.push(hi);
    }
}

/// Go's `negateClass` over a cleaned class.
pub(crate) fn negate_class(r: &mut Vec<u32>) {
    let src = core::mem::take(r);
    let mut next_lo = 0u32;
    for p in src.chunks_exact(2) {
        let (lo, hi) = (p[0], p[1]);
        if lo > 0 && next_lo < lo {
            r.push(next_lo);
            r.push(lo - 1);
        }
        next_lo = hi + 1;
    }
    if next_lo <= MAX_RUNE {
        r.push(next_lo);
        r.push(MAX_RUNE);
    }
}

/// Whether the sorted class contains `c`.
pub(crate) fn contains(class: &[u32], c: u32) -> bool {
    let n = class.len() / 2;
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let m = (lo + hi) / 2;
        let (a, b) = (class[2 * m], class[2 * m + 1]);
        if c < a {
            hi = m;
        } else if c > b {
            lo = m + 1;
        } else {
            return true;
        }
    }
    false
}
