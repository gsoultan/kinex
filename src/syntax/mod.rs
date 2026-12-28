// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! The pattern language: a parser that accepts exactly what Go's
//! `regexp/syntax` accepts with the `Perl` flags `regexp.Compile` uses, and
//! the syntax tree it builds.
//!
//! The tree differs from Go's in shape only where Go's own rewriting
//! (alternation factoring, merging single-rune branches into a class) keeps
//! the language and the match priority unchanged; the matchers see the same
//! language in the same preference order.

pub(crate) mod class;
mod parse;

pub(crate) use parse::parse;

/// Parse flags, bit for bit Go's `syntax.Flags`.
pub(crate) type Flags = u16;
pub(crate) const FOLD_CASE: Flags = 1;
pub(crate) const CLASS_NL: Flags = 1 << 2;
pub(crate) const DOT_NL: Flags = 1 << 3;
pub(crate) const ONE_LINE: Flags = 1 << 4;
pub(crate) const NON_GREEDY: Flags = 1 << 5;
pub(crate) const PERL_X: Flags = 1 << 6;
pub(crate) const UNICODE_GROUPS: Flags = 1 << 7;
/// The flags `regexp.Compile` parses with.
pub(crate) const PERL: Flags = CLASS_NL | ONE_LINE | PERL_X | UNICODE_GROUPS;

/// A zero-width assertion, Go's `syntax.EmptyOp` bits.
pub(crate) type Look = u8;
pub(crate) const BEGIN_LINE: Look = 1;
pub(crate) const END_LINE: Look = 1 << 1;
pub(crate) const BEGIN_TEXT: Look = 1 << 2;
pub(crate) const END_TEXT: Look = 1 << 3;
pub(crate) const WORD_BOUNDARY: Look = 1 << 4;
pub(crate) const NO_WORD_BOUNDARY: Look = 1 << 5;

/// A node of the syntax tree, with the two numbers Go's parser limits.
#[derive(Clone, Debug)]
pub(crate) struct Regexp {
    pub op: Op,
    /// The height of the tree under this node, counting it (Go's `calcHeight`).
    pub height: u32,
    /// The compiled size Go's `calcSize` estimates.
    pub size: i64,
}

#[derive(Clone, Debug)]
pub(crate) enum Op {
    NoMatch,
    EmptyMatch,
    /// A run of runes; with `fold`, each matches its whole case-fold orbit.
    Literal {
        runes: Vec<u32>,
        fold: bool,
    },
    /// Sorted, non-overlapping (lo, hi) pairs, flattened.
    Class(Vec<u32>),
    AnyCharNotNl,
    AnyChar,
    Look(Look),
    Capture {
        index: u32,
        name: Option<Box<str>>,
        sub: Box<Regexp>,
    },
    Star {
        greedy: bool,
        sub: Box<Regexp>,
    },
    Plus {
        greedy: bool,
        sub: Box<Regexp>,
    },
    Quest {
        greedy: bool,
        sub: Box<Regexp>,
    },
    /// `max` is -1 for no upper bound.
    Repeat {
        min: i32,
        max: i32,
        greedy: bool,
        sub: Box<Regexp>,
    },
    Concat(Vec<Regexp>),
    Alternate(Vec<Regexp>),
}

impl Regexp {
    pub fn new(op: Op) -> Regexp {
        let (height, size) = measure(&op);
        Regexp { op, height, size }
    }

    /// Recomputes the cached numbers after the node's own runes changed.
    pub fn remeasure(&mut self) {
        let (h, s) = measure(&self.op);
        self.height = h;
        self.size = s;
    }

    pub fn subs(&self) -> &[Regexp] {
        match &self.op {
            Op::Capture { sub, .. }
            | Op::Star { sub, .. }
            | Op::Plus { sub, .. }
            | Op::Quest { sub, .. }
            | Op::Repeat { sub, .. } => core::slice::from_ref(&**sub),
            Op::Concat(v) | Op::Alternate(v) => v,
            _ => &[],
        }
    }
}

fn measure(op: &Op) -> (u32, i64) {
    let child = |r: &Regexp| (r.height, r.size);
    let (h, size) = match op {
        Op::Literal { runes, .. } => (1, runes.len() as i64),
        Op::Capture { sub, .. } | Op::Star { sub, .. } => {
            let (h, s) = child(sub);
            (h + 1, s.saturating_add(2))
        }
        Op::Plus { sub, .. } | Op::Quest { sub, .. } => {
            let (h, s) = child(sub);
            (h + 1, s.saturating_add(1))
        }
        Op::Concat(v) | Op::Alternate(v) => {
            let h = v.iter().map(|r| r.height).max().unwrap_or(0) + 1;
            let mut s: i64 = v.iter().fold(0i64, |a, r| a.saturating_add(r.size));
            if matches!(op, Op::Alternate(_)) && v.len() > 1 {
                s = s.saturating_add(v.len() as i64 - 1);
            }
            (h, s)
        }
        Op::Repeat { min, max, sub, .. } => {
            let (h, sub) = child(sub);
            let (min, max) = (i64::from(*min), i64::from(*max));
            let s = if max == -1 {
                if min == 0 { sub.saturating_add(2) } else { min.saturating_mul(sub).saturating_add(1) }
            } else {
                max.saturating_mul(sub).saturating_add(max - min)
            };
            (h + 1, s)
        }
        _ => (1, 0),
    };
    (h, size.max(1))
}

/// Go's `Simplify`: counted repetition rewritten into stars, pluses and
/// quests, so the compiler sees only those.
pub(crate) fn simplify(re: Regexp) -> Regexp {
    match re.op {
        Op::Capture { index, name, sub } => Regexp::new(Op::Capture { index, name, sub: Box::new(simplify(*sub)) }),
        Op::Concat(v) => Regexp::new(Op::Concat(v.into_iter().map(simplify).collect())),
        Op::Alternate(v) => Regexp::new(Op::Alternate(v.into_iter().map(simplify).collect())),
        Op::Star { greedy, sub } => simplify1(Kind::Star, greedy, simplify(*sub)),
        Op::Plus { greedy, sub } => simplify1(Kind::Plus, greedy, simplify(*sub)),
        Op::Quest { greedy, sub } => simplify1(Kind::Quest, greedy, simplify(*sub)),
        Op::Repeat { min, max, greedy, sub } => simplify_repeat(min, max, greedy, simplify(*sub)),
        op => Regexp::new(op),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Star,
    Plus,
    Quest,
}

fn simplify1(kind: Kind, greedy: bool, sub: Regexp) -> Regexp {
    if matches!(sub.op, Op::EmptyMatch) {
        return sub;
    }
    // x** is x*, and so on, when the two agree on greediness.
    let same = match &sub.op {
        Op::Star { greedy: g, .. } => kind == Kind::Star && *g == greedy,
        Op::Plus { greedy: g, .. } => kind == Kind::Plus && *g == greedy,
        Op::Quest { greedy: g, .. } => kind == Kind::Quest && *g == greedy,
        _ => false,
    };
    if same {
        return sub;
    }
    let sub = Box::new(sub);
    Regexp::new(match kind {
        Kind::Star => Op::Star { greedy, sub },
        Kind::Plus => Op::Plus { greedy, sub },
        Kind::Quest => Op::Quest { greedy, sub },
    })
}

fn simplify_repeat(min: i32, max: i32, greedy: bool, sub: Regexp) -> Regexp {
    if min == 0 && max == 0 {
        return Regexp::new(Op::EmptyMatch);
    }
    if max == -1 {
        if min == 0 {
            return simplify1(Kind::Star, greedy, sub);
        }
        if min == 1 {
            return simplify1(Kind::Plus, greedy, sub);
        }
        // x{4,} is xxxx+.
        let mut v: Vec<Regexp> = (0..min - 1).map(|_| sub.clone()).collect();
        v.push(simplify1(Kind::Plus, greedy, sub));
        return Regexp::new(Op::Concat(v));
    }
    if min == 1 && max == 1 {
        return sub;
    }
    // General case: x{n,m} is n copies of x and m-n copies of x?, nested so
    // that x{2,5} is xx(x(x(x)?)?)?.
    let mut prefix: Vec<Regexp> = (0..min).map(|_| sub.clone()).collect();
    if max > min {
        let mut suffix = simplify1(Kind::Quest, greedy, sub.clone());
        for _ in min + 1..max {
            let cat = Regexp::new(Op::Concat(vec![sub.clone(), suffix]));
            suffix = simplify1(Kind::Quest, greedy, cat);
        }
        if prefix.is_empty() {
            return suffix;
        }
        prefix.push(suffix);
    }
    if !prefix.is_empty() {
        return Regexp::new(Op::Concat(prefix));
    }
    Regexp::new(Op::NoMatch)
}
