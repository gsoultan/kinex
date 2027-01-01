// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! The compiled program: Go's `syntax.Prog`, built by a port of Go's
//! compiler so that thread priority, and therefore which match wins and
//! where each group lands, is the same instruction for instruction.

use crate::error::{Error, ErrorKind};
use crate::syntax::class::clean_class;
use crate::syntax::{BEGIN_LINE, BEGIN_TEXT, END_LINE, END_TEXT, Look, Op, Regexp};
use crate::unicode::{MAX_RUNE, simple_fold};

/// One instruction. `next`, `x` and `y` are instruction indexes; index 0 is
/// always `Fail`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Inst {
    Fail,
    Match,
    /// A rune in a class: `len` (lo, hi) pairs at `start` in `Prog::ranges`.
    Class {
        start: u32,
        len: u32,
        next: u32,
    },
    /// One rune.
    Rune1 {
        r: u32,
        next: u32,
    },
    /// Any rune.
    Any {
        next: u32,
    },
    /// Any rune but `\n`.
    AnyNotNl {
        next: u32,
    },
    /// Try `x`, then `y`.
    Split {
        x: u32,
        y: u32,
    },
    Look {
        look: Look,
        next: u32,
    },
    Save {
        slot: u32,
        next: u32,
    },
    Nop {
        next: u32,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct Prog {
    pub insts: Vec<Inst>,
    /// Flattened sorted (lo, hi) rune pairs for `Inst::Class`.
    pub ranges: Vec<u32>,
    /// Where matching starts.
    pub start: u32,
    /// Where an unanchored match starts: a lazy `(?s:.)*?` loop before `start`.
    pub start_unanchored: u32,
    /// Two capture slots per group, the whole match included.
    pub num_slots: usize,
    /// Every look-around assertion the program uses.
    pub looks: Look,
    /// Whether every match must begin at the start of the text (`^`/`\A`
    /// before anything else), computed once after compiling.
    pub anchored: bool,
}

impl Prog {
    pub fn inst(&self, pc: u32) -> Inst {
        self.insts.get(pc as usize).copied().unwrap_or(Inst::Fail)
    }

    pub fn class(&self, start: u32, len: u32) -> &[u32] {
        let s = start as usize;
        self.ranges.get(s..s + 2 * len as usize).unwrap_or(&[])
    }

    /// Whether the instruction at `pc` matches rune `c`.
    #[inline]
    pub fn matches(&self, inst: Inst, c: u32) -> bool {
        match inst {
            Inst::Rune1 { r, .. } => r == c,
            Inst::Any { .. } => true,
            Inst::AnyNotNl { .. } => c != 0xA,
            Inst::Class { start, len, .. } => crate::syntax::class::contains(self.class(start, len), c),
            _ => false,
        }
    }

    /// Go's `StartCond`: the assertions that must hold where a match starts,
    /// read off the instructions before the first one that can branch.
    pub fn anchored_start(&self) -> bool {
        self.anchored
    }

    fn compute_anchored(&self) -> bool {
        let mut pc = self.start;
        loop {
            match self.inst(pc) {
                Inst::Look { look, next } => {
                    if look & BEGIN_TEXT != 0 {
                        return true;
                    }
                    pc = next;
                }
                Inst::Save { next, .. } | Inst::Nop { next } => pc = next,
                _ => return false,
            }
        }
    }
}

/// A compiled fragment: Go's `frag`. `start == 0` is a fragment that never
/// matches. `holes` are the out-edges still to be patched, as `pc << 1 | arm`.
struct Frag {
    start: u32,
    holes: Vec<u32>,
    nullable: bool,
}

pub(crate) struct Compiler {
    prog: Prog,
    reverse: bool,
    limit: usize,
}

/// Which direction to compile in. A reversed program matches the reversed
/// text: concatenations run backwards and the assertions swap ends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Forward,
    Reverse,
}

pub(crate) fn compile(re: &Regexp, num_groups: usize, dir: Direction, limit: usize) -> Result<Prog, Error> {
    let mut c = Compiler {
        prog: Prog {
            insts: vec![Inst::Fail],
            ranges: Vec::new(),
            start: 0,
            start_unanchored: 0,
            num_slots: 2 * (num_groups + 1),
            looks: 0,
            anchored: false,
        },
        reverse: dir == Direction::Reverse,
        limit,
    };
    let f = c.compile(re)?;
    let m = c.push(Inst::Match)?;
    c.patch(&f.holes, m);
    c.prog.start = f.start;
    // The unanchored entry: L: split(start, A); A: any -> L. Preferring
    // `start` makes it lazy, so an earlier start always wins, as in Go.
    let l = c.push(Inst::Split { x: f.start, y: 0 })?;
    let a = c.push(Inst::Any { next: l })?;
    if let Some(Inst::Split { y, .. }) = c.prog.insts.get_mut(l as usize) {
        *y = a;
    }
    c.prog.start_unanchored = l;
    c.prog.anchored = c.prog.compute_anchored();
    Ok(c.prog)
}

/// Compiles several patterns into one forward program, each ending in its
/// own `Match`, for a set scan. Returns the program and, per pattern, the pc
/// of its `Match` (ascending; 0 for a pattern that can never match).
pub(crate) fn compile_set(res: &[Regexp], limit: usize) -> Result<(Prog, Vec<u32>), Error> {
    let mut c = Compiler {
        prog: Prog {
            insts: vec![Inst::Fail],
            ranges: Vec::new(),
            start: 0,
            start_unanchored: 0,
            num_slots: 2,
            looks: 0,
            anchored: false,
        },
        reverse: false,
        limit,
    };
    let mut starts = Vec::with_capacity(res.len());
    let mut match_pcs = Vec::with_capacity(res.len());
    for re in res {
        let f = c.compile(re)?;
        if f.start == 0 {
            match_pcs.push(0);
            continue;
        }
        let m = c.push(Inst::Match)?;
        c.patch(&f.holes, m);
        starts.push(f.start);
        match_pcs.push(m);
    }
    // start: split(p0, split(p1, ...)), every pattern tried at each position.
    let mut start = 0;
    for &s in starts.iter().rev() {
        start = if start == 0 { s } else { c.push(Inst::Split { x: s, y: start })? };
    }
    c.prog.start = start;
    let l = c.push(Inst::Split { x: start, y: 0 })?;
    let a = c.push(Inst::Any { next: l })?;
    if let Some(Inst::Split { y, .. }) = c.prog.insts.get_mut(l as usize) {
        *y = a;
    }
    c.prog.start_unanchored = l;
    c.prog.anchored = c.prog.compute_anchored();
    Ok((c.prog, match_pcs))
}

impl Compiler {
    fn push(&mut self, inst: Inst) -> Result<u32, Error> {
        if self.prog.insts.len() >= self.limit {
            return Err(Error::new(ErrorKind::ProgramTooLarge, ""));
        }
        let pc = self.prog.insts.len() as u32;
        self.prog.insts.push(inst);
        Ok(pc)
    }

    fn patch(&mut self, holes: &[u32], to: u32) {
        for &h in holes {
            let Some(inst) = self.prog.insts.get_mut((h >> 1) as usize) else { continue };
            let arm_y = h & 1 == 1;
            match inst {
                Inst::Split { x, y } => {
                    if arm_y {
                        *y = to
                    } else {
                        *x = to
                    }
                }
                Inst::Class { next, .. }
                | Inst::Rune1 { next, .. }
                | Inst::Any { next }
                | Inst::AnyNotNl { next }
                | Inst::Look { next, .. }
                | Inst::Save { next, .. }
                | Inst::Nop { next } => *next = to,
                Inst::Fail | Inst::Match => {}
            }
        }
    }

    fn single(&mut self, inst: Inst, nullable: bool) -> Result<Frag, Error> {
        let pc = self.push(inst)?;
        Ok(Frag { start: pc, holes: vec![pc << 1], nullable })
    }

    fn fail() -> Frag {
        Frag { start: 0, holes: Vec::new(), nullable: false }
    }

    fn nop(&mut self) -> Result<Frag, Error> {
        self.single(Inst::Nop { next: 0 }, true)
    }

    fn cat(&mut self, f1: Frag, f2: Frag) -> Frag {
        if f1.start == 0 || f2.start == 0 {
            return Compiler::fail();
        }
        self.patch(&f1.holes, f2.start);
        Frag { start: f1.start, holes: f2.holes, nullable: f1.nullable && f2.nullable }
    }

    fn alt(&mut self, f1: Frag, f2: Frag) -> Result<Frag, Error> {
        if f1.start == 0 {
            return Ok(f2);
        }
        if f2.start == 0 {
            return Ok(f1);
        }
        let pc = self.push(Inst::Split { x: f1.start, y: f2.start })?;
        let mut holes = f1.holes;
        holes.extend(f2.holes);
        Ok(Frag { start: pc, holes, nullable: f1.nullable || f2.nullable })
    }

    fn quest(&mut self, f1: Frag, greedy: bool) -> Result<Frag, Error> {
        let (inst, hole) =
            if greedy { (Inst::Split { x: f1.start, y: 0 }, 1) } else { (Inst::Split { x: 0, y: f1.start }, 0) };
        let pc = self.push(inst)?;
        let mut holes = vec![pc << 1 | hole];
        holes.extend(f1.holes);
        Ok(Frag { start: pc, holes, nullable: true })
    }

    /// Go's `loop`: the fragment repeated one or more times, returning the
    /// split that loops back (its other arm is the way out).
    fn looped(&mut self, f1: &Frag, greedy: bool) -> Result<Frag, Error> {
        let (inst, hole) =
            if greedy { (Inst::Split { x: f1.start, y: 0 }, 1) } else { (Inst::Split { x: 0, y: f1.start }, 0) };
        let pc = self.push(inst)?;
        self.patch(&f1.holes, pc);
        Ok(Frag { start: pc, holes: vec![pc << 1 | hole], nullable: f1.nullable })
    }

    fn star(&mut self, f1: Frag, greedy: bool) -> Result<Frag, Error> {
        if f1.nullable {
            // x* where x can be empty is (x+)?, so an empty iteration cannot
            // loop forever and the groups inside x keep Go's values.
            let plus = self.plus(f1, greedy)?;
            return self.quest(plus, greedy);
        }
        let l = self.looped(&f1, greedy)?;
        Ok(Frag { start: l.start, holes: l.holes, nullable: true })
    }

    fn plus(&mut self, f1: Frag, greedy: bool) -> Result<Frag, Error> {
        let l = self.looped(&f1, greedy)?;
        Ok(Frag { start: f1.start, holes: l.holes, nullable: f1.nullable })
    }

    fn rune_class(&mut self, ranges: &[u32]) -> Result<Frag, Error> {
        if ranges.is_empty() {
            // An empty class matches nothing; Go compiles it to a rune
            // instruction with no ranges, which fails every rune.
            let start = self.prog.ranges.len() as u32;
            return self.single(Inst::Class { start, len: 0, next: 0 }, false);
        }
        if let &[lo, hi] = ranges {
            if lo == hi {
                return self.single(Inst::Rune1 { r: lo, next: 0 }, false);
            }
            if lo == 0 && hi == MAX_RUNE {
                return self.single(Inst::Any { next: 0 }, false);
            }
        }
        if ranges == [0, 0x9, 0xB, MAX_RUNE] {
            return self.single(Inst::AnyNotNl { next: 0 }, false);
        }
        let start = self.prog.ranges.len() as u32;
        self.prog.ranges.extend_from_slice(ranges);
        self.single(Inst::Class { start, len: (ranges.len() / 2) as u32, next: 0 }, false)
    }

    fn literal_rune(&mut self, r: u32, fold: bool) -> Result<Frag, Error> {
        if !fold || simple_fold(r) == r {
            return self.single(Inst::Rune1 { r, next: 0 }, false);
        }
        // A folded rune matches its whole orbit (Go walks SimpleFold at match
        // time; the set is the same).
        let mut orbit = vec![r, r];
        let mut f = simple_fold(r);
        while f != r {
            orbit.push(f);
            orbit.push(f);
            f = simple_fold(f);
        }
        clean_class(&mut orbit);
        self.rune_class(&orbit)
    }

    fn look(&mut self, look: Look) -> Result<Frag, Error> {
        let look = if self.reverse {
            // Reading backwards, the start of the text is where the scan ends.
            let mut l = look & !(BEGIN_TEXT | END_TEXT | BEGIN_LINE | END_LINE);
            if look & BEGIN_TEXT != 0 {
                l |= END_TEXT;
            }
            if look & END_TEXT != 0 {
                l |= BEGIN_TEXT;
            }
            if look & BEGIN_LINE != 0 {
                l |= END_LINE;
            }
            if look & END_LINE != 0 {
                l |= BEGIN_LINE;
            }
            l
        } else {
            look
        };
        self.prog.looks |= look;
        self.single(Inst::Look { look, next: 0 }, true)
    }

    fn compile(&mut self, re: &Regexp) -> Result<Frag, Error> {
        match &re.op {
            Op::NoMatch => Ok(Compiler::fail()),
            Op::EmptyMatch => self.nop(),
            Op::Literal { runes, fold } => {
                if runes.is_empty() {
                    return self.nop();
                }
                let mut acc: Option<Frag> = None;
                let order: Box<dyn Iterator<Item = &u32>> =
                    if self.reverse { Box::new(runes.iter().rev()) } else { Box::new(runes.iter()) };
                for &r in order {
                    let f = self.literal_rune(r, *fold)?;
                    acc = Some(match acc {
                        None => f,
                        Some(a) => self.cat(a, f),
                    });
                }
                Ok(acc.unwrap_or_else(Compiler::fail))
            }
            Op::Class(ranges) => {
                let mut r = ranges.clone();
                clean_class(&mut r);
                self.rune_class(&r)
            }
            Op::AnyCharNotNl => self.single(Inst::AnyNotNl { next: 0 }, false),
            Op::AnyChar => self.single(Inst::Any { next: 0 }, false),
            Op::Look(l) => self.look(*l),
            Op::Capture { index, sub, .. } => {
                if self.reverse {
                    return self.compile(sub);
                }
                let bra = self.single(Inst::Save { slot: index * 2, next: 0 }, true)?;
                let body = self.compile(sub)?;
                let ket = self.single(Inst::Save { slot: index * 2 + 1, next: 0 }, true)?;
                let f = self.cat(bra, body);
                Ok(self.cat(f, ket))
            }
            Op::Star { greedy, sub } => {
                let f = self.compile(sub)?;
                self.star(f, *greedy)
            }
            Op::Plus { greedy, sub } => {
                let f = self.compile(sub)?;
                self.plus(f, *greedy)
            }
            Op::Quest { greedy, sub } => {
                let f = self.compile(sub)?;
                self.quest(f, *greedy)
            }
            // Simplify removes every counted repetition before compiling.
            Op::Repeat { .. } => Ok(Compiler::fail()),
            Op::Concat(subs) => {
                if subs.is_empty() {
                    return self.nop();
                }
                let mut acc: Option<Frag> = None;
                let n = subs.len();
                for i in 0..n {
                    let idx = if self.reverse { n - 1 - i } else { i };
                    let Some(sub) = subs.get(idx) else { continue };
                    let f = self.compile(sub)?;
                    acc = Some(match acc {
                        None => f,
                        Some(a) => self.cat(a, f),
                    });
                }
                Ok(acc.unwrap_or_else(Compiler::fail))
            }
            Op::Alternate(subs) => {
                let mut acc = Compiler::fail();
                let mut first = true;
                for sub in subs {
                    let f = self.compile(sub)?;
                    if first {
                        acc = f;
                        first = false;
                    } else {
                        acc = self.alt(acc, f)?;
                    }
                }
                Ok(acc)
            }
        }
    }
}
