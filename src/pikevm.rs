// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! The Pike VM: a breadth-first NFA simulation, ported from Go's
//! `regexp/exec.go` so that it picks the same match and fills the same
//! groups. It is the engine of record: the DFA finds where a match is, and
//! this finds the groups inside it, and it runs whole searches when the DFA
//! cannot (its cache thrashes, or leftmost-longest semantics are asked for).
//!
//! Work is linear: each rune is stepped through each program instruction at
//! most once. Thread-following is an explicit stack, not recursion, so a
//! program of any length cannot exhaust the call stack. All memory lives in
//! [`PikeCache`], sized once from the program; a search allocates nothing.

use crate::fuel::{Fuel, OutOfFuel};
use crate::prog::{Inst, Prog};
use crate::syntax::{BEGIN_LINE, BEGIN_TEXT, END_LINE, END_TEXT, Look, NO_WORD_BOUNDARY, WORD_BOUNDARY};
use crate::utf8::{decode, decode_last};

/// An unset slot (Go's -1).
pub(crate) const NONE: usize = usize::MAX;
const NO_THREAD: u32 = u32::MAX;
/// End of text, as a rune (Go's `endOfText`).
pub(crate) const EOT: i64 = -1;

/// ASCII word characters: Go's `syntax.IsWordChar`.
#[inline]
pub(crate) fn is_word(r: i64) -> bool {
    matches!(r, 0x30..=0x39 | 0x41..=0x5A | 0x5F | 0x61..=0x7A)
}

/// Go's `lazyFlag.match`: whether `look` holds between runes `r1` and `r2`
/// (-1 for a text boundary).
#[inline]
pub(crate) fn look_holds(look: Look, r1: i64, r2: i64) -> bool {
    if look & BEGIN_LINE != 0 && r1 != 0xA && r1 >= 0 {
        return false;
    }
    if look & BEGIN_TEXT != 0 && r1 >= 0 {
        return false;
    }
    if look & END_LINE != 0 && r2 != 0xA && r2 >= 0 {
        return false;
    }
    if look & END_TEXT != 0 && r2 >= 0 {
        return false;
    }
    let boundary = is_word(r1) != is_word(r2);
    if look & WORD_BOUNDARY != 0 && !boundary {
        return false;
    }
    if look & NO_WORD_BOUNDARY != 0 && boundary {
        return false;
    }
    true
}

struct Queue {
    sparse: Vec<u32>,
    dense: Vec<(u32, u32)>,
}

impl Queue {
    fn new(n: usize) -> Queue {
        Queue { sparse: vec![0; n], dense: Vec::with_capacity(n) }
    }

    #[inline]
    fn contains(&self, pc: u32) -> bool {
        match self.sparse.get(pc as usize) {
            Some(&j) => self.dense.get(j as usize).is_some_and(|&(p, _)| p == pc),
            None => true,
        }
    }

    /// Marks `pc` present, returning its dense index.
    #[inline]
    fn insert(&mut self, pc: u32) -> usize {
        let j = self.dense.len();
        self.dense.push((pc, NO_THREAD));
        if let Some(s) = self.sparse.get_mut(pc as usize) {
            *s = j as u32;
        }
        j
    }
}

enum Frame {
    Explore(u32),
    Restore(usize, usize),
}

/// Scratch memory for the Pike VM, sized for one program.
pub(crate) struct PikeCache {
    q0: Queue,
    q1: Queue,
    /// Capture slots, `nslots` per thread.
    caps: Vec<usize>,
    nslots: usize,
    free: Vec<u32>,
    stack: Vec<Frame>,
    scratch: Vec<usize>,
}

impl PikeCache {
    /// Heap bytes held, by capacity.
    pub(crate) fn heap_bytes(&self) -> usize {
        use core::mem::size_of;
        let q = |q: &Queue| q.sparse.capacity() * size_of::<u32>() + q.dense.capacity() * size_of::<(u32, u32)>();
        q(&self.q0)
            + q(&self.q1)
            + (self.caps.capacity() + self.scratch.capacity()) * size_of::<usize>()
            + self.free.capacity() * size_of::<u32>()
            + self.stack.capacity() * size_of::<Frame>()
    }

    pub(crate) fn new(prog: &Prog) -> PikeCache {
        let n = prog.insts.len();
        let threads = 2 * n + 2;
        let nslots = prog.num_slots;
        PikeCache {
            q0: Queue::new(n),
            q1: Queue::new(n),
            caps: vec![NONE; threads * nslots],
            nslots,
            free: (0..threads as u32).rev().collect(),
            stack: Vec::with_capacity(n),
            scratch: vec![NONE; nslots],
        }
    }
}

/// How a Pike VM search is run.
#[derive(Clone, Copy)]
pub(crate) struct Search {
    /// Only try a match starting at the search start.
    pub anchored: bool,
    /// Leftmost-longest (POSIX) rather than leftmost-first (Perl).
    pub longest: bool,
}

/// The rune at `pos` and its width, or (EOT, 0) at the end.
#[inline]
fn step_at(hay: &[u8], pos: usize) -> (i64, usize) {
    if pos >= hay.len() {
        return (EOT, 0);
    }
    let (r, w) = decode(hay, pos);
    (i64::from(r), w)
}

/// The rune before `pos`, or EOT at the start.
#[inline]
pub(crate) fn prev_rune(hay: &[u8], pos: usize) -> i64 {
    if pos == 0 { EOT } else { i64::from(decode_last(hay, pos).0) }
}

/// Runs the VM from `start`. On a match, `slots` holds the match (slots 0
/// and 1) and as many groups as it has room for, and the result is true.
pub(crate) fn search(
    prog: &Prog,
    cache: &mut PikeCache,
    hay: &[u8],
    start: usize,
    how: Search,
    slots: &mut [usize],
    fuel: &mut Fuel,
) -> Result<bool, OutOfFuel> {
    let ncap = slots.len().min(cache.nslots);
    for s in slots.iter_mut() {
        *s = NONE;
    }
    let anchored = how.anchored || prog.anchored_start();
    if anchored && prog.anchored_start() && start != 0 {
        // \A cannot hold anywhere but the start of the text.
        return Ok(false);
    }
    let mut matched = false;
    let mut pos = start;
    let (mut r, mut width) = step_at(hay, pos);
    let (mut r1, mut width1) = if r != EOT { step_at(hay, pos + width) } else { (EOT, 0) };
    let mut flag = (prev_rune(hay, pos), r);
    let mut swap = false;
    loop {
        let (runq, nextq) = if swap { (&mut cache.q1, &mut cache.q0) } else { (&mut cache.q0, &mut cache.q1) };
        if runq.dense.is_empty() {
            if anchored && pos != start {
                break;
            }
            if matched {
                break;
            }
        }
        if !matched {
            if let Some(s0) = slots.get_mut(0) {
                *s0 = pos;
            }
            let scratch = &mut cache.scratch;
            for (d, s) in scratch.iter_mut().zip(slots.iter()).take(ncap) {
                *d = *s;
            }
            add(
                prog,
                runq,
                &mut cache.stack,
                &mut cache.free,
                &mut cache.caps,
                cache.nslots,
                scratch,
                ncap,
                prog.start,
                pos,
                flag,
            );
        }
        fuel.burn(runq.dense.len() as u64 + 1)?;
        flag = (r, r1);
        let next_pos = pos + width;
        // step: Go's machine.step.
        let mut j = 0;
        while j < runq.dense.len() {
            let Some(&(pc, t)) = runq.dense.get(j) else { break };
            j += 1;
            if t == NO_THREAD {
                continue;
            }
            if how.longest && matched && ncap > 0 {
                let t0 = cache.caps.get(t as usize * cache.nslots).copied().unwrap_or(NONE);
                let m0 = slots.first().copied().unwrap_or(NONE);
                // A later start cannot be the leftmost match.
                if m0 < t0 && t0 != NONE {
                    cache.free.push(t);
                    continue;
                }
            }
            let inst = prog.inst(pc);
            let mut next = None;
            match inst {
                Inst::Match => {
                    if ncap > 0 {
                        let m1 = slots.get(1).copied().unwrap_or(NONE);
                        if !how.longest || !matched || m1 == NONE || m1 < pos {
                            let base = t as usize * cache.nslots;
                            if let Some(tc) = cache.caps.get_mut(base..base + ncap) {
                                if let Some(c1) = tc.get_mut(1) {
                                    *c1 = pos;
                                }
                                for (d, s) in slots.iter_mut().zip(tc.iter()) {
                                    *d = *s;
                                }
                            }
                        }
                    }
                    if !how.longest {
                        // Leftmost-first: every lower-priority thread is cut off.
                        for &(_, t2) in runq.dense.get(j..).unwrap_or(&[]) {
                            if t2 != NO_THREAD {
                                cache.free.push(t2);
                            }
                        }
                        runq.dense.clear();
                    }
                    matched = true;
                }
                Inst::Rune1 { r: want, next: n } => {
                    if r == i64::from(want) {
                        next = Some(n);
                    }
                }
                Inst::Any { next: n } => {
                    if r != EOT {
                        next = Some(n);
                    }
                }
                Inst::AnyNotNl { next: n } => {
                    if r != EOT && r != 0xA {
                        next = Some(n);
                    }
                }
                Inst::Class { start: s, len, next: n }
                    if r != EOT && crate::syntax::class::contains(prog.class(s, len), r as u32) =>
                {
                    next = Some(n);
                }
                _ => {}
            }
            if let Some(n) = next {
                let base = t as usize * cache.nslots;
                for (k, d) in cache.scratch.iter_mut().enumerate().take(ncap) {
                    *d = cache.caps.get(base + k).copied().unwrap_or(NONE);
                }
                add(
                    prog,
                    nextq,
                    &mut cache.stack,
                    &mut cache.free,
                    &mut cache.caps,
                    cache.nslots,
                    &mut cache.scratch,
                    ncap,
                    n,
                    next_pos,
                    flag,
                );
            }
            cache.free.push(t);
        }
        runq.dense.clear();
        if width == 0 {
            break;
        }
        if ncap == 0 && matched {
            break;
        }
        pos += width;
        r = r1;
        width = width1;
        if r != EOT {
            let s = step_at(hay, pos + width);
            r1 = s.0;
            width1 = s.1;
        }
        swap = !swap;
    }
    // Return every thread still queued to the free list.
    for q in [&mut cache.q0, &mut cache.q1] {
        for &(_, t) in &q.dense {
            if t != NO_THREAD {
                cache.free.push(t);
            }
        }
        q.dense.clear();
    }
    Ok(matched)
}

/// Go's `machine.add`: follows empty transitions from `pc` at `pos`, adding
/// a thread at every instruction that consumes a rune or matches, in
/// priority order. `cap` holds the captures of the path being followed.
#[allow(clippy::too_many_arguments)]
fn add(
    prog: &Prog,
    q: &mut Queue,
    stack: &mut Vec<Frame>,
    free: &mut Vec<u32>,
    caps: &mut [usize],
    nslots: usize,
    cap: &mut [usize],
    ncap: usize,
    pc: u32,
    pos: usize,
    cond: (i64, i64),
) {
    stack.clear();
    stack.push(Frame::Explore(pc));
    while let Some(frame) = stack.pop() {
        let mut pc = match frame {
            Frame::Restore(slot, v) => {
                if let Some(c) = cap.get_mut(slot) {
                    *c = v;
                }
                continue;
            }
            Frame::Explore(pc) => pc,
        };
        loop {
            if pc == 0 || q.contains(pc) {
                break;
            }
            let j = q.insert(pc);
            match prog.inst(pc) {
                Inst::Fail => break,
                Inst::Split { x, y } => {
                    stack.push(Frame::Explore(y));
                    pc = x;
                }
                Inst::Look { look, next } => {
                    if look_holds(look, cond.0, cond.1) {
                        pc = next;
                    } else {
                        break;
                    }
                }
                Inst::Nop { next } => pc = next,
                Inst::Save { slot, next } => {
                    let slot = slot as usize;
                    if slot < ncap {
                        let old = cap.get(slot).copied().unwrap_or(NONE);
                        stack.push(Frame::Restore(slot, old));
                        if let Some(c) = cap.get_mut(slot) {
                            *c = pos;
                        }
                    }
                    pc = next;
                }
                Inst::Match | Inst::Class { .. } | Inst::Rune1 { .. } | Inst::Any { .. } | Inst::AnyNotNl { .. } => {
                    if let Some(t) = free.pop() {
                        let base = t as usize * nslots;
                        if let Some(tc) = caps.get_mut(base..base + ncap) {
                            tc.copy_from_slice(cap.get(..ncap).unwrap_or(&[]));
                        }
                        if let Some(e) = q.dense.get_mut(j) {
                            e.1 = t;
                        }
                    }
                    break;
                }
            }
        }
    }
}
