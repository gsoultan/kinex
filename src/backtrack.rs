// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! A bounded backtracker for the groups of a match the DFAs already found:
//! Go's `regexp/backtrack.go`, which Go itself runs in place of the Pike VM
//! whenever the program and the text are small enough.
//!
//! It tries the program's paths depth-first in priority order, so the first
//! path that reaches `Match` is the leftmost-first match, groups and all. A
//! bit per (instruction, position) pair records where it has been and no
//! pair is explored twice, so the work is linear in the size of that bit
//! set, which is capped at [`MAX_BITS`]: no input makes it exponential.
//!
//! The DFAs have already fixed the match to `begin..end`, so only those
//! positions are explored: a path that reads past `end` cannot be the
//! leftmost-first match (the DFA would have reported a later end) and is
//! cut at once. Look-around assertions still see the text on both sides.
//!
//! All memory lives in [`BackCache`] and is bounded: 32 KiB of bits and at
//! most [`MAX_JOBS`] saved branches (128 KiB); a search that would need more
//! gives up and the Pike VM finds the groups instead. Once the cache has
//! grown to the largest match searched, a search allocates nothing.

use crate::dfa::Stop;
use crate::fuel::Fuel;
use crate::pikevm::{EOT, NONE, look_holds, prev_rune};
use crate::prog::{Inst, Prog};
use crate::utf8::decode;

/// The most (instruction, position) pairs one search may track: 32 KiB of
/// bits, as in Go (`maxBacktrackVector`). Larger searches go to the Pike VM.
pub(crate) const MAX_BITS: usize = 256 * 1024;

/// The most branches waiting to be tried at once. Each is pushed by a
/// visit, so this is reached only on programs that branch at most of the
/// pairs they visit; Go does not bound it, and it is bounded here so the
/// cache's memory is.
pub(crate) const MAX_JOBS: usize = 16 * 1024;

/// How often the work done is charged to the fuel, in pairs visited.
const CHARGE_EVERY: u32 = 1024;

/// A branch to come back to: an instruction, and a position relative to
/// the match's start (for a `Save`, the slot's old value, `UNSET` for none).
/// The top bit of `pc` says the instruction was already visited: a `Split`
/// whose first branch has been tried, or a `Save` to undo.
#[derive(Clone, Copy)]
struct Job {
    pc: u32,
    pos: u32,
}

const RESUME: u32 = 1 << 31;
const UNSET: u32 = u32::MAX;

#[derive(Clone, Debug, Default)]
pub(crate) struct BackCache {
    visited: Vec<u64>,
    jobs: Vec<Job>,
    cap: Vec<usize>,
}

impl core::fmt::Debug for Job {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "({} {})", self.pc, self.pos)
    }
}

impl BackCache {
    pub(crate) fn heap_bytes(&self) -> usize {
        self.visited.capacity() * 8
            + self.jobs.capacity() * core::mem::size_of::<Job>()
            + self.cap.capacity() * core::mem::size_of::<usize>()
    }
}

/// Whether a match of `len` bytes is small enough for the backtracker.
#[inline]
pub(crate) fn fits(prog: &Prog, len: usize) -> bool {
    // Instruction numbers must leave the top bit of a job's `pc` free.
    prog.insts.len() < RESUME as usize && prog.insts.len().checked_mul(len + 1).is_some_and(|n| n <= MAX_BITS)
}

/// Fills `slots` with the groups of the leftmost-first match that starts at
/// `begin` and ends at `end` (as the DFAs found it), which must `fit`.
/// Returns false only if no such match exists, which the DFAs rule out; the
/// caller then falls back to the Pike VM rather than trust either, as it
/// does when this gives up (too many branches pending).
pub(crate) fn search(
    prog: &Prog,
    cache: &mut BackCache,
    hay: &[u8],
    begin: usize,
    end: usize,
    slots: &mut [usize],
    fuel: &mut Fuel,
) -> Result<bool, Stop> {
    let width = end - begin + 1;
    let bits = prog.insts.len() * width;
    let words = bits.div_ceil(64);
    if cache.visited.len() < words {
        cache.visited.resize(words, 0);
    }
    let visited = cache.visited.get_mut(..words).unwrap_or(&mut []);
    visited.fill(0);
    let ncap = slots.len();
    cache.cap.clear();
    cache.cap.resize(ncap, NONE);
    let cap = &mut cache.cap;
    let jobs = &mut cache.jobs;
    jobs.clear();
    jobs.push(Job { pc: prog.start, pos: 0 });
    let mut since = 0u32;
    let at = |rel: u32| if rel == UNSET { NONE } else { begin + rel as usize };
    let rel = |abs: usize| if abs == NONE { UNSET } else { (abs - begin) as u32 };

    while let Some(job) = jobs.pop() {
        let mut resume = job.pc & RESUME != 0;
        let mut pc = job.pc & !RESUME;
        let mut pos = at(job.pos);
        loop {
            // A resumed job continues an instruction already counted.
            if !resume {
                let k = pc as usize * width + (pos - begin);
                let Some(w) = visited.get_mut(k / 64) else { break };
                let bit = 1u64 << (k % 64);
                if *w & bit != 0 {
                    break;
                }
                *w |= bit;
                since += 1;
                if since == CHARGE_EVERY {
                    fuel.burn(u64::from(since))?;
                    since = 0;
                }
            }
            let again = resume;
            resume = false;
            match prog.inst(pc) {
                Inst::Fail => break,
                Inst::Split { x, y } => {
                    if again {
                        pc = y;
                    } else {
                        if jobs.len() >= MAX_JOBS {
                            return Err(Stop::GaveUp);
                        }
                        jobs.push(Job { pc: pc | RESUME, pos: rel(pos) });
                        pc = x;
                    }
                }
                Inst::Save { slot, next } => {
                    let slot = slot as usize;
                    if again {
                        // Undo this path's write on the way back.
                        if let Some(c) = cap.get_mut(slot) {
                            *c = pos;
                        }
                        break;
                    }
                    if let Some(c) = cap.get_mut(slot) {
                        if jobs.len() >= MAX_JOBS {
                            return Err(Stop::GaveUp);
                        }
                        jobs.push(Job { pc: pc | RESUME, pos: rel(*c) });
                        *c = pos;
                    }
                    pc = next;
                }
                Inst::Nop { next } => pc = next,
                Inst::Look { look, next } => {
                    let r2 = if pos < hay.len() { i64::from(decode(hay, pos).0) } else { EOT };
                    if !look_holds(look, prev_rune(hay, pos), r2) {
                        break;
                    }
                    pc = next;
                }
                Inst::Match => {
                    fuel.burn(u64::from(since))?;
                    if let Some(s) = cap.get_mut(0) {
                        *s = begin;
                    }
                    if let Some(s) = cap.get_mut(1) {
                        *s = pos;
                    }
                    slots.copy_from_slice(cap);
                    return Ok(true);
                }
                Inst::Rune1 { .. } | Inst::Any { .. } | Inst::AnyNotNl { .. } | Inst::Class { .. } => {
                    if pos >= end {
                        break;
                    }
                    let (r, w) = decode(hay, pos);
                    let next = match prog.inst(pc) {
                        Inst::Rune1 { r: want, next } if r == want => next,
                        Inst::Any { next } => next,
                        Inst::AnyNotNl { next } if r != 0xA => next,
                        Inst::Class { start, len, next }
                            if crate::syntax::class::contains(prog.class(start, len), r) =>
                        {
                            next
                        }
                        _ => break,
                    };
                    if pos + w > end {
                        break;
                    }
                    pos += w;
                    pc = next;
                }
            }
        }
    }
    fuel.burn(u64::from(since))?;
    Ok(false)
}
