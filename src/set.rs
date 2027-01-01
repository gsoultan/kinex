// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Many patterns, one scan: which of a set of patterns match an input.
//!
//! A WAF runs dozens of rules over every request field. Searching with each
//! rule in turn reads the field once per rule; a set reads it once. The
//! patterns are compiled into one program, each ending in its own `Match`,
//! and a lazy DFA over it keeps each `Match` it reaches in every later state,
//! so the state at the end of the input names every pattern that matched.
//! When the DFA cannot be used (its cache keeps filling), the set falls back
//! to searching with each pattern on its own, which gives the same answer.
//!
//! The DFA pays only when its states settle: with many unrelated patterns
//! the combined states are many, each costly to build, and every input
//! builds new ones. All 274 of the CRS's rules as one set were 30x slower
//! than rule by rule that way. So a cache measures what its scans cost, in
//! fuel (which counts the work of building states as well as the bytes
//! read), and when the DFA costs more than [`MAX_WORK_PER_BYTE`] per byte
//! over a window it searches rule by rule for a while, doubling that while
//! each retry fails. The measure is work, not time, so the choice is the
//! same on every machine and every run.

use crate::classes::ClassMap;
use crate::dfa::{Dfa, DfaCache, Stop};
use crate::error::Error;
use crate::fuel::{Fuel, OutOfFuel};
use crate::prog::{Prog, compile_set};
use crate::regex::{Cache, DEFAULT_SIZE_LIMIT, Regex, RegexBuilder};
use crate::syntax::{self, PERL};
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Default byte limit for a set's DFA cache; sets have larger states than
/// single patterns, so the default is larger too.
pub const DEFAULT_SET_DFA_CACHE_LIMIT: usize = 2 << 20;

static NEXT_SET_ID: AtomicU64 = AtomicU64::new(1);

/// A set of patterns searched together. `Send + Sync` and cheap to clone.
///
/// ```
/// use kinex::RegexSet;
///
/// let set = RegexSet::new([r"(?i)\bunion\b\s+select", r"<script", r"\.\./"]).unwrap();
/// let m = set.matches(b"GET /a/../../etc/passwd?q=1 UNION SELECT 2");
/// assert_eq!(m.iter().collect::<Vec<_>>(), [0, 2]);
/// ```
#[derive(Clone)]
pub struct RegexSet {
    inner: Arc<SetInner>,
}

struct SetInner {
    id: u64,
    regexes: Vec<Regex>,
    prog: Prog,
    classes: ClassMap,
    dfa: Option<Dfa>,
    match_pcs: Vec<u32>,
    /// `match_pcs` sorted, with the pattern each belongs to.
    sorted_pcs: Vec<u32>,
    order: Vec<usize>,
    dfa_limit: usize,
    pool: Mutex<Option<Box<SetCache>>>,
}

impl fmt::Debug for RegexSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.inner.regexes.iter().map(Regex::as_str)).finish()
    }
}

/// Scratch memory for searching with one [`RegexSet`]; see [`Cache`].
pub struct SetCache {
    id: u64,
    dfa: Option<DfaCache>,
    each: Vec<Cache>,
    scratch: Vec<u64>,
    /// Bytes the DFA scanned in the current window, and the fuel it spent.
    win_bytes: u64,
    win_work: u64,
    /// Bytes left to search rule by rule before the DFA is tried again, and
    /// how many the next time it does not pay.
    off_left: u64,
    backoff: u64,
}

/// A set DFA that settles costs about one unit of fuel per byte (gwaf's
/// rules: 3); one that does not, hundreds (the CRS's: 260 to 460).
const MAX_WORK_PER_BYTE: u64 = 32;
/// Bytes a window must scan before a DFA that stays under budget is judged
/// to pay. One over budget is judged as soon as it has spent the window's
/// budget, however few bytes that took.
const WINDOW: u64 = 16 * 1024;
const FIRST_BACKOFF: u64 = 256 * 1024;
const MAX_BACKOFF: u64 = 64 * 1024 * 1024;

impl SetCache {
    /// Adds a DFA scan to the window and decides whether the DFA pays.
    ///
    /// A DFA that does not pay stops growing too: its cache keeps the
    /// memory it has and reuses it on each retry, so a search never
    /// allocates for a DFA that is mostly switched off.
    fn judge(&mut self, bytes: u64, work: u64) {
        self.win_bytes = self.win_bytes.saturating_add(bytes);
        self.win_work = self.win_work.saturating_add(work);
        let budget = MAX_WORK_PER_BYTE * WINDOW;
        if self.win_work > budget && self.win_work > MAX_WORK_PER_BYTE.saturating_mul(self.win_bytes) {
            self.off_left = self.backoff;
            if let Some(d) = self.dfa.as_mut() {
                d.freeze();
            }
            self.backoff = self.backoff.saturating_mul(2).min(MAX_BACKOFF);
        } else if self.win_bytes >= WINDOW || self.win_work > budget {
            self.backoff = FIRST_BACKOFF;
        } else {
            return;
        }
        self.win_bytes = 0;
        self.win_work = 0;
    }

    /// The heap memory this cache holds, in bytes.
    pub fn heap_bytes(&self) -> usize {
        self.dfa.as_ref().map_or(0, DfaCache::heap_bytes)
            + self.each.iter().map(Cache::heap_bytes).sum::<usize>()
            + self.scratch.capacity() * 8
    }
}

impl fmt::Debug for SetCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetCache").field("set", &self.id).finish_non_exhaustive()
    }
}

/// Which patterns of a set matched: a bit per pattern.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetMatches {
    bits: Vec<u64>,
    len: usize,
}

impl SetMatches {
    /// No pattern matched, for a set of `len` patterns.
    pub fn new(len: usize) -> SetMatches {
        SetMatches { bits: vec![0; len.div_ceil(64)], len }
    }

    /// Whether pattern `i` matched.
    pub fn matched(&self, i: usize) -> bool {
        self.bits.get(i / 64).is_some_and(|w| w >> (i % 64) & 1 == 1)
    }

    /// Whether any pattern matched.
    pub fn matched_any(&self) -> bool {
        self.bits.iter().any(|&w| w != 0)
    }

    /// The patterns that matched, in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.bits.iter().enumerate().flat_map(|(k, &w)| {
            let mut w = w;
            core::iter::from_fn(move || {
                (w != 0).then(|| {
                    let b = w.trailing_zeros() as usize;
                    w &= w - 1;
                    k * 64 + b
                })
            })
        })
    }

    /// How many patterns the set has.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the set has no patterns.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn reset(&mut self, len: usize) {
        self.len = len;
        self.bits.clear();
        self.bits.resize(len.div_ceil(64), 0);
    }
}

/// Options for compiling a [`RegexSet`].
#[derive(Clone, Debug)]
pub struct RegexSetBuilder {
    patterns: Vec<String>,
    dfa_limit: usize,
    size_limit: usize,
}

impl RegexSetBuilder {
    /// A builder for `patterns`, with default limits.
    pub fn new<I, S>(patterns: I) -> RegexSetBuilder
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        RegexSetBuilder {
            patterns: patterns.into_iter().map(|p| p.as_ref().to_string()).collect(),
            dfa_limit: DEFAULT_SET_DFA_CACHE_LIMIT,
            size_limit: DEFAULT_SIZE_LIMIT,
        }
    }

    /// The byte limit for the set's DFA cache (default 2 MiB).
    pub fn dfa_cache_limit(&mut self, bytes: usize) -> &mut RegexSetBuilder {
        self.dfa_limit = bytes;
        self
    }

    /// The limit on compiled instructions, for the set as a whole.
    pub fn size_limit(&mut self, insts: usize) -> &mut RegexSetBuilder {
        self.size_limit = insts;
        self
    }

    /// Compiles the set. The first pattern that fails to compile is the
    /// error, exactly as [`Regex::new`] reports it.
    pub fn build(&self) -> Result<RegexSet, Error> {
        let mut regexes = Vec::with_capacity(self.patterns.len());
        let mut asts = Vec::with_capacity(self.patterns.len());
        for p in &self.patterns {
            regexes.push(RegexBuilder::new(p).size_limit(self.size_limit).build()?);
            let (ast, _) = syntax::parse(p, PERL)?;
            asts.push(syntax::simplify(ast));
        }
        let (prog, match_pcs) = compile_set(&asts, self.size_limit)?;
        let classes = ClassMap::new(&[&prog]);
        let total = match_pcs.iter().filter(|&&pc| pc != 0).count();
        let dfa = Dfa::new_set(&prog, &classes, total);
        let fits = dfa.state_cost() * 16 <= self.dfa_limit && classes.len() <= 4096;
        let mut order: Vec<usize> = (0..match_pcs.len()).collect();
        order.sort_by_key(|&i| match_pcs.get(i).copied().unwrap_or(0));
        let sorted_pcs = order.iter().map(|&i| match_pcs.get(i).copied().unwrap_or(0)).collect();
        Ok(RegexSet {
            inner: Arc::new(SetInner {
                id: NEXT_SET_ID.fetch_add(1, Ordering::Relaxed),
                regexes,
                prog,
                classes,
                dfa: fits.then_some(dfa),
                match_pcs,
                sorted_pcs,
                order,
                dfa_limit: self.dfa_limit,
                pool: Mutex::new(None),
            }),
        })
    }
}

impl RegexSet {
    /// Compiles `patterns` with default limits.
    pub fn new<I, S>(patterns: I) -> Result<RegexSet, Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        RegexSetBuilder::new(patterns).build()
    }

    /// How many patterns the set has.
    pub fn len(&self) -> usize {
        self.inner.regexes.len()
    }

    /// Whether the set has no patterns.
    pub fn is_empty(&self) -> bool {
        self.inner.regexes.is_empty()
    }

    /// The patterns, in order.
    pub fn patterns(&self) -> impl Iterator<Item = &str> {
        self.inner.regexes.iter().map(Regex::as_str)
    }

    /// The compiled pattern `i`, for finding where it matched or its groups.
    pub fn regex(&self, i: usize) -> Option<&Regex> {
        self.inner.regexes.get(i)
    }

    /// A fresh cache for this set.
    pub fn create_cache(&self) -> SetCache {
        SetCache {
            id: self.inner.id,
            dfa: None,
            each: self.inner.regexes.iter().map(Regex::create_cache).collect(),
            scratch: vec![0; self.len().div_ceil(64)],
            win_bytes: 0,
            win_work: 0,
            off_left: 0,
            backoff: FIRST_BACKOFF,
        }
    }

    /// An empty result, sized for this set, to pass to [`RegexSet::matches_with`].
    pub fn empty_matches(&self) -> SetMatches {
        SetMatches::new(self.len())
    }

    /// Which patterns match `hay` anywhere.
    pub fn matches(&self, hay: &[u8]) -> SetMatches {
        let mut out = self.empty_matches();
        self.with_cache(|c| {
            if self.matches_with(c, hay, &mut Fuel::unlimited(), &mut out).is_err() {
                out.reset(self.len());
            }
        });
        out
    }

    /// Whether any pattern matches `hay`.
    pub fn is_match(&self, hay: &[u8]) -> bool {
        self.matches(hay).matched_any()
    }

    /// Which patterns match `hay`, written to `out`, spending at most
    /// `fuel`. Allocates nothing once `cache` is warm and `out` was made
    /// by [`RegexSet::empty_matches`]. On `OutOfFuel`, `out` holds the
    /// patterns found to match so far and may miss others.
    pub fn matches_with(
        &self,
        cache: &mut SetCache,
        hay: &[u8],
        fuel: &mut Fuel,
        out: &mut SetMatches,
    ) -> Result<(), OutOfFuel> {
        let inner = &*self.inner;
        if cache.id != inner.id {
            *cache = self.create_cache();
        }
        out.reset(self.len());
        let len = hay.len() as u64;
        if cache.off_left > 0 {
            cache.off_left = cache.off_left.saturating_sub(len.max(1));
        } else if let Some(dfa) = &inner.dfa {
            let dcache = cache.dfa.get_or_insert_with(|| DfaCache::new(&inner.prog, inner.dfa_limit));
            for w in cache.scratch.iter_mut() {
                *w = 0;
            }
            let before = fuel.remaining();
            let r = dfa.find_set(&inner.prog, &inner.classes, dcache, hay, &inner.sorted_pcs, &mut cache.scratch, fuel);
            cache.judge(len, before - fuel.remaining());
            match r {
                Ok(()) => {
                    // Bits are by position in the sorted pcs; map back.
                    for (k, &w) in cache.scratch.iter().enumerate() {
                        let mut w = w;
                        while w != 0 {
                            let b = w.trailing_zeros() as usize;
                            w &= w - 1;
                            if let Some(&p) = inner.order.get(k * 64 + b)
                                && inner.match_pcs.get(p).is_some_and(|&pc| pc != 0)
                                && let Some(d) = out.bits.get_mut(p / 64)
                            {
                                *d |= 1 << (p % 64);
                            }
                        }
                    }
                    return Ok(());
                }
                Err(Stop::OutOfFuel) => return Err(OutOfFuel),
                Err(Stop::GaveUp) => {}
            }
        }
        // One pattern at a time: same answer, more reads of the input.
        for (i, (re, c)) in inner.regexes.iter().zip(cache.each.iter_mut()).enumerate() {
            if re.is_match_with(c, hay, fuel)?
                && let Some(d) = out.bits.get_mut(i / 64)
            {
                *d |= 1 << (i % 64);
            }
        }
        Ok(())
    }

    fn with_cache<T>(&self, f: impl FnOnce(&mut SetCache) -> T) -> T {
        let taken = match self.inner.pool.try_lock() {
            Ok(mut slot) => slot.take(),
            Err(_) => None,
        };
        let mut cache = taken.unwrap_or_else(|| Box::new(self.create_cache()));
        let out = f(&mut cache);
        if let Ok(mut slot) = self.inner.pool.try_lock()
            && slot.is_none()
        {
            *slot = Some(cache);
        }
        out
    }
}
