// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! The public matcher: compiles a pattern once, then answers searches by
//! choosing the cheapest engine that gives Go's answer.

use crate::backtrack::{self, BackCache};
use crate::classes::ClassMap;
use crate::dfa::{Dfa, DfaCache, Stop};
use crate::error::{Error, ErrorKind};
use crate::fuel::{Fuel, OutOfFuel};
use crate::literal::{Needle, Prefilter, anchored_prefix, required_literal, whole_literal};
use crate::pikevm::{self, NONE, PikeCache, Search};
use crate::prog::{Direction, Prog, compile};
use crate::syntax::{self, PERL};
use crate::utf8::decode;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Default byte limit for each of a cache's two DFAs.
pub const DEFAULT_DFA_CACHE_LIMIT: usize = 512 << 10;
/// Default limit on compiled program instructions.
pub const DEFAULT_SIZE_LIMIT: usize = 8 << 20;
/// The DFA needs room for at least this many states to be worth running.
const MIN_DFA_STATES: usize = 16;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A match: the byte range `start..end` of the haystack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Match {
    /// Where the match begins.
    pub start: usize,
    /// Where it ends (exclusive).
    pub end: usize,
}

impl Match {
    /// The matched range.
    pub fn range(&self) -> core::ops::Range<usize> {
        self.start..self.end
    }

    /// The matched bytes of `hay`.
    pub fn as_bytes<'h>(&self, hay: &'h [u8]) -> &'h [u8] {
        hay.get(self.start..self.end).unwrap_or(&[])
    }
}

struct Inner {
    id: u64,
    pattern: Box<str>,
    fwd: Prog,
    rev: Prog,
    classes: ClassMap,
    dfa_fwd: Option<Dfa>,
    dfa_rev: Option<Dfa>,
    pre: Option<Prefilter>,
    /// Set when the whole pattern is one literal string.
    lit: Option<Needle>,
    /// A literal every match contains, when one is worth checking first.
    req: Option<Needle>,
    /// What the text must begin with, for a pattern anchored at its start.
    head: Option<Box<[u8]>>,
    names: Vec<Option<Box<str>>>,
    longest: bool,
    dfa_limit: usize,
    pool: Mutex<Option<Box<Cache>>>,
}

/// A compiled regular expression with Go's `regexp` semantics.
///
/// `Regex` is cheap to clone (it shares the compiled program) and safe to use
/// from many threads at once. Searches need scratch memory, held in a
/// [`Cache`]: the `*_with` methods take one explicitly, which is the
/// allocation-free way to search (one cache per thread, reused). The plain
/// methods borrow a cache kept inside the `Regex`, or build a temporary one
/// when another thread holds it.
#[derive(Clone)]
pub struct Regex {
    inner: Arc<Inner>,
}

impl fmt::Debug for Regex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Regex").field(&self.inner.pattern).finish()
    }
}

impl fmt::Display for Regex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.inner.pattern)
    }
}

/// Scratch memory for searching with one [`Regex`]: the DFA states built so
/// far and the Pike VM's thread lists. A cache grows to what its workload
/// needs (within the configured limit) and then allocates nothing.
///
/// A cache belongs to the regex that made it; handing it to another regex
/// makes that regex rebuild it first, which is correct but allocates.
pub struct Cache {
    id: u64,
    pike: Option<PikeCache>,
    fwd: Option<DfaCache>,
    rev: Option<DfaCache>,
    back: BackCache,
    slots: Vec<usize>,
}

impl Cache {
    /// The heap memory this cache holds, in bytes. It never exceeds what the
    /// regex's program needs plus twice its DFA cache limit (forward and
    /// reverse), whatever the input.
    pub fn heap_bytes(&self) -> usize {
        self.pike.as_ref().map_or(0, PikeCache::heap_bytes)
            + self.fwd.as_ref().map_or(0, DfaCache::heap_bytes)
            + self.rev.as_ref().map_or(0, DfaCache::heap_bytes)
            + self.back.heap_bytes()
            + self.slots.capacity() * core::mem::size_of::<usize>()
    }
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache").field("regex", &self.id).finish_non_exhaustive()
    }
}

/// Options for compiling a [`Regex`].
#[derive(Clone, Debug)]
pub struct RegexBuilder {
    pattern: String,
    longest: bool,
    dfa_limit: usize,
    size_limit: usize,
}

impl RegexBuilder {
    /// Options for `pattern`, with the defaults `Regex::new` uses.
    pub fn new(pattern: &str) -> RegexBuilder {
        RegexBuilder {
            pattern: pattern.to_string(),
            longest: false,
            dfa_limit: DEFAULT_DFA_CACHE_LIMIT,
            size_limit: DEFAULT_SIZE_LIMIT,
        }
    }

    /// Leftmost-longest matching, as Go's `regexp.CompilePOSIX` semantics
    /// (with Perl syntax) or `Regexp.Longest`.
    pub fn longest(&mut self, yes: bool) -> &mut RegexBuilder {
        self.longest = yes;
        self
    }

    /// The most memory, in bytes, each lazy DFA of a cache may hold. Past
    /// it the cache is cleared and rebuilt; a search that keeps clearing it
    /// finishes on the Pike VM instead.
    pub fn dfa_cache_limit(&mut self, bytes: usize) -> &mut RegexBuilder {
        self.dfa_limit = bytes;
        self
    }

    /// The most instructions the compiled program may have.
    pub fn size_limit(&mut self, insts: usize) -> &mut RegexBuilder {
        self.size_limit = insts;
        self
    }

    /// Compiles the pattern.
    pub fn build(&self) -> Result<Regex, Error> {
        let (ast, names) = syntax::parse(&self.pattern, PERL)?;
        let ngroups = names.len().saturating_sub(1);
        let ast = syntax::simplify(ast);
        let fwd = compile(&ast, ngroups, Direction::Forward, self.size_limit)?;
        let rev = compile(&ast, ngroups, Direction::Reverse, self.size_limit)?;
        let classes = ClassMap::new(&[&fwd, &rev]);
        let mut dfa_fwd = Some(Dfa::new(&fwd, &classes, true));
        let mut dfa_rev = Some(Dfa::new(&rev, &classes, false));
        let fits = |d: &Option<Dfa>| d.as_ref().is_some_and(|d| d.state_cost() * MIN_DFA_STATES <= self.dfa_limit);
        if !fits(&dfa_fwd) || !fits(&dfa_rev) || classes.len() > 4096 {
            dfa_fwd = None;
            dfa_rev = None;
        }
        let pre = Prefilter::new(&fwd);
        let lit = whole_literal(&fwd);
        let head = anchored_prefix(&fwd);
        let req = if lit.is_some() { None } else { required_literal(&ast, &fwd, pre.as_ref()) };
        if names.len() > u32::MAX as usize / 2 {
            return Err(Error::new(ErrorKind::ProgramTooLarge, ""));
        }
        Ok(Regex {
            inner: Arc::new(Inner {
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                pattern: self.pattern.as_str().into(),
                fwd,
                rev,
                classes,
                dfa_fwd,
                dfa_rev,
                pre,
                lit,
                req,
                head,
                names,
                longest: self.longest,
                dfa_limit: self.dfa_limit,
                pool: Mutex::new(None),
            }),
        })
    }
}

/// How much of a match a search should report.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    /// Whether there is one.
    Any,
    /// Where it is.
    Span,
    /// Where it is and where each group is.
    Groups,
}

impl Regex {
    /// Compiles `pattern` with Go's `regexp.Compile` syntax and semantics.
    pub fn new(pattern: &str) -> Result<Regex, Error> {
        RegexBuilder::new(pattern).build()
    }

    /// The source pattern.
    pub fn as_str(&self) -> &str {
        &self.inner.pattern
    }

    /// The number of groups, counting the whole match as group 0.
    pub fn captures_len(&self) -> usize {
        self.inner.names.len()
    }

    /// Each group's name, `None` for group 0 and unnamed groups.
    pub fn capture_names(&self) -> impl Iterator<Item = Option<&str>> {
        self.inner.names.iter().map(|n| n.as_deref())
    }

    /// The index of the first group named `name` (Go's `SubexpIndex`).
    pub fn capture_index(&self, name: &str) -> Option<usize> {
        self.inner.names.iter().position(|n| n.as_deref() == Some(name))
    }

    /// A fresh cache for this regex.
    pub fn create_cache(&self) -> Cache {
        Cache { id: self.inner.id, pike: None, fwd: None, rev: None, back: BackCache::default(), slots: Vec::new() }
    }

    fn with_cache<T>(&self, f: impl FnOnce(&mut Cache) -> T) -> T {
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

    /// Whether `hay` contains a match (Go's `Match`).
    pub fn is_match(&self, hay: &[u8]) -> bool {
        self.with_cache(|c| self.is_match_with(c, hay, &mut Fuel::unlimited())).unwrap_or(false)
    }

    /// The leftmost match in `hay` (Go's `FindIndex`).
    pub fn find(&self, hay: &[u8]) -> Option<Match> {
        self.find_at(hay, 0)
    }

    /// The leftmost match starting at or after `start`, with the bytes
    /// before `start` still read by assertions such as `\b` and `^`.
    pub fn find_at(&self, hay: &[u8], start: usize) -> Option<Match> {
        self.with_cache(|c| self.find_at_with(c, hay, start, &mut Fuel::unlimited())).ok().flatten()
    }

    /// The leftmost match and its groups (Go's `FindSubmatchIndex`).
    pub fn captures<'h>(&self, hay: &'h [u8]) -> Option<Captures<'h>> {
        let mut slots = vec![None; 2 * self.captures_len()];
        let found = self
            .with_cache(|c| self.captures_read_with(c, hay, 0, &mut slots, &mut Fuel::unlimited()))
            .unwrap_or(false);
        found.then(|| Captures { hay, slots, regex: self.clone() })
    }

    /// Every successive non-overlapping match (Go's `FindAllIndex`).
    pub fn find_iter<'r, 'h>(&'r self, hay: &'h [u8]) -> FindIter<'r, 'h> {
        FindIter { re: self, hay, pos: 0, prev_end: None, done: false }
    }

    /// `hay` with every match replaced by `template` after expanding `$1`,
    /// `${name}` and `$$` in it (Go's `ReplaceAll`).
    pub fn replace_all(&self, hay: &[u8], template: &[u8]) -> Vec<u8> {
        self.replace_impl(hay, |re, dst, hay, slots| re.expand(dst, template, hay, slots), true)
    }

    /// `hay` with every match replaced by `repl` taken literally (Go's
    /// `ReplaceAllLiteral`).
    pub fn replace_all_literal(&self, hay: &[u8], repl: &[u8]) -> Vec<u8> {
        self.replace_impl(hay, |_, dst, _, _| dst.extend_from_slice(repl), false)
    }

    // ---- The explicit-cache, fuel-metered API. ----

    fn ready<'c>(&self, cache: &'c mut Cache) -> &'c mut Cache {
        if cache.id != self.inner.id {
            *cache = self.create_cache();
        }
        cache
    }

    /// Whether `hay` contains a match, spending at most `fuel`.
    pub fn is_match_with(&self, cache: &mut Cache, hay: &[u8], fuel: &mut Fuel) -> Result<bool, OutOfFuel> {
        let cache = self.ready(cache);
        Ok(self.search(cache, hay, 0, Want::Any, fuel)?.is_some())
    }

    /// The leftmost match in `hay`, spending at most `fuel`.
    pub fn find_with(&self, cache: &mut Cache, hay: &[u8], fuel: &mut Fuel) -> Result<Option<Match>, OutOfFuel> {
        self.find_at_with(cache, hay, 0, fuel)
    }

    /// The leftmost match starting at or after `start`, spending at most `fuel`.
    pub fn find_at_with(
        &self,
        cache: &mut Cache,
        hay: &[u8],
        start: usize,
        fuel: &mut Fuel,
    ) -> Result<Option<Match>, OutOfFuel> {
        let cache = self.ready(cache);
        self.search(cache, hay, start, Want::Span, fuel)
    }

    /// The leftmost match at or after `start`, with its groups written to
    /// `slots` (group `i` at `slots[2i]` and `slots[2i + 1]`; fewer slots
    /// than groups is fine). Returns whether there was a match.
    pub fn captures_read_with(
        &self,
        cache: &mut Cache,
        hay: &[u8],
        start: usize,
        slots: &mut [Option<usize>],
        fuel: &mut Fuel,
    ) -> Result<bool, OutOfFuel> {
        let cache = self.ready(cache);
        for s in slots.iter_mut() {
            *s = None;
        }
        let want = if slots.len() > 2 { Want::Groups } else { Want::Span };
        let Some(m) = self.search(cache, hay, start, want, fuel)? else { return Ok(false) };
        if want == Want::Groups {
            for (d, &s) in slots.iter_mut().zip(cache.slots.iter()) {
                *d = (s != NONE).then_some(s);
            }
        } else {
            if let Some(d) = slots.get_mut(0) {
                *d = Some(m.start);
            }
            if let Some(d) = slots.get_mut(1) {
                *d = Some(m.end);
            }
        }
        Ok(true)
    }

    #[inline(always)]
    fn search(
        &self,
        cache: &mut Cache,
        hay: &[u8],
        start: usize,
        want: Want,
        fuel: &mut Fuel,
    ) -> Result<Option<Match>, OutOfFuel> {
        let inner = &*self.inner;
        if start > hay.len() {
            return Ok(None);
        }
        let anchored = inner.fwd.anchored_start();
        if anchored && start != 0 {
            return Ok(None);
        }
        if let Some(h) = &inner.head
            && !hay.starts_with(h)
        {
            fuel.burn(1)?;
            return Ok(None);
        }
        if let Some(n) = &inner.lit {
            // A literal pattern is a substring search; leftmost-first and
            // leftmost-longest agree on it.
            let found = n.find(hay, start);
            let scanned = found.map_or(hay.len(), |b| b + n.len()) - start;
            fuel.burn(scanned as u64)?;
            let Some(b) = found else { return Ok(None) };
            if want == Want::Groups {
                return self.search_pike(cache, hay, b, true, Want::Groups, fuel);
            }
            return Ok(Some(Match { start: b, end: b + n.len() }));
        }
        if let Some(n) = &inner.req
            && n.find(hay, start).is_none()
        {
            // No match without this literal; charge the scan like any other.
            fuel.burn((hay.len() - start) as u64)?;
            return Ok(None);
        }
        if !inner.longest
            && let (Some(fwd), Some(rev)) = (&inner.dfa_fwd, &inner.dfa_rev)
        {
            match self.search_dfa(cache, fwd, rev, hay, start, want, fuel) {
                Ok(r) => return Ok(r),
                Err(Stop::OutOfFuel) => return Err(OutOfFuel),
                Err(Stop::GaveUp) => {}
            }
        }
        self.search_pike(cache, hay, start, false, want, fuel)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn search_dfa(
        &self,
        cache: &mut Cache,
        fwd: &Dfa,
        rev: &Dfa,
        hay: &[u8],
        start: usize,
        want: Want,
        fuel: &mut Fuel,
    ) -> Result<Option<Match>, Stop> {
        let inner = &*self.inner;
        let limit = inner.dfa_limit;
        let fcache = cache.fwd.get_or_insert_with(|| DfaCache::new(&inner.fwd, limit));
        let anchored = inner.fwd.anchored_start();
        let earliest = want == Want::Any;
        let end =
            fwd.find_fwd(&inner.fwd, &inner.classes, fcache, hay, start, anchored, earliest, inner.pre.as_ref(), fuel)?;
        let Some(end) = end else { return Ok(None) };
        if want == Want::Any {
            return Ok(Some(Match { start: end, end }));
        }
        let rcache = cache.rev.get_or_insert_with(|| DfaCache::new(&inner.rev, limit));
        let begin = rev.find_rev(&inner.rev, &inner.classes, rcache, hay, end, start, fuel)?;
        let Some(begin) = begin else {
            // Unreachable when both scans agree; fall back rather than guess.
            return Err(Stop::GaveUp);
        };
        if want == Want::Span {
            return Ok(Some(Match { start: begin, end }));
        }
        // Groups: the backtracker over just the match when it is small
        // enough, as Go does, else the Pike VM.
        if backtrack::fits(&inner.fwd, end - begin) {
            let n = inner.fwd.num_slots;
            if cache.slots.len() < n {
                cache.slots.resize(n, NONE);
            }
            let slots = cache.slots.get_mut(..n).unwrap_or(&mut []);
            match backtrack::search(&inner.fwd, &mut cache.back, hay, begin, end, slots, fuel) {
                Ok(true) => return Ok(Some(Match { start: begin, end })),
                Err(Stop::OutOfFuel) => return Err(Stop::OutOfFuel),
                Ok(false) | Err(Stop::GaveUp) => {}
            }
        }
        let r = self.search_pike(cache, hay, begin, true, Want::Groups, fuel)?;
        Ok(r)
    }

    fn search_pike(
        &self,
        cache: &mut Cache,
        hay: &[u8],
        start: usize,
        anchored: bool,
        want: Want,
        fuel: &mut Fuel,
    ) -> Result<Option<Match>, OutOfFuel> {
        let inner = &*self.inner;
        let pike = cache.pike.get_or_insert_with(|| PikeCache::new(&inner.fwd));
        let n = match want {
            Want::Any => 0,
            Want::Span => 2,
            Want::Groups => inner.fwd.num_slots,
        };
        if cache.slots.len() < inner.fwd.num_slots {
            cache.slots.resize(inner.fwd.num_slots, NONE);
        }
        let slots = cache.slots.get_mut(..n).unwrap_or(&mut []);
        let how = Search { anchored, longest: inner.longest };
        if !pikevm::search(&inner.fwd, pike, hay, start, how, slots, fuel)? {
            return Ok(None);
        }
        Ok(Some(match (slots.first(), slots.get(1)) {
            (Some(&s), Some(&e)) if s != NONE && e != NONE => Match { start: s, end: e },
            _ => Match { start, end: start },
        }))
    }

    fn replace_impl(
        &self,
        hay: &[u8],
        mut repl: impl FnMut(&Regex, &mut Vec<u8>, &[u8], &[usize]),
        groups: bool,
    ) -> Vec<u8> {
        self.with_cache(|cache| {
            let mut out = Vec::with_capacity(hay.len());
            let mut last_end = 0usize;
            let mut pos = 0usize;
            let want = if groups { Want::Groups } else { Want::Span };
            let mut fuel = Fuel::unlimited();
            let mut slots: Vec<usize> = Vec::new();
            while pos <= hay.len() {
                let cache = self.ready(cache);
                let Ok(Some(m)) = self.search(cache, hay, pos, want, &mut fuel) else { break };
                slots.clear();
                if groups {
                    slots.extend_from_slice(cache.slots.get(..self.inner.fwd.num_slots).unwrap_or(&[]));
                } else {
                    slots.extend_from_slice(&[m.start, m.end]);
                }
                out.extend_from_slice(hay.get(last_end..m.start).unwrap_or(&[]));
                // No replacement for an empty match right after another match.
                if m.end > last_end || m.start == 0 {
                    repl(self, &mut out, hay, &slots);
                }
                last_end = m.end;
                // Always advance at least one character.
                let width = if pos < hay.len() { decode(hay, pos).1 } else { 0 };
                if pos + width > m.end {
                    pos += width;
                } else if pos + 1 > m.end {
                    pos += 1;
                } else {
                    pos = m.end;
                }
            }
            out.extend_from_slice(hay.get(last_end..).unwrap_or(&[]));
            out
        })
    }

    /// Go's `Regexp.Expand` over byte slices: appends `template` to `dst`
    /// with `$1`, `${1}`, `$name` and `${name}` replaced by the groups of
    /// the match in `slots` (taken from `hay`) and `$$` by `$`.
    pub fn expand_into(&self, dst: &mut Vec<u8>, template: &[u8], hay: &[u8], slots: &[Option<usize>]) {
        let raw: Vec<usize> = slots.iter().map(|s| s.unwrap_or(NONE)).collect();
        self.expand(dst, template, hay, &raw);
    }

    fn expand(&self, dst: &mut Vec<u8>, mut template: &[u8], hay: &[u8], m: &[usize]) {
        let group = |i: usize| -> Option<&[u8]> {
            let (s, e) = (*m.get(2 * i)?, *m.get(2 * i + 1)?);
            if s == NONE { None } else { hay.get(s..e) }
        };
        while let Some(k) = template.iter().position(|&b| b == b'$') {
            dst.extend_from_slice(template.get(..k).unwrap_or(&[]));
            template = template.get(k + 1..).unwrap_or(&[]);
            if template.first() == Some(&b'$') {
                dst.push(b'$');
                template = template.get(1..).unwrap_or(&[]);
                continue;
            }
            let Some((name, num, rest)) = extract(template) else {
                // Malformed; treat $ as raw text.
                dst.push(b'$');
                continue;
            };
            template = rest;
            if let Some(num) = num {
                if let Some(g) = group(num) {
                    dst.extend_from_slice(g);
                }
            } else {
                for (i, n) in self.inner.names.iter().enumerate() {
                    if n.as_deref().map(str::as_bytes) == Some(name) {
                        if let Some(g) = group(i) {
                            dst.extend_from_slice(g);
                            break;
                        }
                        if m.get(2 * i).is_some_and(|&s| s != NONE) {
                            break;
                        }
                    }
                }
            }
        }
        dst.extend_from_slice(template);
    }
}

/// Go's `extract`: a group name or number after `$`.
fn extract(s: &[u8]) -> Option<(&[u8], Option<usize>, &[u8])> {
    let brace = s.first() == Some(&b'{');
    let body = if brace { s.get(1..)? } else { s };
    let mut i = 0;
    while i < body.len() {
        let (r, w) = decode(body, i);
        if !(is_letter(r) || is_digit(r) || r == u32::from(b'_')) {
            break;
        }
        i += w;
    }
    if i == 0 {
        return None;
    }
    let name = body.get(..i)?;
    if brace {
        if body.get(i) != Some(&b'}') {
            return None;
        }
        i += 1;
    }
    let mut num: Option<usize> = Some(0);
    for &b in name {
        match num {
            Some(n) if b.is_ascii_digit() && n < 100_000_000 => num = Some(n * 10 + usize::from(b - b'0')),
            _ => {
                num = None;
                break;
            }
        }
    }
    if name.first() == Some(&b'0') && name.len() > 1 {
        num = None;
    }
    Some((name, num, body.get(i..)?))
}

fn in_table(name: &str, r: u32) -> bool {
    let t = crate::unicode::tables::CATEGORIES.iter().find(|(n, _)| *n == name).map(|(_, t)| *t).unwrap_or(&[]);
    t.iter().any(|&(lo, hi, stride)| r >= lo && r <= hi && (r - lo).is_multiple_of(stride))
}

fn is_letter(r: u32) -> bool {
    if r < 0x80 {
        return (r as u8).is_ascii_alphabetic();
    }
    in_table("L", r)
}

fn is_digit(r: u32) -> bool {
    if r < 0x80 {
        return (r as u8).is_ascii_digit();
    }
    in_table("Nd", r)
}

/// A match and the position of each group in it.
#[derive(Clone, Debug)]
pub struct Captures<'h> {
    hay: &'h [u8],
    slots: Vec<Option<usize>>,
    regex: Regex,
}

impl<'h> Captures<'h> {
    /// Group `i`, if it took part in the match.
    pub fn get(&self, i: usize) -> Option<Match> {
        let s = (*self.slots.get(2 * i)?)?;
        let e = (*self.slots.get(2 * i + 1)?)?;
        Some(Match { start: s, end: e })
    }

    /// The bytes of group `i`.
    pub fn get_bytes(&self, i: usize) -> Option<&'h [u8]> {
        self.get(i).map(|m| m.as_bytes(self.hay))
    }

    /// The first group named `name`.
    pub fn name(&self, name: &str) -> Option<Match> {
        self.get(self.regex.capture_index(name)?)
    }

    /// Number of groups, the whole match included.
    pub fn len(&self) -> usize {
        self.slots.len() / 2
    }

    /// Always false: a `Captures` exists only for a match.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The slots in Go's `FindSubmatchIndex` layout.
    pub fn slots(&self) -> &[Option<usize>] {
        &self.slots
    }
}

/// Successive non-overlapping matches, as Go's `FindAll` reports them.
#[derive(Debug)]
pub struct FindIter<'r, 'h> {
    re: &'r Regex,
    hay: &'h [u8],
    pos: usize,
    prev_end: Option<usize>,
    done: bool,
}

impl Iterator for FindIter<'_, '_> {
    type Item = Match;

    fn next(&mut self) -> Option<Match> {
        while !self.done && self.pos <= self.hay.len() {
            let Some(m) = self.re.find_at(self.hay, self.pos) else {
                self.done = true;
                return None;
            };
            let mut accept = true;
            if m.end == self.pos {
                // An empty match: none allowed right after a previous match.
                if Some(m.start) == self.prev_end {
                    accept = false;
                }
                let width = if self.pos < self.hay.len() { decode(self.hay, self.pos).1 } else { 0 };
                if width > 0 {
                    self.pos += width;
                } else {
                    self.pos = self.hay.len() + 1;
                }
            } else {
                self.pos = m.end;
            }
            self.prev_end = Some(m.end);
            if accept {
                return Some(m);
            }
        }
        None
    }
}
