// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! The lazy DFA: states built on demand from sets of program instructions,
//! in the style of RE2's DFA, stepping one rune at a time with Go's decoding.
//!
//! A state is the ordered list of instructions the Pike VM would have
//! queued, plus what the assertions need to know about the rune before it
//! (start of text, after a newline, after a word character). Keeping the list
//! in priority order and dropping everything after a `Match` gives
//! leftmost-first semantics: the forward scan finds where Go's match ends,
//! and a reverse scan of the reversed program from there finds where it
//! starts. A match is reported one rune late, exactly as in RE2, because the
//! assertions at a position depend on the rune after it.
//!
//! Memory is bounded. States live in a cache with a byte limit; when it fills,
//! the cache is cleared and the scan carries on from the current state. A
//! scan that keeps clearing the cache without making progress gives up, and
//! the caller finishes the search with the Pike VM, which is slower but
//! needs no states at all. Nothing is allocated once the cache has grown to
//! the size the workload needs.

use crate::classes::ClassMap;
use crate::fuel::{Fuel, OutOfFuel};
use crate::pikevm::is_word;
use crate::prog::{Inst, Prog};
use crate::syntax::{BEGIN_LINE, BEGIN_TEXT, END_LINE, END_TEXT, Look, NO_WORD_BOUNDARY, WORD_BOUNDARY};
use crate::utf8::{decode, decode_last};

const TAG_MATCH: u32 = 1 << 31;
const TAG_START: u32 = 1 << 30;
const TAG_SENTINEL: u32 = 1 << 29;
const TAGS: u32 = TAG_MATCH | TAG_START | TAG_SENTINEL;
const ID_MASK: u32 = !TAGS;
const UNKNOWN: u32 = TAG_SENTINEL;
const DEAD: u32 = TAG_SENTINEL | 1;

// State flag bits.
const F_MATCH: u8 = 1;
const F_AT_START: u8 = 1 << 1;
const F_PREV_NL: u8 = 1 << 2;
const F_PREV_WORD: u8 = 1 << 3;
const F_HAS_LOOK: u8 = 1 << 4;
/// Set scans: every pattern of the set has matched.
const F_DONE: u8 = 1 << 5;

/// Why a DFA scan stopped without an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The cache kept filling up; finish with the Pike VM.
    GaveUp,
    OutOfFuel,
}

impl From<OutOfFuel> for Stop {
    fn from(_: OutOfFuel) -> Stop {
        Stop::OutOfFuel
    }
}

/// The compiled, immutable half of a DFA.
pub(crate) struct Dfa {
    /// Leftmost-first: drop lower-priority threads at a match. Otherwise
    /// leftmost-longest (used by the reverse scan).
    first: bool,
    /// Which context flags any assertion reads.
    ctx_mask: u8,
    stride: usize,
    eoi: usize,
    /// Per instruction: whether following empty transitions from it can
    /// reach an assertion. A state none of whose instructions can needs no
    /// context, which keeps the state count down.
    reaches_look: Vec<bool>,
    /// For a set: how many patterns can match. A set scan keeps each
    /// pattern's `Match` in the state once reached, so a state knows which
    /// patterns have matched so far. Zero for a single regex.
    set_total: usize,
}

#[derive(Clone, Copy)]
struct StateInfo {
    key_start: u32,
    key_len: u32,
    flags: u8,
    /// A start state, where the prefilter may skip ahead.
    start: bool,
}

/// The mutable half: states and transitions built so far.
pub(crate) struct DfaCache {
    trans: Vec<u32>,
    states: Vec<StateInfo>,
    keys: Vec<u32>,
    table: Vec<u32>,
    starts: [u32; 16],
    limit: usize,
    // Scratch for building states.
    sparse: Vec<u32>,
    dense: Vec<u32>,
    stack: Vec<u32>,
    q: Vec<u32>,
    next: Vec<u32>,
    keybuf: Vec<u32>,
    /// Times the cache was cleared during the current scan.
    resets: u32,
    /// Whether the cache has filled and been cleared at least once. From
    /// then on it counts as full when a new state would not fit in the
    /// capacity its vectors already have, as well as at its byte limit, so
    /// it never allocates again whatever states later inputs need.
    matured: bool,
    progress_at_reset: usize,
    states_at_reset: usize,
}

impl DfaCache {
    /// Heap bytes held, by capacity.
    pub(crate) fn heap_bytes(&self) -> usize {
        use core::mem::size_of;
        let words = self.trans.capacity()
            + self.keys.capacity()
            + self.table.capacity()
            + self.sparse.capacity()
            + self.dense.capacity()
            + self.stack.capacity()
            + self.q.capacity()
            + self.next.capacity()
            + self.keybuf.capacity();
        words * size_of::<u32>() + self.states.capacity() * size_of::<StateInfo>()
    }

    pub(crate) fn new(prog: &Prog, limit: usize) -> DfaCache {
        let n = prog.insts.len();
        DfaCache {
            trans: Vec::new(),
            states: Vec::new(),
            keys: Vec::new(),
            table: Vec::new(),
            starts: [UNKNOWN; 16],
            limit,
            sparse: vec![0; n],
            dense: Vec::with_capacity(n),
            stack: Vec::with_capacity(n),
            q: Vec::with_capacity(n),
            next: Vec::with_capacity(n),
            keybuf: Vec::with_capacity(n),
            resets: 0,
            matured: false,
            progress_at_reset: 0,
            states_at_reset: 0,
        }
    }

    fn memory(&self) -> usize {
        self.trans.len() * 4 + self.keys.len() * 4 + self.states.len() * 12 + self.table.len() * 4
    }

    /// Stops the cache from growing: from now on it is full when a new
    /// state would not fit in the capacity it already has.
    pub(crate) fn freeze(&mut self) {
        self.matured = true;
    }

    fn clear(&mut self) {
        self.matured = true;
        self.trans.clear();
        self.states.clear();
        self.keys.clear();
        self.table.fill(0);
        self.starts = [UNKNOWN; 16];
    }

    fn sparse_clear(&mut self) {
        self.dense.clear();
    }

    /// Inserts `pc` into the scratch set, returning false if it was there.
    #[inline]
    fn sparse_insert(&mut self, pc: u32) -> bool {
        if let Some(&j) = self.sparse.get(pc as usize)
            && self.dense.get(j as usize) == Some(&pc)
        {
            return false;
        }
        if let Some(s) = self.sparse.get_mut(pc as usize) {
            *s = self.dense.len() as u32;
        }
        self.dense.push(pc);
        true
    }
}

fn hash_key(flags: u8, key: &[u32]) -> u64 {
    // FxHash-style mixing; the table only needs a good spread.
    let mut h: u64 = u64::from(flags).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for &k in key {
        h = (h.rotate_left(5) ^ u64::from(k)).wrapping_mul(0x51_7C_C1_B7_27_22_0A_95);
    }
    h
}

/// Where the scan is in the text, for start-state context.
#[derive(Clone, Copy)]
pub(crate) struct Ctx {
    pub at_start: bool,
    pub prev: Option<u8>,
}

impl Dfa {
    pub(crate) fn new(prog: &Prog, classes: &ClassMap, first: bool) -> Dfa {
        let mut ctx_mask = 0;
        if prog.looks & (BEGIN_TEXT | BEGIN_LINE) != 0 {
            ctx_mask |= F_AT_START;
        }
        if prog.looks & BEGIN_LINE != 0 {
            ctx_mask |= F_PREV_NL;
        }
        if prog.looks & (WORD_BOUNDARY | NO_WORD_BOUNDARY) != 0 {
            ctx_mask |= F_PREV_WORD;
        }
        // reaches_look by fixed point over the empty transitions.
        let n = prog.insts.len();
        let mut reaches = vec![false; n];
        let mut changed = true;
        while changed {
            changed = false;
            for pc in 0..n {
                if reaches.get(pc).copied().unwrap_or(true) {
                    continue;
                }
                let r = match prog.inst(pc as u32) {
                    Inst::Look { .. } => true,
                    Inst::Split { x, y } => {
                        reaches.get(x as usize).copied().unwrap_or(false)
                            || reaches.get(y as usize).copied().unwrap_or(false)
                    }
                    Inst::Nop { next } | Inst::Save { next, .. } => {
                        reaches.get(next as usize).copied().unwrap_or(false)
                    }
                    _ => false,
                };
                if r {
                    if let Some(slot) = reaches.get_mut(pc) {
                        *slot = true;
                    }
                    changed = true;
                }
            }
        }
        Dfa { first, ctx_mask, stride: classes.len() + 1, eoi: classes.len(), reaches_look: reaches, set_total: 0 }
    }

    /// A DFA for a set of patterns compiled into one program, `total` of
    /// which can match.
    pub(crate) fn new_set(prog: &Prog, classes: &ClassMap, total: usize) -> Dfa {
        Dfa { set_total: total, ..Dfa::new(prog, classes, false) }
    }

    fn needs_ctx(&self, key: &[u32]) -> bool {
        key.iter().any(|&pc| self.reaches_look.get(pc as usize).copied().unwrap_or(false))
    }

    /// Bytes one state costs at least: its row of transitions and bookkeeping.
    pub(crate) fn state_cost(&self) -> usize {
        self.stride * 4 + 32
    }

    fn ctx_flags(&self, ctx: Ctx) -> u8 {
        let mut f = 0;
        if ctx.at_start {
            f |= F_AT_START;
        }
        if let Some(b) = ctx.prev {
            if b == b'\n' {
                f |= F_PREV_NL;
            }
            if is_word(i64::from(b)) {
                f |= F_PREV_WORD;
            }
        }
        f & self.ctx_mask
    }

    /// The start state for a scan at a position with context `ctx`. Every
    /// search begins here, so the cached case is inlined into the callers
    /// and building a new start state is not.
    #[inline(always)]
    pub(crate) fn start(
        &self,
        prog: &Prog,
        cache: &mut DfaCache,
        anchored: bool,
        ctx: Ctx,
        tag_start: bool,
    ) -> Result<u32, Stop> {
        let f = self.ctx_flags(ctx);
        let slot = usize::from(anchored) * 8 + usize::from(f >> 1 & 7);
        if let Some(&s) = cache.starts.get(slot)
            && s != UNKNOWN
        {
            return Ok(s);
        }
        self.new_start(prog, cache, anchored, f, slot, tag_start)
    }

    #[cold]
    #[inline(never)]
    fn new_start(
        &self,
        prog: &Prog,
        cache: &mut DfaCache,
        anchored: bool,
        f: u8,
        slot: usize,
        tag_start: bool,
    ) -> Result<u32, Stop> {
        let pc = if anchored { prog.start } else { prog.start_unanchored };
        // A state is the list of instructions the next step starts from,
        // before following any empty transition: the assertions on those
        // transitions are resolved only once the next rune is known, in the
        // same pass, exactly as the Pike VM's `add` does.
        let mut next = core::mem::take(&mut cache.next);
        next.clear();
        next.push(pc);
        let mut flags = f;
        if self.needs_ctx(&next) {
            flags |= F_HAS_LOOK;
        }
        let mut r = self.intern(cache, &next, flags);
        if r == Err(Stop::GaveUp) {
            cache.clear();
            cache.resets += 1;
            r = self.intern(cache, &next, flags);
        }
        cache.next = next;
        let mut s = r?;
        if tag_start && s != DEAD {
            let idx = (s & ID_MASK) as usize / self.stride;
            if let Some(st) = cache.states.get_mut(idx) {
                st.start = true;
            }
            s |= TAG_START;
        }
        if let Some(slot) = cache.starts.get_mut(slot) {
            *slot = s;
        }
        Ok(s)
    }

    /// Finds or adds the state (flags, key), returning its id with tags.
    fn intern(&self, cache: &mut DfaCache, key: &[u32], mut flags: u8) -> Result<u32, Stop> {
        if flags & F_HAS_LOOK == 0 {
            // No assertion is waiting: the context cannot matter.
            flags &= !(F_AT_START | F_PREV_NL | F_PREV_WORD);
        }
        if key.is_empty() && flags & F_MATCH == 0 {
            return Ok(DEAD);
        }
        let h = hash_key(flags, key);
        if !cache.table.is_empty() {
            let mask = cache.table.len() - 1;
            let mut i = (h as usize) & mask;
            loop {
                let e = cache.table.get(i).copied().unwrap_or(0);
                if e == 0 {
                    break;
                }
                let idx = (e - 1) as usize;
                if let Some(st) = cache.states.get(idx) {
                    let ks = st.key_start as usize;
                    if st.flags == flags && cache.keys.get(ks..ks + st.key_len as usize) == Some(key) {
                        return Ok(self.tagged(idx as u32, flags, st.start));
                    }
                }
                i = (i + 1) & mask;
            }
        }
        // A new state. Make room first.
        let need = self.stride * 4 + key.len() * 4 + 12 + 8;
        if cache.memory() + need > cache.limit {
            return Err(Stop::GaveUp);
        }
        if cache.matured
            && (cache.states.len() == cache.states.capacity()
                || cache.keys.len() + key.len() > cache.keys.capacity()
                || cache.trans.len() + self.stride > cache.trans.capacity()
                || (cache.states.len() + 1) * 2 > cache.table.len())
        {
            return Err(Stop::GaveUp);
        }
        if (cache.states.len() + 1) * 2 > cache.table.len() {
            let n = (cache.table.len() * 2).max(64);
            let mut table = core::mem::take(&mut cache.table);
            table.clear();
            table.resize(n, 0);
            for (idx, st) in cache.states.iter().enumerate() {
                let ks = st.key_start as usize;
                let k = cache.keys.get(ks..ks + st.key_len as usize).unwrap_or(&[]);
                let mut i = (hash_key(st.flags, k) as usize) & (n - 1);
                while table.get(i).copied().unwrap_or(0) != 0 {
                    i = (i + 1) & (n - 1);
                }
                if let Some(t) = table.get_mut(i) {
                    *t = idx as u32 + 1;
                }
            }
            cache.table = table;
        }
        let idx = cache.states.len();
        if (idx + 1) * self.stride >= ID_MASK as usize {
            return Err(Stop::GaveUp);
        }
        cache.states.push(StateInfo {
            key_start: cache.keys.len() as u32,
            key_len: key.len() as u32,
            flags,
            start: false,
        });
        cache.keys.extend_from_slice(key);
        cache.trans.resize(cache.trans.len() + self.stride, UNKNOWN);
        let mask = cache.table.len() - 1;
        let mut i = (h as usize) & mask;
        while cache.table.get(i).copied().unwrap_or(0) != 0 {
            i = (i + 1) & mask;
        }
        if let Some(t) = cache.table.get_mut(i) {
            *t = idx as u32 + 1;
        }
        Ok(self.tagged(idx as u32, flags, false))
    }

    #[inline]
    fn tagged(&self, idx: u32, flags: u8, start: bool) -> u32 {
        let mut id = idx * self.stride as u32;
        if flags & F_MATCH != 0 {
            id |= TAG_MATCH;
        }
        if start {
            id |= TAG_START;
        }
        id
    }

    /// Computes the transition from state `s` (an untagged id) on class `c`
    /// (`eoi` for end of text), stores it, and returns it.
    #[allow(clippy::too_many_arguments)]
    fn compute(
        &self,
        prog: &Prog,
        classes: &ClassMap,
        cache: &mut DfaCache,
        s: u32,
        c: usize,
        fuel: &mut Fuel,
    ) -> Result<u32, Stop> {
        let idx = s as usize / self.stride;
        let Some(&st) = cache.states.get(idx) else { return Ok(DEAD) };
        let ks = st.key_start as usize;
        let mut key = core::mem::take(&mut cache.keybuf);
        key.clear();
        key.extend_from_slice(cache.keys.get(ks..ks + st.key_len as usize).unwrap_or(&[]));
        // Every early return below hands the scratch buffers back first, so a
        // search that runs out of fuel here does not make the next one
        // allocate them again.
        if let Err(e) = fuel.burn(key.len() as u64 + 1) {
            cache.keybuf = key;
            return Err(e.into());
        }

        let eoi = c == self.eoi;
        let (nl, word, rep) = if eoi {
            (false, false, None)
        } else {
            (
                classes.is_nl.get(c).copied().unwrap_or(false),
                classes.is_word.get(c).copied().unwrap_or(false),
                classes.rep.get(c).copied(),
            )
        };
        // The assertions that hold between the previous rune and this one.
        let mut look: Look = 0;
        if st.flags & F_AT_START != 0 {
            look |= BEGIN_TEXT | BEGIN_LINE;
        }
        if st.flags & F_PREV_NL != 0 {
            look |= BEGIN_LINE;
        }
        if eoi {
            look |= END_TEXT | END_LINE;
        }
        if nl {
            look |= END_LINE;
        }
        if (st.flags & F_PREV_WORD != 0) != word {
            look |= WORD_BOUNDARY;
        } else {
            look |= NO_WORD_BOUNDARY;
        }

        // Phase A: resolve waiting assertions, in priority order.
        cache.sparse_clear();
        let mut q = core::mem::take(&mut cache.q);
        q.clear();
        for &pc in &key {
            explore_a(prog, cache, pc, look, &mut q);
        }
        // Phase B: step every thread over the rune. The successors are the
        // next state, in priority order, each kept once.
        cache.sparse_clear();
        let mut next = core::mem::take(&mut cache.next);
        next.clear();
        let mut matched = false;
        for &pc in &q {
            let inst = prog.inst(pc);
            match inst {
                Inst::Match => {
                    matched = true;
                    if self.set_total > 0 {
                        // Stays in every later state: this pattern matched.
                        if cache.sparse_insert(pc) {
                            next.push(pc);
                        }
                    } else if self.first {
                        break;
                    }
                }
                _ => {
                    if let Some(r) = rep
                        && prog.matches(inst, r)
                    {
                        let n = match inst {
                            Inst::Class { next, .. }
                            | Inst::Rune1 { next, .. }
                            | Inst::Any { next }
                            | Inst::AnyNotNl { next } => next,
                            _ => 0,
                        };
                        if n != 0 && cache.sparse_insert(n) {
                            next.push(n);
                        }
                    }
                }
            }
        }
        if let Err(e) = fuel.burn(q.len() as u64) {
            cache.q = q;
            cache.next = next;
            cache.keybuf = key;
            return Err(e.into());
        }
        let mut flags = if matched { F_MATCH } else { 0 };
        if !eoi {
            if nl {
                flags |= F_PREV_NL;
            }
            if word {
                flags |= F_PREV_WORD;
            }
        }
        flags &= F_MATCH | self.ctx_mask;
        if self.set_total > 0
            && next.iter().filter(|&&pc| matches!(prog.inst(pc), Inst::Match)).count() >= self.set_total
        {
            flags |= F_DONE;
        }
        if self.needs_ctx(&next) {
            flags |= F_HAS_LOOK;
        }
        let before = cache.resets;
        let result = self.intern(cache, &next, flags);
        let result = match result {
            Err(Stop::GaveUp) => {
                // Out of room: clear the cache and try once more.
                cache.clear();
                cache.resets += 1;
                self.intern(cache, &next, flags)
            }
            r => r,
        };
        cache.q = q;
        cache.next = next;
        cache.keybuf = key;
        let t = result?;
        if cache.resets == before
            && let Some(slot) = cache.trans.get_mut(s as usize + c)
        {
            *slot = t;
        }
        Ok(t)
    }

    /// Forward scan from `start`: the end of the leftmost-first match, or
    /// with `earliest`, the first position any match is known to end.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub(crate) fn find_fwd(
        &self,
        prog: &Prog,
        classes: &ClassMap,
        cache: &mut DfaCache,
        hay: &[u8],
        start: usize,
        anchored: bool,
        earliest: bool,
        pre: Option<&crate::literal::Prefilter>,
        fuel: &mut Fuel,
    ) -> Result<Option<usize>, Stop> {
        cache.resets = 0;
        cache.progress_at_reset = start;
        cache.states_at_reset = 0;
        let tag = pre.is_some() && !anchored;
        let mut i = start;
        if tag && let Some(p) = pre {
            match p.find(hay, i) {
                Some(q) => i = q,
                None => return Ok(None),
            }
        }
        let ctx = |i: usize| Ctx { at_start: i == 0, prev: i.checked_sub(1).and_then(|k| hay.get(k)).copied() };
        let mut s = self.start(prog, cache, anchored, ctx(i), tag)? & ID_MASK;
        let mut last = None;
        let mut burned = i;
        let len = hay.len();
        // Never scan further than the fuel left covers: one unit per byte.
        let afford = |fuel: &Fuel, burned: usize| -> usize {
            let budget = fuel.remaining().saturating_add(burned as u64);
            if budget >= len as u64 { len } else { budget as usize }
        };
        let mut end = afford(fuel, burned);
        while i < end {
            let Some(&b) = hay.get(i) else { break };
            let (c, w) = if b < 0x80 {
                (classes.ascii(b) as usize, 1)
            } else {
                let (r, w) = decode(hay, i);
                (classes.of(r) as usize, w)
            };
            let mut t = cache.trans.get(s as usize + c).copied().unwrap_or(UNKNOWN);
            if t & TAGS == 0 {
                s = t;
                i += w;
                continue;
            }
            if t == UNKNOWN {
                fuel.burn((i - burned) as u64)?;
                burned = i;
                let resets = cache.resets;
                t = self.compute(prog, classes, cache, s, c, fuel)?;
                if cache.resets != resets {
                    self.check_progress(cache, i)?;
                }
                end = afford(fuel, burned);
            }
            if t == DEAD {
                fuel.burn((i - burned) as u64)?;
                return Ok(last);
            }
            if t & TAG_MATCH != 0 {
                last = Some(i);
                if earliest {
                    fuel.burn((i - burned) as u64)?;
                    return Ok(last);
                }
            }
            s = t & ID_MASK;
            i += w;
            if t & TAG_START != 0
                && let Some(p) = pre
            {
                // Back in a start state: skip to where a match could begin.
                match p.find(hay, i) {
                    Some(q) if q > i => {
                        // Skipped bytes are charged like scanned ones.
                        i = q;
                        s = self.start(prog, cache, anchored, ctx(i), tag)? & ID_MASK;
                        end = afford(fuel, burned);
                    }
                    Some(_) => {}
                    None => {
                        fuel.burn((i - burned) as u64)?;
                        return Ok(last);
                    }
                }
            }
        }
        if i < len {
            // The fuel ran out before the text did.
            fuel.burn((i - burned) as u64 + 1)?;
            return Err(Stop::OutOfFuel);
        }
        fuel.burn((len - burned.min(len)) as u64)?;
        let mut t = cache.trans.get(s as usize + self.eoi).copied().unwrap_or(UNKNOWN);
        if t == UNKNOWN {
            t = self.compute(prog, classes, cache, s, self.eoi, fuel)?;
        }
        if t != DEAD && t & TAG_MATCH != 0 {
            last = Some(len);
        }
        Ok(last)
    }

    /// Reverse scan of the reversed program, anchored at `end`: the smallest
    /// position a match ending at `end` can start at.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn find_rev(
        &self,
        prog: &Prog,
        classes: &ClassMap,
        cache: &mut DfaCache,
        hay: &[u8],
        end: usize,
        floor: usize,
        fuel: &mut Fuel,
    ) -> Result<Option<usize>, Stop> {
        cache.resets = 0;
        cache.progress_at_reset = end;
        cache.states_at_reset = 0;
        let ctx = Ctx { at_start: end == hay.len(), prev: hay.get(end).copied() };
        let mut s = self.start(prog, cache, true, ctx, false)? & ID_MASK;
        let mut last = None;
        let mut i = end;
        while i > floor {
            let Some(&b) = hay.get(i - 1) else { break };
            let (c, w) = if b < 0x80 {
                (classes.ascii(b) as usize, 1)
            } else {
                let (r, w) = decode_last(hay, i);
                (classes.of(r) as usize, w)
            };
            let mut t = cache.trans.get(s as usize + c).copied().unwrap_or(UNKNOWN);
            if t & TAGS != 0 {
                if t == UNKNOWN {
                    let resets = cache.resets;
                    t = self.compute(prog, classes, cache, s, c, fuel)?;
                    if cache.resets != resets {
                        self.check_progress(cache, end - i)?;
                    }
                }
                if t == DEAD {
                    fuel.burn((end - i) as u64)?;
                    return Ok(last);
                }
                if t & TAG_MATCH != 0 {
                    last = Some(i);
                }
            }
            s = t & ID_MASK;
            i -= w;
        }
        fuel.burn((end - i) as u64)?;
        // One more step: the rune before `floor`, or the end of text, tells
        // whether a match can start exactly at `floor`.
        let c = if i == 0 {
            self.eoi
        } else {
            match hay.get(i - 1) {
                Some(&b) if b < 0x80 => classes.ascii(b) as usize,
                Some(_) => classes.of(decode_last(hay, i).0) as usize,
                None => self.eoi,
            }
        };
        let mut t = cache.trans.get(s as usize + c).copied().unwrap_or(UNKNOWN);
        if t == UNKNOWN {
            t = self.compute(prog, classes, cache, s, c, fuel)?;
        }
        if t != DEAD && t & TAG_MATCH != 0 {
            last = Some(i);
        }
        Ok(last)
    }

    /// Scans all of `hay` with a set DFA and marks in `out` (a bit per
    /// pattern, pattern `i` being the `Match` at `match_pcs[i]`) every
    /// pattern that matches somewhere, stopping early once all have.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn find_set(
        &self,
        prog: &Prog,
        classes: &ClassMap,
        cache: &mut DfaCache,
        hay: &[u8],
        match_pcs: &[u32],
        out: &mut [u64],
        fuel: &mut Fuel,
    ) -> Result<(), Stop> {
        cache.resets = 0;
        cache.progress_at_reset = 0;
        cache.states_at_reset = 0;
        let ctx = |i: usize| Ctx { at_start: i == 0, prev: i.checked_sub(1).and_then(|k| hay.get(k)).copied() };
        let mut s = self.start(prog, cache, false, ctx(0), false)? & ID_MASK;
        let len = hay.len();
        let mut i = 0;
        let mut burned = 0;
        let afford = |fuel: &Fuel, burned: usize| -> usize {
            let budget = fuel.remaining().saturating_add(burned as u64);
            if budget >= len as u64 { len } else { budget as usize }
        };
        let mut end = afford(fuel, burned);
        let mut done = false;
        while i < end {
            let Some(&b) = hay.get(i) else { break };
            let (c, w) = if b < 0x80 {
                (classes.ascii(b) as usize, 1)
            } else {
                let (r, w) = decode(hay, i);
                (classes.of(r) as usize, w)
            };
            let mut t = cache.trans.get(s as usize + c).copied().unwrap_or(UNKNOWN);
            if t & TAGS == 0 {
                s = t;
                i += w;
                continue;
            }
            if t == UNKNOWN {
                fuel.burn((i - burned) as u64)?;
                burned = i;
                let resets = cache.resets;
                t = self.compute(prog, classes, cache, s, c, fuel)?;
                if cache.resets != resets {
                    self.check_progress(cache, i)?;
                }
                end = afford(fuel, burned);
            }
            if t == DEAD {
                // Only a state with no pattern matched yet can die.
                fuel.burn((i - burned) as u64)?;
                return Ok(());
            }
            s = t & ID_MASK;
            i += w;
            if t & TAG_MATCH != 0 && self.state_flags(cache, s) & F_DONE != 0 {
                done = true;
                break;
            }
        }
        if !done {
            if i < len {
                fuel.burn((i - burned) as u64 + 1)?;
                return Err(Stop::OutOfFuel);
            }
            fuel.burn((len - burned.min(len)) as u64)?;
            let mut t = cache.trans.get(s as usize + self.eoi).copied().unwrap_or(UNKNOWN);
            if t == UNKNOWN {
                t = self.compute(prog, classes, cache, s, self.eoi, fuel)?;
            }
            if t == DEAD {
                return Ok(());
            }
            s = t & ID_MASK;
        } else {
            fuel.burn((i - burned) as u64)?;
        }
        // The final state holds the `Match` of every pattern that matched.
        let idx = s as usize / self.stride;
        let Some(st) = cache.states.get(idx) else { return Ok(()) };
        let ks = st.key_start as usize;
        for &pc in cache.keys.get(ks..ks + st.key_len as usize).unwrap_or(&[]) {
            if let Ok(p) = match_pcs.binary_search(&pc)
                && let Some(w) = out.get_mut(p / 64)
            {
                *w |= 1 << (p % 64);
            }
        }
        Ok(())
    }

    #[inline]
    fn state_flags(&self, cache: &DfaCache, s: u32) -> u8 {
        cache.states.get(s as usize / self.stride).map_or(0, |st| st.flags)
    }

    /// After a cache clear: give up when clears come faster than the scan
    /// moves, which means the cache is too small for this text.
    fn check_progress(&self, cache: &mut DfaCache, pos: usize) -> Result<(), Stop> {
        let moved = pos.abs_diff(cache.progress_at_reset);
        let states = cache.states_at_reset.max(1);
        if cache.resets > 3 && moved < 10 * states {
            return Err(Stop::GaveUp);
        }
        cache.progress_at_reset = pos;
        cache.states_at_reset = cache.states.len().max(states);
        Ok(())
    }
}

/// Follows empty transitions from `pc`, resolving assertions with `look`,
/// and appends every instruction that consumes a rune or matches, in
/// priority order.
fn explore_a(prog: &Prog, cache: &mut DfaCache, pc: u32, look: Look, out: &mut Vec<u32>) {
    let mut stack = core::mem::take(&mut cache.stack);
    let base = stack.len();
    stack.push(pc);
    while stack.len() > base {
        let Some(mut pc) = stack.pop() else { break };
        loop {
            if pc == 0 || !cache.sparse_insert(pc) {
                break;
            }
            match prog.inst(pc) {
                Inst::Split { x, y } => {
                    stack.push(y);
                    pc = x;
                }
                Inst::Nop { next } | Inst::Save { next, .. } => pc = next,
                Inst::Look { look: l, next } => {
                    if l & !look == 0 {
                        pc = next;
                    } else {
                        break;
                    }
                }
                Inst::Fail => break,
                _ => {
                    out.push(pc);
                    break;
                }
            }
        }
    }
    cache.stack = stack;
}
