// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! The parser: Go's `regexp/syntax` parse loop, ported operator by operator.
//!
//! It is a stack machine, not a recursive descent, for the same reason Go's
//! is: a pattern of a hundred thousand nested `(?:` groups is legal and must
//! not exhaust the call stack. Every limit Go enforces (repeat counts, nesting
//! height, estimated program size, class size) is enforced at the same point,
//! so a pattern is rejected here exactly when Go rejects it, with the same
//! error code and the same quoted text.

use super::class::{
    append_class, append_folded_class, append_folded_range, append_negated_class, append_negated_table,
    append_range, append_table, clean_class, negate_class,
};
use super::{
    BEGIN_LINE, BEGIN_TEXT, CLASS_NL, DOT_NL, END_LINE, END_TEXT, FOLD_CASE, Flags, NO_WORD_BOUNDARY,
    NON_GREEDY, ONE_LINE, Op, PERL_X, Regexp, UNICODE_GROUPS, WORD_BOUNDARY,
};
use crate::error::{Error, ErrorKind};
use crate::unicode::{min_fold_rune, simple_fold, unicode_table};

/// Go's `maxHeight`.
const MAX_HEIGHT: u32 = 1000;
/// Go's `maxSize`: 128 MiB of 40-byte instructions.
const MAX_SIZE: i64 = (128 << 20) / 40;
/// Go's `maxRunes`: 128 MiB of 4-byte runes.
const MAX_RUNES: i64 = (128 << 20) / 4;

enum Item {
    Re(Regexp),
    /// An open group. `cap` is 0 for a non-capturing one; `flags` are the
    /// flags to restore when it closes.
    LeftParen { cap: u32, name: Option<Box<str>>, flags: Flags },
    VerticalBar,
}

struct Parser<'a> {
    flags: Flags,
    stack: Vec<Item>,
    num_cap: u32,
    whole: &'a str,
    num_regexp: i64,
    num_runes: i64,
    repeats: i64,
    /// Go starts measuring sizes exactly only once a cheap estimate says the
    /// pattern might be large; this records that the switch has happened.
    sizing: bool,
    /// Likewise for heights, once the pattern has a thousand nodes.
    heighting: bool,
}

type Res<T> = Result<T, Error>;

fn err<T>(kind: ErrorKind, expr: &str) -> Res<T> {
    Err(Error::new(kind, expr))
}

/// Parses `s` with Go's `syntax.Perl` flags, as `regexp.Compile` does.
pub(crate) fn parse(s: &str, flags: Flags) -> Res<(Regexp, Vec<Option<Box<str>>>)> {
    let mut p = Parser {
        flags,
        stack: Vec::new(),
        num_cap: 0,
        whole: s,
        num_regexp: 0,
        num_runes: 0,
        repeats: 0,
        sizing: false,
        heighting: false,
    };
    let re = p.run()?;
    // Collect the capture names in group order (index 0 is the whole match).
    let mut names: Vec<Option<Box<str>>> = vec![None; p.num_cap as usize + 1];
    collect_names(&re, &mut names);
    Ok((re, names))
}

fn collect_names(re: &Regexp, names: &mut [Option<Box<str>>]) {
    // Iterative, so a deep tree cannot exhaust the call stack.
    let mut work: Vec<&Regexp> = vec![re];
    while let Some(r) = work.pop() {
        if let Op::Capture { index, name: Some(n), .. } = &r.op
            && let Some(slot) = names.get_mut(*index as usize)
        {
            *slot = Some(n.clone());
        }
        work.extend(r.subs());
    }
}

fn is_alnum(c: u32) -> bool {
    matches!(c, 0x30..=0x39 | 0x41..=0x5A | 0x61..=0x7A)
}

fn unhex(c: u32) -> Option<u32> {
    match c {
        0x30..=0x39 => Some(c - 0x30),
        0x61..=0x66 => Some(c - 0x61 + 10),
        0x41..=0x46 => Some(c - 0x41 + 10),
        _ => None,
    }
}

fn is_char_class_re(item: &Item) -> bool {
    match item {
        Item::Re(r) => matches!(&r.op, Op::Literal { runes, .. } if runes.len() == 1)
            || matches!(r.op, Op::Class(_) | Op::AnyChar | Op::AnyCharNotNl),
        _ => false,
    }
}

impl<'a> Parser<'a> {
    fn rest(&self, pos: usize) -> &'a str {
        self.whole.get(pos..).unwrap_or("")
    }

    fn slice(&self, a: usize, b: usize) -> &'a str {
        self.whole.get(a..b).unwrap_or("")
    }

    fn byte(&self, pos: usize) -> Option<u8> {
        self.whole.as_bytes().get(pos).copied()
    }

    /// The rune at `pos` and the position after it, or `None` at the end.
    fn next_rune(&self, pos: usize) -> Option<(u32, usize)> {
        let c = self.rest(pos).chars().next()?;
        Some((c as u32, pos + c.len_utf8()))
    }

    fn new_re(&mut self, op: Op) -> Regexp {
        self.num_regexp += 1;
        Regexp::new(op)
    }

    fn run(&mut self) -> Res<Regexp> {
        let mut t = 0usize;
        let mut last_repeat: Option<usize> = None;
        let end = self.whole.len();
        while t < end {
            let mut repeat: Option<usize> = None;
            let c0 = self.byte(t).unwrap_or(0);
            match c0 {
                b'(' => {
                    if self.flags & PERL_X != 0 && self.byte(t + 1) == Some(b'?') {
                        t = self.parse_perl_flags(t)?;
                    } else {
                        self.num_cap += 1;
                        let item = Item::LeftParen { cap: self.num_cap, name: None, flags: self.flags };
                        self.push_item(item)?;
                        t += 1;
                    }
                }
                b'|' => {
                    self.parse_vertical_bar()?;
                    t += 1;
                }
                b')' => {
                    self.parse_right_paren()?;
                    t += 1;
                }
                b'^' => {
                    let look = if self.flags & ONE_LINE != 0 { BEGIN_TEXT } else { BEGIN_LINE };
                    let re = self.new_re(Op::Look(look));
                    self.push(re)?;
                    t += 1;
                }
                b'$' => {
                    let look = if self.flags & ONE_LINE != 0 { END_TEXT } else { END_LINE };
                    let re = self.new_re(Op::Look(look));
                    self.push(re)?;
                    t += 1;
                }
                b'.' => {
                    let op = if self.flags & DOT_NL != 0 { Op::AnyChar } else { Op::AnyCharNotNl };
                    let re = self.new_re(op);
                    self.push(re)?;
                    t += 1;
                }
                b'[' => t = self.parse_class(t)?,
                b'*' | b'+' | b'?' => {
                    let kind = match c0 {
                        b'*' => RepKind::Star,
                        b'+' => RepKind::Plus,
                        _ => RepKind::Quest,
                    };
                    let before = t;
                    t = self.repeat(kind, 0, 0, before, t + 1, last_repeat)?;
                    repeat = Some(before);
                }
                b'{' => {
                    let before = t;
                    match self.parse_repeat(t) {
                        None => {
                            self.literal(u32::from(b'{'))?;
                            t += 1;
                        }
                        Some((min, max, after)) => {
                            if min < 0 || min > 1000 || max > 1000 || (max >= 0 && min > max) {
                                return err(ErrorKind::InvalidRepeatSize, self.slice(before, after));
                            }
                            t = self.repeat(RepKind::Repeat, min, max, before, after, last_repeat)?;
                            repeat = Some(before);
                        }
                    }
                }
                b'\\' => t = self.parse_backslash(t)?,
                _ => {
                    let (c, nt) = self.next_rune(t).unwrap_or((0, end));
                    self.literal(c)?;
                    t = nt;
                }
            }
            last_repeat = repeat;
        }

        self.concat()?;
        if self.swap_vertical_bar() {
            self.stack.pop();
        }
        self.alternate()?;

        if self.stack.len() != 1 {
            return err(ErrorKind::MissingParen, self.whole);
        }
        match self.stack.pop() {
            Some(Item::Re(re)) => Ok(re),
            _ => err(ErrorKind::MissingParen, self.whole),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RepKind {
    Star,
    Plus,
    Quest,
    Repeat,
}

/// Go's `perlGroup` and `posixGroup` tables: a sign and a class.
fn perl_group(name: &str) -> Option<(i32, &'static [u32])> {
    const D: &[u32] = &[0x30, 0x39];
    const S: &[u32] = &[0x9, 0xA, 0xC, 0xD, 0x20, 0x20];
    const W: &[u32] = &[0x30, 0x39, 0x41, 0x5A, 0x5F, 0x5F, 0x61, 0x7A];
    Some(match name {
        "\\d" => (1, D),
        "\\D" => (-1, D),
        "\\s" => (1, S),
        "\\S" => (-1, S),
        "\\w" => (1, W),
        "\\W" => (-1, W),
        _ => return None,
    })
}

fn posix_group(name: &str) -> Option<(i32, &'static [u32])> {
    let (neg, base) = match name.strip_prefix("[:^") {
        Some(rest) => (true, rest),
        None => (false, name.strip_prefix("[:")?),
    };
    let class: &'static [u32] = match base {
        "alnum:]" => &[0x30, 0x39, 0x41, 0x5A, 0x61, 0x7A],
        "alpha:]" => &[0x41, 0x5A, 0x61, 0x7A],
        "ascii:]" => &[0x0, 0x7F],
        "blank:]" => &[0x9, 0x9, 0x20, 0x20],
        "cntrl:]" => &[0x0, 0x1F, 0x7F, 0x7F],
        "digit:]" => &[0x30, 0x39],
        "graph:]" => &[0x21, 0x7E],
        "lower:]" => &[0x61, 0x7A],
        "print:]" => &[0x20, 0x7E],
        "punct:]" => &[0x21, 0x2F, 0x3A, 0x40, 0x5B, 0x60, 0x7B, 0x7E],
        "space:]" => &[0x9, 0xD, 0x20, 0x20],
        "upper:]" => &[0x41, 0x5A],
        "word:]" => &[0x30, 0x39, 0x41, 0x5A, 0x5F, 0x5F, 0x61, 0x7A],
        "xdigit:]" => &[0x30, 0x39, 0x41, 0x46, 0x61, 0x66],
        _ => return None,
    };
    Some((if neg { -1 } else { 1 }, class))
}

fn is_valid_capture_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c == '_' || is_alnum(c as u32))
}

fn repeat_is_valid(re: &Regexp, mut n: i32) -> bool {
    if let Op::Repeat { min, max, .. } = re.op {
        let mut m = max;
        if m == 0 {
            return true;
        }
        if m < 0 {
            m = min;
        }
        if m > n {
            return false;
        }
        if m > 0 {
            n /= m;
        }
    }
    re.subs().iter().all(|s| repeat_is_valid(s, n))
}

impl<'a> Parser<'a> {
    fn check_limits(&mut self, re: &Regexp) -> Res<()> {
        if self.num_runes > MAX_RUNES {
            return err(ErrorKind::Large, self.whole);
        }
        self.check_size(re)?;
        self.check_height(re)
    }

    fn check_size(&mut self, re: &Regexp) -> Res<()> {
        if !self.sizing {
            if self.repeats == 0 {
                self.repeats = 1;
            }
            if let Op::Repeat { min, max, .. } = re.op {
                let mut n = i64::from(if max == -1 { min } else { max });
                if n <= 0 {
                    n = 1;
                }
                if n > MAX_SIZE / self.repeats {
                    self.repeats = MAX_SIZE;
                } else {
                    self.repeats *= n;
                }
            }
            if self.num_regexp < MAX_SIZE / self.repeats {
                return Ok(());
            }
            // The pattern may be large: measure what is on the stack exactly.
            self.sizing = true;
            for item in &self.stack {
                if let Item::Re(r) = item
                    && r.size > MAX_SIZE
                {
                    return err(ErrorKind::Large, self.whole);
                }
            }
        }
        if re.size > MAX_SIZE {
            return err(ErrorKind::Large, self.whole);
        }
        Ok(())
    }

    fn check_height(&mut self, re: &Regexp) -> Res<()> {
        if self.num_regexp < i64::from(MAX_HEIGHT) {
            return Ok(());
        }
        let deep = |r: &Regexp| r.height > MAX_HEIGHT;
        if !self.heighting {
            self.heighting = true;
            if self.stack.iter().any(|i| matches!(i, Item::Re(r) if deep(r))) {
                return err(ErrorKind::NestingDepth, self.whole);
            }
        }
        if deep(re) {
            return err(ErrorKind::NestingDepth, self.whole);
        }
        Ok(())
    }

    fn push_item(&mut self, item: Item) -> Res<()> {
        self.num_regexp += 1;
        self.maybe_concat();
        self.stack.push(item);
        Ok(())
    }

    /// Go's `push`: a one-rune class becomes a literal so that adjacent
    /// literals merge into a string.
    fn push(&mut self, mut re: Regexp) -> Res<()> {
        let rune_len = match &re.op {
            Op::Literal { runes, .. } => runes.len(),
            Op::Class(v) => v.len(),
            _ => 0,
        };
        self.num_runes += rune_len as i64;
        if let Op::Class(v) = &re.op {
            let lit = match v.as_slice() {
                &[a, b] if a == b => Some((a, false)),
                &[a, b, c, d]
                    if a == b && c == d && simple_fold(a) == c && simple_fold(c) == a =>
                {
                    Some((a, true))
                }
                &[a, b] if a.checked_add(1) == Some(b) && simple_fold(a) == b && simple_fold(b) == a => {
                    Some((a, true))
                }
                _ => None,
            };
            if let Some((r, fold)) = lit {
                re = Regexp::new(Op::Literal { runes: vec![r], fold });
            }
        }
        self.maybe_concat();
        self.check_limits(&re)?;
        self.stack.push(Item::Re(re));
        Ok(())
    }

    /// Merges the top two stack entries when both are literals with the same
    /// case sensitivity.
    fn maybe_concat(&mut self) {
        let n = self.stack.len();
        if n < 2 {
            return;
        }
        let same = match (self.stack.get(n - 2), self.stack.get(n - 1)) {
            (
                Some(Item::Re(Regexp { op: Op::Literal { fold: f2, .. }, .. })),
                Some(Item::Re(Regexp { op: Op::Literal { fold: f1, .. }, .. })),
            ) => f1 == f2,
            _ => false,
        };
        if !same {
            return;
        }
        if let Some(Item::Re(Regexp { op: Op::Literal { runes: r1, .. }, .. })) = self.stack.pop()
            && let Some(Item::Re(re2)) = self.stack.last_mut()
        {
            if let Op::Literal { runes, .. } = &mut re2.op {
                runes.extend_from_slice(&r1);
            }
            re2.remeasure();
        }
    }

    fn literal(&mut self, r: u32) -> Res<()> {
        let fold = self.flags & FOLD_CASE != 0;
        let r = if fold { min_fold_rune(r) } else { r };
        let re = self.new_re(Op::Literal { runes: vec![r], fold });
        self.push(re)
    }

    fn repeat(
        &mut self,
        kind: RepKind,
        min: i32,
        max: i32,
        before: usize,
        after: usize,
        last_repeat: Option<usize>,
    ) -> Res<usize> {
        let mut flags = self.flags;
        let mut after = after;
        if self.flags & PERL_X != 0 {
            if self.byte(after) == Some(b'?') {
                after += 1;
                flags ^= NON_GREEDY;
            }
            if let Some(lr) = last_repeat {
                // In Perl mode, a repetition of a repetition is an error.
                return err(ErrorKind::InvalidRepeatOp, self.slice(lr, after));
            }
        }
        let sub = match self.stack.pop() {
            Some(Item::Re(r)) => r,
            other => {
                if let Some(o) = other {
                    self.stack.push(o);
                }
                return err(ErrorKind::MissingRepeatArgument, self.slice(before, after));
            }
        };
        let greedy = flags & NON_GREEDY == 0;
        let sub = Box::new(sub);
        let re = self.new_re(match kind {
            RepKind::Star => Op::Star { greedy, sub },
            RepKind::Plus => Op::Plus { greedy, sub },
            RepKind::Quest => Op::Quest { greedy, sub },
            RepKind::Repeat => Op::Repeat { min, max, greedy, sub },
        });
        self.check_limits(&re)?;
        if kind == RepKind::Repeat && (min >= 2 || max >= 2) && !repeat_is_valid(&re, 1000) {
            return err(ErrorKind::InvalidRepeatSize, self.slice(before, after));
        }
        self.stack.push(Item::Re(re));
        Ok(after)
    }

    /// Index just past the topmost pseudo-operator (an open paren or a bar).
    fn after_last_pseudo(&self) -> usize {
        self.stack.iter().rposition(|i| !matches!(i, Item::Re(_))).map_or(0, |i| i + 1)
    }

    fn drain_subs(&mut self) -> Vec<Regexp> {
        let i = self.after_last_pseudo();
        self.stack
            .drain(i..)
            .filter_map(|it| match it {
                Item::Re(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    fn concat(&mut self) -> Res<()> {
        self.maybe_concat();
        let subs = self.drain_subs();
        let re = if subs.is_empty() { self.new_re(Op::EmptyMatch) } else { self.collapse(subs, true) };
        self.push(re)
    }

    fn alternate(&mut self) -> Res<()> {
        let subs = self.drain_subs();
        let re = if subs.is_empty() { self.new_re(Op::NoMatch) } else { self.collapse(subs, false) };
        self.push(re)
    }

    fn collapse(&mut self, subs: Vec<Regexp>, concat: bool) -> Regexp {
        let mut subs = subs;
        if subs.len() == 1
            && let Some(one) = subs.pop()
        {
            return one;
        }
        let mut out = Vec::with_capacity(subs.len());
        for sub in subs {
            match sub.op {
                Op::Concat(v) if concat => out.extend(v),
                Op::Alternate(v) if !concat => out.extend(v),
                op => out.push(Regexp { op, height: sub.height, size: sub.size }),
            }
        }
        self.new_re(if concat { Op::Concat(out) } else { Op::Alternate(out) })
    }

    /// Go's `swapVerticalBar`: keeps the bar on top of the stack, above the
    /// branches parsed so far, so the next branch builds above it.
    fn swap_vertical_bar(&mut self) -> bool {
        let n = self.stack.len();
        if n >= 2 && matches!(self.stack.get(n - 2), Some(Item::VerticalBar)) {
            self.stack.swap(n - 2, n - 1);
            return true;
        }
        false
    }

    fn parse_vertical_bar(&mut self) -> Res<()> {
        self.concat()?;
        if !self.swap_vertical_bar() {
            self.push_item(Item::VerticalBar)?;
        }
        Ok(())
    }

    fn parse_right_paren(&mut self) -> Res<()> {
        self.concat()?;
        if self.swap_vertical_bar() {
            self.stack.pop();
        }
        self.alternate()?;
        if self.stack.len() < 2 {
            return err(ErrorKind::UnexpectedParen, self.whole);
        }
        let re1 = self.stack.pop();
        let re2 = self.stack.pop();
        let (Some(Item::Re(re1)), Some(Item::LeftParen { cap, name, flags })) = (re1, re2) else {
            return err(ErrorKind::UnexpectedParen, self.whole);
        };
        self.flags = flags;
        if cap == 0 {
            self.push(re1)
        } else {
            let re = self.new_re(Op::Capture { index: cap, name, sub: Box::new(re1) });
            self.push(re)
        }
    }

    /// Go's `parseRepeat`: `{n}`, `{n,}` or `{n,m}` at `t`, or `None` when the
    /// brace does not start one (it is then a literal).
    fn parse_repeat(&self, t: usize) -> Option<(i32, i32, usize)> {
        if self.byte(t) != Some(b'{') {
            return None;
        }
        let (mut min, mut s) = self.parse_int(t + 1)?;
        let max;
        match self.byte(s)? {
            b',' => {
                s += 1;
                match self.byte(s)? {
                    b'}' => max = -1,
                    _ => {
                        let (m, s2) = self.parse_int(s)?;
                        s = s2;
                        max = m;
                        if max < 0 {
                            min = -1;
                        }
                    }
                }
            }
            _ => max = min,
        }
        if self.byte(s) != Some(b'}') {
            return None;
        }
        Some((min, max, s + 1))
    }

    /// Go's `parseInt`: decimal digits with no leading zero; -1 for a value
    /// too large to be a valid count.
    fn parse_int(&self, s: usize) -> Option<(i32, usize)> {
        let d = |p: usize| self.byte(p).filter(u8::is_ascii_digit);
        d(s)?;
        if self.byte(s) == Some(b'0') && d(s + 1).is_some() {
            return None;
        }
        let mut p = s;
        let mut n: i64 = 0;
        let mut big = false;
        while let Some(c) = d(p) {
            if !big {
                if n >= 100_000_000 {
                    big = true;
                } else {
                    n = n * 10 + i64::from(c - b'0');
                }
            }
            p += 1;
        }
        Some((if big { -1 } else { n as i32 }, p))
    }

    fn parse_perl_flags(&mut self, t: usize) -> Res<usize> {
        let rest = self.rest(t);
        let starts_with_p = rest.len() > 4 && self.byte(t + 2) == Some(b'P') && self.byte(t + 3) == Some(b'<');
        let starts_with_name = rest.len() > 3 && self.byte(t + 2) == Some(b'<');
        if starts_with_p || starts_with_name {
            let expr_start = if starts_with_name { t + 3 } else { t + 4 };
            let Some(end) = rest.find('>').map(|i| t + i) else {
                return err(ErrorKind::InvalidNamedCapture, rest);
            };
            let capture = self.slice(t, end + 1);
            let name = self.slice(expr_start, end);
            if !is_valid_capture_name(name) {
                return err(ErrorKind::InvalidNamedCapture, capture);
            }
            self.num_cap += 1;
            let item = Item::LeftParen { cap: self.num_cap, name: Some(name.into()), flags: self.flags };
            self.push_item(item)?;
            return Ok(end + 1);
        }

        let mut pos = t + 2;
        let mut flags = self.flags;
        let mut negative = false;
        let mut saw_flag = false;
        while let Some((c, np)) = self.next_rune(pos) {
            pos = np;
            match char::from_u32(c).unwrap_or('\0') {
                'i' => {
                    flags |= FOLD_CASE;
                    saw_flag = true;
                }
                'm' => {
                    flags &= !ONE_LINE;
                    saw_flag = true;
                }
                's' => {
                    flags |= DOT_NL;
                    saw_flag = true;
                }
                'U' => {
                    flags |= NON_GREEDY;
                    saw_flag = true;
                }
                '-' => {
                    if negative {
                        break;
                    }
                    negative = true;
                    // Invert, so the flag letters that follow clear bits.
                    flags = !flags;
                    saw_flag = false;
                }
                c @ (':' | ')') => {
                    if negative {
                        if !saw_flag {
                            break;
                        }
                        flags = !flags;
                    }
                    if c == ':' {
                        // Open a non-capturing group that restores the old flags.
                        self.push_item(Item::LeftParen { cap: 0, name: None, flags: self.flags })?;
                    }
                    self.flags = flags;
                    return Ok(pos);
                }
                _ => break,
            }
        }
        err(ErrorKind::InvalidPerlOp, self.slice(t, pos))
    }

    fn parse_backslash(&mut self, t: usize) -> Res<usize> {
        if self.flags & PERL_X != 0 && self.rest(t).len() >= 2 {
            let look = match self.byte(t + 1) {
                Some(b'A') => Some(BEGIN_TEXT),
                Some(b'b') => Some(WORD_BOUNDARY),
                Some(b'B') => Some(NO_WORD_BOUNDARY),
                Some(b'z') => Some(END_TEXT),
                Some(b'C') => return err(ErrorKind::InvalidEscape, self.slice(t, t + 2)),
                Some(b'Q') => {
                    // \Q...\E: everything up to \E (or the end) is literal.
                    let body = self.rest(t + 2);
                    let (lit, next) = match body.find("\\E") {
                        Some(i) => (body.get(..i).unwrap_or(""), t + 2 + i + 2),
                        None => (body, self.whole.len()),
                    };
                    for c in lit.chars() {
                        self.literal(c as u32)?;
                    }
                    return Ok(next);
                }
                _ => None,
            };
            if let Some(look) = look {
                let re = self.new_re(Op::Look(look));
                self.push(re)?;
                return Ok(t + 2);
            }
        }

        self.num_regexp += 1;
        if matches!(self.byte(t + 1), Some(b'p' | b'P')) {
            let mut class = Vec::new();
            if let Some(next) = self.parse_unicode_class(t, &mut class)? {
                self.push(Regexp::new(Op::Class(class)))?;
                return Ok(next);
            }
        }
        let mut class = Vec::new();
        if let Some(next) = self.parse_perl_class_escape(t, &mut class) {
            self.push(Regexp::new(Op::Class(class)))?;
            return Ok(next);
        }
        let (c, next) = self.parse_escape(t)?;
        self.literal(c)?;
        Ok(next)
    }

    /// Go's `parseEscape`: the escape at `s` (which is a backslash).
    fn parse_escape(&self, s: usize) -> Res<(u32, usize)> {
        let t = s + 1;
        let Some((c, mut pos)) = self.next_rune(t) else {
            return err(ErrorKind::TrailingBackslash, "");
        };
        let is_octal = |p: usize| matches!(self.byte(p), Some(b'0'..=b'7'));
        let bad = |pos: usize| err(ErrorKind::InvalidEscape, self.slice(s, pos));
        match c {
            0x31..=0x37 if !is_octal(pos) => return bad(pos),
            0x30..=0x37 => {
                // Octal: \0, \012 and so on (a digit other than 0 needs a
                // second one, or it would be a backreference).
                let mut r = c - 0x30;
                for _ in 1..3 {
                    match self.byte(pos) {
                        Some(d @ b'0'..=b'7') => {
                            r = r * 8 + u32::from(d - b'0');
                            pos += 1;
                        }
                        _ => break,
                    }
                }
                Ok((r, pos))
            }
            0x78 => {
                // \xFF or \x{10FFFF}.
                let Some((c, p2)) = self.next_rune(pos) else { return bad(pos) };
                pos = p2;
                if c == u32::from(b'{') {
                    let mut nhex = 0;
                    let mut r: u32 = 0;
                    loop {
                        let Some((c, p3)) = self.next_rune(pos) else { return bad(pos) };
                        pos = p3;
                        if c == u32::from(b'}') {
                            break;
                        }
                        let Some(v) = unhex(c) else { return bad(pos) };
                        r = r * 16 + v;
                        if r > crate::unicode::MAX_RUNE {
                            return bad(pos);
                        }
                        nhex += 1;
                    }
                    if nhex == 0 {
                        return bad(pos);
                    }
                    return Ok((r, pos));
                }
                let x = unhex(c);
                // Go decodes past the end as U+FFFD and consumes nothing.
                let (c2, p3) = self.next_rune(pos).unwrap_or((0xFFFD, pos));
                pos = p3;
                match (x, unhex(c2)) {
                    (Some(x), Some(y)) => Ok((x * 16 + y, pos)),
                    _ => bad(pos),
                }
            }
            0x61 => Ok((7, pos)),
            0x66 => Ok((12, pos)),
            0x6E => Ok((10, pos)),
            0x72 => Ok((13, pos)),
            0x74 => Ok((9, pos)),
            0x76 => Ok((11, pos)),
            c if c < 0x80 && !is_alnum(c) => Ok((c, pos)),
            _ => bad(pos),
        }
    }

    fn parse_class_char(&self, s: usize, whole_class: usize) -> Res<(u32, usize)> {
        if s >= self.whole.len() {
            return err(ErrorKind::MissingBracket, self.rest(whole_class));
        }
        if self.byte(s) == Some(b'\\') {
            return self.parse_escape(s);
        }
        self.next_rune(s).ok_or_else(|| Error::new(ErrorKind::MissingBracket, self.rest(whole_class)))
    }

    fn parse_perl_class_escape(&self, s: usize, r: &mut Vec<u32>) -> Option<usize> {
        if self.flags & PERL_X == 0 || self.byte(s) != Some(b'\\') {
            return None;
        }
        let (sign, class) = perl_group(self.whole.get(s..s + 2)?)?;
        self.append_group(r, sign, class);
        Some(s + 2)
    }

    fn parse_named_class(&self, s: usize, r: &mut Vec<u32>) -> Res<Option<usize>> {
        let rest = self.rest(s);
        if !rest.starts_with("[:") {
            return Ok(None);
        }
        let Some(i) = rest.get(2..).and_then(|x| x.find(":]")) else { return Ok(None) };
        let end = s + 2 + i + 2;
        let name = self.slice(s, end);
        let Some((sign, class)) = posix_group(name) else {
            return err(ErrorKind::InvalidCharRange, name);
        };
        self.append_group(r, sign, class);
        Ok(Some(end))
    }

    fn append_group(&self, r: &mut Vec<u32>, sign: i32, class: &[u32]) {
        if self.flags & FOLD_CASE == 0 {
            if sign < 0 { append_negated_class(r, class) } else { append_class(r, class) }
        } else {
            let mut tmp = Vec::new();
            append_folded_class(&mut tmp, class);
            clean_class(&mut tmp);
            if sign < 0 { append_negated_class(r, &tmp) } else { append_class(r, &tmp) }
        }
    }

    /// Go's `parseUnicodeClass`: `\pL`, `\p{Greek}`, `\P{^Lu}` at `s`.
    fn parse_unicode_class(&self, s: usize, r: &mut Vec<u32>) -> Res<Option<usize>> {
        if self.flags & UNICODE_GROUPS == 0
            || self.byte(s) != Some(b'\\')
            || !matches!(self.byte(s + 1), Some(b'p' | b'P'))
        {
            return Ok(None);
        }
        let mut sign = if self.byte(s + 1) == Some(b'P') { -1 } else { 1 };
        let (c, after_c) = self.next_rune(s + 2).unwrap_or((0xFFFD, s + 2));
        let (seq, name, next) = if c != u32::from(b'{') {
            (self.slice(s, after_c), self.slice(s + 2, after_c), after_c)
        } else {
            let Some(end) = self.rest(s).find('}').map(|i| s + i) else {
                return err(ErrorKind::InvalidCharRange, self.rest(s));
            };
            (self.slice(s, end + 1), self.slice(s + 3, end), end + 1)
        };
        let name = match name.strip_prefix('^') {
            Some(n) => {
                sign = -sign;
                n
            }
            None => name,
        };
        let Some(found) = unicode_table(name) else {
            return err(ErrorKind::InvalidCharRange, seq);
        };
        if found.sign < 0 {
            sign = -sign;
        }
        match found.fold {
            Some(fold) if self.flags & FOLD_CASE != 0 => {
                let mut tmp = Vec::new();
                append_table(&mut tmp, found.table.triples());
                append_table(&mut tmp, fold.triples());
                clean_class(&mut tmp);
                if sign > 0 { append_class(r, &tmp) } else { append_negated_class(r, &tmp) }
            }
            _ => {
                if sign > 0 {
                    append_table(r, found.table.triples())
                } else {
                    append_negated_table(r, found.table.triples())
                }
            }
        }
        Ok(Some(next))
    }

    /// Go's `parseClass`: the bracketed class at `t`.
    fn parse_class(&mut self, t: usize) -> Res<usize> {
        let mut pos = t + 1;
        self.num_regexp += 1;
        let mut class: Vec<u32> = Vec::new();
        let mut negated = false;
        if self.byte(pos) == Some(b'^') {
            negated = true;
            pos += 1;
            // Without ClassNL, a negated class does not match \n.
            if self.flags & CLASS_NL == 0 {
                class.extend_from_slice(&[0xA, 0xA]);
            }
        }
        let mut first = true;
        // ] and - are literals as the first character of a class.
        while self.byte(pos) != Some(b']') || first {
            if self.byte(pos) == Some(b'-')
                && self.flags & PERL_X == 0
                && !first
                && self.byte(pos + 1) != Some(b']')
            {
                let size = self.rest(pos + 1).chars().next().map_or(0, char::len_utf8);
                return err(ErrorKind::InvalidCharRange, self.slice(pos, pos + 1 + size));
            }
            first = false;

            if self.rest(pos).len() > 2
                && self.rest(pos).starts_with("[:")
                && let Some(next) = self.parse_named_class(pos, &mut class)?
            {
                pos = next;
                continue;
            }
            if let Some(next) = self.parse_unicode_class(pos, &mut class)? {
                pos = next;
                continue;
            }
            if let Some(next) = self.parse_perl_class_escape(pos, &mut class) {
                pos = next;
                continue;
            }

            let range_start = pos;
            let (lo, next) = self.parse_class_char(pos, t)?;
            pos = next;
            let mut hi = lo;
            if self.rest(pos).len() >= 2 && self.byte(pos) == Some(b'-') && self.byte(pos + 1) != Some(b']') {
                pos += 1;
                let (h, next) = self.parse_class_char(pos, t)?;
                pos = next;
                hi = h;
                if hi < lo {
                    return err(ErrorKind::InvalidCharRange, self.slice(range_start, pos));
                }
            }
            if self.flags & FOLD_CASE == 0 {
                append_range(&mut class, lo, hi);
            } else {
                append_folded_range(&mut class, lo, hi);
            }
        }
        pos += 1;
        clean_class(&mut class);
        if negated {
            negate_class(&mut class);
        }
        self.push(Regexp::new(Op::Class(class)))?;
        Ok(pos)
    }
}
