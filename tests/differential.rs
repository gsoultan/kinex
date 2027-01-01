// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! kinex against Go's regexp, which is the definition of correct here: the
//! same patterns must compile (or fail with the same message), and every
//! search must report the same match and the same groups.
//!
//! Patterns: every constant pattern gwaf compiles, every `@rx` pattern of the
//! OWASP Core Rule Set, and random patterns. Inputs: every string in gwaf's
//! tests and corpora, the CRS regression-test payloads, and random bytes,
//! invalid UTF-8 included.

mod common;

use common::oracle::{Compiled, Oracle, lines, read_quoted};
use common::show;
use kinex::Regex;

#[derive(Default)]
struct Tally {
    patterns: usize,
    searches: usize,
    failures: usize,
}

impl Tally {
    fn fail(&mut self, msg: String) {
        self.failures += 1;
        if self.failures <= 40 {
            eprintln!("{msg}");
        }
    }
}

fn check(o: &mut Oracle, t: &mut Tally, pat: &[u8], inputs: &[&[u8]], all_every: usize) {
    t.patterns += 1;
    let go = o.compile(pat);
    let ours = match std::str::from_utf8(pat) {
        Ok(p) => Regex::new(p),
        Err(_) => {
            // kinex takes patterns as &str; Go rejects invalid UTF-8 too.
            if !matches!(go, Compiled::Err(_)) {
                t.fail(format!("{}: Go compiled a pattern that is not UTF-8", show(pat)));
            }
            return;
        }
    };
    let re = match (go, ours) {
        (Compiled::Ok(n), Ok(re)) => {
            if re.captures_len() != n + 1 {
                t.fail(format!("{}: {} groups, Go has {}", show(pat), re.captures_len() - 1, n));
            }
            re
        }
        (Compiled::Err(g), Err(e)) => {
            if g != e.to_string() {
                t.fail(format!("{}: error {:?}, Go says {:?}", show(pat), e.to_string(), g));
            }
            return;
        }
        (Compiled::Ok(_), Err(e)) => return t.fail(format!("{}: kinex rejects ({e}), Go accepts", show(pat))),
        (Compiled::Err(g), Ok(_)) => return t.fail(format!("{}: kinex accepts, Go rejects ({g})", show(pat))),
    };
    let want = o.find_submatch(inputs);
    for (k, (input, w)) in inputs.iter().zip(want).enumerate() {
        t.searches += 1;
        let have = re.captures(input).map(|c| c.slots().to_vec());
        if have != w {
            t.fail(format!("{}.captures({}) = {have:?}, Go {w:?}", show(pat), show(input)));
            continue;
        }
        let span = re.find(input).map(|m| (Some(m.start), Some(m.end)));
        let wspan = w.as_ref().map(|v| (v[0], v[1]));
        if span != wspan {
            t.fail(format!("{}.find({}) = {span:?}, Go {wspan:?}", show(pat), show(input)));
        }
        if re.is_match(input) != w.is_some() {
            t.fail(format!("{}.is_match({}) disagrees with Go", show(pat), show(input)));
        }
        if all_every > 0 && k % all_every == 0 {
            let have: Vec<Vec<Option<usize>>> = re.find_iter(input).map(|m| vec![Some(m.start), Some(m.end)]).collect();
            let want: Vec<Vec<Option<usize>>> =
                o.find_all(input).into_iter().map(|g| g.into_iter().take(2).collect()).collect();
            if have != want {
                t.fail(format!("{}.find_iter({}) = {have:?}, Go {want:?}", show(pat), show(input)));
            }
            let tmpl: &[u8] = b"<$0|$1|${1}x|$$>";
            let have = re.replace_all(input, tmpl);
            let want = o.replace_all(input, tmpl);
            if have != want {
                t.fail(format!("{}.replace_all({}) = {}, Go {}", show(pat), show(input), show(&have), show(&want)));
            }
        }
    }
}

fn report(name: &str, t: &Tally) {
    eprintln!("{name}: {} patterns, {} searches, {} failures", t.patterns, t.searches, t.failures);
    assert_eq!(t.failures, 0, "{name}: {} differences from Go", t.failures);
}

fn inputs() -> Vec<Vec<u8>> {
    let mut v = read_quoted("tests/data/gwaf-inputs.txt");
    v.extend(lines("crs-inputs"));
    v
}

#[test]
fn gwaf_patterns() {
    let pats = read_quoted("tests/data/gwaf-patterns.txt");
    let ins = inputs();
    let refs: Vec<&[u8]> = ins.iter().map(Vec::as_slice).collect();
    let mut o = Oracle::start();
    let mut t = Tally::default();
    for p in &pats {
        check(&mut o, &mut t, p, &refs, 97);
    }
    report("gwaf patterns", &t);
}

#[test]
fn crs_patterns() {
    let pats = lines("crs-patterns");
    let ins = inputs();
    // Every CRS payload, and one in sixteen of the rest.
    let crs_start = read_quoted("tests/data/gwaf-inputs.txt").len();
    let refs: Vec<&[u8]> =
        ins.iter().enumerate().filter(|(i, _)| *i >= crs_start || i % 16 == 0).map(|(_, v)| v.as_slice()).collect();
    let mut o = Oracle::start();
    let mut t = Tally::default();
    for p in &pats {
        check(&mut o, &mut t, p, &refs, 211);
    }
    report("CRS patterns", &t);
}

/// A small deterministic generator (xorshift64*), so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[self.below(v.len())]
    }
}

/// A random pattern over a small alphabet, so that random inputs match it.
fn random_pattern(r: &mut Rng, depth: usize) -> String {
    const ATOMS: &[&str] = &[
        "a",
        "b",
        "c",
        "A",
        "é",
        "\u{212A}",
        "k",
        ".",
        "\\w",
        "\\W",
        "\\d",
        "\\s",
        "\\S",
        "[ab]",
        "[^a]",
        "[a-c]",
        "[[:alpha:]]",
        "\\pL",
        "\\p{Greek}",
        "\\PL",
        "^",
        "$",
        "\\b",
        "\\B",
        "\\A",
        "\\z",
        "\\x{FFFD}",
        "\\n",
        "(?i:k)",
        "(?i:sel)",
        "(?i:abc)",
        "(?i:ks)",
        "abc",
        "ka",
        "\\.",
        "[\\x00-\\x{10FFFF}]",
        "x*",
        "",
    ];
    const FLAGS: &[&str] = &["", "", "", "(?i)", "(?m)", "(?s)", "(?U)", "(?im)", "(?-s)"];
    if depth == 0 || r.below(3) == 0 {
        return r.pick(ATOMS).to_string();
    }
    let a = random_pattern(r, depth - 1);
    match r.below(10) {
        0 => format!("{a}{}", random_pattern(r, depth - 1)),
        1 => format!("{a}|{}", random_pattern(r, depth - 1)),
        2 => format!("({a})"),
        3 => format!("(?:{a})*"),
        4 => format!("({a})+?"),
        5 => format!("(?:{a})?"),
        6 => format!("(?:{a}){{{},{}}}", r.below(3), 2 + r.below(3)),
        7 => format!("{}{a}", r.pick(FLAGS)),
        8 => format!("(?P<n{}>{a})", r.below(9)),
        _ => format!("{a}{}{}", random_pattern(r, depth - 1), random_pattern(r, depth - 1)),
    }
}

fn random_input(r: &mut Rng) -> Vec<u8> {
    const PIECES: &[&[u8]] = &[
        b"a",
        b"b",
        b"c",
        b"A",
        b"k",
        b"K",
        "\u{212A}".as_bytes(),
        "é".as_bytes(),
        "λ".as_bytes(),
        b"\n",
        b" ",
        b"_",
        b"1",
        b"\xff",
        b"\xe2\x82",
        b"\xc3",
        b"\x80",
        "\u{FFFD}".as_bytes(),
        b".",
        "😀".as_bytes(),
        "\u{17F}".as_bytes(),
        b"S",
        b"s",
        b"abc",
        b"ABC",
        b"sEl",
        b"aBc",
    ];
    let n = r.below(9);
    let mut v = Vec::new();
    for _ in 0..n {
        v.extend_from_slice(PIECES[r.below(PIECES.len())]);
    }
    v
}

#[test]
fn random_patterns() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut o = Oracle::start();
    let mut t = Tally::default();
    for _ in 0..12000 {
        let p = random_pattern(&mut r, 4);
        let ins: Vec<Vec<u8>> = (0..24).map(|_| random_input(&mut r)).collect();
        let refs: Vec<&[u8]> = ins.iter().map(Vec::as_slice).collect();
        check(&mut o, &mut t, p.as_bytes(), &refs, 3);
    }
    report("random patterns", &t);
}

/// Patterns that are malformed in every way the parser can report, plus
/// near-misses that are legal: both sides must agree, message included.
#[test]
fn syntax_errors() {
    let cases: &[&str] = &[
        "",
        "(",
        ")",
        "a)",
        "(a",
        "[",
        "[a",
        "[]",
        "[]a]",
        "[^]",
        "a**",
        "a*?*",
        "a+*",
        "a??",
        "*",
        "+a",
        "?",
        "a{",
        "a{1",
        "a{1,",
        "a{1,2",
        "a{2,1}",
        "a{1001}",
        "a{1000}",
        "a{,5}",
        "a{01}",
        "(a{500}){3}",
        "(?i)*",
        "a(?i)*",
        "\\",
        "a\\",
        "\\C",
        "\\8",
        "\\1",
        "\\01",
        "\\0",
        "\\x",
        "\\x1",
        "\\xg1",
        "\\x{",
        "\\x{}",
        "\\x{110000}",
        "\\x{10FFFF}",
        "\\p",
        "\\p{",
        "\\p{Foo}",
        "\\pX",
        "\\p{^Greek}",
        "\\P{^L}",
        "\\pN",
        "[[:foo:]]",
        "[[:alpha:]",
        "[[:^alpha:]]",
        "[a-\\d]",
        "[z-a]",
        "[a-]",
        "[-a]",
        "(?P<>a)",
        "(?P<a-b>x)",
        "(?P<n>a)(?P<n>b)",
        "(?<n>a)",
        "(?P=n)",
        "(?",
        "(?)",
        "(?-)",
        "(?i-)",
        "(?i-i)",
        "(?x)",
        "(?#c)",
        "(?:",
        "(?i",
        "\\Qa*b\\E+",
        "\\Qab",
        "x{2}{3}",
        "(?U)a+?",
        "\\z\\Z",
        "a|*",
        "()",
        "(|)",
        "|",
        "||a",
        "[\\p{Greek}\\d]",
        "(?i)[\\W]",
        "(?i)\\W",
        "[^\\x00-\\x{10FFFF}]",
        "\\b*",
        "^*",
        "$+",
        "(?:(?:(?:a)))",
        "a{1000}{0}",
        "a{0}{1000}",
    ];
    let mut o = Oracle::start();
    let mut t = Tally::default();
    let ins: &[&[u8]] = &[b"", b"a", b"aa", b"ab*", b"\xce\xbb", b"x\n"];
    for c in cases {
        check(&mut o, &mut t, c.as_bytes(), ins, 1);
    }
    // Deep nesting: legal without captures, too deep with them.
    let deep = |open: &str, n: usize| format!("{}a{}", open.repeat(n), ")".repeat(n));
    for (open, n) in [("(?:", 5000), ("(", 999), ("(", 1001), ("(?:a|", 1500)] {
        check(&mut o, &mut t, deep(open, n).as_bytes(), ins, 0);
    }
    report("syntax", &t);
}

/// Case-insensitive literals around the two ASCII letters whose fold orbit
/// leaves ASCII: `k` (U+212A KELVIN SIGN) and `s` (U+017F LATIN SMALL LETTER
/// LONG S). A literal prefilter that folds only ASCII would miss them.
#[test]
fn folded_literals() {
    let pats = [
        r"(?i)\bselect\b",
        r"(?i)union\s+select",
        r"(?i)kelvin",
        r"(?i)xsk\d",
        r"x(?i:sks)y",
        r"(?i)abc\d+DEF",
        r"(?i)passwd",
        r"(?i)a.cmask",
        r"\w+(?i)TASK\d",
        r"(?i)(?:script|style)x",
    ];
    let ins: Vec<Vec<u8>> = [
        "SELECT",
        "ſelect",
        "ſELECT",
        "union  ſelect",
        "UNION\tSELECT",
        "\u{212A}elvin",
        "KELVIN",
        "x\u{17F}\u{212A}1",
        "xſ\u{212A}ſy",
        "XSKSY",
        "xsksy",
        "ABC12def",
        "aBc1dEf",
        "paſſwd",
        "PASSWD",
        "aXcma\u{17F}\u{212A}",
        "ab_TA\u{17F}\u{212A}9",
        "SCRIPTx",
        "\u{17F}tylex",
        "",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let refs: Vec<&[u8]> = ins.iter().map(Vec::as_slice).collect();
    let mut o = Oracle::start();
    let mut t = Tally::default();
    for p in pats {
        check(&mut o, &mut t, p.as_bytes(), &refs, 1);
    }
    report("folded literals", &t);
}
