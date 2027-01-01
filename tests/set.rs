// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! A set answers exactly what its patterns answer one by one (which the
//! differential suite checks against Go), on gwaf's and the CRS's rules and
//! on random sets, with the DFA, with a DFA cache small enough to reset and
//! give up, and under a fuel budget.

mod common;

use common::oracle::{lines, read_quoted};
use kinex::{Fuel, OutOfFuel, Regex, RegexSet, RegexSetBuilder};

fn strings(v: Vec<Vec<u8>>) -> Vec<String> {
    v.into_iter().filter_map(|p| String::from_utf8(p).ok()).filter(|p| Regex::new(p).is_ok()).collect()
}

fn agree(name: &str, pats: &[String], inputs: &[Vec<u8>]) {
    let each: Vec<Regex> = pats.iter().map(|p| Regex::new(p).unwrap()).collect();
    for limit in [kinex::DEFAULT_SET_DFA_CACHE_LIMIT, 64 << 10, 4 << 10] {
        let set = RegexSetBuilder::new(pats).dfa_cache_limit(limit).build().unwrap();
        let mut cache = set.create_cache();
        let mut out = set.empty_matches();
        let mut bad = 0;
        for h in inputs {
            set.matches_with(&mut cache, h, &mut Fuel::unlimited(), &mut out).unwrap();
            for (i, re) in each.iter().enumerate() {
                if out.matched(i) != re.is_match(h) {
                    bad += 1;
                    if bad < 20 {
                        eprintln!(
                            "{name} (limit {limit}): pattern {i} {:?} on {:?}",
                            re.as_str(),
                            String::from_utf8_lossy(h)
                        );
                    }
                }
            }
        }
        assert_eq!(bad, 0, "{name}: {bad} disagreements with the patterns searched one by one");
    }
}

#[test]
fn gwaf_rules_as_a_set() {
    let pats = strings(read_quoted("tests/data/gwaf-patterns.txt"));
    let mut inputs = read_quoted("tests/data/gwaf-inputs.txt");
    inputs.extend(lines("crs-inputs"));
    agree("gwaf", &pats, &inputs);
}

#[test]
fn crs_rules_as_a_set() {
    let pats = strings(lines("crs-patterns"));
    let inputs = lines("crs-inputs");
    agree("crs", &pats, &inputs);
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[(self.next() % v.len() as u64) as usize]
    }
}

#[test]
fn random_sets() {
    const ATOMS: &[&str] = &[
        "a",
        "b",
        "ab",
        "(?i)ks",
        r"\bx",
        r"x\b",
        "^a",
        "b$",
        "(?m)^b",
        r"\d+",
        "[^a]",
        ".",
        "a*",
        "",
        r"\Bb",
        "(?i)\u{212A}",
        "é",
        r"\x{FFFD}",
        "(a|b)c",
        "c+?",
    ];
    const BYTES: &[&[u8]] =
        &[b"a", b"b", b"c", b"x", b" ", b"\n", b"1", b"K", b"\xff", "é".as_bytes(), "\u{212A}".as_bytes()];
    let mut r = Rng(0x2545_F491_4F6C_DD1D);
    for round in 0..3000 {
        let n = 1 + (r.next() % 6) as usize;
        let pats: Vec<String> = (0..n).map(|_| format!("{}{}", r.pick(ATOMS), r.pick(ATOMS))).collect();
        let inputs: Vec<Vec<u8>> = (0..12)
            .map(|_| (0..r.next() % 8).flat_map(|_| BYTES[(r.next() % BYTES.len() as u64) as usize].to_vec()).collect())
            .collect();
        let pats: Vec<String> = pats.into_iter().filter(|p| Regex::new(p).is_ok()).collect();
        agree(&format!("round {round}"), &pats, &inputs);
    }
}

#[test]
fn set_basics() {
    let set = RegexSet::new(["foo", "bar", "[", "x"]);
    assert!(set.is_err(), "a bad pattern fails the set");
    let set = RegexSet::new(Vec::<&str>::new()).unwrap();
    assert!(set.is_empty());
    assert!(!set.is_match(b"anything"));
    let set = RegexSet::new(["a", "b"]).unwrap();
    assert_eq!(set.matches(b"xbx").iter().collect::<Vec<_>>(), [1]);
    assert_eq!(set.len(), 2);
    // Fuel: a starved scan says so.
    let mut cache = set.create_cache();
    let mut out = set.empty_matches();
    let hay = vec![b'z'; 10_000];
    assert_eq!(set.matches_with(&mut cache, &hay, &mut Fuel::new(100), &mut out), Err(OutOfFuel));
    // More than 64 patterns.
    let many: Vec<String> = (0..150).map(|i| format!("p{i}q")).collect();
    let set = RegexSet::new(&many).unwrap();
    let m = set.matches(b"..p7q..p149q..p64q");
    assert_eq!(m.iter().collect::<Vec<_>>(), [7, 64, 149]);
}

/// A set whose DFA never settles (the CRS's 274 rules: hundreds of units of
/// work per byte building states) must not cost much more than running each
/// rule: the cache notices and searches rule by rule. Measured in fuel, so
/// the test is exact and does not depend on the machine. A set whose DFA
/// does settle (gwaf's rules) must keep using it and cost less.
#[test]
fn a_set_costs_no_more_than_its_rules() {
    let cost = |pats: &[String], inputs: &[Vec<u8>]| {
        let set = RegexSet::new(pats).unwrap();
        let rules: Vec<Regex> = pats.iter().map(|p| Regex::new(p).unwrap()).collect();
        let mut sc = set.create_cache();
        let mut out = set.empty_matches();
        let mut caches: Vec<_> = rules.iter().map(Regex::create_cache).collect();
        let (mut set_fuel, mut each_fuel) = (Fuel::unlimited(), Fuel::unlimited());
        for _ in 0..3 {
            for h in inputs {
                set.matches_with(&mut sc, h, &mut set_fuel, &mut out).unwrap();
                for (re, c) in rules.iter().zip(caches.iter_mut()) {
                    re.is_match_with(c, h, &mut each_fuel).unwrap();
                }
            }
        }
        (u64::MAX - set_fuel.remaining(), u64::MAX - each_fuel.remaining())
    };
    let (set, each) = cost(&strings(lines("crs-patterns")), &lines("crs-inputs"));
    assert!(set < 2 * each, "CRS as a set spent {set} fuel, rule by rule {each}");
    let mut gwaf = read_quoted("tests/data/gwaf-inputs.txt");
    gwaf.truncate(5000);
    let (set, each) = cost(&strings(read_quoted("tests/data/gwaf-patterns.txt")), &gwaf);
    assert!(set < each, "gwaf's rules as a set spent {set} fuel, rule by rule {each}");
}
