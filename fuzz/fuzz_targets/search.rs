// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Coverage-guided fuzzing of every search path. The input is split into
//! two patterns and a haystack. Nothing may panic, hang or allocate without
//! bound, and the engines must agree with each other: the DFA with the Pike
//! VM (through a tiny DFA cache that forces the fallback), a fuel-limited
//! search with an unlimited one, and a set with its patterns one by one.
//! Agreement with Go itself is checked by `tests/differential.rs`.
#![no_main]

use kinex::{Fuel, Regex, RegexBuilder, RegexSet};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(3, |&b| b == 0xFE);
    let (Some(p1), Some(p2), Some(hay)) = (parts.next(), parts.next(), parts.next()) else { return };
    if p1.len() > 200 || p2.len() > 200 {
        return;
    }
    let p1 = String::from_utf8_lossy(p1);
    let p2 = String::from_utf8_lossy(p2);
    let Ok(re) = Regex::new(&p1) else { return };

    let found = re.find(hay);
    let caps = re.captures(hay);
    assert_eq!(re.is_match(hay), found.is_some());
    assert_eq!(caps.as_ref().and_then(|c| c.get(0)), found);
    if let Some(m) = found {
        assert!(m.start <= m.end && m.end <= hay.len());
    }
    let all: Vec<_> = re.find_iter(hay).take(10_000).collect();
    assert_eq!(all.first().copied(), found);
    assert!(all.windows(2).all(|w| w[0].end <= w[1].start));
    let _ = re.replace_all(hay, b"<$0|$1|${name}>");

    // A DFA cache too small to hold anything: the Pike VM answers alone.
    let pike = RegexBuilder::new(&p1).dfa_cache_limit(0).build().expect("compiled once already");
    assert_eq!(pike.find(hay), found, "DFA and Pike VM disagree");
    assert_eq!(pike.captures(hay).map(|c| c.slots().to_vec()), caps.as_ref().map(|c| c.slots().to_vec()));

    // Fuel: a budget either suffices and changes nothing, or is reported.
    for budget in [0, 3, 64, 4096] {
        let mut cache = re.create_cache();
        let mut fuel = Fuel::new(budget);
        if let Ok(r) = re.find_with(&mut cache, hay, &mut fuel) {
            assert_eq!(r, found, "budget {budget} changed the answer");
        }
    }

    // Leftmost-longest finds a match wherever leftmost-first does.
    let longest = RegexBuilder::new(&p1).longest(true).build().expect("compiled once already");
    let lf = longest.find(hay);
    assert_eq!(lf.is_some(), found.is_some());
    if let (Some(l), Some(f)) = (lf, found) {
        assert_eq!(l.start, f.start);
        assert!(l.end >= f.end);
    }

    // A set answers what its patterns answer one by one.
    if let Ok(re2) = Regex::new(&p2) {
        let set = RegexSet::new([p1.as_ref(), p2.as_ref()]).expect("both compile");
        let m = set.matches(hay);
        assert_eq!(m.matched(0), found.is_some());
        assert_eq!(m.matched(1), re2.is_match(hay));
    }
});
