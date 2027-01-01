// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! The promises a WAF leans on when the input is hostile: work is linear and
//! metered, memory is capped, nothing panics, and nothing blocks another
//! thread.

use std::time::{Duration, Instant};

use kinex::{Fuel, OutOfFuel, Regex, RegexBuilder};

/// Patterns that make a backtracking engine exponential or quadratic.
const EVIL: &[(&str, u8)] = &[
    (r"(a|aa)*b", b'a'),
    (r"(?:a+)+b", b'a'),
    (r"(x+x+)+y", b'x'),
    (r"(\w+\s?)*$!", b'w'),
    (r"(.*a){12}", b'a'),
    (r"^(a|a?)+$!", b'a'),
    (r"(?:(?:(?:a*)*)*)*c", b'a'),
    (r"[\s\S]*?[\s\S]*?[\s\S]*?z", b'q'),
    (r"(a{1,20}){1,20}x", b'a'),
];

#[test]
fn hostile_input_is_linear() {
    for &(pat, fill) in EVIL {
        let re = Regex::new(pat).unwrap();
        let mut times = Vec::new();
        for n in [16_384usize, 65_536, 262_144] {
            let hay = vec![fill; n];
            let mut cache = re.create_cache();
            let mut slots = vec![None; 2 * re.captures_len()];
            let t = Instant::now();
            let _ = re.captures_read_with(&mut cache, &hay, 0, &mut slots, &mut Fuel::unlimited());
            let _ = re.find_with(&mut cache, &hay, &mut Fuel::unlimited());
            times.push(t.elapsed());
        }
        // 16x the input may cost at most ~48x the time (generous for noise);
        // a quadratic engine would take 256x.
        let ratio = times[2].as_secs_f64() / times[0].as_secs_f64().max(1e-6);
        assert!(ratio < 48.0 || times[2] < Duration::from_millis(20), "{pat}: {times:?} grows faster than linear");
        assert!(times[2] < Duration::from_secs(2), "{pat}: 256 KiB took {:?}", times[2]);
    }
}

#[test]
fn fuel_bounds_every_search() {
    for &(pat, fill) in EVIL {
        let re = Regex::new(pat).unwrap();
        let hay = vec![fill; 100_000];
        let mut cache = re.create_cache();
        let mut slots = vec![None; 2 * re.captures_len()];
        // What a full search costs...
        let mut full = Fuel::unlimited();
        let want = re.captures_read_with(&mut cache, &hay, 0, &mut slots, &mut full).unwrap();
        let cost = u64::MAX - full.remaining();
        assert!(cost > 0, "{pat}: a search over 100 KB burned no fuel");
        // ...is proportional to the input and the program, never more.
        assert!(cost < 200 * hay.len() as u64 * (pat.len() as u64 + 4), "{pat}: cost {cost} is not linear");
        // A budget short of it stops the search, and it says so.
        for budget in [0, 1, 100, cost / 2, cost.saturating_sub(1)] {
            let mut fresh = re.create_cache();
            let mut fuel = Fuel::new(budget);
            let got = re.captures_read_with(&mut fresh, &hay, 0, &mut slots, &mut fuel);
            match got {
                Err(OutOfFuel) => assert_eq!(fuel.remaining(), 0),
                // A warm-cache run can be cheaper than the cold one measured.
                Ok(found) => assert_eq!(found, want, "{pat}: budget {budget} changed the answer"),
            }
        }
        // Enough fuel gives the same answer as unlimited fuel.
        let mut fresh = re.create_cache();
        assert_eq!(re.captures_read_with(&mut fresh, &hay, 0, &mut slots, &mut Fuel::new(cost)), Ok(want), "{pat}");
    }
}

#[test]
fn fuel_is_shared_across_searches() {
    let re = Regex::new(r"(?i)union\s+select").unwrap();
    let mut cache = re.create_cache();
    let hay = vec![b'u'; 10_000];
    let mut fuel = Fuel::new(25_000);
    let mut runs = 0;
    while re.find_with(&mut cache, &hay, &mut fuel).is_ok() {
        runs += 1;
        assert!(runs < 10, "one budget paid for {runs} searches of 10 KB");
    }
    assert_eq!(fuel.remaining(), 0);
}

#[test]
fn dfa_cache_is_capped() {
    // A pattern whose DFA has 2^20 states: the cache must give up or reset
    // instead of growing, and the answer must not change.
    let pat = r"[01]*1[01]{20}$";
    let limit = 64 * 1024;
    let re = RegexBuilder::new(pat).dfa_cache_limit(limit).build().unwrap();
    // Uncapped, the same scan holds far more: the cap is what bounds it.
    let big = RegexBuilder::new(pat).dfa_cache_limit(1 << 30).build().unwrap();
    let mut big_cache = big.create_cache();
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let hay: Vec<u8> = (0..200_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b'0' + (x & 1) as u8
        })
        .collect();
    let mut cache = re.create_cache();
    let got = re.find_with(&mut cache, &hay, &mut Fuel::unlimited()).unwrap();
    assert_eq!(big.find_with(&mut big_cache, &hay, &mut Fuel::unlimited()).unwrap(), got);
    assert!(big_cache.heap_bytes() > 16 * limit, "uncapped cache holds only {} bytes", big_cache.heap_bytes());
    // Leftmost-first: `[01]*` starts at 0 and runs to the end.
    let want = (hay[hay.len() - 21] == b'1').then_some(0..hay.len());
    assert_eq!(got.map(|m| m.range()), want);
    assert!(
        cache.heap_bytes() <= 4 * limit + 64 * 1024,
        "cache holds {} bytes for a {limit}-byte limit",
        cache.heap_bytes()
    );
}

/// xorshift, so a failure reproduces.
fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

#[test]
fn arbitrary_patterns_and_inputs_never_panic() {
    const ALPHABET: &[u8] = b"()[]{}|*+?.^$\\-,:=!<>PpQEdDwWsSbBAzxX0123456789aAzZ_ iImMsSuU#\n\x00\xff\xc3\xa9";
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut compiled = 0;
    for _ in 0..200_000 {
        let n = (rng(&mut seed) % 24) as usize;
        let bytes: Vec<u8> = (0..n).map(|_| ALPHABET[(rng(&mut seed) % ALPHABET.len() as u64) as usize]).collect();
        let pat = String::from_utf8_lossy(&bytes);
        let Ok(re) = Regex::new(&pat) else { continue };
        compiled += 1;
        let hay: Vec<u8> = (0..(rng(&mut seed) % 40)).map(|_| (rng(&mut seed) % 256) as u8).collect();
        let _ = re.captures(&hay);
        let _ = re.find_iter(&hay).count();
        let _ = re.replace_all(&hay, b"$1${x}$$");
        let at = (rng(&mut seed) as usize) % (hay.len() + 2);
        let _ = re.find_at(&hay, at);
    }
    assert!(compiled > 20_000, "only {compiled} random patterns compiled; the generator is too strict");
}

#[test]
fn oversized_patterns_are_rejected_not_built() {
    for pat in [r"((((((((((a{100}){100}){100}){100}){100}){100}){100}){100}){100}){100})", r"\pL{1000}{1000}"] {
        let t = Instant::now();
        assert!(Regex::new(pat).is_err(), "{pat} compiled");
        assert!(t.elapsed() < Duration::from_secs(1), "{pat} took {:?} to reject", t.elapsed());
    }
    assert!(RegexBuilder::new(r"\w{1000}").size_limit(500).build().is_err());
}

#[test]
fn one_regex_many_threads() {
    let re = Regex::new(r"(?i)\b(select|union|insert)\b\s+\w+").unwrap();
    let hay = b"x union all; then SELECT password from users".repeat(100);
    let want = re.find_iter(&hay).count();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let mut cache = re.create_cache();
                for _ in 0..200 {
                    assert_eq!(re.find_iter(&hay).count(), want);
                    assert!(re.is_match_with(&mut cache, &hay, &mut Fuel::unlimited()).unwrap());
                }
            });
        }
    });
}

/// Group extraction on a short match runs the bounded backtracker. However
/// the program branches, its memory stays under its caps (32 KiB of bits,
/// 16Ki pending branches), its answer is the Pike VM's, and fuel bounds it
/// like every other search.
#[test]
fn backtracker_is_bounded() {
    let pats = [
        r"((a|a|a|a)*)*(b)",
        r"(?:(a*)*)*(a*)(a*)b",
        r"((?:a|aa|aaa|aaaa)+)+(x|b)",
        r"(\w*)(\w*)(\w*)(\w*)(\w*)(b)\b",
        r"((?:[\s\S]*?)*?)(b)",
    ];
    for pat in pats {
        let re = Regex::new(pat).unwrap();
        let pike = RegexBuilder::new(pat).dfa_cache_limit(0).build().unwrap();
        for n in [1usize, 16, 100, 400, 2000] {
            let mut hay = vec![b'a'; n];
            hay.push(b'b');
            let mut cache = re.create_cache();
            let mut slots = vec![None; 2 * re.captures_len()];
            let mut full = Fuel::unlimited();
            assert!(re.captures_read_with(&mut cache, &hay, 0, &mut slots, &mut full).unwrap(), "{pat} {n}");
            let mut want = vec![None; 2 * re.captures_len()];
            let mut pcache = pike.create_cache();
            assert!(pike.captures_read_with(&mut pcache, &hay, 0, &mut want, &mut Fuel::unlimited()).unwrap());
            assert_eq!(slots, want, "{pat} over {n} bytes: backtracker and Pike VM disagree");
            assert!(
                cache.heap_bytes() <= 4 * kinex::DEFAULT_DFA_CACHE_LIMIT + 256 * 1024,
                "{pat}: {}",
                cache.heap_bytes()
            );
            let cost = u64::MAX - full.remaining();
            for budget in [0, 1, cost / 3, cost.saturating_sub(1)] {
                let mut fresh = re.create_cache();
                let mut fuel = Fuel::new(budget);
                match re.captures_read_with(&mut fresh, &hay, 0, &mut slots, &mut fuel) {
                    Err(OutOfFuel) => assert_eq!(fuel.remaining(), 0),
                    Ok(found) => {
                        assert!(found, "{pat}: budget {budget} changed the answer");
                        assert_eq!(slots, want, "{pat}: budget {budget} changed the groups");
                    }
                }
            }
        }
    }
}
