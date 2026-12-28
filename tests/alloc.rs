// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Once a cache has seen its workload, a search allocates nothing: not for
//! the DFA, the Pike VM, the prefilter or the groups. Counted with a global
//! allocator, so anything that reaches the heap is caught, however indirect.
//!
//! This file holds a single test on purpose: the counter is process-wide,
//! and a second test running beside it would be counted too.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::oracle::read_quoted;
use kinex::{Fuel, Regex, RegexBuilder};

struct Counting;

static ON: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ON.load(Ordering::Relaxed) {
            COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if ON.load(Ordering::Relaxed) {
            COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Runs every search the API offers over every input, so the cache reaches
/// the size this workload needs.
fn pass(re: &Regex, cache: &mut kinex::Cache, inputs: &[Vec<u8>], slots: &mut [Option<usize>]) -> usize {
    let mut hits = 0;
    for h in inputs {
        let mut fuel = Fuel::unlimited();
        hits += usize::from(re.is_match_with(cache, h, &mut fuel).unwrap_or(false));
        if let Ok(Some(m)) = re.find_with(cache, h, &mut fuel) {
            hits += m.end - m.start;
            // Walk the rest of the matches, as gwaf does for every target.
            let mut at = m.end.max(m.start + 1);
            while at <= h.len() {
                match re.find_at_with(cache, h, at, &mut fuel) {
                    Ok(Some(n)) => at = n.end.max(n.start + 1),
                    _ => break,
                }
            }
        }
        hits += usize::from(re.captures_read_with(cache, h, 0, slots, &mut fuel).unwrap_or(false));
        // A starved budget must not allocate either.
        let _ = re.find_with(cache, h, &mut Fuel::new(7));
    }
    hits
}

#[test]
fn searches_do_not_allocate_after_warm_up() {
    let mut inputs = read_quoted("tests/data/gwaf-inputs.txt");
    inputs.truncate(4000);
    // Inputs the corpus lacks: long, invalid UTF-8, and pathological.
    inputs.push(b"a".repeat(100_000));
    inputs.push((0..=255u8).cycle().take(70_000).collect());
    inputs.push("é union\u{2028} select ".repeat(3000).into_bytes());

    let mut patterns: Vec<String> =
        read_quoted("tests/data/gwaf-patterns.txt").into_iter().filter_map(|p| String::from_utf8(p).ok()).collect();
    patterns.extend(
        [r"(a|aa)*b", r"(?:x+x+)+y", r"\b\w+\b", r"(?m)^\s*$", r"[\x{80}-\x{10FFFF}]+", r"(\d+)-(\d+)"]
            .map(String::from),
    );

    let mut regexes = Vec::new();
    for p in &patterns {
        let Ok(re) = Regex::new(p) else { continue };
        regexes.push(re.clone());
        // A small DFA cache, so resets happen during the measured pass too.
        if let Ok(small) = RegexBuilder::new(p).dfa_cache_limit(16 * 1024).build() {
            regexes.push(small);
        }
        if let Ok(longest) = RegexBuilder::new(p).longest(true).build() {
            regexes.push(longest);
        }
    }

    let mut failures = Vec::new();
    for re in &regexes {
        let mut cache = re.create_cache();
        let mut slots = vec![None; 2 * re.captures_len()];
        let warm = pass(re, &mut cache, &inputs, &mut slots) + pass(re, &mut cache, &inputs, &mut slots);
        COUNT.store(0, Ordering::SeqCst);
        ON.store(true, Ordering::SeqCst);
        let measured = pass(re, &mut cache, &inputs, &mut slots);
        ON.store(false, Ordering::SeqCst);
        let n = COUNT.load(Ordering::SeqCst);
        assert_eq!(warm, 2 * measured, "{}: results changed between passes", re.as_str());
        if n != 0 {
            failures.push(format!("{}: {n} allocations", re.as_str()));
        }
    }
    assert!(failures.is_empty(), "{} of {} regexes allocated:\n{}", failures.len(), regexes.len(), failures.join("\n"));
    eprintln!("{} regexes x {} inputs: no allocation after warm-up", regexes.len(), inputs.len());
}
