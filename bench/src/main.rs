// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! `kinex-bench PATTERNS INPUTS [GO.tsv]`
//!
//! For every pattern, the time to find the leftmost match in each input in
//! turn, as a WAF does for every rule over every target: kinex with a warm
//! cache, and the regex crate. With Go's timings from `oracle bench` (same
//! patterns, same inputs, `FindIndex`), prints the speed-up per pattern and
//! its median, and every pattern where kinex is not faster than Go.

use std::collections::HashMap;
use std::hint::black_box;
use std::time::{Duration, Instant};

use kinex::{Fuel, Regex};

mod quote;
use quote::unquote;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, pats, ins, rest @ ..] = args.as_slice() else {
        eprintln!("usage: kinex-bench PATTERNS INPUTS [GO.tsv]");
        std::process::exit(2);
    };
    let patterns = read_quoted(pats);
    let inputs = read_quoted(ins);
    let go: HashMap<Vec<u8>, f64> = rest.first().map(|f| read_go(f)).unwrap_or_default();
    let bytes: usize = inputs.iter().map(Vec::len).sum();
    eprintln!("{} patterns, {} inputs, {} bytes", patterns.len(), inputs.len(), bytes);

    let mut rows = Vec::new();
    for p in &patterns {
        let Ok(text) = std::str::from_utf8(p) else { continue };
        let Ok(re) = Regex::new(text) else { continue };
        let mut cache = re.create_cache();
        let kx = time(|| {
            let mut n = 0usize;
            for h in &inputs {
                if let Ok(Some(m)) = re.find_with(&mut cache, h, &mut Fuel::unlimited()) {
                    n += m.end;
                }
            }
            n
        });
        let rx = regex::bytes::Regex::new(text).ok().map(|r| {
            time(|| {
                let mut n = 0usize;
                for h in &inputs {
                    if let Some(m) = r.find(h) {
                        n += m.end();
                    }
                }
                n
            })
        });
        rows.push((text.to_string(), kx, rx, go.get(p).copied()));
    }

    let mut speedups: Vec<f64> = rows.iter().filter_map(|(_, kx, _, go)| go.map(|g| g / kx)).collect();
    let mut vs_regex: Vec<f64> = rows.iter().filter_map(|(_, kx, rx, _)| rx.map(|r| r / kx)).collect();
    println!("| pattern | kinex µs | regex µs | Go µs | vs Go |");
    println!("| :--- | ---: | ---: | ---: | ---: |");
    for (p, kx, rx, g) in &rows {
        let short: String = p.chars().take(60).collect::<String>().replace('|', "\\|").replace('`', "'");
        let fmt = |v: Option<f64>| v.map_or("–".to_string(), |v| format!("{:.1}", v / 1e3));
        let ratio = g.map_or("–".to_string(), |g| format!("{:.1}x", g / kx));
        println!("| `{short}` | {:.1} | {} | {} | {ratio} |", kx / 1e3, fmt(*rx), fmt(*g));
    }
    println!();
    if !speedups.is_empty() {
        speedups.sort_by(f64::total_cmp);
        let med = speedups[speedups.len() / 2];
        let geo = (speedups.iter().map(|s| s.ln()).sum::<f64>() / speedups.len() as f64).exp();
        let slower = speedups.iter().filter(|&&s| s < 1.0).count();
        println!(
            "vs Go regexp: median {med:.1}x, geometric mean {geo:.1}x, min {:.1}x, max {:.1}x, {slower} of {} slower",
            speedups[0],
            speedups[speedups.len() - 1],
            speedups.len()
        );
    }
    if !vs_regex.is_empty() {
        vs_regex.sort_by(f64::total_cmp);
        println!(
            "vs regex crate: median {:.2}x, min {:.2}x, max {:.2}x ({} patterns it compiles)",
            vs_regex[vs_regex.len() / 2],
            vs_regex[0],
            vs_regex[vs_regex.len() - 1],
            vs_regex.len()
        );
    }
    // The same rules as one set: which rules match each input, in one scan,
    // against what a WAF does without one: every rule over each input in
    // turn (`is_match`, each rule with its own warm cache).
    let texts: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    if let Ok(set) = kinex::RegexSet::new(&texts) {
        let mut cache = set.create_cache();
        let mut out = set.empty_matches();
        let st = time(|| {
            let mut n = 0usize;
            for h in &inputs {
                if set.matches_with(&mut cache, h, &mut Fuel::unlimited(), &mut out).is_ok() {
                    n += usize::from(out.matched_any());
                }
            }
            n
        });
        let rules: Vec<Regex> = texts.iter().filter_map(|t| Regex::new(t).ok()).collect();
        let mut caches: Vec<_> = rules.iter().map(Regex::create_cache).collect();
        let each = time(|| {
            let mut n = 0usize;
            for h in &inputs {
                for (re, c) in rules.iter().zip(caches.iter_mut()) {
                    n += usize::from(re.is_match_with(c, h, &mut Fuel::unlimited()) == Ok(true));
                }
            }
            n
        });
        println!(
            "as one RegexSet ({} rules): {:.1} ms, against {:.1} ms running each rule over each input ({:.1}x)",
            texts.len(),
            st / 1e6,
            each / 1e6,
            each / st
        );
        let go: f64 = rows.iter().filter_map(|r| r.3).sum();
        if go > 0.0 {
            println!("RegexSet against Go finding with each rule: {:.1}x", go / st);
        }
    }
    let total_kx: f64 = rows.iter().map(|r| r.1).sum();
    let total_go: f64 = rows.iter().filter_map(|r| r.3).sum();
    if total_go > 0.0 {
        println!(
            "all patterns, all inputs: kinex {:.1} ms, Go {:.1} ms, {:.1}x",
            total_kx / 1e6,
            total_go / 1e6,
            total_go / total_kx
        );
    }
}

/// Nanoseconds for one call of `f`: the best of five runs of at least 60 ms.
fn time(mut f: impl FnMut() -> usize) -> f64 {
    black_box(f());
    let mut best = f64::MAX;
    for _ in 0..5 {
        let mut iters = 0u32;
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(60) || iters == 0 {
            black_box(f());
            iters += 1;
        }
        best = best.min(t.elapsed().as_nanos() as f64 / f64::from(iters));
    }
    best
}

fn read_go(path: &str) -> HashMap<Vec<u8>, f64> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let (p, ns) = l.rsplit_once('\t')?;
            Some((unquote(p)?, ns.parse().ok()?))
        })
        .collect()
}

fn read_quoted(path: &str) -> Vec<Vec<u8>> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines().filter_map(unquote).collect()
}
