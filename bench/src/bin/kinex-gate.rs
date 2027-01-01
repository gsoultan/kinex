// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! The benchmark regression gate CI runs on every pull request.
//!
//! `kinex-gate time PATTERNS... -- INPUTS OUT.tsv` times every pattern over
//! every input and writes one line per pattern. `kinex-gate compare
//! BASE.tsv,... HEAD.tsv,...` takes the best time each side got for each
//! pattern and fails when head is slower than base: by more than 5% in the
//! geometric mean, or by more than half on any one pattern.
//!
//! CI builds this same file against the pull request's base as well as its
//! head, so both sides are measured by one harness on one machine, in
//! alternating runs so that drift in the machine's speed falls on both. It
//! uses only the API kinex has had since 0.1.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::{Duration, Instant};

use kinex::{Fuel, Regex};

#[path = "../quote.rs"]
mod quote;

const MAX_MEAN: f64 = 1.05;
const MAX_ONE: f64 = 1.5;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("time") => time_all(&args[1..]),
        Some("compare") if args.len() == 3 => compare(&args[1], &args[2]),
        _ => Err("usage: kinex-gate time PATTERNS... -- INPUTS OUT.tsv | compare BASE.tsv,... HEAD.tsv,...".into()),
    };
    if let Err(e) = code {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn read_quoted(path: &str) -> Result<Vec<Vec<u8>>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(text.lines().filter_map(quote::unquote).collect())
}

fn time_all(args: &[String]) -> Result<(), String> {
    let sep = args.iter().position(|a| a == "--").ok_or("missing --")?;
    let [inputs, out] = &args[sep + 1..] else { return Err("want INPUTS OUT.tsv after --".into()) };
    let inputs = read_quoted(inputs)?;
    let mut lines = String::new();
    let mut n = 0;
    for file in &args[..sep] {
        for p in read_quoted(file)? {
            let Ok(text) = String::from_utf8(p) else { continue };
            let Ok(re) = Regex::new(&text) else { continue };
            let mut cache = re.create_cache();
            let ns = best_of(|| {
                let mut found = 0usize;
                for h in &inputs {
                    if let Ok(Some(m)) = re.find_with(&mut cache, h, &mut Fuel::unlimited()) {
                        found += m.end;
                    }
                }
                found
            });
            let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
            lines.push_str(&format!("{hex}\t{ns:.0}\n"));
            n += 1;
        }
    }
    std::fs::write(out, lines).map_err(|e| format!("{out}: {e}"))?;
    eprintln!("timed {n} patterns over {} inputs", inputs.len());
    Ok(())
}

/// Nanoseconds for one call of `f`: the best of three runs of at least 20 ms.
fn best_of(mut f: impl FnMut() -> usize) -> f64 {
    black_box(f());
    let mut best = f64::MAX;
    for _ in 0..3 {
        let mut iters = 0u32;
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(20) || iters == 0 {
            black_box(f());
            iters += 1;
        }
        best = best.min(t.elapsed().as_nanos() as f64 / f64::from(iters));
    }
    best
}

/// The best time for each pattern over several runs.
fn best(files: &str) -> Result<BTreeMap<String, f64>, String> {
    let mut out: BTreeMap<String, f64> = BTreeMap::new();
    for f in files.split(',') {
        let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
        for l in text.lines() {
            let (p, ns) = l.split_once('\t').ok_or_else(|| format!("{f}: bad line {l}"))?;
            let ns: f64 = ns.parse().map_err(|e| format!("{f}: {e}"))?;
            let e = out.entry(p.to_string()).or_insert(ns);
            *e = e.min(ns);
        }
    }
    Ok(out)
}

fn compare(base: &str, head: &str) -> Result<(), String> {
    let (base, head) = (best(base)?, best(head)?);
    let mut ratios: Vec<(f64, &str, f64, f64)> =
        head.iter().filter_map(|(p, &h)| base.get(p).map(|&b| (h / b.max(1.0), p.as_str(), b, h))).collect();
    if ratios.len() < head.len().min(base.len()) / 2 || ratios.is_empty() {
        return Err(format!("only {} patterns are on both sides; nothing to compare", ratios.len()));
    }
    ratios.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mean = (ratios.iter().map(|r| r.0.ln()).sum::<f64>() / ratios.len() as f64).exp();
    let show = |hex: &str| -> String {
        let b: Vec<u8> =
            (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
        String::from_utf8_lossy(&b).chars().take(70).collect()
    };
    println!("{} patterns: head/base geometric mean {mean:.3} (fails above {MAX_MEAN})", ratios.len());
    println!("slowest changes (head/base, base µs, head µs):");
    for (r, p, b, h) in ratios.iter().take(10) {
        println!("  {r:.2}  {:>10.1} {:>10.1}  {}", b / 1e3, h / 1e3, show(p));
    }
    let worst: Vec<_> = ratios.iter().filter(|r| r.0 > MAX_ONE).collect();
    if mean > MAX_MEAN || !worst.is_empty() {
        return Err(format!(
            "regression: geometric mean {mean:.3}, {} patterns more than {MAX_ONE}x slower",
            worst.len()
        ));
    }
    println!("no regression");
    Ok(())
}
