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

/// Go's `strconv.Unquote` for a double-quoted literal.
fn unquote(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes().strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let hex = |s: &[u8]| u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok();
    while let Some(&c) = b.get(i) {
        i += 1;
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let e = *b.get(i)?;
        i += 1;
        let simple = match e {
            b'a' => Some(7),
            b'b' => Some(8),
            b'f' => Some(12),
            b'n' => Some(10),
            b'r' => Some(13),
            b't' => Some(9),
            b'v' => Some(11),
            b'\\' | b'"' | b'\'' => Some(e),
            _ => None,
        };
        if let Some(v) = simple {
            out.push(v);
            continue;
        }
        let width = match e {
            b'x' => 2,
            b'u' => 4,
            b'U' => 8,
            b'0'..=b'7' => {
                let v = u32::from_str_radix(std::str::from_utf8(b.get(i - 1..i + 2)?).ok()?, 8).ok()?;
                out.push(u8::try_from(v).ok()?);
                i += 2;
                continue;
            }
            _ => return None,
        };
        let v = hex(b.get(i..i + width)?)?;
        i += width;
        if e == b'x' {
            out.push(u8::try_from(v).ok()?);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(char::from_u32(v)?.encode_utf8(&mut buf).as_bytes());
        }
    }
    Some(out)
}
