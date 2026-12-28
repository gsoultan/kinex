// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! RE2's own search tests, as Go's `regexp` runs them (exec_test.go): every
//! pattern against every string, leftmost-first and leftmost-longest, as a
//! substring search and as a full match, groups included.

mod common;

use common::{go_unquote, show};
use kinex::{Regex, RegexBuilder};
use std::io::{BufRead, BufReader, Read};

fn parse_result(res: &str) -> Option<Vec<Option<usize>>> {
    if res == "-" {
        return None;
    }
    let mut out = Vec::new();
    for pair in res.split(' ') {
        if pair == "-" {
            out.push(None);
            out.push(None);
        } else {
            let (a, b) = pair.split_once('-').expect("pair");
            out.push(Some(a.parse().expect("lo")));
            out.push(Some(b.parse().expect("hi")));
        }
    }
    Some(out)
}

fn run(re: &Regex, text: &[u8]) -> Option<Vec<Option<usize>>> {
    re.captures(text).map(|c| c.slots().to_vec())
}

fn run_file(name: &str, reader: Box<dyn BufRead>) {
    let mut strings: Vec<Vec<u8>> = Vec::new();
    let mut input: Vec<Vec<u8>> = Vec::new();
    let mut in_strings = false;
    // (partial, full, partial longest, full longest)
    let mut res: Option<[Regex; 4]> = None;
    let mut pattern = String::new();
    let (mut ncase, mut nfail) = (0usize, 0usize);
    for (lineno, line) in reader.lines().enumerate() {
        let line = line.expect("read");
        let lineno = lineno + 1;
        // Comments, and test-group names (which start with a capital).
        if line.is_empty() || line.starts_with('#') || line.as_bytes()[0].is_ascii_uppercase() {
            continue;
        }
        if line == "strings" {
            strings.clear();
            in_strings = true;
            continue;
        }
        if line == "regexps" {
            in_strings = false;
            continue;
        }
        if line.starts_with('"') {
            let q = go_unquote(&line).unwrap_or_else(|| panic!("{name}:{lineno}: unquote {line}"));
            if in_strings {
                strings.push(q);
                continue;
            }
            assert!(input.is_empty(), "{name}:{lineno}: out of sync");
            pattern = String::from_utf8(q).expect("pattern is UTF-8");
            let full = format!(r"\A(?:{pattern})\z");
            let build = |p: &str, longest: bool| RegexBuilder::new(p).longest(longest).build();
            res = match (build(&pattern, false), build(&full, false), build(&pattern, true), build(&full, true)) {
                (Ok(a), Ok(b), Ok(c), Ok(d)) => Some([a, b, c, d]),
                (Err(e), ..) => {
                    if e.to_string() != r"error parsing regexp: invalid escape sequence: `\C`" {
                        nfail += 1;
                        eprintln!("{name}:{lineno}: compile {pattern:?}: {e}");
                    }
                    None
                }
                _ => panic!("{name}:{lineno}: compile full {full:?}"),
            };
            input = strings.clone();
            continue;
        }
        assert!(line.starts_with('-') || line.as_bytes()[0].is_ascii_digit(), "{name}:{lineno}: out of sync: {line}");
        ncase += 1;
        let text = if input.is_empty() { panic!("{name}:{lineno}: no input") } else { input.remove(0) };
        let Some(res) = &res else { continue };
        if !text.is_ascii() && pattern.contains(r"\B") {
            continue;
        }
        let want: Vec<&str> = line.split(';').collect();
        assert_eq!(want.len(), 4, "{name}:{lineno}");
        // Go's column order: full, partial, full longest, partial longest.
        let order = [(1, "[full]"), (0, ""), (3, "[full,longest]"), (2, "[longest]")];
        for (k, (ri, tag)) in order.iter().enumerate() {
            let re = &res[*ri];
            let w = parse_result(want[k]);
            let have = run(re, &text);
            if have != w {
                nfail += 1;
                if nfail <= 50 {
                    eprintln!("{name}:{lineno}: {pattern:?}{tag}.captures({}) = {have:?}, want {w:?}", show(&text));
                }
                continue;
            }
            if re.is_match(&text) != w.is_some() {
                nfail += 1;
                if nfail <= 50 {
                    eprintln!("{name}:{lineno}: {pattern:?}{tag}.is_match({}) wrong", show(&text));
                }
            }
            let m = re.find(&text).map(|m| (m.start, m.end));
            let wm = w.as_ref().map(|v| (v[0].unwrap(), v[1].unwrap()));
            if m != wm {
                nfail += 1;
                if nfail <= 50 {
                    eprintln!("{name}:{lineno}: {pattern:?}{tag}.find({}) = {m:?}, want {wm:?}", show(&text));
                }
            }
        }
    }
    assert!(input.is_empty(), "{name}: strings left at EOF");
    eprintln!("{name}: {ncase} cases, {nfail} failures");
    assert_eq!(nfail, 0, "{name}: {nfail} failures");
}

#[test]
fn re2_search() {
    let f = std::fs::File::open("tests/data/re2-search.txt").expect("open");
    run_file("re2-search.txt", Box::new(BufReader::new(f)));
}

/// The exhaustive file is bzip2-compressed upstream; `bzip2` decompresses it.
/// A missing `bzip2` fails the test rather than skipping it.
#[test]
fn re2_exhaustive() {
    let mut child = std::process::Command::new("bzip2")
        .args(["-dc", "tests/data/re2-exhaustive.txt.bz2"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("bzip2 must be installed to run RE2's exhaustive tests");
    let mut out = Vec::new();
    child.stdout.take().expect("stdout").read_to_end(&mut out).expect("read");
    assert!(child.wait().expect("wait").success());
    run_file("re2-exhaustive.txt", Box::new(BufReader::new(std::io::Cursor::new(out))));
}
