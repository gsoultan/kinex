// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Go's regexp as a subprocess: tools/oracle, built on first use. The
//! differential tests fail, rather than skip, when Go is not installed.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

pub struct Oracle {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// Builds the oracle binary once per test process and returns its path.
pub fn binary() -> PathBuf {
    static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let out = root.join("target").join(format!("kinex-oracle-{}", std::process::id()));
        let status = Command::new("go")
            .args(["build", "-o"])
            .arg(&out)
            .arg(".")
            .current_dir(root.join("tools/oracle"))
            .status()
            .expect("Go must be installed: the differential tests run Go's regexp as the oracle");
        assert!(status.success(), "building tools/oracle failed");
        out
    })
    .clone()
}

/// Runs an oracle subcommand and returns its quoted output lines, unquoted.
pub fn lines(cmd: &str) -> Vec<Vec<u8>> {
    let out = Command::new(binary())
        .arg(cmd)
        .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tools/oracle"))
        .output()
        .expect("run oracle");
    assert!(out.status.success(), "oracle {cmd} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf8").lines().map(|l| super::go_unquote(l).expect("quoted")).collect()
}

pub fn read_quoted(path: &str) -> Vec<Vec<u8>> {
    let text = std::fs::read_to_string(path).expect("read");
    text.lines().map(|l| super::go_unquote(l).unwrap_or_else(|| panic!("bad line {l}"))).collect()
}

/// What Go said.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Compiled {
    Ok(usize),
    Err(String),
}

impl Oracle {
    pub fn start() -> Oracle {
        let mut child = Command::new(binary())
            .arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn oracle");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Oracle { child, stdin, stdout }
    }

    fn line(&mut self) -> String {
        let mut s = String::new();
        self.stdout.read_line(&mut s).expect("oracle reply");
        s.trim_end_matches('\n').to_string()
    }

    pub fn compile(&mut self, pattern: &[u8]) -> Compiled {
        writeln!(self.stdin, "C {}", hex(pattern)).expect("write");
        let r = self.line();
        match r.split_once(' ') {
            Some(("ok", n)) => Compiled::Ok(n.parse().expect("n")),
            Some(("err", m)) => Compiled::Err(String::from_utf8(unhex(m)).expect("utf8")),
            _ => panic!("oracle said {r}"),
        }
    }

    pub fn longest(&mut self, yes: bool) {
        writeln!(self.stdin, "L {}", u8::from(yes)).expect("write");
        assert_eq!(self.line(), "ok");
    }

    fn parse_ints(s: &str) -> Option<Vec<Option<usize>>> {
        if s == "nil" {
            return None;
        }
        Some(s.split(',').map(|x| x.parse::<i64>().ok().filter(|&v| v >= 0).map(|v| v as usize)).collect())
    }

    /// FindSubmatchIndex for each input, pipelined in chunks.
    pub fn find_submatch(&mut self, inputs: &[&[u8]]) -> Vec<Option<Vec<Option<usize>>>> {
        let mut out = Vec::with_capacity(inputs.len());
        for chunk in inputs.chunks(128) {
            let mut buf = String::new();
            for i in chunk {
                buf.push_str("F ");
                buf.push_str(&hex(i));
                buf.push('\n');
            }
            self.stdin.write_all(buf.as_bytes()).expect("write");
            self.stdin.flush().expect("flush");
            for _ in chunk {
                let l = self.line();
                out.push(Oracle::parse_ints(&l));
            }
        }
        out
    }

    pub fn find_all(&mut self, input: &[u8]) -> Vec<Vec<Option<usize>>> {
        writeln!(self.stdin, "A {}", hex(input)).expect("write");
        let l = self.line();
        if l == "nil" {
            return Vec::new();
        }
        l.split(';').map(|g| Oracle::parse_ints(g).expect("group")).collect()
    }

    pub fn replace_all(&mut self, src: &[u8], tmpl: &[u8]) -> Vec<u8> {
        writeln!(self.stdin, "R {} {}", hex(src), hex(tmpl)).expect("write");
        unhex(&self.line())
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
