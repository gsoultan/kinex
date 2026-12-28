// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Helpers shared by the integration tests.
#![allow(dead_code)]

pub mod oracle;

/// Go's `strconv.Unquote` for a double-quoted literal, to bytes (a Go
/// string may hold any bytes).
pub fn go_unquote(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() < 2 || b[0] != b'"' || b[b.len() - 1] != b'"' {
        if b.len() >= 2 && b[0] == b'`' && b[b.len() - 1] == b'`' {
            return Some(b[1..b.len() - 1].to_vec());
        }
        return None;
    }
    let b = &b[1..b.len() - 1];
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        let e = *b.get(i)?;
        i += 1;
        let hex = |s: &[u8]| u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok();
        match e {
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'n' => out.push(10),
            b'r' => out.push(13),
            b't' => out.push(9),
            b'v' => out.push(11),
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            b'\'' => out.push(b'\''),
            b'x' => {
                out.push(hex(b.get(i..i + 2)?)? as u8);
                i += 2;
            }
            b'u' | b'U' => {
                let n = if e == b'u' { 4 } else { 8 };
                let r = hex(b.get(i..i + n)?)?;
                i += n;
                let ch = char::from_u32(r)?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            b'0'..=b'7' => {
                let s = b.get(i - 1..i + 2)?;
                out.push(u8::from_str_radix(std::str::from_utf8(s).ok()?, 8).ok()?);
                i += 2;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Go's `%#q`-free display of bytes for failure messages.
pub fn show(b: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(b))
}
