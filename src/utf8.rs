// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! UTF-8 decoding with Go's rules for bad input: every byte that does not
//! begin a valid encoding is one rune, U+FFFD, one byte wide. Matching steps
//! through the haystack exactly as Go's regexp does, so positions, spans and
//! `.` agree on invalid UTF-8 too.

use crate::unicode::RUNE_ERROR;

/// Decodes the rune starting at `i`. `i` must be in bounds; past the end it
/// returns (U+FFFD, 1) rather than panic.
#[inline]
pub(crate) fn decode(b: &[u8], i: usize) -> (u32, usize) {
    let Some(&b0) = b.get(i) else { return (RUNE_ERROR, 1) };
    if b0 < 0x80 {
        return (u32::from(b0), 1);
    }
    decode_multi(b, i, b0)
}

#[inline(never)]
fn decode_multi(b: &[u8], i: usize, b0: u8) -> (u32, usize) {
    let cont = |k: usize, lo: u8, hi: u8| -> Option<u32> {
        let c = *b.get(i + k)?;
        (lo..=hi).contains(&c).then_some(u32::from(c & 0x3F))
    };
    let r = match b0 {
        0xC2..=0xDF => cont(1, 0x80, 0xBF).map(|c1| ((u32::from(b0) & 0x1F) << 6 | c1, 2)),
        0xE0..=0xEF => {
            let (lo, hi) = match b0 {
                0xE0 => (0xA0, 0xBF),
                0xED => (0x80, 0x9F),
                _ => (0x80, 0xBF),
            };
            cont(1, lo, hi).and_then(|c1| {
                cont(2, 0x80, 0xBF).map(|c2| ((u32::from(b0) & 0x0F) << 12 | c1 << 6 | c2, 3))
            })
        }
        0xF0..=0xF4 => {
            let (lo, hi) = match b0 {
                0xF0 => (0x90, 0xBF),
                0xF4 => (0x80, 0x8F),
                _ => (0x80, 0xBF),
            };
            cont(1, lo, hi).and_then(|c1| {
                cont(2, 0x80, 0xBF).and_then(|c2| {
                    cont(3, 0x80, 0xBF).map(|c3| ((u32::from(b0) & 0x07) << 18 | c1 << 12 | c2 << 6 | c3, 4))
                })
            })
        }
        _ => None,
    };
    r.unwrap_or((RUNE_ERROR, 1))
}

/// Decodes the rune ending at `end` (exclusive), as Go's `DecodeLastRune`.
/// `end` must be at least 1.
#[inline]
pub(crate) fn decode_last(b: &[u8], end: usize) -> (u32, usize) {
    let Some(&last) = end.checked_sub(1).and_then(|i| b.get(i)) else { return (RUNE_ERROR, 1) };
    if last < 0x80 {
        return (u32::from(last), 1);
    }
    let lim = end.saturating_sub(4);
    let mut start = end - 1;
    // Back up to the nearest byte that can start a rune, at most 3 bytes.
    while start > lim {
        start -= 1;
        if b.get(start).is_some_and(|&c| c & 0xC0 != 0x80) {
            break;
        }
    }
    let (r, size) = decode(b, start);
    if start + size != end {
        return (RUNE_ERROR, 1);
    }
    (r, size)
}

/// Encodes `r` as UTF-8 into `out`, returning the length (0 for a surrogate
/// or a value past U+10FFFF, which no input decodes to).
pub(crate) fn encode(r: u32, out: &mut [u8; 4]) -> usize {
    match char::from_u32(r) {
        Some(c) => c.encode_utf8(out).len(),
        None => 0,
    }
}
