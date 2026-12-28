// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Unicode data, generated from Go's `unicode` package so that every class and
//! every case fold agrees with Go's regexp.

#[rustfmt::skip]
#[allow(clippy::all)]
pub mod tables;

use tables::Table;
pub use tables::UNICODE_VERSION;

/// The largest Unicode code point.
pub const MAX_RUNE: u32 = 0x10FFFF;
/// The rune Go substitutes for an invalid UTF-8 byte.
pub const RUNE_ERROR: u32 = 0xFFFD;

/// The smallest and largest runes that take part in any case fold, as in
/// Go's `regexp/syntax` (`minFold`, `maxFold`).
pub const MIN_FOLD: u32 = 0x0041;
/// See [`MIN_FOLD`].
pub const MAX_FOLD: u32 = 0x1E943;

/// Go's `unicode.SimpleFold`: the next rune in `r`'s case-fold orbit, or `r`
/// itself when it folds to nothing else.
pub fn simple_fold(r: u32) -> u32 {
    match tables::SIMPLE_FOLD.binary_search_by_key(&r, |&(k, _)| k) {
        Ok(i) => tables::SIMPLE_FOLD.get(i).map_or(r, |&(_, f)| f),
        Err(_) => r,
    }
}

/// Go's `minFoldRune`: the smallest rune in `r`'s fold orbit.
pub fn min_fold_rune(r: u32) -> u32 {
    if !(MIN_FOLD..=MAX_FOLD).contains(&r) {
        return r;
    }
    let mut m = r;
    let mut f = simple_fold(r);
    while f != r {
        m = m.min(f);
        f = simple_fold(f);
    }
    m
}

/// A Unicode table and its case-folding companion, as Go's parser returns them.
pub struct Found {
    /// The table.
    pub table: TableRef,
    /// The runes that fold into the table, when matching case-insensitively.
    pub fold: Option<TableRef>,
    /// -1 when the class is the complement of the table (`Assigned`).
    pub sign: i32,
}

/// A range table, or one of the synthetic tables the parser defines itself.
#[derive(Clone, Copy)]
pub enum TableRef {
    /// A generated table.
    Gen(Table),
    /// Every rune.
    Any,
    /// The ASCII range.
    Ascii,
    /// The ASCII range plus the two non-ASCII runes that fold into it.
    AsciiFold,
}

impl TableRef {
    /// The table's (lo, hi, stride) triples.
    pub fn triples(self) -> &'static [(u32, u32, u32)] {
        match self {
            TableRef::Gen(t) => t,
            TableRef::Any => &[(0, 0xFFFF, 1), (0x10000, MAX_RUNE, 1)],
            TableRef::Ascii => &[(0, 0x7F, 1)],
            TableRef::AsciiFold => &[(0, 0x7F, 1), (0x017F, 0x017F, 1), (0x212A, 0x212A, 1)],
        }
    }
}

fn lookup(map: &'static [(&'static str, Table)], name: &str) -> Option<Table> {
    map.binary_search_by(|&(k, _)| k.cmp(name)).ok().and_then(|i| map.get(i)).map(|&(_, t)| t)
}

/// Go's `canonicalName`: underscores, hyphens and spaces dropped, the first
/// letter upper-cased and the rest lower-cased.
fn canonical_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut first = true;
    for &c in name.as_bytes() {
        let c = match c {
            b'_' | b'-' | b' ' => continue,
            c if first => {
                first = false;
                c.to_ascii_uppercase()
            }
            c => c.to_ascii_lowercase(),
        };
        out.push(char::from(c));
    }
    // Only ASCII bytes were changed; any other byte is copied as it was, so
    // a non-ASCII name stays as Go would leave it (and finds no table).
    if name.is_ascii() { out } else { name.to_string() }
}

/// Go's `unicodeTable`: the table for a `\p{...}` name.
pub fn unicode_table(name: &str) -> Option<Found> {
    let name = canonical_name(name);
    let gen_found = |t: Table, f: Option<Table>| Found { table: TableRef::Gen(t), fold: f.map(TableRef::Gen), sign: 1 };
    match name.as_str() {
        "Any" => return Some(Found { table: TableRef::Any, fold: Some(TableRef::Any), sign: 1 }),
        "Assigned" => {
            return Some(Found { table: TableRef::Gen(tables::CN), fold: Some(TableRef::Gen(tables::CN)), sign: -1 });
        }
        "Ascii" => return Some(Found { table: TableRef::Ascii, fold: Some(TableRef::AsciiFold), sign: 1 }),
        "Lc" => {
            return lookup(tables::CATEGORIES, "LC").map(|t| gen_found(t, lookup(tables::FOLD_CATEGORY, "LC")));
        }
        _ => {}
    }
    if let Some(t) = lookup(tables::CATEGORIES, &name) {
        return Some(gen_found(t, lookup(tables::FOLD_CATEGORY, &name)));
    }
    if let Some(t) = lookup(tables::SCRIPTS, &name) {
        return Some(gen_found(t, lookup(tables::FOLD_SCRIPT, &name)));
    }
    for &(alias, actual) in tables::CATEGORY_ALIASES {
        if canonical_name(alias) == name {
            return lookup(tables::CATEGORIES, actual).map(|t| gen_found(t, lookup(tables::FOLD_CATEGORY, actual)));
        }
    }
    for &(script, t) in tables::SCRIPTS {
        if canonical_name(script) == name {
            return Some(gen_found(t, lookup(tables::FOLD_SCRIPT, script)));
        }
    }
    None
}
