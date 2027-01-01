// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! kinex: regular expressions with Go's RE2 semantics, in linear time.
//!
//! kinex matches exactly what Go's `regexp` package matches. The syntax is
//! Go's (`regexp/syntax` with the Perl flags `regexp.Compile` uses); `\d`,
//! `\w`, `\s` and `\b` are ASCII, as in Go; `.` and classes step over UTF-8
//! runes the way Go decodes them, with every invalid byte read as one U+FFFD;
//! and of all matches it reports the one Go reports, groups included. It was
//! written as the regex engine of gwaf's Rust port, where a pattern that
//! means something different from the Go engine's is a silent change in what
//! a firewall blocks.
//!
//! - **Linear time.** Every search is a lazy DFA scan, or a Pike VM
//!   simulation when the DFA cannot be used. Groups inside a match come from
//!   a backtracker that never visits an (instruction, position) pair twice,
//!   as Go's does, or the Pike VM. All of them are linear in the input.
//! - **Whole rulesets in one scan.** [`RegexSet`] reports which of many
//!   patterns match, reading the input once.
//! - **Bounded work.** Every search can be given [`Fuel`]; it stops with
//!   [`OutOfFuel`] rather than exceed it.
//! - **No allocation per search.** Searches reuse a [`Cache`]; once it has
//!   grown to its workload's size it allocates nothing.
//! - **Bounded memory.** A cache's DFA never holds more than its configured
//!   limit ([`RegexBuilder::dfa_cache_limit`]).
//! - **No unsafe code, no panics, no dependencies.**
//!
//! ```
//! use kinex::Regex;
//!
//! let re = Regex::new(r"(?i)\bunion\s+select\b").unwrap();
//! let m = re.find(b"id=1 UNION  SELECT password").unwrap();
//! assert_eq!(m.range(), 5..18);
//! ```
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing
    )
)]
#![warn(missing_docs)]

mod backtrack;
mod classes;
mod dfa;
mod error;
mod fuel;
mod literal;
mod pikevm;
mod prog;
mod regex;
mod set;
mod syntax;
mod utf8;

/// Unicode tables generated from Go's `unicode` package.
pub mod unicode;

pub use error::{Error, ErrorKind};
pub use fuel::{Fuel, OutOfFuel};
pub use regex::{Cache, Captures, DEFAULT_DFA_CACHE_LIMIT, DEFAULT_SIZE_LIMIT, FindIter, Match, Regex, RegexBuilder};
pub use set::{DEFAULT_SET_DFA_CACHE_LIMIT, RegexSet, RegexSetBuilder, SetCache, SetMatches};

/// The README's examples, compiled and run as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
