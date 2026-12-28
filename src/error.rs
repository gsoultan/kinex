// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Compile errors, worded exactly as Go's `regexp/syntax` words them.

use core::fmt;

/// Why a pattern did not compile. Each code has the same text as Go's
/// `syntax.ErrorCode`, so an error read from a log means the same thing in both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// `invalid character class`
    InvalidCharClass,
    /// `invalid character class range`
    InvalidCharRange,
    /// `invalid escape sequence`
    InvalidEscape,
    /// `invalid named capture`
    InvalidNamedCapture,
    /// `invalid or unsupported Perl syntax`
    InvalidPerlOp,
    /// `invalid nested repetition operator`
    InvalidRepeatOp,
    /// `invalid repeat count`
    InvalidRepeatSize,
    /// `invalid UTF-8`
    InvalidUtf8,
    /// `missing closing ]`
    MissingBracket,
    /// `missing closing )`
    MissingParen,
    /// `missing argument to repetition operator`
    MissingRepeatArgument,
    /// `trailing backslash at end of expression`
    TrailingBackslash,
    /// `unexpected )`
    UnexpectedParen,
    /// `expression nests too deeply`
    NestingDepth,
    /// `expression too large`
    Large,
    /// The compiled program is larger than the configured size limit. Go has
    /// no such limit; kinex has one so that a pattern cannot cost unbounded
    /// memory.
    ProgramTooLarge,
}

impl ErrorKind {
    /// The code's text, identical to Go's.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::InvalidCharClass => "invalid character class",
            ErrorKind::InvalidCharRange => "invalid character class range",
            ErrorKind::InvalidEscape => "invalid escape sequence",
            ErrorKind::InvalidNamedCapture => "invalid named capture",
            ErrorKind::InvalidPerlOp => "invalid or unsupported Perl syntax",
            ErrorKind::InvalidRepeatOp => "invalid nested repetition operator",
            ErrorKind::InvalidRepeatSize => "invalid repeat count",
            ErrorKind::InvalidUtf8 => "invalid UTF-8",
            ErrorKind::MissingBracket => "missing closing ]",
            ErrorKind::MissingParen => "missing closing )",
            ErrorKind::MissingRepeatArgument => "missing argument to repetition operator",
            ErrorKind::TrailingBackslash => "trailing backslash at end of expression",
            ErrorKind::UnexpectedParen => "unexpected )",
            ErrorKind::NestingDepth => "expression nests too deeply",
            ErrorKind::Large => "expression too large",
            ErrorKind::ProgramTooLarge => "compiled program exceeds the size limit",
        }
    }
}

/// A pattern that did not compile: what was wrong and the text it was wrong in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    expr: String,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, expr: &str) -> Error {
        Error { kind, expr: expr.to_string() }
    }

    /// What was wrong.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The part of the pattern it was wrong in, as Go reports it.
    pub fn expr(&self) -> &str {
        &self.expr
    }
}

impl fmt::Display for Error {
    /// The same text as Go's `(*syntax.Error).Error`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error parsing regexp: {}: `{}`", self.kind.as_str(), self.expr)
    }
}

impl std::error::Error for Error {}
