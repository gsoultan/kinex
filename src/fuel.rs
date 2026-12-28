// Copyright (c) 2026 Gembit Soultan Shirazi. All rights reserved.
// SPDX-License-Identifier: MIT

//! Fuel: a deterministic bound on how much work a search may do.
//!
//! Every engine charges fuel as it goes. The DFA charges one unit per rune it
//! steps over and, when it builds a new state, one unit per program
//! instruction it visits; the Pike VM charges one unit per live thread per
//! rune. A search that would spend more than it has stops with [`OutOfFuel`]
//! instead of finishing, so a caller with a per-request budget (gwaf's fuel)
//! can bound regex work in units that do not depend on the clock, and a
//! budget exhausted on one machine is exhausted at the same point on every
//! other.

use core::fmt;

/// A budget of work units. Pass the same `Fuel` to several searches to make
/// them share one budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fuel {
    remaining: u64,
}

impl Fuel {
    /// A budget of `units`.
    pub const fn new(units: u64) -> Fuel {
        Fuel { remaining: units }
    }

    /// A budget that is never exhausted in practice (2^64 - 1 units).
    pub const fn unlimited() -> Fuel {
        Fuel { remaining: u64::MAX }
    }

    /// Units left.
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Spends `units`, or reports that the budget cannot cover them (and is
    /// then left at zero).
    #[inline]
    pub fn burn(&mut self, units: u64) -> Result<(), OutOfFuel> {
        match self.remaining.checked_sub(units) {
            Some(r) => {
                self.remaining = r;
                Ok(())
            }
            None => {
                self.remaining = 0;
                Err(OutOfFuel)
            }
        }
    }
}

impl Default for Fuel {
    fn default() -> Fuel {
        Fuel::unlimited()
    }
}

/// A search stopped because its [`Fuel`] ran out before it could decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OutOfFuel;

impl fmt::Display for OutOfFuel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("regex search ran out of fuel")
    }
}

impl std::error::Error for OutOfFuel {}
