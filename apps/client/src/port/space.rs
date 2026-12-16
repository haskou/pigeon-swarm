// SPDX-License-Identifier: AGPL-3.0-only
//! The room the history takes on this device and the calls that free it: how
//! full it is, how many of the newest messages each chat keeps, and deleting
//! the history of one chat.
//!
//! The account library keeps the history of a chat on this device only, inside
//! two size bounds that never delete anything to make room (ADR 0028 section
//! 2.10). The retention is a count of the newest messages of each chat, never a
//! time. The types here are the client's own; the numbers they carry are not
//! secret.

use std::fmt;

/// The fewest messages a chat may be told to keep.
pub const KEEP_MIN: u32 = 100;

/// The most messages a chat may be told to keep.
pub const KEEP_MAX: u32 = 100_000;

/// How many of the newest messages each chat keeps once the retention is on.
/// Built only by [`KeepNewest::new`]: a count outside [`KEEP_MIN`] to
/// [`KEEP_MAX`] is refused, never clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepNewest(u32);

/// A count outside [`KEEP_MIN`] to [`KEEP_MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfRange;

impl KeepNewest {
    /// The setting that keeps the newest `rows` messages of each chat.
    ///
    /// # Errors
    /// [`OutOfRange`] outside [`KEEP_MIN`] to [`KEEP_MAX`].
    pub const fn new(rows: u32) -> Result<Self, OutOfRange> {
        if rows < KEEP_MIN || rows > KEEP_MAX {
            return Err(OutOfRange);
        }
        Ok(Self(rows))
    }

    /// The number of messages each chat keeps.
    #[must_use]
    pub const fn rows(self) -> u32 {
        self.0
    }
}

/// How full the history of this device is: whole percent of the bound of all
/// chats together, from 0 to 100.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fullness(u8);

impl Fullness {
    /// A history with nothing in it.
    pub const EMPTY: Self = Self(0);

    /// The share of `bound` that `charged` takes, rounded down. A history at
    /// or over its bound is 100, and so is any history with a bound of 0.
    #[must_use]
    pub fn of(charged: u64, bound: u64) -> Self {
        if bound == 0 || charged >= bound {
            return Self(100);
        }
        // `charged < bound`, so the share is below 100 and fits in a byte.
        let share = u128::from(charged) * 100 / u128::from(bound);
        Self(u8::try_from(share).unwrap_or(100))
    }

    /// The share in whole percent.
    #[must_use]
    pub const fn percent(self) -> u8 {
        self.0
    }
}

impl fmt::Debug for Fullness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Fullness({}%)", self.0)
    }
}

/// What the history card of the privacy settings shows: how full the history
/// is, and the retention that is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    /// How full the history of this device is.
    pub fullness: Fullness,
    /// The retention: `None` keeps every message, which is the default.
    pub keep: Option<KeepNewest>,
}

/// Why the history of a chat was not deleted. Nothing was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearFault {
    /// The runtime holds no such contact.
    NotAContact,
    /// This device cannot read the history of the chat, so it removed
    /// nothing.
    Damaged,
    /// The store could not write the deletion.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why the space or the retention was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceFault {
    /// What the store holds is not in the shape it writes.
    Damaged,
    /// The store could not be read.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why the retention was not set. Nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepFault {
    /// The store could not write the setting.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

#[cfg(test)]
mod tests;
