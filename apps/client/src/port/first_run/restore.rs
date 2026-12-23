// SPDX-License-Identifier: AGPL-3.0-only
//! What the restore of an account asks of the backend: why a typed recovery
//! seed was not taken, and what the node said about its account.
//!
//! No type here holds a seed or a character of one. A refusal names a place or
//! the number of a group, and keeps both out of every debug print: they are
//! facts about the seed.

use std::fmt;

use super::CharacterPlace;

/// Why a typed recovery seed was not taken. It was read on this computer only:
/// no node was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedProblem {
    /// It has fewer characters than a seed.
    TooShort,
    /// The character at this place, with spaces and dashes counted, is none a
    /// seed can have.
    Character(CharacterPlace),
    /// It has more characters than a seed with its check letters.
    TooLong,
    /// It has more characters than a seed without its check letters and fewer
    /// than one with them.
    BetweenForms,
    /// The check letter of these groups does not fit.
    Groups(GroupPlaces),
    /// Anything else, and a worker that ended.
    Unclassified,
}

/// The groups of a typed seed whose check letter does not fit, by their
/// numbers from 1, in the order the account library gave them.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupPlaces(Vec<usize>);

impl GroupPlaces {
    /// The groups `numbers`, counted from 1.
    #[must_use]
    pub const fn new(numbers: Vec<usize>) -> Self {
        Self(numbers)
    }

    /// The numbers, counted from 1.
    #[must_use]
    pub fn numbers(&self) -> &[usize] {
        &self.0
    }
}

impl fmt::Debug for GroupPlaces {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GroupPlaces(..)")
    }
}

/// What the one node that was asked said about the account of a seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// It has the account, and the records it served verify under the keys of
    /// the seed.
    Found,
    /// It has no account for the seed. Another node may have it.
    NoAccount,
}

/// Why the node gave no answer about the account. Nothing was made on this
/// computer, and the seed is still held: the same one can be looked for again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindFault {
    /// The node did not answer.
    Unreachable,
    /// The address was refused before any dial.
    AddressRefused,
    /// The node answered and refused.
    Refused,
    /// The node has the identity of the account and not its device list.
    DeviceListMissing,
    /// A record the node served does not verify under the keys of the seed.
    RecordsRefused,
    /// Anything else: no seed is held, and a worker that ended.
    Unclassified,
}
