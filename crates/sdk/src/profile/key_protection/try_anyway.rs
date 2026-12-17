// SPDX-License-Identifier: AGPL-3.0-only
//! The choice of Try anyway on one refusal for memory (ADR 0002 section 2.4.1,
//! rules a to d), as a token: only a refusal for memory makes one
//! ([`ProfileError::try_anyway`](crate::ProfileError::try_anyway)), and the one
//! open entry that takes it spends it
//! ([`Profile::open_existing_anyway_in`](crate::Profile::open_existing_anyway_in)).
//! It has no public constructor and no `Clone`, `Copy`, `Default` or serde
//! implementation, so no setting, file or later open can hold the choice.

use crate::profile::OpenMode;

/// The user chose Try anyway on one refusal for memory: the root-key derivation
/// of one open ignores the memory reading. Spent by that open; the raise of the
/// same open and every later open check the reading.
#[derive(Debug)]
#[must_use = "a Try anyway is spent by the one open that takes it"]
pub struct TryAnyway {
    _one_open: (),
}

impl TryAnyway {
    /// The token of one refusal for memory: the one constructor.
    pub(super) const fn after_a_refusal_for_memory() -> Self {
        Self { _one_open: () }
    }

    /// Spends the token: the mode of the one open that ignores the memory
    /// reading for its root-key derivation.
    pub(in crate::profile) const fn spend(self) -> OpenMode {
        let Self { _one_open: () } = self;
        OpenMode::OpenExistingTryingAnyway
    }
}
