// SPDX-License-Identifier: AGPL-3.0-only
//! The one transaction helper of the profile: a closure whose own errors are
//! not store errors runs in one database transaction; a failure rolls every
//! write back and is returned as it is. Every writer that needs an error type
//! of its own goes through [`Profile::transact_with`]; the one that works on a
//! database without a profile (the staging database of an activation) goes
//! through [`transact_on`].

use pigeon_store::{
    database::{Database, Transaction},
    error::StoreError,
};

use super::Profile;
use crate::error::SdkError;

/// How many rounds a loop of the profile gives a compare-and-swap before it
/// reports the contention: every loop that reads a record, decides and writes it
/// back in a transaction (an open of a blob, a send, the observation of an own
/// list, a write of the held records or of a contact) takes the same bound.
///
/// The competitor is another task of the same [`Profile`], never a second
/// handle: [`take_the_lock`](super::error::take_the_lock) refuses a second open
/// of the profile file, in this process or another, so only a task that shares
/// the handle can write a record between the read and the write of a round.
/// Each round starts from the record that won, so round 2 already decides
/// against the competitor's write and round 3 covers a second competitor. A
/// round that still loses is a writer that changes the record between every
/// read and write, and a longer loop would only spin behind it; the caller gets
/// the error of the commit.
pub(in crate::profile) const SWAP_ROUNDS: usize = 3;

/// Runs `work` in one transaction of `database` whose own errors are `E`s:
/// when it returns an error every write it made is rolled back and the error
/// is returned as it is (a [`StoreError`] too); when it returns `Ok` the
/// writes are stored together. A failure of the transaction itself (it could
/// not be opened or committed) is converted through `E: From<StoreError>`.
pub(in crate::profile) fn transact_on<T, E: From<StoreError>>(
    database: &Database,
    work: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
) -> Result<T, E> {
    database.transaction(work)
}

impl Profile {
    /// Runs `work` in one database transaction whose own errors are `E`s: see
    /// [`transact_on`].
    pub(in crate::profile) fn transact_with<T, E: From<StoreError>>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        transact_on(&self.database, work)
    }

    /// [`Profile::transact_with`] for a closure whose errors are [`SdkError`]s.
    pub(in crate::profile) fn transact<T>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        self.transact_with::<_, SdkError>(work)
    }
}

#[cfg(test)]
mod tests;
