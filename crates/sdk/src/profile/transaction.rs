// SPDX-License-Identifier: AGPL-3.0-only
//! The one transaction helper of the profile: a closure whose own errors are
//! not store errors runs in one database transaction, and a failure rolls
//! every write back and is returned as it is (PS-1411).
//!
//! Every writer of the profile that needs an error type of its own
//! ([`SdkError`], `ReceiveError`, [`StoreError`], ...) goes through
//! [`Profile::transact_with`]; the one that works on a database without a
//! profile (the staging database of an activation) goes through
//! [`transact_on`], the function that method calls.

use pigeon_store::{
    database::{Database, Transaction},
    error::{SessionError, StoreError},
};

use super::Profile;
use crate::error::SdkError;

/// Runs `work` in one transaction of `database` whose own errors are `E`s:
/// when it returns an error every write it made is rolled back and the error
/// is returned as it is (a [`StoreError`] too); when it returns `Ok` the
/// writes are stored together.
///
/// The store reports a failure of the closure as a [`StoreError`], so the real
/// error is kept on the side and returned after the rollback. A failure of the
/// transaction itself (it could not be opened or committed) is converted
/// through `E: From<StoreError>`.
pub(in crate::profile) fn transact_on<T, E: From<StoreError>>(
    database: &Database,
    work: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
) -> Result<T, E> {
    let mut failure = None;
    let outcome = database.transaction(|transaction| match work(transaction) {
        Ok(value) => Ok(value),
        Err(error) => {
            failure = Some(error);
            // The rollback sentinel: any error rolls the transaction back; the
            // error of the closure is returned below, not this one.
            Err(StoreError::Session(SessionError::SessionRecordNotWritten))
        }
    });
    match (outcome, failure) {
        (_, Some(error)) => Err(error),
        (Ok(value), None) => Ok(value),
        (Err(error), None) => Err(E::from(error)),
    }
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
