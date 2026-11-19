// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table of the profile: the shared plumbing of the receive path
//! (`first_message`) and the send path (`device_send`) over `SQLCipher` (ADR 0011
//! section 2.6, rules R1 and R2; PS-484).
//!
//! The table has one row per device address (`pigeon_store::sessions`), and its
//! value is the opaque export of `pigeon-crypto`, which carries the provenance
//! byte. Every write to it is `Session::commit_record` inside a transaction of
//! this profile, a compare-and-swap against the record the session was read
//! from, so two writers (two handles, or a send and a receive) can never lose
//! each other's ratchet step.
//!
//! **Not in this module** (cards named so that a reader does not look for them
//! here): the deletion of the rows of a revoked key, in the transaction that
//! learns the revocation and in the sweep at open, is [`revoked`]
//! (PS-348); the persisted set of seen base keys that would stop the replay of a
//! first message after the record is lost is PS-457. The `DeviceList` fetch that moves a `0x01` record to `0x02` (rule
//! R3, PS-491) is `device_send/confirmation.rs`; it writes the byte through the
//! same compare-and-swap commit.

use pigeon_core::error::CoreError;
use pigeon_crypto::session::record::SessionRecordError;
use pigeon_store::{
    database::Transaction,
    error::{SessionError, StoreError},
};

use super::Profile;

pub(in crate::profile) mod device_send;
pub(in crate::profile) mod first_message;
pub(in crate::profile) mod revoked;

impl Profile {
    /// Runs `work` in one database transaction whose own errors are `E`s: when
    /// it returns an error every write it made is rolled back and the error is
    /// returned as it is; when it returns `Ok` the writes are stored together.
    ///
    /// The store reports a failure of the closure as a [`StoreError`], so the
    /// real error is kept on the side and returned after the rollback.
    pub(super) fn transact_with<T, E: From<StoreError>>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut failure = None;
        let outcome = self
            .database
            .transaction(|transaction| match work(transaction) {
                Ok(value) => Ok(value),
                Err(error) => {
                    failure = Some(error);
                    // Any error rolls the transaction back; the error of the
                    // closure is returned below, not this one.
                    Err(StoreError::Session(SessionError::SessionRecordNotWritten))
                }
            });
        match (outcome, failure) {
            (_, Some(error)) => Err(error),
            (Ok(value), None) => Ok(value),
            (Err(error), None) => Err(E::from(error)),
        }
    }
}

/// The store error a failed commit of a session record is reported as, inside
/// a transaction that also holds other writes: a record that moved is
/// [`SessionError::SessionRecordChanged`] (the caller reads again and decides
/// again), anything else is [`SessionError::SessionRecordNotWritten`]. Either way
/// the transaction rolls back and nothing of it is stored.
pub(super) fn session_commit_error(error: CoreError) -> StoreError {
    match error {
        CoreError::SessionRecord(SessionRecordError::CommitConflict) => {
            StoreError::Session(SessionError::SessionRecordChanged)
        }
        _ => StoreError::Session(SessionError::SessionRecordNotWritten),
    }
}
