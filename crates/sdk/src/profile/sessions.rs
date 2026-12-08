// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table of the profile: the plumbing shared by the receive path
//! (`first_message`) and the send path (`device_send`) over `SQLCipher` (spec
//! sections 3.11.4 and 3.11.5; ADR 0011 section 2.6.3).
//!
//! One row per device address (`pigeon_store::sessions`), valued with the
//! opaque export of `pigeon-crypto`, which carries the provenance byte. Every
//! write is `Session::commit_record` inside a transaction of this profile, a
//! compare-and-swap against the record the session was read from, so two
//! writers can never lose each other's ratchet step. Not here: the deletion of
//! the rows of a revoked key (`directory/revoked_rows.rs`,
//! `devices/own_revoked_rows.rs`), the seen base keys (step 6 of
//! decrypt-then-bind, spec section 3.11.3) and the `0x01` to `0x02`
//! confirmation (`device_send/confirmation.rs`). The acknowledgement of a
//! delivered text rides both paths (`delivery_ack`).

use pigeon_core::error::CoreError;
use pigeon_crypto::session::record::SessionRecordError;
use pigeon_store::error::{SessionError, StoreError};

pub(in crate::profile) mod delivery_ack;
pub(in crate::profile) mod device_send;
pub(in crate::profile) mod first_message;
pub(in crate::profile) mod intro_answer;
pub(in crate::profile) mod owed_acks;
pub(in crate::profile) mod seen_sweep;
pub(in crate::profile) mod seen_verdict;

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
