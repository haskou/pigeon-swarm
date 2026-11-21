// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table of the profile: the shared plumbing of the receive path
//! (`first_message`) and the send path (`device_send`) over `SQLCipher` (spec
//! section 3.11.4, rules R1 and R2; section 3.11.5, "Session persistence"; ADR
//! 0011 section 2.6.3).
//!
//! The table has one row per device address (`pigeon_store::sessions`), and its
//! value is the opaque export of `pigeon-crypto`, which carries the provenance
//! byte. Every write to it is `Session::commit_record` inside a transaction of
//! this profile, a compare-and-swap against the record the session was read
//! from, so two writers (two handles, or a send and a receive) can never lose
//! each other's ratchet step.
//!
//! **Not in this module** (named so that a reader does not look for them here):
//! the deletion of the rows of a revoked key, in the transaction that learns the
//! revocation and in the sweep at open, is `directory/revoked_rows.rs` for a
//! contact and `devices/own_revoked_rows.rs` for the own account (merge list,
//! point 6.5, spec section 3.10.4); the persisted set of seen base keys that stops the
//! replay of a first message after the record is lost is written in the
//! transaction of step 6 of the decrypt-then-bind list (spec section 3.11.3;
//! ADR 0011 section 2.6.3, "Replay and delivery order"). The `DeviceList` fetch
//! that moves a `0x01` record to `0x02` (rule R3 of spec section 3.11.4) is
//! `device_send/confirmation.rs`; it writes the byte through the same
//! compare-and-swap commit.

use pigeon_core::error::CoreError;
use pigeon_crypto::session::record::SessionRecordError;
use pigeon_store::error::{SessionError, StoreError};

pub(in crate::profile) mod device_send;
pub(in crate::profile) mod first_message;
pub(in crate::profile) mod intro_answer;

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
