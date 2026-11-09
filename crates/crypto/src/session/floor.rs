// SPDX-License-Identifier: AGPL-3.0-only
//! The session floor (ADR 0012 section 4, card PQ-2; ADR 0001 section 2.8 pin-bump
//! checklist): every session record Pigeon keeps or imports has a current state
//! that was established with PQXDH and carries the SPQR state, judged by libsignal's
//! own `has_usable_sender_chain` with [`FLOOR`] (and so also has a sender chain).
//!
//! **One predicate, two entries, no per-call check.**
//!
//! - **Import** ([`require`], called by `record::parse`): a stored record whose
//!   current state is below the floor is [`SessionRecordError::Refused`], so it
//!   counts as no record (ADR 0011 section 2.6, R2) and a fresh session commit
//!   replaces it, never a `CommitConflict` for good.
//! - **Store** ([`meets`], called by `GuardedSessions::store_session`): a record
//!   whose current state is below the floor is never written, whoever asks:
//!   libsignal after a decrypt, the handshake, the first-message copies and the
//!   binding write-back. Every record in `GuardedSessions` therefore meets the
//!   floor on its current state, and `encrypt`, `decrypt`, `confirm_send_ready`
//!   and `session_binding` read only from that store, so none of them checks again
//!   (a second check would be unreachable).
//!
//! **Archived states.** libsignal's decrypt of a `SignalMessage` tries the archived
//! previous states of a record (at most 40) and promotes the one that decrypts to
//! the current state, then stores the record. `previous_session_states` is
//! crate-private in libsignal, so Pigeon cannot judge an archived state ahead of
//! time; it judges the current state at every write instead. A message that only an
//! archived state below the floor can decrypt promotes it, the store refuses the
//! write with `CryptoError::SessionBelowFloor`, and the plaintext is dropped: the
//! below-floor state is never used. The cost of that refusal is libsignal's normal
//! trial of the archived states, not a new one.
//!
//! The flags mean something only while libsignal rejects downgrades: at the pinned
//! commit its ratchet hardcodes PQXDH and SPQR `min_version` V1, so a state it
//! starts always meets the floor. A pin bump re-reads both (ADR 0001 section 2.8).

use std::time::SystemTime;

use libsignal_protocol::{SessionRecord, SessionUsabilityRequirements};

use super::record::SessionRecordError;

/// What a session state must have to be used: established with PQXDH and with the
/// SPQR state (ADR 0012 section 4, card PQ-2).
pub(super) const FLOOR: SessionUsabilityRequirements =
    SessionUsabilityRequirements::EstablishedWithPqxdh.union(SessionUsabilityRequirements::Spqr);

/// Whether the current state of `record` meets [`FLOOR`]. A record with no current
/// state, no sender chain, or a state libsignal cannot read does not.
pub(super) fn meets(record: &SessionRecord) -> bool {
    // `now` is read only by the `NotStale` requirement, which the floor does not
    // name, so the epoch is a placeholder that no check reads.
    matches!(
        record.has_usable_sender_chain(SystemTime::UNIX_EPOCH, FLOOR),
        Ok(true)
    )
}

/// The import form of [`meets`].
///
/// # Errors
///
/// [`SessionRecordError::Refused`] when the current state is below the floor.
pub(super) fn require(record: &SessionRecord) -> Result<(), SessionRecordError> {
    if meets(record) {
        Ok(())
    } else {
        Err(SessionRecordError::Refused)
    }
}

#[cfg(test)]
mod tests;
