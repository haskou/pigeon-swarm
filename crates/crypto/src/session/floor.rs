// SPDX-License-Identifier: AGPL-3.0-only
//! The session floor (ADR 0012 section 10.5, Session floor; ADR 0001 section
//! 2.8 pin-bump checklist): every session record Pigeon keeps or imports has a
//! current state established with PQXDH and carrying the SPQR state, judged by
//! libsignal's `has_usable_sender_chain` with [`FLOOR`].
//!
//! One predicate, two entries, no per-call check: import ([`require`], from
//! `record::parse`) refuses a record below the floor as no record (ADR 0011
//! section 2.6, R2); store ([`meets`], through the gate [`Floor`] of
//! `GuardedSessions`) never writes one, whoever asks. So `encrypt`, `decrypt`,
//! `confirm_send_ready` and `session_binding` check nothing again. A message
//! that only an archived state below the floor decrypts is dropped
//! (`CryptoError::SessionBelowFloor`). The flags hold only while libsignal
//! rejects downgrades; a pin bump re-reads both. Archived states and the pin:
//! ADR 0012 section 2.13, `session/floor.rs`.

use std::time::SystemTime;

use super::record::SessionRecordError;
use crate::keys::session_record::{SenderChain, SignalSessionRecord};
use crate::keys::session_store::RecordGate;

// What a session state must have to be used: established with PQXDH and with
// the SPQR state (ADR 0012 section 10.5, Session floor).
pub(super) use crate::keys::session_record::PQXDH_AND_SPQR as FLOOR;

/// Whether the current state of `record` meets [`FLOOR`]. A record with no current
/// state, no sender chain, or a state libsignal cannot read does not.
pub(super) fn meets(record: &impl SenderChain) -> bool {
    // `now` is read only by the `NotStale` requirement, which the floor does not
    // name, so the epoch is a placeholder that no check reads.
    matches!(
        record.usable_sender_chain(SystemTime::UNIX_EPOCH, FLOOR),
        Ok(true)
    )
}

/// The import form of [`meets`].
///
/// # Errors
///
/// [`SessionRecordError::Refused`] when the current state is below the floor.
pub(super) fn require(record: &SignalSessionRecord) -> Result<(), SessionRecordError> {
    if meets(record) {
        Ok(())
    } else {
        Err(SessionRecordError::Refused)
    }
}

/// The gate of every session store: it writes only a record that [`meets`]
/// the floor.
pub(super) struct Floor;

impl RecordGate for Floor {
    fn admits(record: &impl SenderChain) -> bool {
        meets(record)
    }
}

#[cfg(test)]
mod tests;
