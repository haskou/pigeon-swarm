// SPDX-License-Identifier: AGPL-3.0-only
//! The session floor (ADR 0012 section 10.5, Session floor; ADR 0001 section
//! 2.8 pin-bump checklist): every session record Pigeon keeps or imports has a
//! current state established with PQXDH and carrying the SPQR state.
//!
//! One predicate, `SignalSessionRecord::meets_floor` of the key adapter, two
//! entries, no per-call check: import ([`require`], from `record::parse`)
//! refuses a record below the floor as no record (ADR 0011 section 2.6, R2);
//! store (the adapter's `GuardedSessionStore`, the one session store a
//! [`super::Session`] has) never writes one, whoever asks. So `encrypt`,
//! `decrypt`, `confirm_send_ready` and `session_binding` check nothing again.
//! A message that only an archived state below the floor decrypts is dropped
//! (`CryptoError::SessionBelowFloor`). The flags hold only while libsignal
//! rejects downgrades; a pin bump re-reads both. Archived states and the pin:
//! ADR 0012 section 2.13, `session/floor.rs`.

use super::record::SessionRecordError;
use pigeon_keys::session_record::SignalSessionRecord;

/// The import form of the floor.
///
/// # Errors
///
/// [`SessionRecordError::Refused`] when the current state is below the floor.
pub(super) fn require(record: &SignalSessionRecord) -> Result<(), SessionRecordError> {
    if record.meets_floor() {
        Ok(())
    } else {
        Err(SessionRecordError::Refused)
    }
}

#[cfg(test)]
mod tests;
