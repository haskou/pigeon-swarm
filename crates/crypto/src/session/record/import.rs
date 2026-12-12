// SPDX-License-Identifier: AGPL-3.0-only
//! The checks of a record import (the list is in the documentation of the
//! parent module): the provenance byte, the address field, one canonical
//! encoding, a current state, the identity keys of verified state and the
//! session floor. A record that fails any of them counts as no record (R2).

use super::{ADDRESS_FIELD_BYTES, SessionRecordError, address_field};
use crate::identity::IdentityPublicKey;
use crate::session::provenance::Provenance;
use pigeon_keys::session_record::SignalSessionRecord;
use pigeon_keys::session_store::SignalAddress;

/// A record that passed every check of the import.
pub(super) struct ParsedRecord {
    pub(super) provenance: Provenance,
    pub(super) state: SignalSessionRecord,
}

/// The identity keys a record must hold: this account's and the peer's, both
/// from verified state.
#[derive(Clone, Copy)]
pub(super) struct ExpectedIdentities<'a> {
    pub(super) local: &'a IdentityPublicKey,
    pub(super) remote: &'a IdentityPublicKey,
}

/// Every check of the import (the list is in the documentation of the parent
/// module).
pub(super) fn parse(
    bytes: &[u8],
    remote: &SignalAddress,
    expected: ExpectedIdentities<'_>,
) -> Result<ParsedRecord, SessionRecordError> {
    let (byte, rest) = bytes.split_first().ok_or(SessionRecordError::Refused)?;
    let provenance = Provenance::from_record_byte(*byte).ok_or(SessionRecordError::Refused)?;
    let (address, serialized) = rest
        .split_at_checked(ADDRESS_FIELD_BYTES)
        .ok_or(SessionRecordError::Refused)?;
    if address_field(remote).is_none_or(|expected| expected != address) {
        return Err(SessionRecordError::Refused);
    }
    let state = SignalSessionRecord::from_serialized(serialized)
        .map_err(|_| SessionRecordError::Refused)?;
    check_identities(&state, expected).and_then(|()| crate::session::floor::require(&state))?;
    Ok(ParsedRecord { provenance, state })
}

/// The record has a current state, and its two identity keys are exactly the
/// expected ones (canonical keys, so a second encoding never matches).
fn check_identities(
    state: &SignalSessionRecord,
    expected: ExpectedIdentities<'_>,
) -> Result<(), SessionRecordError> {
    let local_matches = state.local_identity_key() == Ok(Some(*expected.local.curve_key()));
    let remote_matches = state.remote_identity_key() == Ok(Some(*expected.remote.curve_key()));
    if !(local_matches && remote_matches) {
        return Err(SessionRecordError::Refused);
    }
    Ok(())
}
