// SPDX-License-Identifier: AGPL-3.0-only
//! The checks of a record import (the list is in the documentation of the
//! parent module): the provenance byte, the address field, one canonical
//! encoding, a current state, the identity keys of verified state and the
//! session floor. A record that fails any of them counts as no record (R2).

use libsignal_protocol::{ProtocolAddress, SessionRecord};
use zeroize::Zeroizing;

use super::{ADDRESS_FIELD_BYTES, SessionRecordError, address_field};
use crate::identity::IdentityPublicKey;
use crate::session::provenance::Provenance;

/// A record that passed every check of the import.
pub(super) struct ParsedRecord {
    pub(super) provenance: Provenance,
    pub(super) state: SessionRecord,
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
    remote: &ProtocolAddress,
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
    let state = SessionRecord::deserialize(serialized).map_err(|_| SessionRecordError::Refused)?;
    let again = Zeroizing::new(state.serialize().map_err(|_| SessionRecordError::Refused)?);
    if again.as_slice() != serialized {
        return Err(SessionRecordError::Refused);
    }
    check_identities(&state, expected).and_then(|()| crate::session::floor::require(&state))?;
    Ok(ParsedRecord { provenance, state })
}

/// The record has a current state, and its two identity keys are exactly the
/// expected ones (the 33 canonical bytes, so a second encoding never matches).
fn check_identities(
    state: &SessionRecord,
    expected: ExpectedIdentities<'_>,
) -> Result<(), SessionRecordError> {
    let local_key = state
        .local_identity_key_bytes()
        .map_err(|_| SessionRecordError::Refused)?;
    let remote_key = state
        .remote_identity_key_bytes()
        .map_err(|_| SessionRecordError::Refused)?
        .ok_or(SessionRecordError::Refused)?;
    let local_matches = local_key.as_slice() == expected.local.serialize().as_slice();
    let remote_matches = remote_key.as_slice() == expected.remote.serialize().as_slice();
    if !(local_matches && remote_matches) {
        return Err(SessionRecordError::Refused);
    }
    Ok(())
}
