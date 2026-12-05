// SPDX-License-Identifier: AGPL-3.0-only
//! The queued names of one device address, read as names only: which of them
//! are canonical, in which order they go, which message ids they hold and which
//! sequence comes next. No value is read here, so a pass over an address costs
//! no blob.

use pigeon_core::outbox::MessageId;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::names::{NameRange, queued_identity};
use crate::database::RawRecords;
use crate::error::{OutboxError, StoreError};

/// One canonical queued name of the address.
pub(super) struct QueuedRow {
    pub(super) sequence: u64,
    pub(super) id: MessageId,
    pub(super) name: String,
}

/// The queued names of one address: the canonical ones, lowest sequence first
/// (a tie of two planted names goes by name, never by backend order), and the
/// names that are not canonical.
pub(super) struct AddressRows {
    pub(super) canonical: Vec<QueuedRow>,
    pub(super) malformed: Vec<String>,
}

impl AddressRows {
    /// The name of the queued copy `id`, at whatever sequence it was queued.
    pub(super) fn name_of(&self, id: &MessageId) -> Option<&str> {
        self.canonical
            .iter()
            .find(|row| row.id == *id)
            .map(|row| row.name.as_str())
    }

    /// The sequence of the next copy: one above the largest of the address,
    /// or 0 for an address with no queued copy.
    ///
    /// # Errors
    /// [`OutboxError::SequenceExhausted`] when the largest is `u64::MAX`; the
    /// sequence never wraps, because a wrapped copy would go before the older
    /// ones.
    pub(super) fn next_sequence(&self) -> Result<u64, StoreError> {
        match self.canonical.iter().map(|row| row.sequence).max() {
            None => Ok(0),
            Some(largest) => largest
                .checked_add(1)
                .ok_or_else(|| OutboxError::SequenceExhausted.into()),
        }
    }
}

/// The queued names of exactly `address` as `reader` sees them.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub(super) fn read_address_rows(
    reader: &impl RawRecords,
    address: &SessionRecordAddress,
) -> Result<AddressRows, StoreError> {
    let mut canonical = Vec::new();
    let mut malformed = Vec::new();
    for name in reader.names_with_prefix(&NameRange::queued_address(address).first)? {
        match queued_identity(&name) {
            Some(identity) => canonical.push(QueuedRow {
                sequence: identity.sequence,
                id: identity.id,
                name,
            }),
            None => malformed.push(name),
        }
    }
    canonical
        .sort_by(|left, right| (left.sequence, &left.name).cmp(&(right.sequence, &right.name)));
    Ok(AddressRows {
        canonical,
        malformed,
    })
}
