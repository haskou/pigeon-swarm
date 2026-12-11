// SPDX-License-Identifier: AGPL-3.0-only
//! The copies awaiting their acknowledgement under one device address, read for the pass that
//! seals a copy again or ends it.
//!
//! One read of the range lists the canonical records; a name or a value that is not canonical is
//! deleted in a transaction of its own, so a record that nothing could end does not hold awaiting
//! room for ever (an awaiting record is never pruned).

use pigeon_crypto::session::record::SessionRecordAddress;

use super::awaiting::AwaitingRecord;
use super::names::{NameRange, canonical_awaiting};
use crate::database::{Database, RawRecords};
use crate::error::StoreError;

/// The awaiting records of exactly `address`, in name order, and how many rows that are not
/// canonical were deleted.
pub struct AwaitingOfAddress {
    /// The canonical records, in name order.
    pub records: Vec<AwaitingRecord>,
    /// The rows deleted because their name or their value is not canonical.
    pub malformed_deleted: usize,
}

/// Reads the copies of `address` that await their acknowledgement.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn awaiting_of_address(
    database: &Database,
    address: &SessionRecordAddress,
) -> Result<AwaitingOfAddress, StoreError> {
    let range = NameRange::awaiting_address(address);
    let mut records = Vec::new();
    let mut malformed = Vec::new();
    for (name, value) in RawRecords::read_name_range(database, &range.first, &range.end)? {
        match canonical_awaiting(&name, &value) {
            Some((_, record)) => records.push(record),
            None => malformed.push(name),
        }
    }
    delete_names(database, &malformed)?;
    Ok(AwaitingOfAddress {
        records,
        malformed_deleted: malformed.len(),
    })
}

/// Deletes `names` in one transaction of their own; nothing to do for none.
fn delete_names(database: &Database, names: &[String]) -> Result<(), StoreError> {
    if names.is_empty() {
        return Ok(());
    }
    database.transaction(|transaction| {
        for name in names {
            RawRecords::delete(transaction, name)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;
