// SPDX-License-Identifier: AGPL-3.0-only
//! The copies awaiting their acknowledgement under one device address, read for the pass that
//! seals a copy again or ends it.
//!
//! [`awaiting_of_address`] returns the records that are due and checks the key of those only: the
//! check is a curve operation, and an address may hold thousands of records that are not due. A row
//! that breaks any other rule, and a due one whose key is not canonical, is deleted in a
//! transaction of its own, so a record that nothing could end does not hold awaiting room for ever
//! (an awaiting record is never pruned).

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::awaiting::AwaitingRecord;
use super::names::{NameRange, canonical_awaiting, canonical_awaiting_record};
use crate::database::{Database, RawRecords};
use crate::error::StoreError;

/// The due awaiting records of exactly `address`, in name order, and how many rows that are not
/// canonical were deleted.
pub struct AwaitingOfAddress {
    /// The canonical records that are due, in name order.
    pub records: Vec<AwaitingRecord>,
    /// The rows deleted because their name or their value is not canonical; the key of a record
    /// that is not due is not looked at.
    pub malformed_deleted: usize,
}

/// Reads the copies of `address` that await their acknowledgement and are due at `now` (unix
/// seconds) by `settings`.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn awaiting_of_address(
    database: &Database,
    address: &SessionRecordAddress,
    settings: &OutboxSettings,
    now: u64,
) -> Result<AwaitingOfAddress, StoreError> {
    let range = NameRange::awaiting_address(address);
    let mut records = Vec::new();
    let mut malformed = Vec::new();
    for (name, value) in RawRecords::read_name_range(database, &range.first, &range.end)? {
        let Some((_, facts)) = canonical_awaiting(&name, &value) else {
            malformed.push(name);
            continue;
        };
        if !settings.is_reseal_due(facts.wait(), now) {
            continue;
        }
        match canonical_awaiting_record(&name, &value) {
            Some(record) => records.push(record),
            None => malformed.push(name),
        }
    }
    delete_names(database, &malformed)?;
    Ok(AwaitingOfAddress {
        records,
        malformed_deleted: malformed.len(),
    })
}

/// Whether `address` holds a copy that awaits its acknowledgement and is due at `now` (unix
/// seconds) by `settings`. It checks no key and deletes nothing.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn holds_due_awaiting(
    database: &Database,
    address: &SessionRecordAddress,
    settings: &OutboxSettings,
    now: u64,
) -> Result<bool, StoreError> {
    let range = NameRange::awaiting_address(address);
    let rows = RawRecords::read_name_range(database, &range.first, &range.end)?;
    Ok(rows.iter().any(|(name, value)| {
        canonical_awaiting(name, value)
            .is_some_and(|(_, facts)| settings.is_reseal_due(facts.wait(), now))
    }))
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
