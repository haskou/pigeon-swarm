// SPDX-License-Identifier: AGPL-3.0-only
//! Keeping texts that cannot be sealed yet, and reading them back for the drain.
//!
//! [`keep_pending_in`] runs inside the transaction that also writes the history row of the text,
//! so the text and its pending rows are stored together or not at all. It checks the caps of every
//! text it keeps at once, before it writes the first: a pending row holds the place of the queued
//! copy it becomes, so it counts like one against the per-device, per-account and total caps and
//! its stored length against the byte cap. [`pending_of_address`] reads the pending texts of one
//! address in the order they were kept.

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Trigger, transition};
use pigeon_crypto::session::record::SessionRecordAddress;

use super::address_rows::read_address_rows;
use super::held::{Held, held_copy};
use super::names::{NameRange, canonical_pending, pending_name};
use super::pending::PendingCopy;
use super::queue::{counted_bytes, counted_names};
use super::room::{check_bytes, check_counts};
use super::unsent::unsent_names;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{OutboxError, StoreError};

/// Keeps every text of `items` as a pending row under its address, each at the next sequence of
/// its address, in the caller's transaction. The caps are checked for the whole set before any
/// row is written, and the message id of each must be free of a copy at its address.
///
/// # Errors
/// [`OutboxError::Transition`] when a copy already has the id of a text;
/// [`OutboxError::OutboxFull`] when the set does not fit the count caps or the byte cap (nothing
/// is written); [`OutboxError::SequenceExhausted`]; [`OutboxError::RecordMalformed`] for a row of
/// the copy that is not canonical; [`StoreError::BackendFault`] and the authentication errors of
/// the store.
pub fn keep_pending_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    items: &[(SessionRecordAddress, PendingCopy)],
) -> Result<(), StoreError> {
    let mut names = counted_names(transaction)?;
    let unsent = unsent_names(transaction)?;
    let mut bytes = counted_bytes(transaction)?;
    let mut writes = Vec::with_capacity(items.len());
    for (address, copy) in items {
        let rows = read_address_rows(transaction, address)?;
        let held = held_copy(transaction, &rows, address, copy.id())?;
        transition(held.as_ref().map(Held::state), Trigger::Kept).map_err(OutboxError::from)?;
        check_counts(&names, &unsent, address, settings)?;
        let sequence = rows.next_pending_sequence()?;
        let value = copy.encode_at(sequence);
        check_bytes(bytes, value.len(), settings)?;
        let name = pending_name(address, sequence, copy.id());
        bytes = bytes.saturating_add(value.len() as u64);
        names.push(name.clone());
        writes.push((name, value));
    }
    for (name, value) in &writes {
        RawRecords::put(transaction, name, value)?;
    }
    Ok(())
}

/// The pending texts of exactly one address, lowest sequence first, and how many rows that are
/// not canonical were deleted.
pub struct PendingOfAddress {
    /// The canonical texts, in the order they were kept.
    pub copies: Vec<PendingCopy>,
    /// The rows deleted because their name or their value is not canonical.
    pub malformed_deleted: usize,
}

/// Reads the pending texts of `address`. A name or a value that is not canonical, or a value
/// whose name is not the one recomputed from the address and the value, is deleted in a
/// transaction of its own, so a row that nothing could end does not hold cap space for ever.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn pending_of_address(
    database: &Database,
    address: &SessionRecordAddress,
) -> Result<PendingOfAddress, StoreError> {
    let range = NameRange::pending_address(address);
    let mut copies = Vec::new();
    let mut malformed = Vec::new();
    for (name, value) in RawRecords::read_name_range(database, &range.first, &range.end)? {
        match canonical_pending(&name, &value) {
            Some((_, copy)) => copies.push((name, copy)),
            None => malformed.push(name),
        }
    }
    copies.sort_by(|left, right| (left.1.sequence(), &left.0).cmp(&(right.1.sequence(), &right.0)));
    if !malformed.is_empty() {
        database.transaction(|transaction| -> Result<(), StoreError> {
            for name in &malformed {
                RawRecords::delete(transaction, name)?;
            }
            Ok(())
        })?;
    }
    Ok(PendingOfAddress {
        copies: copies.into_iter().map(|(_, copy)| copy).collect(),
        malformed_deleted: malformed.len(),
    })
}

#[cfg(test)]
mod tests;
