// SPDX-License-Identifier: AGPL-3.0-only
//! Putting copies in the queue and reading them back for the drain.
//!
//! [`enqueue_in`] runs inside the transaction that seals the copy, so the
//! ratchet step and the copy commit together or not at all; it checks the caps
//! again there, and a refusal rolls the transaction back. [`check_room`] is the
//! cheap check before the seal: it reads names only. [`enqueue_in`] gives each
//! copy the next sequence of its address, and [`head_of_line`] reads the one
//! copy with the lowest sequence, never the target from a name. A row that is
//! not the canonical copy of its name is never returned; it is deleted, in a
//! transaction of its own, so it cannot hold cap space for ever.

use std::collections::BTreeSet;

use pigeon_core::outbox::{
    settings::OutboxSettings,
    state::{Trigger, transition},
};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_crypto::session::record::StoredAddressKey;

use super::address_rows::read_address_rows;
use super::copy::QueuedCopy;
use super::ending::state_of;
use super::names::{NameRange, QUEUED_PREFIX, queued_account_part, queued_name};
use super::room::{check_bytes, check_counts};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{OutboxError, StoreError};

/// Refuses when one more copy for `address` would pass a count cap. The check
/// before the seal: names only, so a refusal spends no ratchet step, bundle
/// fetch or network work. The byte cap is checked inside [`enqueue_in`], where
/// the size of the sealed copy is known.
///
/// # Errors
/// [`OutboxError::OutboxFull`]; [`StoreError::BackendFault`] and the
/// authentication errors of the store.
pub fn check_room(
    database: &Database,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
) -> Result<(), StoreError> {
    let names = RawRecords::names_with_prefix(database, QUEUED_PREFIX)?;
    check_counts(&names, address, settings)
}

/// Queues `copy` for `address` inside the transaction of the seal, at the next
/// sequence of the address: one above the largest queued one, or 0. The message
/// id must be free of a queued copy (at any sequence) and of a finished record:
/// a dropped or sent copy never returns to the queue.
///
/// The caps are checked again here, against the rows of this transaction; a
/// refusal returns an error the caller propagates, which rolls the
/// transaction back (no copy, no moved ratchet).
///
/// # Errors
/// [`OutboxError::Transition`] when a queued copy or a finished record has the
/// id; [`OutboxError::OutboxFull`]; [`OutboxError::SequenceExhausted`] when the
/// address already holds a copy at `u64::MAX`; [`OutboxError::RecordMalformed`]
/// for a finished record of that id that does not read;
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn enqueue_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    copy: &QueuedCopy,
) -> Result<(), StoreError> {
    let rows = read_address_rows(transaction, address)?;
    let existing = state_of(transaction, &rows, address, copy.id())?;
    transition(existing, Trigger::Sealed).map_err(OutboxError::from)?;
    let names = RawRecords::names_with_prefix(transaction, QUEUED_PREFIX)?;
    check_counts(&names, address, settings)?;
    let sequence = rows.next_sequence()?;
    let value = copy.encode_at(sequence);
    let range = NameRange::all_queued();
    let queued_bytes = RawRecords::sum_value_lengths(transaction, &range.first, &range.end)?;
    check_bytes(queued_bytes, value.len(), settings)?;
    RawRecords::put(
        transaction,
        &queued_name(address, sequence, copy.id()),
        &value,
    )
}

/// The queued copy of exactly one device address with the lowest sequence, and
/// how many rows of that address were not canonical copies and were deleted.
/// The copies of one address go in the order they were queued, which is the
/// order of their ratchet steps, so a message never overtakes the one that
/// started the session; the time of a copy never decides the order.
#[derive(PartialEq, Eq)]
pub struct HeadOfLine {
    /// The copy to send next, if the address has one.
    pub copy: Option<QueuedCopy>,
    /// The rows deleted because they were not the canonical copy of their name.
    pub malformed_deleted: usize,
}

/// Reads the canonical queued copy of `address` with the lowest sequence, and
/// only that value: the names are ordered in code, never by the backend, and
/// the values are read from the lowest on until one is the canonical copy of
/// its name. Every row examined that is not one, and every name that is not
/// canonical, is deleted.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn head_of_line(
    database: &Database,
    address: &SessionRecordAddress,
) -> Result<HeadOfLine, StoreError> {
    let rows = read_address_rows(database, address)?;
    let mut malformed = rows.malformed;
    let mut head = None;
    for row in rows.canonical {
        let copy = RawRecords::get(database, &row.name)?
            .and_then(|value| QueuedCopy::decode(&value))
            .filter(|copy| queued_name(address, copy.sequence(), copy.id()) == row.name);
        if copy.is_some() {
            head = copy;
            break;
        }
        malformed.push(row.name);
    }
    delete_names(database, &malformed)?;
    Ok(HeadOfLine {
        copy: head,
        malformed_deleted: malformed.len(),
    })
}

/// The accounts that have at least one queued row, from the names alone, so
/// the drain starts from the contacts and no target is read from a name.
pub struct QueuedAccounts {
    accounts: BTreeSet<String>,
    /// The rows deleted because their name does not start with a canonical
    /// account.
    pub malformed_deleted: usize,
}

impl QueuedAccounts {
    /// Whether any queued row belongs to `account`.
    #[must_use]
    pub fn holds_account(&self, account: &AccountId) -> bool {
        self.accounts
            .contains(&StoredAddressKey::account_part_of(account))
    }

    /// How many accounts hold a queued row.
    #[must_use]
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    /// Whether no account holds a queued row.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }
}

/// Reads which accounts have queued rows, and deletes the rows whose name
/// cannot belong to any account.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn queued_accounts(database: &Database) -> Result<QueuedAccounts, StoreError> {
    let mut accounts = BTreeSet::new();
    let mut malformed = Vec::new();
    for name in RawRecords::names_with_prefix(database, QUEUED_PREFIX)? {
        match queued_account_part(&name) {
            Some(account) => {
                accounts.insert(account.to_owned());
            }
            None => malformed.push(name),
        }
    }
    delete_names(database, &malformed)?;
    Ok(QueuedAccounts {
        accounts,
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
