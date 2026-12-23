// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of this account (ADR 0021 section 2.5, "Rules for sending and
//! accepting a grant"): the accounts this device started a conversation with, replied to, or
//! added as a contact. A write grant and the answer to an intro fallback go only to an active
//! device of an account in this set, so a stranger whose first message was never answered learns
//! no write key.
//!
//! Only a user action adds an account; no receive path writes here, so a message that merely
//! arrived never makes its sender a correspondent. Only the deletion of its contact removes an
//! account ([`delete_in`]); blocking is not this record, ADR 0021 section 2.7. An account that
//! becomes a correspondent stops being a message request: adding it removes its request head in
//! the same transaction and keeps its list of seen base keys (ADR 0014 section 2.6.2). Record
//! `correspondent.v1.<account id>`, one format byte `1`; anything else is refused whole
//! ([`ContactError::CorrespondentMalformed`]), never read as "not a correspondent", so damage
//! fails closed. The trust state is a record of its own ([`trust`]). A linked device starts with
//! the carried set (ADR 0025 section 2.8.2), written by [`add_carried_in`] because an
//! [`AccountId`] has no constructor from bytes. The record names an account, so it is not logged;
//! it holds no secret. Notes: ADR 0021 section 2.5.3, `correspondents.rs`.

pub mod trust;

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::hex;

use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, MessageRequestError, StoreError};
use crate::{contacts, message_requests};

/// The prefix of a correspondent record name; the account id in lower-case
/// hex follows.
const NAME_PREFIX: &str = "correspondent.v1.";

/// The format byte of an accepted correspondent, the only one this version
/// writes and reads.
const FORMAT_ACCEPTED: u8 = 1;

/// The whole value of an accepted correspondent's record.
const ACCEPTED_RECORD: [u8; 1] = [FORMAT_ACCEPTED];

/// As [`add_in`], in a transaction of its own and with no check of the trust record: for tests
/// only, because a user action accepts an account through the rule of the SDK.
///
/// # Errors
///
/// As [`add_in`].
#[cfg(any(test, feature = "test-support"))]
#[inline(never)]
pub fn add_for_a_test(database: &Database, account_id: &AccountId) -> Result<(), StoreError> {
    database.transaction(|transaction| add_in(transaction, account_id))
}

/// Adds `account_id` to the accepted correspondents with the other writes of the
/// [`Transaction`], or not at all. Adding an account that is already in the set changes nothing
/// and succeeds. It reads no trust record: the caller applies the rule of an acceptance in the
/// same transaction (ADR 0021 section 2.5).
///
/// # Errors
///
/// [`ContactError::CorrespondentMalformed`] when the stored record of the account
/// is not the one this module writes (it is not overwritten);
/// [`MessageRequestError::RequestTextsLeft`] while the message request of the account holds a
/// text, which the caller moves or deletes first; [`StoreError::BackendFault`].
pub fn add_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    add_with_requests_removed(transaction, account_id.as_bytes())
}

/// As [`add_in`], for an account that came as bytes in the set the linking
/// provisioning carried (ADR 0025 section 2.8.2). Its one caller is the
/// activation of a linked device in its transaction; no receive path and no user
/// action calls it, because bytes that no verified key produced are only safe
/// from the own device the provisioning proved (checks N1 to N6, the seed binding
/// it to the account). It writes the record [`add_in`] writes.
///
/// # Errors
///
/// As [`add_in`].
pub fn add_carried_in(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_LEN],
) -> Result<(), StoreError> {
    add_with_requests_removed(transaction, account_id)
}

/// Whether `account_id` is an accepted correspondent.
///
/// # Errors
///
/// [`ContactError::CorrespondentMalformed`] for a stored record that is not the
/// one this module writes: a damaged record is never read as "not a
/// correspondent", so the caller refuses instead of guessing;
/// [`StoreError::BackendFault`].
pub fn contains(database: &Database, account_id: &AccountId) -> Result<bool, StoreError> {
    contains_named(database, &record_name(account_id))
}

/// As [`contains`], inside a [`Transaction`]: the account is read in the same transaction as the
/// writes that depend on the answer.
///
/// # Errors
///
/// As [`contains`].
pub fn contains_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<bool, StoreError> {
    contains_bytes_in(transaction, account_id.as_bytes())
}

/// [`contains_in`] for the account id as bytes.
pub(crate) fn contains_bytes_in(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_LEN],
) -> Result<bool, StoreError> {
    contains_named(transaction, &record_name_of(account_id))
}

/// The one read of the accepted predicate: whether the record `name` is stored, refusing a record
/// that is not the one this module writes.
fn contains_named(reader: &impl RawRecords, name: &str) -> Result<bool, StoreError> {
    reader
        .get(name)?
        .map(|stored| check_record(&stored))
        .transpose()
        .map(|accepted| accepted.is_some())
}

/// The accepted correspondents that this profile holds a contact of, and how many records could
/// not be read. It names the user's contacts, so it has no `Debug`, `Clone`, `Display` or
/// `Serialize`.
pub struct AcceptedAccounts {
    /// The accounts, in the order of their record names.
    pub accounts: Vec<AccountId>,
    /// The correspondents whose correspondent record or contact record is damaged.
    pub skipped: usize,
}

/// The one listing of the accepted correspondents that hold a stored contact: one range of the
/// correspondent records, then one contact row for each of them. A contact that no correspondent
/// record names (every stranger whose first message was read) is never read, so the cost is the
/// number of accepted correspondents. A correspondent without a stored contact is not listed; a
/// damaged correspondent record or contact row is skipped and counted, never an error: it must
/// not hold a rotation of the mailbox, the linking of a device or a settle of acknowledgements.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn accepted_account_ids(database: &Database) -> Result<AcceptedAccounts, StoreError> {
    accepted_in_rows(database)
}

/// As [`accepted_account_ids`], inside a [`Transaction`]: the accounts are read in the same
/// transaction as the writes that name them, so a contact deleted before it is not among them.
///
/// # Errors
///
/// As [`accepted_account_ids`].
pub fn accepted_account_ids_in(
    transaction: &Transaction<'_>,
) -> Result<AcceptedAccounts, StoreError> {
    accepted_in_rows(transaction)
}

/// The body of [`accepted_account_ids`].
fn accepted_in_rows(rows: &impl RawRecords) -> Result<AcceptedAccounts, StoreError> {
    let mut accounts = Vec::new();
    let mut skipped = 0;
    for name in rows.names_with_prefix(NAME_PREFIX)? {
        let Some(digits) = name.strip_prefix(NAME_PREFIX) else {
            continue;
        };
        match rows.get(&name)? {
            Some(stored) if check_record(&stored).is_ok() => {}
            Some(_) => {
                skipped += 1;
                continue;
            }
            None => continue,
        }
        match contacts::account_of_contact_named(rows, digits) {
            Ok(Some(account)) => accounts.push(account),
            Ok(None) => {}
            Err(StoreError::Contact(ContactError::ContactMalformed)) => skipped += 1,
            Err(other) => return Err(other),
        }
    }
    Ok(AcceptedAccounts { accounts, skipped })
}

/// Removes `account_id` from the accepted correspondents, inside `transaction`: a deleted contact
/// is no correspondent, so no device linked later is sent a grant for it. A record that is not
/// canonical goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    transaction.delete(&record_name(account_id))?;
    Ok(())
}

/// Adds the account and removes its request head, in `transaction`: an account holds a
/// correspondent record or the head of a request, never both. Its list of seen base keys and the
/// rows stay. A text of the request that is still there refuses it with
/// [`MessageRequestError::RequestTextsLeft`], so no path accepts an account and forgets what it
/// wrote: the acceptance moves the texts first (`message_requests/accept.rs`).
fn add_with_requests_removed(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_LEN],
) -> Result<(), StoreError> {
    if message_requests::has_texts_in(transaction, account_id)? {
        return Err(MessageRequestError::RequestTextsLeft.into());
    }
    add_named(transaction, &record_name_of(account_id))?;
    message_requests::remove_head_in(transaction, account_id)
}

/// Writes the record `name` unless one is stored; a stored one must be the
/// record of an accepted correspondent.
fn add_named(writer: &impl RawRecords, name: &str) -> Result<(), StoreError> {
    if let Some(stored) = writer.get(name)? {
        return check_record(&stored);
    }
    if writer.put_if_absent(name, &ACCEPTED_RECORD)? {
        return Ok(());
    }
    // Another handle added it between the read and the write: what it wrote
    // must be the same record.
    let stored = writer
        .get(name)?
        .ok_or(StoreError::Contact(ContactError::CorrespondentMalformed))?;
    check_record(&stored)
}

/// Accepts exactly the value this module writes: one byte, format 1.
fn check_record(stored: &[u8]) -> Result<(), StoreError> {
    if stored == ACCEPTED_RECORD {
        Ok(())
    } else {
        Err(StoreError::Contact(ContactError::CorrespondentMalformed))
    }
}

/// The name of the record of `account_id`. Public so that a test of a caller that
/// plants or reads a record by name uses this layout and does not copy it.
#[must_use]
pub fn record_name(account_id: &AccountId) -> String {
    record_name_of(account_id.as_bytes())
}

/// The name of the record of the account whose id is `bytes`: one name per
/// account, the lower-case hex of exactly its 32 bytes.
fn record_name_of(bytes: &[u8; ACCOUNT_ID_LEN]) -> String {
    format!("{NAME_PREFIX}{}", hex::encode(bytes))
}
