// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of this account (ADR 0021 section 2.5, "Rules
//! for sending and accepting a grant"): the accounts this device started a
//! conversation with, replied to, or added as a contact. A write grant, inside a
//! message or alone, and the answer to an intro fallback go only to an active
//! device of an account in this set, so a stranger whose first message was
//! never answered learns no write key.
//!
//! **Who writes.** Only a user action adds an account: the send of a first
//! message, a reply or the acceptance of a request, a contact add. No receive
//! path writes here: a message that merely arrived never makes its sender a
//! correspondent. Nothing removes an account in this version (blocking is a
//! later record of its own, ADR 0021 section 2.7, "A blocked contact gets no
//! answer").
//!
//! # Record name and layout
//!
//! ```text
//! correspondent.v1.<account id, 64 lower-case hex digits>
//!   format (1) = 1                                                     1 byte
//! ```
//!
//! One account has one name, computed from the typed `AccountId`; the name is
//! never parsed back. The value is exactly one format byte: format 1 means
//! "accepted" and carries nothing else. A later state of the record (trust,
//! conflict) is a new format byte, never a reused field. A value that is not
//! exactly the one byte of format 1 is refused whole
//! ([`StoreError::CorrespondentMalformed`]): it is never read as "not a
//! correspondent" and never written over, so damage fails closed (no grant is
//! sent) and stays visible.
//!
//! The record names an account, so it is not logged; it holds no secret.

use pigeon_crypto::account::AccountId;

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::StoreError;
use crate::mailbox_names::hex;

/// The prefix of a correspondent record name; the account id in lower-case
/// hex follows.
const NAME_PREFIX: &str = "correspondent.v1.";

/// The format byte of an accepted correspondent, the only one this version
/// writes and reads.
const FORMAT_ACCEPTED: u8 = 1;

/// The whole value of an accepted correspondent's record.
const ACCEPTED_RECORD: [u8; 1] = [FORMAT_ACCEPTED];

/// Adds `account_id` to the accepted correspondents. Adding an account that
/// is already in the set changes nothing and succeeds.
///
/// # Errors
///
/// [`StoreError::CorrespondentMalformed`] when the stored record of the account
/// is not the one this module writes (it is not overwritten);
/// [`StoreError::Sqlite`].
pub fn add(database: &Database, account_id: &AccountId) -> Result<(), StoreError> {
    add_with(database, account_id)
}

/// As [`add`], inside a [`Transaction`]: the account is added with the other
/// writes of the transaction or not at all (a contact stored by a user action
/// and its acceptance commit together).
///
/// # Errors
///
/// As [`add`].
pub fn add_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    add_with(transaction, account_id)
}

/// Whether `account_id` is an accepted correspondent.
///
/// # Errors
///
/// [`StoreError::CorrespondentMalformed`] for a stored record that is not the
/// one this module writes: a damaged record is never read as "not a
/// correspondent", so the caller refuses instead of guessing;
/// [`StoreError::Sqlite`].
pub fn contains(database: &Database, account_id: &AccountId) -> Result<bool, StoreError> {
    database
        .get(&record_name(account_id))?
        .map(|stored| check_record(&stored))
        .transpose()
        .map(|accepted| accepted.is_some())
}

/// Writes the record of `account_id` unless one is stored; a stored one must be
/// the record of an accepted correspondent.
fn add_with(writer: &impl RecordWriter, account_id: &AccountId) -> Result<(), StoreError> {
    let name = record_name(account_id);
    if let Some(stored) = writer.get(&name)? {
        return check_record(&stored);
    }
    if writer.put_if_absent(&name, &ACCEPTED_RECORD)? {
        return Ok(());
    }
    // Another handle added it between the read and the write: what it wrote
    // must be the same record.
    let stored = writer
        .get(&name)?
        .ok_or(StoreError::CorrespondentMalformed)?;
    check_record(&stored)
}

/// Accepts exactly the value this module writes: one byte, format 1.
fn check_record(stored: &[u8]) -> Result<(), StoreError> {
    if stored == ACCEPTED_RECORD {
        Ok(())
    } else {
        Err(StoreError::CorrespondentMalformed)
    }
}

/// The name of the record of `account_id`.
fn record_name(account_id: &AccountId) -> String {
    format!("{NAME_PREFIX}{}", hex(account_id.as_bytes()))
}
