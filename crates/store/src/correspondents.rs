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
//! "accepted" and carries nothing else. The trust state of a contact (verified,
//! changed) is not a later format of this record but a record of its own, in
//! [`trust`]: it must be written for a contact that is not a correspondent, and
//! this record stays the one authorization reads. A value that is not
//! exactly the one byte of format 1 is refused whole
//! ([`ContactError::CorrespondentMalformed`]): it is never read as "not a
//! correspondent" and never written over, so damage fails closed (no grant is
//! sent) and stays visible.
//!
//! The record names an account, so it is not logged; it holds no secret.
//!
//! # The carried set
//!
//! The device that was linked to an account starts with no set; the linking
//! provisioning hands it the accounts the existing device accepted (ADR 0025
//! section 2.8.2). Those arrive as account bytes, and an [`AccountId`] has no
//! constructor from bytes (it exists only as the hash of a canonical identity
//! key, ADR 0001 section 2.9), so [`add_carried_in`] is the transaction twin of
//! [`add_in`] for them. It writes the same record under the same name. A set
//! of bytes that are no real account matches nothing: [`contains`] is asked
//! only with the id of a key a message proved, and the name is the hex of the
//! account id, so no other account can read such a record.

pub mod trust;

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{ContactError, StoreError};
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
/// [`ContactError::CorrespondentMalformed`] when the stored record of the account
/// is not the one this module writes (it is not overwritten);
/// [`StoreError::Sqlite`].
pub fn add(database: &Database, account_id: &AccountId) -> Result<(), StoreError> {
    add_named(database, &record_name(account_id))
}

/// As [`add`], inside a [`Transaction`]: the account is added with the other
/// writes of the transaction or not at all (a contact stored by a user action
/// and its acceptance commit together).
///
/// # Errors
///
/// As [`add`].
pub fn add_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    add_named(transaction, &record_name(account_id))
}

/// As [`add_in`], for an account that came as bytes: the accepted correspondents
/// of the existing device that the linking provisioning carried (ADR 0025
/// section 2.8.2). It is for the one caller that writes that set, the
/// activation of a linked device in its transaction; no receive path of a peer
/// and no user action calls it, because a set of bytes that no verified key
/// produced is only safe from the own device that the provisioning proved
/// (checks N1 to N6, the seed binding it to the account).
///
/// The record is the one [`add_in`] writes: the same name, the same value, and
/// an account that already is in the set changes nothing.
///
/// # Errors
///
/// As [`add`].
pub fn add_carried_in(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_LEN],
) -> Result<(), StoreError> {
    add_named(transaction, &record_name_of(account_id))
}

/// Whether `account_id` is an accepted correspondent.
///
/// # Errors
///
/// [`ContactError::CorrespondentMalformed`] for a stored record that is not the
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

/// Writes the record `name` unless one is stored; a stored one must be the
/// record of an accepted correspondent.
fn add_named(writer: &impl RecordWriter, name: &str) -> Result<(), StoreError> {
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
    format!("{NAME_PREFIX}{}", hex(bytes))
}
