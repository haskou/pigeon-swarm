// SPDX-License-Identifier: AGPL-3.0-only
//! The accounts of the stored contacts, split from `contacts` to keep that file
//! under the size limit: the listing of every row and the account of one row,
//! which the listing, the claim lookup of `held_claim` and the lookup of a
//! record kept per contact ([`account_of_contact_named`]) share (one body).
//!
//! An [`AccountId`] commits to both identity keys of an account (spec section
//! 3.13.7), so the account of a row is never parsed back from its name and
//! never taken from one key alone. It is the account the two keys of the
//! stored `IdentityDoc` name ([`account_of_doc`]), tied to the row by two byte
//! compares: the document's ML-DSA-87 key is the key the contact is pinned to,
//! and the row name is the one of that account. No signature is checked, so
//! the result is a lookup key and never trust: the caller verifies both
//! records again when it uses the contact.

use std::fmt::Write as _;

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::identity_records::identity_doc::account_of_doc;
use pigeon_proto::identity_records::{IdentityDoc, Signed};

use super::{ContactRecord, NAME_PREFIX, record_name};
use crate::database::Database;
use crate::error::{ContactError, StoreError};

/// The accounts this profile holds a contact of, one entry per stored contact in
/// row name order, for the sweep of revoked-key sessions at the open of a
/// profile (ADR 0011 section 2.6 point 6.5). It checks no signature (see the
/// module documentation).
///
/// A stored contact this cannot read is its own `Err` entry, so one bad contact
/// does not hide the others; only a failure of the database stops the listing.
///
/// # Errors
///
/// [`StoreError::Sqlite`]. An entry is [`ContactError::ContactMalformed`].
pub fn stored_account_ids(
    database: &Database,
) -> Result<Vec<Result<AccountId, StoreError>>, StoreError> {
    let names = database.names_with_prefix(NAME_PREFIX)?;
    let mut accounts = Vec::with_capacity(names.len());
    for name in names {
        if let Some(record) = database.get(&name)? {
            accounts.push(account_of_record(&name, &record));
        }
    }
    Ok(accounts)
}

/// `account_id` in lower case hex (64 digits): the end of the name of every
/// record the store keeps for one contact.
pub(crate) fn account_hex(account_id: &AccountId) -> String {
    hex_of_account_bytes(account_id.as_bytes())
}

/// The account bytes `bytes` in lower case hex, so one account has one name.
pub(super) fn hex_of_account_bytes(bytes: &[u8; ACCOUNT_ID_LEN]) -> String {
    let mut hex = String::new();
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// The account of the stored contact whose record name ends in `account_hex`
/// (see [`account_hex`]), or `None` when no contact is stored under that name.
/// Another record that is kept per contact finds the account it belongs to
/// this way: an [`AccountId`] is never parsed back from its digits. The
/// account is the one [`account_of_record`] finds, so a row whose document
/// does not carry the pinned ML-DSA-87 key or whose name is not the account
/// of both keys belongs to no account.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a contact record this cannot read or
/// that is not the one of the account its name says; [`StoreError::Sqlite`].
pub(crate) fn account_of_contact_named(
    database: &Database,
    account_hex: &str,
) -> Result<Option<AccountId>, StoreError> {
    let name = format!("{NAME_PREFIX}{account_hex}");
    database
        .get(&name)?
        .map(|record| account_of_record(&name, &record))
        .transpose()
}

/// The account of the stored contact `record` of the row `name`: the account
/// of the two keys of its stored `IdentityDoc`, when the document's ML-DSA-87
/// key is the contact's pin and the name is the one of that account. Two
/// contacts that share a classical key are two accounts and two rows.
///
/// The pin compare comes first, so the account is never derived from a
/// document field the contact is not pinned to; the name compare stops a
/// document from speaking for the row of another account.
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a record or a document that does not
/// decode canonically, a key that is not canonical or not of the exact length,
/// a document key that is not the pin, or a name that is not the account's.
pub(super) fn account_of_record(name: &str, record: &[u8]) -> Result<AccountId, StoreError> {
    let contact = ContactRecord::decode(record)?;
    let document_bytes = contact.identity_doc().bytes();
    let document = Signed::<IdentityDoc>::decode(document_bytes)
        .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
    if *document.fields.identity_pq_public_key != *contact.identity_pq().as_bytes() {
        return Err(StoreError::Contact(ContactError::ContactMalformed));
    }
    let account_id = account_of_doc(document_bytes)
        .map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
    if record_name(&account_id) == name {
        Ok(account_id)
    } else {
        Err(StoreError::Contact(ContactError::ContactMalformed))
    }
}
