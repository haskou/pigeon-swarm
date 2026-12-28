// SPDX-License-Identifier: AGPL-3.0-only
//! The local name of a contact: a label the user gives a held contact, which only this profile
//! keeps (ADR 0011 section 2.6.4, "Caps" and "Text rule"; section 2.6.7).
//!
//! The name is never part of a signed record, a published profile or a message: it is a row of
//! the profile file and nothing else, so no other device and no contact learns it. Record
//! `local-name.v1.<account id>`: the format byte `1`, then the name behind a one-byte length. A
//! name is [`LocalName`]: 1 to `MAX_DISPLAY_NAME_BYTES` bytes of UTF-8 with no control character,
//! the display-name rule of a profile, checked before any write and again on every read, so one
//! name has one encoding. A stored row that is not exactly that is
//! [`ContactError::LocalNameMalformed`]: never read as "no name", but a set or a clear of the
//! account replaces it, so the user can repair the label. The account must hold a contact
//! record; the delete of a contact and the removal of a message request remove the row in their
//! own transaction (`contact_removal`). The row holds no key and no secret and is never logged.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;
use pigeon_proto::identity_records::{MAX_DISPLAY_NAME_BYTES, is_control_character};
use thiserror::Error;

use crate::contacts;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

/// The prefix of a local name record, closed to the generic writers of the database; the account id
/// in lower-case hex follows.
pub(crate) const NAME_PREFIX: &str = "local-name.v1.";

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// Why a text is no [`LocalName`]. It carries no text of the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LocalNameError {
    /// The text has no byte: clearing the name is a call of its own.
    #[error("the local name of a contact is empty")]
    Empty,
    /// The text is longer than the display-name cap of a profile.
    #[error("the local name of a contact is too long")]
    TooLong,
    /// The text holds a control character.
    #[error("the local name of a contact holds a control character")]
    ControlCharacter,
}

/// The name a user gave a contact. It names a contact of the user, so it has no `Debug`, `Display`
/// or `Serialize`.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalName(String);

impl LocalName {
    /// The name `text`: at least one byte, at most `MAX_DISPLAY_NAME_BYTES` bytes and no control
    /// character (U+0000 to U+001F, U+007F to U+009F). The cap is checked before the characters
    /// are scanned.
    ///
    /// # Errors
    ///
    /// [`LocalNameError::Empty`], [`LocalNameError::TooLong`] and
    /// [`LocalNameError::ControlCharacter`].
    pub fn new(text: &str) -> Result<Self, LocalNameError> {
        if text.is_empty() {
            Err(LocalNameError::Empty)
        } else if text.len() > MAX_DISPLAY_NAME_BYTES {
            Err(LocalNameError::TooLong)
        } else if text.chars().any(is_control_character) {
            Err(LocalNameError::ControlCharacter)
        } else {
            Ok(Self(text.to_owned()))
        }
    }

    /// The text of the name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The text of the name, moved out.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }

    /// The canonical bytes of the name: the format byte, the length, the text.
    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let mut out = RecordWriter::new(FORMAT);
        // The length is at most `MAX_DISPLAY_NAME_BYTES`, which fits the one-byte prefix.
        out.put_prefixed_u8(self.0.as_bytes()).map_err(layout)?;
        Ok(out.finish())
    }

    /// The name of canonical bytes, with the rule of [`LocalName::new`] applied to the text.
    fn decode(stored: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(stored, FORMAT).map_err(layout)?;
        let text =
            std::str::from_utf8(reader.prefixed_u8().map_err(layout)?).map_err(|_| malformed())?;
        reader.finish().map_err(layout)?;
        Self::new(text).map_err(|_| malformed())
    }
}

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::LocalNameMalformed)
}

/// Every layout refusal of the record is the one malformed error.
fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The name of the record of `account_id`: one name per account, the lower-case hex of exactly its
/// 32 bytes.
#[must_use]
pub fn record_name(account_id: &AccountId) -> String {
    format!("{NAME_PREFIX}{}", hex::encode(account_id.as_bytes()))
}

/// The local name held for `account_id`, or `None` when the user gave it none.
///
/// # Errors
///
/// [`ContactError::LocalNameMalformed`] for a row that is not exactly what this module writes;
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn load(database: &Database, account_id: &AccountId) -> Result<Option<LocalName>, StoreError> {
    load_from(database, account_id)
}

/// As [`load`], inside a [`Transaction`].
///
/// # Errors
///
/// As [`load`].
pub fn load_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<Option<LocalName>, StoreError> {
    load_from(transaction, account_id)
}

fn load_from(
    reader: &impl RawRecords,
    account_id: &AccountId,
) -> Result<Option<LocalName>, StoreError> {
    reader
        .get(&record_name(account_id))?
        .map(|stored| LocalName::decode(&stored))
        .transpose()
}

/// Gives the held contact `account_id` the local name `name`, replacing the one it had, inside
/// `transaction`. A stored row that does not read back is replaced too.
///
/// # Errors
///
/// [`ContactError::ContactUnknown`] when the profile holds no contact record for the account
/// (nothing is written); [`ContactError::ContactMalformed`] for a contact record that does not
/// read back; [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn set_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    name: &LocalName,
) -> Result<(), StoreError> {
    require_contact_in(transaction, account_id)?;
    RawRecords::put(transaction, &record_name(account_id), &name.encode()?)
}

/// Removes the local name of the held contact `account_id`, inside `transaction`. An account with
/// no name changes nothing and succeeds.
///
/// # Errors
///
/// As [`set_in`].
pub fn clear_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    require_contact_in(transaction, account_id)?;
    delete_in(transaction, account_id)
}

/// Removes the local name of `account_id`, inside `transaction`, whether or not the account holds
/// a contact: the removal of an account calls it with every other family. A row that is not
/// canonical goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &record_name(account_id))?;
    Ok(())
}

/// Reads the contact record of `account_id` in `transaction`: a name is only for a held contact.
fn require_contact_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    match contacts::account_of_claim_in(transaction, account_id.as_bytes())? {
        Some(_) => Ok(()),
        None => Err(StoreError::Contact(ContactError::ContactUnknown)),
    }
}

/// Stores `value` as the local name of `account_id` with no check, for a test of a row that the
/// module does not write: the generic writers refuse the name. It exists under the `test-support`
/// feature, which only a dev-dependency turns on.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
#[cfg(any(test, feature = "test-support"))]
#[inline(never)]
pub fn plant_row_for_a_test(
    database: &Database,
    account_id: &AccountId,
    value: &[u8],
) -> Result<(), StoreError> {
    RawRecords::put(database, &record_name(account_id), value)
}

#[cfg(test)]
mod tests;
