// SPDX-License-Identifier: AGPL-3.0-only
//! The local names: a label the user gives a held contact or a device of the own account, which
//! only this profile keeps (ADR 0011 section 2.6.4, "Caps" and "Text rule", and section 2.6.7;
//! ADR 0028 section 2.9, "Local names").
//!
//! A name is a row of the profile file and nothing else, never part of a signed record, a
//! published profile or a message. Record `local-name.v1.<account id>` or
//! `local-name.v1.device.<device key>`: the format byte `1`, then the [`LocalName`] behind a
//! one-byte length, checked before any write and again on every read. Any other stored row is
//! [`ContactError::LocalNameMalformed`]: never read as "no name", but a set or a clear replaces
//! it. The account must hold a contact record, and the removal of the contact removes the row
//! (`contact_removal`); the caller says which device keys the own list shows. No row holds a
//! secret and none is logged.

use std::collections::BTreeSet;

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::hex;
use pigeon_proto::identity_records::{MAX_DISPLAY_NAME_BYTES, is_control_character};
use thiserror::Error;

use crate::contacts;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

/// The prefix of every local name record, closed to the generic writers of the database.
/// The account id of a contact in lower-case hex follows, or `device.` and the key of an own device
/// in lower-case hex.
pub(crate) const NAME_PREFIX: &str = "local-name.v1.";

/// The prefix of the name of a device, under [`NAME_PREFIX`]: no account id in hex starts so. The
/// device key in lower-case hex follows.
const DEVICE_PREFIX: &str = "local-name.v1.device.";

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// Why a text is no [`LocalName`]. It carries no text of the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LocalNameError {
    /// The text has no byte: clearing the name is a call of its own.
    #[error("the local name is empty")]
    Empty,
    /// The text is longer than the display-name cap of a profile.
    #[error("the local name is too long")]
    TooLong,
    /// The text holds a control character.
    #[error("the local name holds a control character")]
    ControlCharacter,
}

/// The name a user gave a contact or a device of his own. It is private to the user, so it has no
/// `Debug`, `Display` or `Serialize`.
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

/// The name of the record of the own device whose key is `key`: one name per key, the lower-case
/// hex of its canonical 33 bytes. The device id is no part of it, so a key that takes over an id
/// takes over no name.
#[must_use]
pub fn device_record_name(key: &DeviceAuthPublicKey) -> String {
    format!("{DEVICE_PREFIX}{}", hex::encode(&key.serialize()))
}

/// The local name held for `account_id`, or `None` when the user gave it none.
///
/// # Errors
///
/// [`ContactError::LocalNameMalformed`] for a row that is not exactly what this module writes;
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn load(database: &Database, account_id: &AccountId) -> Result<Option<LocalName>, StoreError> {
    load_from(database, &record_name(account_id))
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
    load_from(transaction, &record_name(account_id))
}

/// The local name held for the own device of `key`, or `None` when the user gave it none.
///
/// # Errors
///
/// As [`load`].
pub fn load_device(
    database: &Database,
    key: &DeviceAuthPublicKey,
) -> Result<Option<LocalName>, StoreError> {
    load_from(database, &device_record_name(key))
}

fn load_from(reader: &impl RawRecords, record: &str) -> Result<Option<LocalName>, StoreError> {
    reader
        .get(record)?
        .map(|stored| LocalName::decode(&stored))
        .transpose()
}

/// What a row of a list shows for the name that `read` gave: a stored name that does not read back
/// is none there, so damage to a label never hides the row it stands in.
///
/// # Errors
///
/// Every other error of `read`: a failure of the database.
pub fn shown(read: Result<Option<LocalName>, StoreError>) -> Result<Option<LocalName>, StoreError> {
    match read {
        Err(StoreError::Contact(ContactError::LocalNameMalformed)) => Ok(None),
        read => read,
    }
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

/// Gives the own device of `key` the local name `name`, replacing the one it had, inside
/// `transaction`. A stored row that does not read back is replaced too. The caller found `key` in
/// the own list.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn set_device_in(
    transaction: &Transaction<'_>,
    key: &DeviceAuthPublicKey,
    name: &LocalName,
) -> Result<(), StoreError> {
    RawRecords::put(transaction, &device_record_name(key), &name.encode()?)
}

/// Removes the local name of the own device of `key`, inside `transaction`. A device with no name
/// changes nothing and succeeds.
///
/// # Errors
///
/// As [`set_device_in`].
pub fn clear_device_in(
    transaction: &Transaction<'_>,
    key: &DeviceAuthPublicKey,
) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &device_record_name(key))?;
    Ok(())
}

/// Removes, inside `transaction`, the name of every device whose key is not in `listed`: a
/// compaction of the own list drops revoked keys (ADR 0011 section 2.6), and nothing shows their
/// names again. So the names of devices are never more than the keys of the list.
///
/// # Errors
///
/// As [`set_device_in`].
pub fn drop_unlisted_devices_in(
    transaction: &Transaction<'_>,
    listed: &[DeviceAuthPublicKey],
) -> Result<(), StoreError> {
    let kept: BTreeSet<String> = listed.iter().map(device_record_name).collect();
    for record in transaction.names_with_prefix(DEVICE_PREFIX)? {
        if !kept.contains(&record) {
            RawRecords::delete(transaction, &record)?;
        }
    }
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
