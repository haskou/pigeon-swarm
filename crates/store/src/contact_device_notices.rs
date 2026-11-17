// SPDX-License-Identifier: AGPL-3.0-only
//! The notices of removed contact devices (ADR 0011 section 2.6, merge list,
//! point 6.6): when a contact's revoked set gains a key, the profile keeps one
//! notice that says so until the user acknowledges it. The safety number does
//! not change and sending is not blocked (ADR 0011 section 2.6), so the notice
//! is the only signal that a device of the contact was removed.
//!
//! **Persisted, like the own-device notices** (ADR 0027 section 2.5): a client
//! that is closed, a command line or a bot that never reads the event stream
//! still finds the notice, and a revocation the profile has learned is never
//! learned again, so a lost notice would never be raised again.
//! [`raise_in`] writes the notices in the caller's [`Transaction`], the one that
//! stores the revocation, so the revocation and its notices are stored together
//! or not at all. It takes only keys the caller found newly in the revoked set;
//! this module never compares sets. [`acknowledge`] is the one other write: it
//! removes notices, and can neither add one nor touch a contact.
//!
//! One record per contact, `contact.device_notices.v1.<account id, 64 hex
//! digits>` (the account digits of the record of the contact, see
//! `contacts`). All integers big endian. Public data: the keys and ids that
//! every verified `DeviceList` shows.
//!
//! ```text
//! format (1)           = 0x01
//! count (2)            1..=MAX_REVOKED_KEYS
//! count × entry, ascending by the serialized key, each key once:
//!   device id (1)      the id the key was revoked under
//!   device key (33)    canonical
//!   raised_at (8)      local time, Unix seconds: display only, never a decision
//! ```
//!
//! A contact holds at most [`MAX_REVOKED_KEYS`] notices: a notice names a key of
//! the contact's revoked set, which only grows and holds each key once, and
//! the set is capped there (no new value). A record that is not exactly what
//! [`raise_in`] writes is local corruption, [`ContactError::ContactDeviceNoticesMalformed`],
//! never skipped and never rewritten.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::DEVICE_AUTH_PUBLIC_KEY_BYTES;

use self::codec::Entry;
use crate::contacts::{self, MAX_REVOKED_KEYS, RevokedKey};
use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{ContactError, StoreError};

mod codec;

/// The prefix of a record name; the account id in hex follows.
const NAME_PREFIX: &str = "contact.device_notices.v1.";

/// One pending notice: a device of a contact was removed. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ContactDeviceNotice {
    account_id: AccountId,
    device_id: DeviceId,
    key: DeviceAuthPublicKey,
    raised_at_unix_seconds: u64,
}

impl ContactDeviceNotice {
    /// The contact whose device was removed.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The id the removed device had in the contact's list.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The key of the removed device.
    #[must_use]
    pub const fn key(&self) -> &DeviceAuthPublicKey {
        &self.key
    }

    /// The local time the profile learned of the removal, in Unix seconds: for
    /// display only, never used for a decision.
    #[must_use]
    pub const fn raised_at_unix_seconds(&self) -> u64 {
        self.raised_at_unix_seconds
    }

    fn of(account_id: AccountId, entry: &Entry) -> Self {
        Self {
            account_id,
            device_id: entry.device_id,
            key: entry.key,
            raised_at_unix_seconds: entry.raised_at_unix_seconds,
        }
    }
}

/// The name of the notices record of the contact whose account digits are
/// `account_hex`.
fn record_name(account_hex: &str) -> String {
    format!("{NAME_PREFIX}{account_hex}")
}

/// Raises one notice for each of `revoked`, the keys the caller found newly in
/// the revoked set of the contact `account_id`, inside `transaction`: the
/// notices are stored with the other writes of the transaction or not at all
/// (a caller that fails after this returns the error from its closure, which
/// rolls them back). A key that already has a pending notice raises none. The
/// time is `raised_at_unix_seconds`. Returns the notices raised, in ascending
/// key order, for the event the caller sends after the commit.
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`] when the stored record is not
/// canonical; [`ContactError::ContactDeviceNoticesFull`] when the contact would
/// hold more than [`MAX_REVOKED_KEYS`] notices (nothing is written);
/// [`ContactError::ContactDeviceNoticesChanged`] when the stored record changed
/// during the call; [`StoreError::Sqlite`].
pub fn raise_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    revoked: &[RevokedKey],
    raised_at_unix_seconds: u64,
) -> Result<Vec<ContactDeviceNotice>, StoreError> {
    if revoked.is_empty() {
        return Ok(Vec::new());
    }
    let name = record_name(&contacts::account_hex(account_id));
    let stored = transaction.get(&name)?;
    let mut entries = stored
        .as_deref()
        .map(|record| codec::decode(record))
        .transpose()?
        .unwrap_or_default();
    let held: BTreeSet<[u8; DEVICE_AUTH_PUBLIC_KEY_BYTES]> =
        entries.iter().map(|entry| entry.key.serialize()).collect();
    let mut raised: Vec<Entry> = revoked
        .iter()
        .filter(|(_, key)| !held.contains(&key.serialize()))
        .map(|&(device_id, key)| Entry {
            device_id,
            key,
            raised_at_unix_seconds,
        })
        .collect();
    raised.sort_by_key(|entry| entry.key.serialize());
    raised.dedup_by_key(|entry| entry.key.serialize());
    if raised.is_empty() {
        return Ok(Vec::new());
    }
    entries.extend(raised.iter().cloned());
    entries.sort_by_key(|entry| entry.key.serialize());
    if entries.len() > MAX_REVOKED_KEYS {
        return Err(StoreError::Contact(ContactError::ContactDeviceNoticesFull));
    }
    write(
        transaction,
        &name,
        stored.as_deref().map(Vec::as_slice),
        &codec::encode(&entries),
    )?;
    Ok(raised
        .iter()
        .map(|entry| ContactDeviceNotice::of(*account_id, entry))
        .collect())
}

/// Every pending notice of every contact, in ascending order of the contact's
/// account digits and then of the key: what the SDK reports at every unlock,
/// before any network request. The notices of a contact whose record is not
/// canonical are left out (see `attributed_account`).
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`] for a record that is not
/// canonical or that belongs to no stored contact; [`StoreError::Sqlite`].
pub fn pending(database: &Database) -> Result<Vec<ContactDeviceNotice>, StoreError> {
    let mut pending = Vec::new();
    for name in database.names_with_prefix(NAME_PREFIX)? {
        let Some(record) = database.get(&name)? else {
            continue;
        };
        let account_hex = name.strip_prefix(NAME_PREFIX).unwrap_or_default();
        let attributed = contacts::account_of_contact_named(database, account_hex);
        let Some(account_id) = attributed_account(attributed)? else {
            continue;
        };
        for entry in codec::decode(&record)? {
            pending.push(ContactDeviceNotice::of(account_id, &entry));
        }
    }
    Ok(pending)
}

/// What `pending` does with the contact of a notices record. A contact that is
/// not stored leaves a record that belongs to nobody, which is local corruption
/// of the notices. A contact record that is not canonical is skipped: the
/// notices wait, and the contact's own refusal comes when it is read, as with
/// the sweep at open (a corrupt contact must not stop a profile from opening). A
/// failure of the database stays what it is.
fn attributed_account(
    contact: Result<Option<AccountId>, StoreError>,
) -> Result<Option<AccountId>, StoreError> {
    match contact {
        Ok(None) => Err(StoreError::Contact(
            ContactError::ContactDeviceNoticesMalformed,
        )),
        Ok(found) => Ok(found),
        Err(StoreError::Contact(ContactError::ContactMalformed)) => Ok(None),
        Err(other) => Err(other),
    }
}

/// Removes `notices`, in one transaction: the user has seen them. A notice that
/// is not pending (acknowledged before, or never raised) is ignored, so
/// acknowledging twice is not an error. The record of a contact with no notice
/// left is deleted. It changes nothing else: the contact's revoked set, which
/// keeps the revocation, is not touched, so the same list learned again raises
/// nothing.
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`] for a stored record that is not
/// canonical (nothing is changed); [`ContactError::ContactDeviceNoticesChanged`]
/// when a record changed during the call; [`StoreError::Sqlite`].
pub fn acknowledge(database: &Database, notices: &[ContactDeviceNotice]) -> Result<(), StoreError> {
    let mut keys_by_account: BTreeMap<String, BTreeSet<[u8; DEVICE_AUTH_PUBLIC_KEY_BYTES]>> =
        BTreeMap::new();
    for notice in notices {
        keys_by_account
            .entry(contacts::account_hex(notice.account_id()))
            .or_default()
            .insert(notice.key().serialize());
    }
    database.transaction(|transaction| {
        for (account_hex, acknowledged) in &keys_by_account {
            remove_from_record(transaction, &record_name(account_hex), acknowledged)?;
        }
        Ok(())
    })
}

/// Removes the entries of the record `name` whose key is in `acknowledged`.
fn remove_from_record(
    transaction: &Transaction<'_>,
    name: &str,
    acknowledged: &BTreeSet<[u8; DEVICE_AUTH_PUBLIC_KEY_BYTES]>,
) -> Result<(), StoreError> {
    let Some(stored) = transaction.get(name)? else {
        return Ok(());
    };
    let entries = codec::decode(&stored)?;
    let kept: Vec<Entry> = entries
        .iter()
        .filter(|entry| !acknowledged.contains(&entry.key.serialize()))
        .cloned()
        .collect();
    if kept.len() == entries.len() {
        return Ok(());
    }
    if kept.is_empty() {
        transaction.delete(name)?;
        return Ok(());
    }
    write(
        transaction,
        name,
        Some(stored.as_slice()),
        &codec::encode(&kept),
    )
}

/// A compare-and-swap write of `value` under `name`: inserted when `expected`
/// is `None`, replaced only if the stored value is still `expected`.
fn write(
    writer: &impl RecordWriter,
    name: &str,
    expected: Option<&[u8]>,
    value: &[u8],
) -> Result<(), StoreError> {
    let written = match expected {
        None => writer.put_if_absent(name, value)?,
        Some(expected) => writer.replace_if(name, expected, value)?,
    };
    if written {
        Ok(())
    } else {
        Err(StoreError::Contact(
            ContactError::ContactDeviceNoticesChanged,
        ))
    }
}

#[cfg(test)]
mod attribution_tests;
#[cfg(test)]
mod codec_tests;
