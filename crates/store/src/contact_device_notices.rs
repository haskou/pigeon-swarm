// SPDX-License-Identifier: AGPL-3.0-only
//! The notices of removed contact devices (spec section 3.10.4 point 6.6): when a contact's
//! revoked set gains a key, the profile keeps one notice until the user acknowledges it.
//! The safety number does not change and sending is not blocked, so the notice is the only signal.
//!
//! The notices are persisted like the own-device notices (ADR 0027 section 2.5); [`raise_in`]
//! writes them in the caller's [`Transaction`], the one that stores the revocation. A notice names
//! a device only while the contact record holds its key as revoked; every other pending one is
//! counted in the one aggregate of the contact, so a contact holds at most [`MAX_REVOKED_KEYS`] + 1
//! notices and a store of notices never refuses a revocation. [`acknowledge`] only removes.
//! One record per contact, `contact.device_notices.v1.<account id>`: format `0x02`, a count
//! (1..=[`MAX_REVOKED_KEYS`] + 1), the device entries ascending by key, at most one aggregate last.
//! A record that is not exactly what [`raise_in`] writes is local corruption
//! ([`ContactError::ContactDeviceNoticesMalformed`]), never skipped, never rewritten.
//! All public data. Layout and bound: ADR 0011 section 2.6.7, `contact_device_notices.rs`.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::DEVICE_AUTH_PUBLIC_KEY_BYTES;

use self::codec::{Aggregate, Entry, Notices, RawNotices};
use crate::contacts::{self, ContactRecord, MAX_REVOKED_KEYS, RevokedKey};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

mod codec;

/// The prefix of a record name; the account id in hex follows.
const NAME_PREFIX: &str = "contact.device_notices.v1.";

/// The serialized form of a device key, by which notices are matched.
type KeyBytes = [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES];

/// One pending notice that names a removed device of a contact. Public data.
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

/// The aggregate notice of a contact: how many of its devices were removed
/// whose notice no longer names them (spec section 3.10.4 point 6.6). Public
/// data; it names no device.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ContactDevicesRemoved {
    account_id: AccountId,
    count: u32,
    raised_at_unix_seconds: u64,
}

impl ContactDevicesRemoved {
    /// The contact whose devices were removed.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// How many removed devices the notice counts, at least 1, as it was read;
    /// it saturates at `u32::MAX`.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// The local time of the last removal it counted, in Unix seconds: for
    /// display only, never used for a decision.
    #[must_use]
    pub const fn raised_at_unix_seconds(&self) -> u64 {
        self.raised_at_unix_seconds
    }

    const fn of(account_id: AccountId, aggregate: Aggregate) -> Self {
        Self {
            account_id,
            count: aggregate.count,
            raised_at_unix_seconds: aggregate.raised_at_unix_seconds,
        }
    }
}

/// Notices of contact devices: those that name a device, in ascending order of
/// the contact and then of the key, and the aggregates, in ascending order of
/// the contact. Public data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ContactNotices {
    devices: Vec<ContactDeviceNotice>,
    removed: Vec<ContactDevicesRemoved>,
}

impl ContactNotices {
    /// The notices that name a device.
    #[must_use]
    pub fn devices(&self) -> &[ContactDeviceNotice] {
        &self.devices
    }

    /// The aggregate notices, at most one per contact.
    #[must_use]
    pub fn removed(&self) -> &[ContactDevicesRemoved] {
        &self.removed
    }

    /// Whether there is no notice at all.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.removed.is_empty()
    }

    /// The two lists: the notices that name a device, then the aggregates.
    #[must_use]
    pub fn into_parts(self) -> (Vec<ContactDeviceNotice>, Vec<ContactDevicesRemoved>) {
        (self.devices, self.removed)
    }
}

/// The name of the notices record of the contact whose account digits are
/// `account_hex`.
fn record_name(account_hex: &str) -> String {
    format!("{NAME_PREFIX}{account_hex}")
}

/// Raises, inside `transaction`, one notice for each of `revoked` (the keys
/// the caller found newly revoked for the contact `account_id`, whose new
/// record is `record`) that has none pending, then counts in the contact's
/// aggregate, and removes, every notice of a key `record` does not hold as
/// revoked, those just raised included. Returns what the call raised: the new
/// notices that name a device and, when it grew, the aggregate as stored.
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`] when the stored record is not
/// canonical; [`ContactError::ContactDeviceNoticesFull`] when more than
/// [`MAX_REVOKED_KEYS`] notices would name a device, which the revoked set of
/// `record` bounds; [`ContactError::ContactDeviceNoticesChanged`] when the stored
/// record changed during the call; [`StoreError::BackendFault`].
pub fn raise_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    record: &ContactRecord,
    revoked: &[RevokedKey],
    raised_at_unix_seconds: u64,
) -> Result<ContactNotices, StoreError> {
    let name = record_name(&contacts::account_hex(account_id));
    let stored = transaction.get(&name)?;
    if revoked.is_empty() && stored.is_none() {
        return Ok(ContactNotices::default());
    }
    let mut notices = stored
        .as_deref()
        .map(|record| codec::decode(record))
        .transpose()?
        .unwrap_or_default();
    let raised = add_new(&mut notices.devices, revoked, raised_at_unix_seconds);
    let grew = fold_unheld(&mut notices, record, raised_at_unix_seconds);
    if notices.devices.len() > MAX_REVOKED_KEYS {
        return Err(StoreError::Contact(ContactError::ContactDeviceNoticesFull));
    }
    let encoded = codec::encode(&notices);
    if stored.as_deref() == Some(&encoded) {
        // Nothing new and nothing to count: a replay writes nothing.
        return Ok(ContactNotices::default());
    }
    write(
        transaction,
        &name,
        stored.as_deref().map(Vec::as_slice),
        &encoded,
    )?;
    let kept: BTreeSet<KeyBytes> = notices
        .devices
        .iter()
        .map(|entry| entry.key.serialize())
        .collect();
    Ok(ContactNotices {
        devices: raised
            .iter()
            .filter(|entry| kept.contains(&entry.key.serialize()))
            .map(|entry| ContactDeviceNotice::of(*account_id, entry))
            .collect(),
        removed: notices
            .aggregate
            .filter(|_| grew)
            .map(|aggregate| ContactDevicesRemoved::of(*account_id, aggregate))
            .into_iter()
            .collect(),
    })
}

/// Adds to `devices` a notice for each of `revoked` that has none, keeping the
/// ascending key order; returns the notices added.
fn add_new(devices: &mut Vec<Entry>, revoked: &[RevokedKey], raised_at: u64) -> Vec<Entry> {
    let held: BTreeSet<KeyBytes> = devices.iter().map(|entry| entry.key.serialize()).collect();
    let mut raised: Vec<Entry> = revoked
        .iter()
        .filter(|(_, key)| !held.contains(&key.serialize()))
        .map(|&(device_id, key)| Entry {
            device_id,
            key,
            raised_at_unix_seconds: raised_at,
        })
        .collect();
    raised.sort_by_key(|entry| entry.key.serialize());
    raised.dedup_by_key(|entry| entry.key.serialize());
    devices.extend(raised.iter().cloned());
    devices.sort_by_key(|entry| entry.key.serialize());
    raised
}

/// The one rule of the aggregate (spec section 3.10.4 point 6.6): every notice
/// in `notices` of a key that `record` does not hold as revoked leaves and is
/// counted in the aggregate, whose count saturates and whose time becomes
/// `raised_at`. Returns whether the aggregate grew.
fn fold_unheld(notices: &mut Notices, record: &ContactRecord, raised_at: u64) -> bool {
    let revoked: BTreeSet<KeyBytes> = record
        .revoked_keys()
        .iter()
        .map(|(_, key)| key.serialize())
        .collect();
    let before = notices.devices.len();
    notices
        .devices
        .retain(|entry| revoked.contains(&entry.key.serialize()));
    let folded = u32::try_from(before - notices.devices.len()).unwrap_or(u32::MAX);
    if folded == 0 {
        return false;
    }
    let counted = notices.aggregate.map_or(0, |aggregate| aggregate.count);
    notices.aggregate = Some(Aggregate {
        count: counted.saturating_add(folded),
        raised_at_unix_seconds: raised_at,
    });
    true
}

/// Refuses a notices record whose layout is not canonical and one that belongs
/// to no stored contact, and checks no device key: what the open of a profile
/// reads of the notices (ADR 0028 section 2.10). The contact row is looked for
/// by its name alone, so what that row holds is not judged here. No record at
/// all is fine.
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`]; [`StoreError::BackendFault`].
pub fn check_notices_layout(database: &Database) -> Result<(), StoreError> {
    let names = database.names_with_prefix(NAME_PREFIX)?;
    if names.is_empty() {
        return Ok(());
    }
    let contacts = contacts::stored_account_hexes(database)?;
    for name in names {
        let Some(record) = database.get(&name)? else {
            continue;
        };
        RawNotices::parse(&record)?;
        let account_hex = name.strip_prefix(NAME_PREFIX).unwrap_or_default();
        if !contacts.contains(account_hex) {
            return Err(StoreError::Contact(
                ContactError::ContactDeviceNoticesMalformed,
            ));
        }
    }
    Ok(())
}

/// Every pending notice of every contact, in ascending order of the contact's
/// account digits and then of the key: what the SDK lists on request, before
/// any network request. Each key it returns is checked. The notices of a
/// contact whose record is not canonical are left out (see
/// `attributed_account`).
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`] for a record that is not
/// canonical or that belongs to no stored contact; [`StoreError::BackendFault`].
pub fn pending(database: &Database) -> Result<ContactNotices, StoreError> {
    let mut pending = ContactNotices::default();
    for name in database.names_with_prefix(NAME_PREFIX)? {
        let Some(record) = database.get(&name)? else {
            continue;
        };
        let account_hex = name.strip_prefix(NAME_PREFIX).unwrap_or_default();
        let attributed = contacts::account_of_contact_named(database, account_hex);
        let Some(account_id) = attributed_account(attributed)? else {
            continue;
        };
        let notices = codec::decode(&record)?;
        for entry in &notices.devices {
            pending
                .devices
                .push(ContactDeviceNotice::of(account_id, entry));
        }
        if let Some(aggregate) = notices.aggregate {
            pending
                .removed
                .push(ContactDevicesRemoved::of(account_id, aggregate));
        }
    }
    Ok(pending)
}

/// What `pending` does with the contact of a notices record. A contact that is
/// not stored leaves a record that belongs to nobody, which is local corruption
/// of the notices. A contact record that is not canonical is skipped: the
/// notices wait, and the contact's own refusal comes when it is read (a corrupt
/// contact must not hide the notices of the others). A failure of the database
/// stays what it is.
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

/// What the user acknowledged of one contact: the keys of the notices that
/// name a device, and the largest aggregate count shown.
#[derive(Default)]
struct Acknowledged {
    keys: BTreeSet<KeyBytes>,
    removed: u32,
}

/// Removes `notices` and subtracts `removed` from the aggregates, in one
/// transaction: the user has seen them. A notice that is not pending is
/// ignored, so acknowledging twice is not an error. Of an aggregate the
/// largest count acknowledged for its contact is subtracted and it goes at 0,
/// so a removal counted after the read stays pending. A record with no notice
/// left is deleted; nothing else changes, so the same list raises nothing.
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`] for a stored record that is not
/// canonical (nothing is changed); [`ContactError::ContactDeviceNoticesChanged`]
/// when a record changed during the call; [`StoreError::BackendFault`].
pub fn acknowledge(
    database: &Database,
    notices: &[ContactDeviceNotice],
    removed: &[ContactDevicesRemoved],
) -> Result<(), StoreError> {
    let mut by_account: BTreeMap<String, Acknowledged> = BTreeMap::new();
    for notice in notices {
        by_account
            .entry(contacts::account_hex(notice.account_id()))
            .or_default()
            .keys
            .insert(notice.key().serialize());
    }
    for aggregate in removed {
        let acknowledged = by_account
            .entry(contacts::account_hex(aggregate.account_id()))
            .or_default();
        acknowledged.removed = acknowledged.removed.max(aggregate.count());
    }
    database.transaction(|transaction| {
        for (account_hex, acknowledged) in &by_account {
            remove_from_record(transaction, &record_name(account_hex), acknowledged)?;
        }
        Ok(())
    })
}

/// Removes, inside `transaction`, the notices record of `account_id` whatever it holds: the
/// contact is deleted, so no notice of it stays to be shown (ADR 0011 section 2.6.7, "The
/// tombstone"). A record that is not canonical goes too: a delete repairs, it never reads.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    transaction.delete(&record_name(&contacts::account_hex(account_id)))?;
    Ok(())
}

/// Removes from the record `name` what `acknowledged` names.
fn remove_from_record(
    transaction: &Transaction<'_>,
    name: &str,
    acknowledged: &Acknowledged,
) -> Result<(), StoreError> {
    let Some(stored) = transaction.get(name)? else {
        return Ok(());
    };
    let notices = codec::decode(&stored)?;
    let kept = Notices {
        devices: notices
            .devices
            .iter()
            .filter(|entry| !acknowledged.keys.contains(&entry.key.serialize()))
            .cloned()
            .collect(),
        aggregate: notices.aggregate.and_then(|aggregate| {
            let count = aggregate.count.saturating_sub(acknowledged.removed);
            (count > 0).then_some(Aggregate { count, ..aggregate })
        }),
    };
    if kept == notices {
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
    writer: &impl RawRecords,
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
#[cfg(test)]
mod fold_tests;
