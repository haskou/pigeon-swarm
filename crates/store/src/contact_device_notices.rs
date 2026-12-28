// SPDX-License-Identifier: AGPL-3.0-only
//! The notices about the devices of a contact (spec section 3.10.4 point 6.6): one for each key
//! its revoked set gains, and a count of the devices its list adds, kept until the user
//! acknowledges them. The safety number does not change and sending is not blocked, so the notice
//! is the only signal.
//!
//! [`raise_in`] writes them in the caller's [`Transaction`], the one that stores the list. A notice
//! names a removed device only while the contact record holds its key as revoked; every other
//! removed one is counted in one aggregate, and every added one in another, so a contact holds at
//! most [`MAX_REVOKED_KEYS`] + 2 entries and a store of notices never refuses a list. The user sees
//! one line for each kind ([`device_changes`]); [`acknowledge_removed`] and [`acknowledge_added`]
//! take a line back and remove nothing the line did not show.
//! A record that is not exactly what [`raise_in`] writes is local corruption
//! ([`ContactError::ContactDeviceNoticesMalformed`]), never skipped, never rewritten.
//! All public data. Layout and bound: ADR 0011 section 2.6.7, `contact_device_notices.rs`.

use std::collections::BTreeSet;

use pigeon_crypto::account::AccountId;
use pigeon_proto::identity_records::DEVICE_AUTH_PUBLIC_KEY_BYTES;

use self::codec::{Aggregate, Entry, Notices, RawNotices, Unchecked};
use crate::contacts::{self, ContactRecord, MAX_REVOKED_KEYS, RevokedKey};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

mod codec;

/// The prefix of a record name, closed to the generic writers of the database; the account id in
/// hex follows.
pub(crate) const NAME_PREFIX: &str = "contact.device_notices.v1.";

/// The serialized form of a device key, by which notices are matched.
type KeyBytes = [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES];

/// The removed devices of one contact that the user has not seen, as one list showed them: the
/// notices that name a device and the count of those that no notice names. Public data.
///
/// It is not `Clone` and [`acknowledge_removed`] takes it by value: what was shown once is taken
/// back once.
#[derive(PartialEq, Eq, Debug)]
pub struct RemovedDevices {
    account_id: AccountId,
    keys: BTreeSet<KeyBytes>,
    /// The aggregate count as it was read, 0 for none.
    aggregate: u32,
    last_seen_unix_seconds: Option<u64>,
}

impl RemovedDevices {
    /// How many removed devices the line counts, at least 1; it saturates at `u32::MAX`.
    #[must_use]
    pub fn count(&self) -> u32 {
        u32::try_from(self.keys.len())
            .unwrap_or(u32::MAX)
            .saturating_add(self.aggregate)
    }

    /// The local time at which the profile learned of the last removal, in Unix seconds, or `None`
    /// when the time of one of them is 0, a clock that could not be read: for display only, never
    /// used for a decision.
    #[must_use]
    pub const fn last_seen_unix_seconds(&self) -> Option<u64> {
        self.last_seen_unix_seconds
    }
}

/// The devices one contact added that the user has not seen, as one list showed them: a count, with
/// no key and no device id. Public data.
///
/// It is not `Clone` and [`acknowledge_added`] takes it by value, as [`RemovedDevices`].
#[derive(PartialEq, Eq, Debug)]
pub struct AddedDevices {
    account_id: AccountId,
    aggregate: Aggregate,
}

impl AddedDevices {
    /// How many added devices the line counts, at least 1; it saturates at `u32::MAX`.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.aggregate.count
    }

    /// The local time at which the profile learned of the last addition, in Unix seconds, or `None`
    /// when the clock could not be read then: for display only, never used for a decision.
    #[must_use]
    pub fn last_seen_unix_seconds(&self) -> Option<u64> {
        last_known(std::iter::once(self.aggregate.raised_at_unix_seconds))
    }
}

/// What the user has not seen about the devices of one contact: at most one line for each kind.
#[derive(PartialEq, Eq, Debug, Default)]
pub struct DeviceChanges {
    /// The devices the contact removed.
    pub removed: Option<RemovedDevices>,
    /// The devices the contact added.
    pub added: Option<AddedDevices>,
}

/// The last of `times`, or `None` when one of them is 0 (no clock) or there is none.
fn last_known(times: impl Iterator<Item = u64> + Clone) -> Option<u64> {
    let last = times.clone().max();
    last.filter(|_| times.into_iter().all(|time| time != 0))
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
/// revoked, those just raised included, and adds `added` (the devices the caller
/// found newly listed) to the count of added devices. Returns whether it raised
/// or counted one: `false` for a replay, which writes nothing.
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
    added: u32,
    raised_at_unix_seconds: u64,
) -> Result<bool, StoreError> {
    let name = record_name(&contacts::account_hex(account_id));
    let stored = transaction.get(&name)?;
    if revoked.is_empty() && added == 0 && stored.is_none() {
        return Ok(false);
    }
    let mut notices = stored
        .as_deref()
        .map(|record| codec::decode(record))
        .transpose()?
        .unwrap_or_default();
    add_new(&mut notices.devices, revoked, raised_at_unix_seconds);
    fold_unheld(&mut notices, record, raised_at_unix_seconds);
    notices.added = counting(notices.added, added, raised_at_unix_seconds);
    if notices.devices.len() > MAX_REVOKED_KEYS {
        return Err(StoreError::Contact(ContactError::ContactDeviceNoticesFull));
    }
    let encoded = codec::encode(&notices);
    if stored.as_deref() == Some(&encoded) {
        // Nothing new and nothing to count: a replay writes nothing.
        return Ok(false);
    }
    write(
        transaction,
        &name,
        stored.as_deref().map(Vec::as_slice),
        &encoded,
    )?;
    Ok(true)
}

/// Adds to `devices` a notice for each of `revoked` that has none, keeping the
/// ascending key order.
fn add_new(devices: &mut Vec<Entry>, revoked: &[RevokedKey], raised_at: u64) {
    let mut held: BTreeSet<KeyBytes> = devices.iter().map(|entry| entry.key.serialize()).collect();
    for &(device_id, key) in revoked {
        if held.insert(key.serialize()) {
            devices.push(Entry {
                device_id,
                key,
                raised_at_unix_seconds: raised_at,
            });
        }
    }
    devices.sort_by_key(|entry| entry.key.serialize());
}

/// The one rule of the removed devices that no notice names (spec section
/// 3.10.4 point 6.6): every notice in `notices` of a key that `record` does not
/// hold as revoked leaves and is counted in their aggregate.
fn fold_unheld(notices: &mut Notices, record: &ContactRecord, raised_at: u64) {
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
    notices.removed = counting(notices.removed, folded, raised_at);
}

/// The aggregate `stored` with `more` devices counted at `raised_at`: the count
/// saturates and the time becomes that of the last one. No device leaves
/// `stored` as it is.
fn counting(stored: Option<Aggregate>, more: u32, raised_at: u64) -> Option<Aggregate> {
    if more == 0 {
        return stored;
    }
    let counted = stored.map_or(0, |aggregate| aggregate.count);
    Some(Aggregate {
        count: counted.saturating_add(more),
        raised_at_unix_seconds: raised_at,
    })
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

/// What the user has not seen about the devices of the contact `account_id`: what the SDK lists on
/// request. It reads the one record of the contact and returns no key, so it checks none, and no
/// call lists all contacts. A record of no stored contact is refused by the open
/// ([`check_notices_layout`]).
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`] for a record whose layout is not canonical;
/// [`StoreError::BackendFault`].
pub fn device_changes(
    database: &Database,
    account_id: &AccountId,
) -> Result<DeviceChanges, StoreError> {
    let Some(record) = database.get(&record_name(&contacts::account_hex(account_id)))? else {
        return Ok(DeviceChanges::default());
    };
    let Unchecked {
        devices,
        removed,
        added,
    } = RawNotices::parse(&record)?.into_unchecked();
    let times = devices
        .iter()
        .map(|(_, time)| *time)
        .chain(removed.map(|aggregate| aggregate.raised_at_unix_seconds));
    let none_removed = devices.is_empty() && removed.is_none();
    Ok(DeviceChanges {
        removed: (!none_removed).then(|| RemovedDevices {
            account_id: *account_id,
            last_seen_unix_seconds: last_known(times),
            keys: devices.iter().map(|(key, _)| *key).collect(),
            aggregate: removed.map_or(0, |aggregate| aggregate.count),
        }),
        added: added.map(|aggregate| AddedDevices {
            account_id: *account_id,
            aggregate,
        }),
    })
}

/// Takes back `shown`: the user saw these removed devices. The notices it names go, and of the
/// aggregate the count it showed, so a removal counted after the read stays pending; the count of
/// added devices is not touched. A count above the stored one is stale and leaves the aggregate as
/// it is. Limit: of two values read before either was taken back, the second is not stale once as
/// many removals were counted since, and then ends as many unseen ones as it counts without a name.
/// A notice that is not pending is ignored. A record with nothing left is deleted; nothing else
/// changes, so the same list raises nothing.
///
/// # Errors
///
/// [`ContactError::ContactDeviceNoticesMalformed`] for a stored record that is not
/// canonical (nothing is changed); [`ContactError::ContactDeviceNoticesChanged`]
/// when the record changed during the call; [`StoreError::BackendFault`].
pub fn acknowledge_removed(database: &Database, shown: RemovedDevices) -> Result<(), StoreError> {
    let RemovedDevices {
        account_id,
        keys,
        aggregate,
        last_seen_unix_seconds: _,
    } = shown;
    rewrite(database, &account_id, |notices| {
        notices
            .devices
            .retain(|entry| !keys.contains(&entry.key.serialize()));
        notices.removed = unseen(notices.removed, aggregate);
    })
}

/// Takes back `shown`: the user saw these added devices. The count of added devices loses the one
/// that was shown, by the rule and with the limit of [`acknowledge_removed`]; the removed devices
/// are not touched.
///
/// # Errors
///
/// As [`acknowledge_removed`].
#[expect(
    clippy::needless_pass_by_value,
    reason = "one listed value is taken back once: a caller cannot use it again"
)]
pub fn acknowledge_added(database: &Database, shown: AddedDevices) -> Result<(), StoreError> {
    let AddedDevices {
        account_id,
        aggregate,
    } = shown;
    rewrite(database, &account_id, |notices| {
        notices.added = unseen(notices.added, aggregate.count);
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
    RawRecords::delete(
        transaction,
        &record_name(&contacts::account_hex(account_id)),
    )?;
    Ok(())
}

/// Writes the notices of `account_id` as `seen` leaves them, in one transaction: a record with
/// nothing left is deleted, and one that did not change, or that does not exist, is not written.
fn rewrite(
    database: &Database,
    account_id: &AccountId,
    seen: impl FnOnce(&mut Notices),
) -> Result<(), StoreError> {
    let name = record_name(&contacts::account_hex(account_id));
    database.transaction(|transaction| {
        let Some(stored) = transaction.get(&name)? else {
            return Ok(());
        };
        let notices = codec::decode(&stored)?;
        let mut kept = notices.clone();
        seen(&mut kept);
        if kept == notices {
            return Ok(());
        }
        if kept.is_empty() {
            RawRecords::delete(transaction, &name)?;
            return Ok(());
        }
        write(
            transaction,
            &name,
            Some(stored.as_slice()),
            &codec::encode(&kept),
        )
    })
}

/// What is left of the aggregate `stored` once `shown` of it were seen: none when it was all, and
/// `stored` itself when `shown` is above it.
fn unseen(stored: Option<Aggregate>, shown: u32) -> Option<Aggregate> {
    let stored = stored?;
    let count = stored.count.checked_sub(shown).unwrap_or(stored.count);
    (count > 0).then_some(Aggregate { count, ..stored })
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

/// Stores `value` as the notices record of `account_id` with no check, for a test of a row that the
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
    RawRecords::put(
        database,
        &record_name(&contacts::account_hex(account_id)),
        value,
    )
}

#[cfg(test)]
mod codec_tests;
#[cfg(test)]
mod fold_tests;
