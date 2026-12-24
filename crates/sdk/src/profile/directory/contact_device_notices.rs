// SPDX-License-Identifier: AGPL-3.0-only
//! The removed devices of a contact, shown until the user says they were seen (ADR 0011 section
//! 2.6, merge point 6.6; ADR 0028 section 2.9). The safety number stays and sending to the other
//! devices goes on, so this is the only signal of the removal.
//!
//! The store keeps the notices, written in the transaction that stores the revocation, so a front
//! end that never listens loses nothing. A front end lists the lines of one contact, shows them
//! and gives a line back once the user saw it. A line is taken by value and is not `Clone`: one
//! list gives one acknowledgement, and a removal that came after that list stays. Limit: a program
//! that lists one contact twice and takes both lines back can end as many unseen removals as the
//! second line counts without a name, so a program keeps one list of a contact and lists again
//! after each acknowledgement. No call lists the lines of all contacts.

use std::sync::atomic::{AtomicU64, Ordering};

use pigeon_crypto::account::AccountId;
use pigeon_platform::clock::SystemClock;
use pigeon_store::{
    contact_device_notices::{self, RemovedDevices},
    contacts::{ContactRecord, RevokedKey},
    database::Transaction,
    error::StoreError,
};
use tokio::sync::watch;

use crate::{
    error::SdkError,
    identifiers::AccountId as SdkAccountId,
    profile::{Profile, wall_clock::seconds_or_zero},
};

/// What happened to the devices a [`ContactDeviceChange`] counts. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContactDeviceChangeKind {
    /// The contact removed the devices from its list.
    Removed,
}

/// One line about the devices of a contact that the user has not seen yet, of one kind. Made by
/// [`Profile::contact_device_changes`] and
/// [`Handle::contact_device_changes`](crate::Handle::contact_device_changes), and given back by
/// value once the user saw it. It names no device and gives no key. Public data.
pub struct ContactDeviceChange {
    /// The open of the profile that made the line.
    opened: u64,
    removed: RemovedDevices,
}

impl ContactDeviceChange {
    /// What happened to the devices.
    #[must_use]
    pub const fn kind(&self) -> ContactDeviceChangeKind {
        ContactDeviceChangeKind::Removed
    }

    /// How many devices the line counts, at least 1; it saturates at `u32::MAX`.
    #[must_use]
    pub fn count(&self) -> u32 {
        self.removed.count()
    }

    /// When this device learned of the last one, in Unix seconds, or `None` when the clock could
    /// not be read for one of them. For display only, never used for a decision.
    #[must_use]
    pub const fn last_seen(&self) -> Option<u64> {
        self.removed.last_seen_unix_seconds()
    }
}

impl std::fmt::Debug for ContactDeviceChange {
    /// What the getters give: neither the account nor a key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ContactDeviceChange")
            .field("kind", &self.kind())
            .field("count", &self.count())
            .field("last_seen", &self.last_seen())
            .finish_non_exhaustive()
    }
}

/// Why a line was not taken. Nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ContactDeviceChangeError {
    /// Another handle, or an earlier open of the profile, listed the line. Nothing was read: list
    /// the lines again.
    #[error("the line about the devices of a contact was listed by another handle")]
    OfAnotherHandle,
    /// The notices could not be read or written.
    #[error(transparent)]
    Own(#[from] SdkError),
}

/// How many profiles this process opened: each takes its number from here.
static PROFILES_OPENED: AtomicU64 = AtomicU64::new(0);

/// The number of this open, which every line carries, and the wake.
pub(in crate::profile) struct ContactDeviceNotices {
    opened: u64,
    /// The wake of the owned handle: the notices changed, list them again.
    wake: watch::Sender<()>,
}

impl ContactDeviceNotices {
    /// Those of a profile that opens now.
    pub(in crate::profile) fn of_a_new_open() -> Self {
        Self {
            opened: PROFILES_OPENED.fetch_add(1, Ordering::Relaxed),
            wake: watch::Sender::new(()),
        }
    }

    /// Tells every receiver of the wake that the stored notices changed. It never fails, also
    /// when nobody listens.
    pub(in crate::profile) fn wake(&self) {
        self.wake.send_replace(());
    }
}

/// Raises, inside `transaction`, the notices of the `entries` that `record`, replacing `held`,
/// newly revokes, and counts every notice of a key `record` does not hold as revoked; nothing
/// when no contact was stored before (first sight, the list is the baseline). Whether it raised
/// one: the caller wakes the front end after the commit.
pub(in crate::profile) fn raise(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    held: Option<&ContactRecord>,
    record: &ContactRecord,
    entries: &[RevokedKey],
) -> Result<bool, StoreError> {
    if held.is_none() {
        return Ok(false);
    }
    contact_device_notices::raise_in(
        transaction,
        account_id,
        record,
        entries,
        seconds_or_zero(&SystemClock),
    )
}

impl Profile {
    /// The lines about the devices of the contact `account` that the user has not seen: one for
    /// the devices it removed, or none. Read from the profile file with no network request; no
    /// device key is checked. An account that is no contact has none.
    ///
    /// # Errors
    /// `Store` (`ContactDeviceNoticesMalformed`) for a record that does not decode: never an empty
    /// list.
    pub fn contact_device_changes(
        &self,
        account: SdkAccountId,
    ) -> Result<Vec<ContactDeviceChange>, SdkError> {
        let removed = contact_device_notices::removed_devices(&self.database, account.as_crypto())?;
        Ok(removed
            .map(|removed| ContactDeviceChange {
                opened: self.contact_device_notices.opened,
                removed,
            })
            .into_iter()
            .collect())
    }

    /// Ends `change`: the user saw the devices it counts. It takes back what the line showed and
    /// nothing more, so a removal that came after the list stays and is listed again. A second line
    /// of the same contact, listed before this one was taken back, can end as many unseen removals
    /// as it counts without a name: list again after each acknowledgement. Local only: nothing is
    /// signed or sent, and the contact keeps the devices as revoked.
    ///
    /// # Errors
    /// [`ContactDeviceChangeError::OfAnotherHandle`] for a line this open of the profile did not
    /// list, before any read; [`ContactDeviceChangeError::Own`] for a record that does not decode
    /// or a store that fails, with nothing written.
    pub fn acknowledge_contact_device_change(
        &self,
        change: ContactDeviceChange,
    ) -> Result<(), ContactDeviceChangeError> {
        let ContactDeviceChange { opened, removed } = change;
        if opened != self.contact_device_notices.opened {
            return Err(ContactDeviceChangeError::OfAnotherHandle);
        }
        contact_device_notices::acknowledge(&self.database, removed).map_err(SdkError::from)?;
        self.contact_device_notices.wake();
        Ok(())
    }

    /// A receiver of the wake that fires after a commit that raised a notice and after an
    /// acknowledgement (ADR 0028 section 2.9): the owned handle takes it once and keeps it.
    pub(crate) fn contact_device_notice_wake(&self) -> watch::Receiver<()> {
        self.contact_device_notices.wake.subscribe()
    }
}

#[cfg(test)]
impl Profile {
    /// Adds to the stored notices of `account`, which hold one that names a device, `count`
    /// removals that no notice names, as the store writes them after a list dropped the keys.
    pub(crate) fn plant_counted_removals_for_a_test(&self, account: &AccountId, count: u32) {
        let digits = crate::lowercase_hex(account.as_bytes());
        let name = format!("contact.device_notices.v1.{digits}");
        let mut record = self.database.get(&name).unwrap().unwrap().to_vec();
        let entries = u16::from_be_bytes([record[1], record[2]]) + 1;
        record[1..3].copy_from_slice(&entries.to_be_bytes());
        record.push(0x02);
        record.extend_from_slice(&count.to_be_bytes());
        record.extend_from_slice(&1_u64.to_be_bytes());
        self.database.put(&name, &record).unwrap();
    }

    /// Makes the stored notices of `account` a record that does not decode.
    pub(crate) fn damage_contact_device_notices_for_a_test(&self, account: &AccountId) {
        let digits = crate::lowercase_hex(account.as_bytes());
        let name = format!("contact.device_notices.v1.{digits}");
        self.database.put(&name, b"not a record").unwrap();
    }
}
