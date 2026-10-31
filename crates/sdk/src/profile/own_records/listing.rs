// SPDX-License-Identifier: AGPL-3.0-only
//! The unconfirmed mark of a recovery from the seed (ADR 0025 section 2.8.4,
//! the recovery paragraph; card PS-733).
//!
//! A recovery makes a profile, signs a `DeviceList` that lists the profile's
//! own permanent key, keeps the list in the profile and publishes it. Any list
//! it sent may have reached a node without the device learning so, and the
//! key it lists has exactly one holder, this profile. So the profile is kept
//! once a list was kept, and it says that its listing is **unconfirmed**:
//!
//! * the mark is written in the compare-and-swap of the first keep
//!   ([`Profile::keep_first_unconfirmed_records`]), before the first request
//!   leaves, so the mark *is* the persisted fact "a `DeviceList` request may
//!   have left the device". No error variant adds to it or removes from it;
//! * it is cleared only by [`Profile::confirm_listing`], which takes a verified
//!   list that a node serves and requires it to list this profile's key as the
//!   only non-revoked holder of its id;
//! * while it is set the profile does not open as a [`DeviceIdentity`]
//!   ([`ProfileError::ListingUnconfirmed`]): no send, receive, linking or
//!   revocation. Only the recovery that made it opens it
//!   ([`OpenMode::OpenUnconfirmed`]);
//! * the store decodes it strictly (`pigeon_store::own_records`): a damaged
//!   record is refused, never rewritten.
//!
//! [`DeviceIdentity`]: crate::identity::DeviceIdentity
//! [`OpenMode::OpenUnconfirmed`]: crate::profile::OpenMode::OpenUnconfirmed
//! [`ProfileError::ListingUnconfirmed`]: crate::profile::ProfileError::ListingUnconfirmed

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
    },
};
use pigeon_store::own_records::{self, Observed};

use super::PublishedRecords;
use crate::{
    error::SdkError,
    peer::verify_device_list,
    profile::{Profile, own_observation::Keep},
};

/// A `DeviceList` of the profile's own account exactly as a node served it,
/// with the list its bytes verify to (no held list joined). The confirmation
/// of a recovery's listing takes one, so the served list that confirms is
/// observed from its bytes after the baseline (ADR 0027 section 2.2; review
/// SL-PS804 M1).
pub(crate) struct ServedOwnList {
    bytes: Vec<u8>,
    list: VerifiedDeviceList,
}

impl ServedOwnList {
    /// Verifies `bytes` under `keys`, the account's keys.
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] for a list that does not verify.
    pub(crate) fn verify(bytes: Vec<u8>, keys: &AccountKeys) -> Result<Self, SdkError> {
        let list = verify_device_list(&bytes, keys, None)?;
        Ok(Self { bytes, list })
    }

    /// The verified list.
    pub(crate) const fn list(&self) -> &VerifiedDeviceList {
        &self.list
    }

    /// The bytes as served, for the observation step.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Where a device key stands in a `DeviceList` or a join of lists, for the
/// decisions of the recovery (ADR 0025 2.8.4, point 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// The key is listed and revoked.
    Revoked,
    /// The key is listed, not revoked, and **another key that is not revoked
    /// also carries its id**: the key is the larger one that holds the id over
    /// the other, or the smaller one on standby beside it. Either way the
    /// recovering profile would shadow or be shadowed for good (ADR 0011
    /// section 2.6 point 4).
    Shared,
    /// The key is not in the list, or not under the id of the device.
    Absent,
    /// The key is listed, not revoked, and no other key that is not revoked
    /// carries its id.
    Alone,
}

/// The standing of `key` among the keys of `devices`, as the holder of
/// `device_id`. A key listed under another id than `device_id` is
/// [`Standing::Absent`]: it is not listed as this device.
pub(crate) fn standing_of(
    devices: &DeviceSet,
    device_id: DeviceId,
    key: &DeviceAuthPublicKey,
) -> Standing {
    match devices.status(key) {
        None => Standing::Absent,
        // A revoked key is never valid again, under whatever id it was listed.
        Some(DeviceStatus::Revoked(_)) => Standing::Revoked,
        Some(DeviceStatus::Active(listed) | DeviceStatus::Standby(listed))
            if listed != device_id =>
        {
            Standing::Absent
        }
        Some(DeviceStatus::Active(_) | DeviceStatus::Standby(_)) => {
            let mut without_key = devices.clone();
            // Cannot fail: the key is listed. A failure would read as `Shared`,
            // which only ever makes the caller revoke.
            if without_key.revoke(key).is_ok() && without_key.active_key(device_id).is_none() {
                Standing::Alone
            } else {
                Standing::Shared
            }
        }
    }
}

impl Profile {
    /// Whether the unconfirmed mark is set: the listing of this profile's key
    /// is not yet shown by a verified list a node serves.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `OwnRecordsMalformed` for a stored record that
    /// is not exactly what the store writes (nothing is rewritten over it) and
    /// with `Sqlite`.
    pub(crate) fn listing_unconfirmed(&self) -> Result<bool, SdkError> {
        Ok(own_records::load(&self.database)?.is_some_and(|records| records.listing_unconfirmed()))
    }

    /// Whether this profile kept a `DeviceList` of its own: a request that
    /// carries one may have left the device (the keep comes first). This is
    /// the persisted fact that decides between removing a recovery profile and
    /// keeping it, never the error variant the recovery ended with.
    ///
    /// # Errors
    /// As [`Profile::listing_unconfirmed`].
    pub(crate) fn has_kept_records(&self) -> Result<bool, SdkError> {
        Ok(own_records::load(&self.database)?.is_some())
    }

    /// As [`Profile::keep_published_records`], for the very first keep of a
    /// recovery: the records are stored **with the unconfirmed mark** in the
    /// same compare-and-swap, before the first request carries them.
    ///
    /// # Errors
    /// As [`Profile::keep_published_records`]; [`SdkError::Store`] with
    /// `OwnRecordsChanged` when the profile holds records already (a first
    /// keep is the first write, so a profile that kept any is not a profile
    /// whose first request is still to come).
    pub(crate) fn keep_first_unconfirmed_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<(), SdkError> {
        self.keep_records(account_id, identity_doc, &Keep::RecoveryFirst(device_list))
    }

    /// Whether `served`, a verified `DeviceList` that a node serves, shows this
    /// profile's key listed alone under its id **in the join of the kept list
    /// and the served one** (ADR 0025 2.8.4, point 2, case 4 after cases 1 to
    /// 3). The served list alone is not enough: a kept list of this device that
    /// revokes the key (a giving up whose publication did not settle) or a key
    /// that shares the id only in the join decides cases 2 and 3, not 4.
    ///
    /// A profile that kept no records has nothing to join; the served list
    /// alone decides.
    ///
    /// # Errors
    /// The errors of [`Profile::published_records`]; [`SdkError::PeerRecord`]
    /// with `DeviceListFull` when the join holds more keys than a list names.
    pub(crate) fn listing_confirmable(
        &self,
        account_id: &AccountId,
        served: &VerifiedDeviceList,
    ) -> Result<bool, SdkError> {
        let own_key = self.device().auth_key().public_key()?;
        let alone = |devices: &DeviceSet| {
            standing_of(devices, self.device_id(), &own_key) == Standing::Alone
        };
        if !alone(served.devices()) {
            return Ok(false);
        }
        match self.published_records(account_id)? {
            Some(kept) => Ok(alone(
                &kept.device_list().devices().merge(served.devices())?,
            )),
            None => Ok(true),
        }
    }

    /// Clears the unconfirmed mark on the strength of `served`, a verified
    /// `DeviceList` that a node serves, and leaves the kept records as they
    /// are: **confirmation does not lower the kept version** (every list this
    /// device signs later is signed above the kept version as well).
    ///
    /// Only a list for which [`Profile::listing_confirmable`] holds confirms
    /// the listing. In the transaction that writes the baseline the served
    /// list is then observed from its bytes under `keys` (ADR 0027 section
    /// 2.2: it may carry more than the kept list the baseline comes from);
    /// when the mark is already clear only that observation runs.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] with `UnknownDevice` when the listing is
    /// not confirmable; the errors of [`Profile::listing_confirmable`] and of
    /// [`Profile::observe_received_own_list`]; [`SdkError::Store`] with
    /// `OwnRecordsChanged` when another handle wrote the records in between.
    pub(crate) fn confirm_listing(
        &self,
        account_id: &AccountId,
        keys: &AccountKeys,
        served: &ServedOwnList,
    ) -> Result<(), SdkError> {
        if !self.listing_confirmable(account_id, served.list())? {
            return Err(SdkError::OwnRecordInvalid(RecordError::UnknownDevice));
        }
        crate::profile::stored_seed::check_bound(&self.database, account_id)?;
        let held = own_records::load(&self.database)?;
        let Some(held) = held.filter(own_records::OwnRecords::listing_unconfirmed) else {
            return self.observe_received_own_list(account_id, keys, served.bytes());
        };
        // The baseline of the observed set is the last list the recovery kept
        // (ADR 0027 section 2.6, "Recovery from the seed"); it is written in
        // the transaction that confirms the listing, so a confirmed profile
        // always has its anchor. The served list is observed after the own
        // records are replaced: their writer checks the baseline transition
        // against the stored set.
        let kept = PublishedRecords::from_record(account_id, &held)?;
        let change = self.transact(|transaction| {
            let baseline =
                self.write_recovery_baseline(transaction, account_id, kept.device_list())?;
            // The list stays as it is: only the mark clears.
            let observed = baseline.as_ref().map_or(Observed::SameList, Observed::List);
            own_records::replace_in(
                transaction,
                Some(&held),
                &held.clone().with_confirmed_listing(),
                observed,
            )?;
            self.observe_received_own_list_in(transaction, account_id, keys, served.bytes())
        })?;
        self.report(change);
        Ok(())
    }

    /// Refuses a profile whose listing is unconfirmed: it is not a usable
    /// identity (no send, receive, linking or revocation).
    ///
    /// # Errors
    /// [`crate::profile::ProfileError::ListingUnconfirmed`] when the mark is
    /// set; [`crate::profile::ProfileError::Store`] when the record is
    /// damaged.
    pub(crate) fn refuse_unconfirmed_listing(&self) -> Result<(), crate::profile::ProfileError> {
        refuse_unconfirmed_listing(&self.database)
    }
}

/// As [`Profile::refuse_unconfirmed_listing`], on a database that is not yet
/// wrapped in a [`Profile`] (the check of every open).
pub(in crate::profile) fn refuse_unconfirmed_listing(
    database: &pigeon_store::database::Database,
) -> Result<(), crate::profile::ProfileError> {
    let unconfirmed =
        own_records::load(database)?.is_some_and(|records| records.listing_unconfirmed());
    if unconfirmed {
        Err(crate::profile::ProfileError::ListingUnconfirmed)
    } else {
        Ok(())
    }
}
