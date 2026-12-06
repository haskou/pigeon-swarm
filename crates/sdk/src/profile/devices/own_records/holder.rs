// SPDX-License-Identifier: AGPL-3.0-only
//! Who holds a device id of the own account, and which own keys are revoked
//! (ADR 0011 section 2.6, merge point 6; ADR 0027 section 2.1).
//!
//! A message or send that names a sibling reads the holder from the own lists,
//! never from a contact row. The kept list is the one source of an active
//! holder: only the keep of a gated operation writes it (ADR 0027 section 2.1),
//! so a received list teaches no holder. The observed set may only deny: a key
//! it holds as revoked is no holder from the commit of the observation that
//! learned it (spec section 3.10.4 point 6.8); it never admits or signs, and is
//! read as stored with no signature check, like a contact's revoked set. With
//! no anchor the observed set is empty and the kept list decides alone. A full
//! list revokes by its floor a key it holds no entry for (ADR 0011 point 7.2),
//! and the observation step drops that key from the observed set at once, so
//! both own lists answer "revoked" by the floor as well as by a tombstone, with
//! the `added_at` of the list that names the key. The reads go through the one
//! connection of the profile, so a call inside a transaction sees its writes,
//! which the commit of a receive and of a send rely on.

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList},
};
use pigeon_store::{database::Database, own_device_notices, own_records};

use super::PublishedRecords;
use crate::{
    error::SdkError,
    profile::{Profile, devices::own_observation::own_store_error},
};

impl Profile {
    /// The active holder of `device_id` for the own account in the kept list
    /// ([`Profile::own_holder_in`] on it); `None` when no list was kept, no
    /// active holder, or it is revoked. Errors: `OwnRecordInvalid`, `Store`.
    pub(in crate::profile) fn own_holder(
        &self,
        device_id: DeviceId,
    ) -> Result<Option<RemoteDevice>, SdkError> {
        let Some(kept) = self.published_records_crypto(&self.account_id)? else {
            return Ok(None);
        };
        self.own_holder_in(kept.device_list_crypto(), device_id)
    }

    /// The one rule of "who is the holder of `device_id`": the active holder in
    /// `list` (the kept list or a served one) unless the own lists hold its key
    /// as revoked ([`Profile::own_key_revoked`], with the `added_at` that
    /// `list` gives the key). `None` when there is no active holder or it is
    /// revoked. Errors: as [`Profile::own_holder`].
    pub(in crate::profile) fn own_holder_in(
        &self,
        list: &VerifiedDeviceList,
        device_id: DeviceId,
    ) -> Result<Option<RemoteDevice>, SdkError> {
        let Some(holder) = list.active_device(device_id) else {
            return Ok(None);
        };
        Ok((!self.own_key_revoked(holder.key(), list.devices())?).then_some(holder))
    }

    /// Whether the own lists hold `key` as revoked: the kept list or the
    /// observed set revokes it ([`Profile::own_list_revokes`]), with the
    /// `added_at` that `named_by`, the list that names the key, gives it (a key
    /// no list signed yet has none and is revoked by a tombstone alone).
    /// Errors: as [`Profile::own_holder`].
    pub(in crate::profile) fn own_key_revoked(
        &self,
        key: &DeviceAuthPublicKey,
        named_by: &DeviceSet,
    ) -> Result<bool, SdkError> {
        self.own_list_revokes(key, named_by.added_at(key).unwrap_or(u64::MAX))
    }

    /// [`Profile::own_key_revoked`] for a key that the kept list names, or that
    /// no list names (the key of this device before its first list).
    pub(in crate::profile) fn own_key_revoked_in_kept_list(
        &self,
        key: &DeviceAuthPublicKey,
    ) -> Result<bool, SdkError> {
        let added_at = self
            .published_records_crypto(&self.account_id)?
            .and_then(|kept| kept.device_list_crypto().devices().added_at(key))
            .unwrap_or(u64::MAX);
        self.own_list_revokes(key, added_at)
    }

    /// Whether the kept list or the observed set revokes `key`, first listed at
    /// `added_at`: the one rule is `DeviceSet::revokes` for the kept list and
    /// `ObservedSet::revokes` for the observed set, a tombstone or a floor that
    /// covers `added_at` (ADR 0011 point 7.2). The observed set never admits a
    /// key.
    fn own_list_revokes(&self, key: &DeviceAuthPublicKey, added_at: u64) -> Result<bool, SdkError> {
        let in_kept_list = self
            .published_records_crypto(&self.account_id)?
            .is_some_and(|kept| kept.device_list_crypto().devices().revokes(key, added_at));
        let observed = own_device_notices::load_observed_set(&self.database, &self.account_id)
            .map_err(own_store_error)?;
        Ok(in_kept_list || observed.revokes(key, added_at))
    }
}

/// Every key the own lists of `account_id` hold as revoked, for the start-up
/// sweep: the observed set's and, for a profile with no anchor, the kept list's
/// (read through `PublishedRecords`, which verifies). Each source is read best
/// effort: one that cannot be read is skipped, since the sweep only removes
/// rows and the next open retries; decisions use the fail-closed `own_holder`.
pub(in crate::profile) fn revoked_own_keys(
    database: &Database,
    account_id: &AccountId,
) -> Vec<DeviceAuthPublicKey> {
    let anchored = matches!(
        own_device_notices::load_own_anchor(database, account_id),
        Ok(Some(_))
    );
    let mut revoked: Vec<DeviceAuthPublicKey> =
        own_device_notices::load_observed_set(database, account_id)
            .map(|observed| observed.revoked_keys())
            .unwrap_or_default();
    if !anchored {
        revoked.extend(kept_revoked_keys(database, account_id));
    }
    revoked.sort_by_key(DeviceAuthPublicKey::serialize);
    revoked.dedup();
    revoked
}

/// The revoked keys of the kept list: empty when nothing was kept, the record
/// cannot be read or it does not verify.
fn kept_revoked_keys(database: &Database, account_id: &AccountId) -> Vec<DeviceAuthPublicKey> {
    let Ok(Some(record)) = own_records::load(database) else {
        return Vec::new();
    };
    PublishedRecords::from_record(account_id, &record)
        .map(|kept| kept.device_list_crypto().devices().revoked())
        .unwrap_or_default()
}
