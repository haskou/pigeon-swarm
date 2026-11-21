// SPDX-License-Identifier: AGPL-3.0-only
//! Who holds a device id of the own account, and which own keys are revoked
//! (ADR 0011 section 2.6, merge list, point 6, for an owner device and its own
//! account; ADR 0027 section 2.1).
//!
//! A message or a send that names a sibling of this device reads the holder from
//! the own lists, never from a contact row:
//!
//! - the **kept list** is the one source of an active holder. Only a keep of a
//!   gated operation writes it (ADR 0027 section 2.1), so a received list,
//!   attached or served, teaches the holder nothing;
//! - the **observed set** may only deny: a key it holds as revoked is no holder,
//!   from the commit of the observation that learned the revocation (spec
//!   section 3.10.4, point 6.8). It never admits a key, lists one or signs, and
//!   it is read as stored, with no signature check, like the revoked set of a
//!   contact (`contacts::record::revoked`).
//!
//! With no anchor the observed set is empty and the kept list decides alone.
//! The reads go through the one connection of the profile, so a call made inside
//! a transaction of the profile sees the writes of that transaction: the commit
//! of a receive and of a send asks again from inside it.

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceStatus, RemoteDevice, VerifiedDeviceList},
};
use pigeon_store::{database::Database, own_device_notices, own_records};

use super::PublishedRecords;
use crate::{
    error::SdkError,
    profile::{Profile, devices::own_observation::own_store_error},
};

impl Profile {
    /// The active holder of `device_id` for the own account in the kept list
    /// ([`Profile::own_holder_in`] on it). `None` when no list was kept, the id
    /// has no active holder, or its holder is revoked.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] for a kept record or an observed set that
    /// does not verify or decode; [`SdkError::Store`] otherwise.
    pub(in crate::profile) fn own_holder(
        &self,
        device_id: DeviceId,
    ) -> Result<Option<RemoteDevice>, SdkError> {
        let Some(kept) = self.published_records(&self.account_id)? else {
            return Ok(None);
        };
        self.own_holder_in(kept.device_list(), device_id)
    }

    /// The one rule of "who is the holder of `device_id`": the active holder of
    /// the id in `list` (the kept list, or a list a node served) unless the own
    /// lists hold its key as revoked ([`Profile::own_key_revoked`]: a tombstone
    /// of the kept list or a revoked entry of the observed set). `None` when
    /// the id has no active holder in `list` or its holder is revoked.
    ///
    /// # Errors
    /// As [`Profile::own_holder`].
    pub(in crate::profile) fn own_holder_in(
        &self,
        list: &VerifiedDeviceList,
        device_id: DeviceId,
    ) -> Result<Option<RemoteDevice>, SdkError> {
        let Some(holder) = list.active_device(device_id) else {
            return Ok(None);
        };
        Ok((!self.own_key_revoked(holder.key())?).then_some(holder))
    }

    /// Whether the own lists hold `key` as revoked: a tombstone of the kept list
    /// or a revoked entry of the observed set. The send to a sibling asks it of
    /// the holder a served list names, which the kept list may not list yet.
    ///
    /// # Errors
    /// As [`Profile::own_holder`].
    pub(in crate::profile) fn own_key_revoked(
        &self,
        key: &DeviceAuthPublicKey,
    ) -> Result<bool, SdkError> {
        let in_kept_list = self
            .published_records(&self.account_id)?
            .is_some_and(|kept| {
                matches!(
                    kept.device_list().devices().status(key),
                    Some(DeviceStatus::Revoked(_))
                )
            });
        Ok(in_kept_list || self.observed_revoked(key)?)
    }

    /// Whether the observed set holds `key` as revoked (it never admits a key).
    fn observed_revoked(&self, key: &DeviceAuthPublicKey) -> Result<bool, SdkError> {
        let observed = own_device_notices::load_observed_set(&self.database, &self.account_id)
            .map_err(own_store_error)?;
        Ok(observed.is_revoked(key))
    }
}

/// Every key the own lists of `account_id` hold as revoked, for the start-up
/// sweep: the revoked keys of the observed set and, for a profile with no
/// anchor, those of the kept list.
///
/// Every keep of a profile with a baseline joins its list into the observed set
/// in the same transaction (`Profile::observe_kept`), so for such a profile the
/// set already holds what the kept list revokes and nothing is verified here.
/// Only a profile with no anchor (an unconfirmed recovery, whose keeps observe
/// nothing) has the kept list as the one source; the crypto crate has no decoder
/// of a list that skips the signature, so that list is read through the
/// verification that keeps it honest (`PublishedRecords`). The sweep calls this
/// only when a session row or a received grant of the own account exists, so a
/// profile with no sibling pays nothing.
///
/// Every source is read best effort: one that cannot be read (a record that does
/// not verify or decode, a failing read) is skipped, because the sweep only
/// removes rows and the next open tries again. The decisions of a receive and a
/// send read the same records through [`Profile::own_holder`] and
/// [`Profile::own_key_revoked`], which fail closed. An observed set that does not
/// decode also fails the anchor load (both read the same record), so such a
/// profile counts as having no anchor and the kept list is read.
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
        .map(|kept| kept.device_list().devices().revoked())
        .unwrap_or_default()
}
