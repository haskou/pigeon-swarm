// SPDX-License-Identifier: AGPL-3.0-only
//! Where this device's own key stands in the account's lists, and what a
//! standby or removed device may do (ADR 0011 section 2.6, merge list, point 4; ADR 0027
//! sections 2.3 and 2.4; card PS-804).
//!
//! A key is **standby** when another key that is not revoked, larger in byte
//! order, holds its device id in the join of the lists (the join of the kept
//! list and the lists the caller holds): contacts then use the larger key and
//! this device is out. A standby device may revoke **its own key** behind the
//! gate and link again, and nothing else: it **refuses to link a device and to
//! revoke another one**, with a typed error ([`SdkError::OwnKeyStandby`]),
//! because a list it signed would carry the decisions of a device that
//! contacts no longer hear. A **removed** device (its own key revoked) signs
//! nothing at all ([`SdkError::OwnDeviceRemoved`]).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
};

use crate::error::SdkError;
use crate::profile::Profile;

/// What this device's own key is, in the join of the lists the caller holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnKeyStanding {
    /// Listed, not revoked, and the key that holds its id.
    Active,
    /// Listed and not revoked, but a larger key holds its id.
    Standby,
    /// Revoked: this device was removed from the account.
    Removed,
    /// No list names the key (a profile before its first list).
    Unlisted,
}

impl Profile {
    /// The standing of this device's own key in the join of `lists` and the
    /// list this profile kept. Nothing is read from the network.
    ///
    /// # Errors
    /// The errors of [`Profile::published_records`];
    /// [`SdkError::PeerRecord`] with `DeviceListFull` when the join holds more
    /// keys than a list names.
    pub(crate) fn own_key_standing(
        &self,
        account_id: &AccountId,
        lists: &[&VerifiedDeviceList],
    ) -> Result<OwnKeyStanding, SdkError> {
        let mut joined = DeviceSet::new();
        for list in lists {
            joined = joined.merge(list.devices())?;
        }
        self.own_key_standing_in(account_id, &joined)
    }

    /// The standing of this device's own key in the join of `listed` and the
    /// list this profile kept: the form for a caller that already holds the
    /// join as a `DeviceSet`.
    ///
    /// # Errors
    /// As [`Profile::own_key_standing`].
    pub(crate) fn own_key_standing_in(
        &self,
        account_id: &AccountId,
        listed: &DeviceSet,
    ) -> Result<OwnKeyStanding, SdkError> {
        let own_key = self.device().auth_key().public_key()?;
        let mut joined = listed.clone();
        if let Some(kept) = self.published_records(account_id)? {
            joined = joined.merge(kept.device_list().devices())?;
        }
        Ok(match joined.status(&own_key) {
            None => OwnKeyStanding::Unlisted,
            Some(DeviceStatus::Active(_)) => OwnKeyStanding::Active,
            Some(DeviceStatus::Standby(_)) => OwnKeyStanding::Standby,
            Some(DeviceStatus::Revoked(_)) => OwnKeyStanding::Removed,
        })
    }

    /// Refuses to link a device unless this device's own key is active: a
    /// standby device links nothing, and a removed one signs nothing (removed
    /// in the observed set, or in the join of the lists).
    ///
    /// # Errors
    /// [`SdkError::OwnKeyStandby`], [`SdkError::OwnDeviceRemoved`]; the errors
    /// of [`Profile::own_key_standing`].
    pub(crate) fn refuse_linking_unless_active(
        &self,
        account_id: &AccountId,
        lists: &[&VerifiedDeviceList],
    ) -> Result<(), SdkError> {
        let _ = self.refuse_sending_when_removed()?;
        match self.own_key_standing(account_id, lists)? {
            OwnKeyStanding::Standby => Err(SdkError::OwnKeyStandby),
            OwnKeyStanding::Removed => Err(SdkError::OwnDeviceRemoved),
            OwnKeyStanding::Active | OwnKeyStanding::Unlisted => Ok(()),
        }
    }

    /// Refuses to revoke `target` unless this device's own key is active, or
    /// the device is standby and `target` is its own key: the only revocation
    /// a standby device may make. A removed device revokes nothing (removed in
    /// the observed set, or in the join of the lists).
    ///
    /// The revocation entries (card PS-816) call this before they sign.
    ///
    /// # Errors
    /// [`SdkError::OwnKeyStandby`], [`SdkError::OwnDeviceRemoved`]; the errors
    /// of [`Profile::own_key_standing`].
    pub(crate) fn refuse_revoking_unless_allowed(
        &self,
        account_id: &AccountId,
        lists: &[&VerifiedDeviceList],
        target: &DeviceAuthPublicKey,
    ) -> Result<(), SdkError> {
        let _ = self.refuse_sending_when_removed()?;
        match self.own_key_standing(account_id, lists)? {
            OwnKeyStanding::Standby if *target != self.device().auth_key().public_key()? => {
                Err(SdkError::OwnKeyStandby)
            }
            OwnKeyStanding::Removed => Err(SdkError::OwnDeviceRemoved),
            OwnKeyStanding::Standby | OwnKeyStanding::Active | OwnKeyStanding::Unlisted => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
