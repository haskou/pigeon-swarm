// SPDX-License-Identifier: AGPL-3.0-only
//! Where this device's own key stands in the account's lists, and what a
//! standby or removed device may do (ADR 0011 section 2.6, merge list, point 4; ADR 0027
//! sections 2.3 and 2.4).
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
//!
//! That rule is [`refuse_signing`], a pure function of the standing: the
//! profile entries below, the plan of a revocation round (`own_list::plan`) and
//! the public entry of `own_devices` (for the front ends) all call it.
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

impl OwnKeyStanding {
    /// The standing of a key from its status in a set of devices: `None` when
    /// the set does not list it.
    #[must_use]
    pub(crate) const fn of(status: Option<DeviceStatus>) -> Self {
        match status {
            None => Self::Unlisted,
            Some(DeviceStatus::Active(_)) => Self::Active,
            Some(DeviceStatus::Standby(_)) => Self::Standby,
            Some(DeviceStatus::Revoked(_)) => Self::Removed,
        }
    }
}

/// The one rule of what a device may sign for the account, from the standing of
/// its own key (ADR 0011 section 2.6, merge list, point 4; ADR 0027 section
/// 2.4). A standby device signs nothing but the revocation of its own key
/// (`revoking_own_key`); a removed device signs nothing; an active or unlisted
/// one signs. Linking a device and publishing the kept list name no key of the
/// device itself, so they pass `false`.
///
/// # Errors
/// [`SdkError::OwnKeyStandby`] for a standby device that does not revoke its
/// own key, [`SdkError::OwnDeviceRemoved`] for a removed one.
pub(crate) fn refuse_signing(
    standing: OwnKeyStanding,
    revoking_own_key: bool,
) -> Result<(), SdkError> {
    match standing {
        OwnKeyStanding::Standby if !revoking_own_key => Err(SdkError::OwnKeyStandby),
        OwnKeyStanding::Removed => Err(SdkError::OwnDeviceRemoved),
        OwnKeyStanding::Standby | OwnKeyStanding::Active | OwnKeyStanding::Unlisted => Ok(()),
    }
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
        Ok(OwnKeyStanding::of(joined.status(&own_key)))
    }

    /// The standing a signing entry judges: a device removed in the observed
    /// set is refused first, then the standing in the join of `lists` and the
    /// kept list is read (the two sources are different: the observed set can
    /// show the removal before any list does).
    fn standing_for_signing(
        &self,
        account_id: &AccountId,
        lists: &[&VerifiedDeviceList],
    ) -> Result<OwnKeyStanding, SdkError> {
        let _ = self.refuse_sending_when_removed()?;
        self.own_key_standing(account_id, lists)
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
        refuse_signing(self.standing_for_signing(account_id, lists)?, false)
    }

    /// Refuses to revoke `target` unless this device's own key is active, or
    /// the device is standby and `target` is its own key: the only revocation
    /// a standby device may make. A removed device revokes nothing (removed in
    /// the observed set, or in the join of the lists).
    ///
    /// The revocation entries call this before they sign.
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
        let standing = self.standing_for_signing(account_id, lists)?;
        refuse_signing(standing, *target == self.device().auth_key().public_key()?)
    }
}

#[cfg(test)]
mod tests;
