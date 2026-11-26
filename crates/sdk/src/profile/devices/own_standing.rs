// SPDX-License-Identifier: AGPL-3.0-only
//! Where this device's own key stands in the account's lists, and what a
//! standby or removed device may do (ADR 0011 section 2.6, merge list, point 4;
//! ADR 0027 sections 2.3 and 2.4).
//!
//! The verdicts are pure and live in `pigeon_core::own_list::standing`
//! ([`OwnKeyStanding`], [`refuse_signing`]). This module is the profile's half:
//! it reads what only the profile holds (the observed set of D16, the kept
//! list), builds the join of the lists, asks the one rule, and maps its typed
//! refusal to [`SdkError::OwnKeyStandby`] and [`SdkError::OwnDeviceRemoved`].
//! The entries below, the plan of a revocation round (`own_list::plan`) and
//! the public entry of `own_devices` (for the front ends) all call that rule.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_core::own_list::standing::{OwnKeyStanding, SigningRefusal, refuse_signing};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, VerifiedDeviceList},
};

use crate::error::SdkError;
use crate::profile::Profile;

impl From<SigningRefusal> for SdkError {
    fn from(refusal: SigningRefusal) -> Self {
        match refusal {
            SigningRefusal::OwnKeyStandby => Self::OwnKeyStandby,
            SigningRefusal::OwnDeviceRemoved => Self::OwnDeviceRemoved,
        }
    }
}

impl Profile {
    /// The standing of this device's own key in the join of `lists` and the
    /// kept list.
    /// Removed when D16 holds ([`Profile::own_device_is_removed`]); else the
    /// status of the join (D12, D13, `DeviceSet::status`), where a key the join
    /// revokes reads as removed too, the refusing side. Nothing is read from
    /// the network.
    ///
    /// # Errors
    /// The errors of [`Profile::own_device_is_removed`] and of
    /// [`Profile::published_records`]; [`SdkError::PeerRecord`] with
    /// `DeviceListFull` when the join holds more keys than a list names.
    pub(crate) fn own_key_standing(
        &self,
        account_id: &AccountId,
        lists: &[&VerifiedDeviceList],
    ) -> Result<OwnKeyStanding, SdkError> {
        if self.own_device_is_removed()? {
            return Ok(OwnKeyStanding::Removed);
        }
        let mut joined = DeviceSet::new();
        for list in lists {
            joined = joined.merge(list.devices())?;
        }
        let own_key = self.device().auth_key().public_key()?;
        if let Some(kept) = self.published_records(account_id)? {
            joined = joined.merge(kept.device_list().devices())?;
        }
        Ok(OwnKeyStanding::of(joined.status(&own_key)))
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
        Ok(refuse_signing(
            self.own_key_standing(account_id, lists)?,
            false,
        )?)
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
        let standing = self.own_key_standing(account_id, lists)?;
        Ok(refuse_signing(
            standing,
            *target == self.device().auth_key().public_key()?,
        )?)
    }
}

#[cfg(test)]
mod tests;
