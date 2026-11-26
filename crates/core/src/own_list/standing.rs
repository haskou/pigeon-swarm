// SPDX-License-Identifier: AGPL-3.0-only
//! Where a device key stands in a `DeviceList` or in a join of lists, and what
//! a standby or removed device may sign: rows D12, D13 and D16 of the state
//! table (spec section 3.2.1; ADR 0011 section 2.6, merge list, point 4; ADR
//! 0027 sections 2.3 and 2.4).
//!
//! A key is **standby** when a larger key that is not revoked holds its device
//! id in the join. Everything here is pure: it reads a [`DeviceSet`] or a status
//! that already verified. [`Standing`] (with [`standing_of`]) tells one key
//! among the keys of a set apart, for the decisions of the recovery;
//! [`OwnKeyStanding`] is this device's own key, for [`refuse_signing`], the one
//! rule of what a device may sign. The caller builds the join and reads the
//! observed set (the removed state of D16, a store read).
// Every match on a state enum lists its arms, so a new variant fails to compile
// here and is decided on (code-style.md, "Shape of a rule verdict").
#![deny(clippy::wildcard_enum_match_arm)]

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, DeviceStatus},
};

/// Where a device key stands in a `DeviceList` or a join of lists, for the
/// decisions of the recovery (ADR 0025 2.8.4, point 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The key is listed and revoked.
    Revoked,
    /// The key is listed, not revoked, and **another key that is not revoked
    /// also carries its id**: the key is the larger one that holds the id over
    /// the other, or the smaller one on standby beside it. Either way the
    /// recovering profile would shadow or be shadowed for good (ADR 0011
    /// section 2.6, merge list, point 4).
    Shared,
    /// The key is not in the list, or not under the id of the device.
    Absent,
    /// The key is listed, not revoked, and no other key that is not revoked
    /// carries its id.
    Alone,
}

/// The standing of `key` among the keys of `devices`, for the device
/// `device_id`. A key listed under another id than `device_id` is
/// [`Standing::Absent`]: it is not listed as this device.
#[must_use]
pub fn standing_of(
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

/// What this device's own key is, in the join of the lists the caller holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnKeyStanding {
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
    pub const fn of(status: Option<DeviceStatus>) -> Self {
        match status {
            None => Self::Unlisted,
            Some(DeviceStatus::Active(_)) => Self::Active,
            Some(DeviceStatus::Standby(_)) => Self::Standby,
            Some(DeviceStatus::Revoked(_)) => Self::Removed,
        }
    }
}

/// Why a device may not sign: the refusals of [`refuse_signing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SigningRefusal {
    /// The device is on standby: a larger key holds its id, and it may only
    /// revoke its own key and link again.
    #[error("this device is on standby: it may only revoke its own key")]
    OwnKeyStandby,
    /// The device was removed from the account: its own key is revoked, so it
    /// signs nothing.
    #[error("this device was removed from the account")]
    OwnDeviceRemoved,
}

/// The one rule of what a device may sign for the account, from the standing of
/// its own key (ADR 0011 section 2.6, merge list, point 4; ADR 0027 section
/// 2.4). A standby device signs nothing but the revocation of its own key
/// (`revoking_own_key`); a removed device signs nothing; an active or unlisted
/// one signs. Linking a device and publishing the kept list name no key of the
/// device itself, so they pass `false`.
///
/// # Errors
/// [`SigningRefusal::OwnKeyStandby`] for a standby device that does not revoke
/// its own key, [`SigningRefusal::OwnDeviceRemoved`] for a removed one.
pub const fn refuse_signing(
    standing: OwnKeyStanding,
    revoking_own_key: bool,
) -> Result<(), SigningRefusal> {
    match standing {
        OwnKeyStanding::Standby if !revoking_own_key => Err(SigningRefusal::OwnKeyStandby),
        OwnKeyStanding::Removed => Err(SigningRefusal::OwnDeviceRemoved),
        OwnKeyStanding::Standby | OwnKeyStanding::Active | OwnKeyStanding::Unlisted => Ok(()),
    }
}

#[cfg(test)]
mod tests;
