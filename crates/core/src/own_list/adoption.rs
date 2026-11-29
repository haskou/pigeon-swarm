// SPDX-License-Identifier: AGPL-3.0-only
//! Whether the held own list adopts a served own list: the verdict of row D17 of the state table
//! (spec section 3.2.1; section 3.10.4 points 4, 5 and 7.5; ADR 0027 section 2.2 step 4).
//!
//! [`decide`] is the one place of this rule. It is pure: it reads two verified lists and the key
//! and listing id of this device and returns a typed [`AdoptionVerdict`]; it stores nothing, reads
//! no clock and pays no signature. The caller replaces the held list on [`AdoptionVerdict::Adopt`].
//! The checks run in a fixed order, cheap and most general first; the verdict names the first that
//! refuses: 1 the lists are of one account ([`KeepReason::OtherAccount`]); 2 the served version is
//! above the held one ([`KeepReason::NotNewer`]); 3 the served floor is at or above the held one
//! ([`KeepReason::FloorBelowHeld`]); 4 the held list joined with the served one is the served one
//! ([`KeepReason::NotSuperset`], [`KeepReason::MergeRefusedAtTheCap`]); 5 the served list lists
//! this device's key as the active holder of its listing id ([`KeepReason::ThisDeviceRevoked`],
//! [`KeepReason::ThisDeviceNotActiveHolder`]). What is not a fact of the two lists (confirmed
//! records, unsettled offered keys, the observed set, the compare-and-swap) stays with the caller.
//! Notes: ADR 0027 section 10.1, `adoption.rs`.

// Every match on a state or error enum lists its arms, so a new variant fails
// to compile here and is decided on (code-style.md, "Shape of a rule verdict").
#![deny(clippy::wildcard_enum_match_arm)]

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, error::RecordError,
    identity_records::device_list::DeviceStatus,
};

use super::VerifiedOwnList;

/// This device, as the rule needs it: its authentication key and the id the
/// account listed it under when it was created or linked (the listing id).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThisDevice {
    key: DeviceAuthPublicKey,
    listing_id: DeviceId,
}

impl ThisDevice {
    /// This device by its key and its listing id.
    #[must_use]
    pub const fn new(key: DeviceAuthPublicKey, listing_id: DeviceId) -> Self {
        Self { key, listing_id }
    }
}

/// Why a served list is not adopted; each reason is one check of row D17, in
/// the order of the checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepReason {
    /// The served list is a list of another account than the held one: it
    /// verified under keys that are not the own account's.
    OtherAccount,
    /// The served version is equal to or below the held one.
    NotNewer,
    /// The served checkpoint floor is below the held one (spec section 3.10.4
    /// point 7.5): a rollback across a compaction.
    FloorBelowHeld,
    /// The held list joined with the served one is not the served one: a kept
    /// key is missing, less revoked or under a larger id.
    NotSuperset,
    /// The join was refused at the cap of entries (spec section 3.10.4 point
    /// 5): the served list is no superset, and its observation still commits.
    MergeRefusedAtTheCap,
    /// The served list revokes this device's key.
    ThisDeviceRevoked,
    /// The served list does not list this device's key as the active holder of
    /// its listing id: it is a standby key, or listed under another id.
    ThisDeviceNotActiveHolder,
}

/// The verdict on a served own list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptionVerdict {
    /// The served list replaces the held one.
    Adopt,
    /// The held list stays, for the given reason.
    Keep(KeepReason),
}

/// Decides whether `served` replaces `held` for `this_device`: row D17 of the
/// state table, the account, version, superset and holder checks in that
/// order (module documentation).
///
/// `held` is the held own list verified once by the caller, and `served` the
/// list a node served, verified once; both are lists of keys that verified,
/// not proofs that they are the own account's, so the first check compares
/// their accounts.
#[must_use]
pub fn decide(
    held: &VerifiedOwnList,
    served: &VerifiedOwnList,
    this_device: &ThisDevice,
) -> AdoptionVerdict {
    match check(held, served, this_device) {
        Ok(()) => AdoptionVerdict::Adopt,
        Err(reason) => AdoptionVerdict::Keep(reason),
    }
}

/// The checks of row D17 in order; the first that refuses is the reason.
fn check(
    held: &VerifiedOwnList,
    served: &VerifiedOwnList,
    this_device: &ThisDevice,
) -> Result<(), KeepReason> {
    same_account(held, served)?;
    newer(held, served)?;
    floor_not_lowered(held, served)?;
    superset(held, served)?;
    active_holder(held, served, this_device)
}

/// Check 1: both lists are lists of one account (spec section 3.10.2: a list
/// that verified under other keys is another account's, however it reads).
fn same_account(held: &VerifiedOwnList, served: &VerifiedOwnList) -> Result<(), KeepReason> {
    if held.list().account_id() == served.list().account_id() {
        Ok(())
    } else {
        Err(KeepReason::OtherAccount)
    }
}

/// Check 2: the served version is above the held one; an equal version is a
/// fork, not a successor (ADR 0027 section 2.2 step 4).
fn newer(held: &VerifiedOwnList, served: &VerifiedOwnList) -> Result<(), KeepReason> {
    if served.version() > held.version() {
        Ok(())
    } else {
        Err(KeepReason::NotNewer)
    }
}

/// Check 3: the served floor is at or above the held floor; a lower one rolls
/// back across a compaction (spec section 3.10.4 point 7.5).
fn floor_not_lowered(held: &VerifiedOwnList, served: &VerifiedOwnList) -> Result<(), KeepReason> {
    if served.devices().floor() >= held.devices().floor() {
        Ok(())
    } else {
        Err(KeepReason::FloorBelowHeld)
    }
}

/// Check 4: the held list joined with the served one is the served one, so no
/// kept key is missing, less revoked or under a larger id (spec section
/// 3.10.4 point 4, "An owner device adopts and never joins"). A join past the
/// cap of entries is refused by the set, and the served list is then no
/// superset (point 5).
fn superset(held: &VerifiedOwnList, served: &VerifiedOwnList) -> Result<(), KeepReason> {
    match held.devices().merge(served.devices()) {
        Ok(joined) if joined == *served.devices() => Ok(()),
        Err(RecordError::DeviceListFull) => Err(KeepReason::MergeRefusedAtTheCap),
        // A join that differs from the served list is no superset. `merge`
        // returns no other error today; every other variant is listed, with
        // no catch-all arm, so a new variant fails to compile here and is
        // decided on instead of being reported as `NotSuperset`.
        Ok(_)
        | Err(
            RecordError::Encoding(_)
            | RecordError::InvalidKey
            | RecordError::WrongAccount
            | RecordError::NotNewer { .. }
            | RecordError::InvalidSignature
            | RecordError::PinnedKeyChanged
            | RecordError::UnpairedIdentityKeys
            | RecordError::VersionExhausted
            | RecordError::DeviceIdTaken(_)
            | RecordError::DeviceKeyKnown
            | RecordError::UnknownDevice
            | RecordError::InvalidImage
            | RecordError::InvalidJoinState
            | RecordError::Internal,
        ) => Err(KeepReason::NotSuperset),
    }
}

/// Check 5: the served list lists this device's key as the active holder of
/// its listing id. A revoked key is refused for its own reason, a key the
/// served floor revokes by omission included (the `added_at` the held list
/// gives it); a standby key, a key under another id and a key the list does
/// not know are not the holder.
fn active_holder(
    held: &VerifiedOwnList,
    served: &VerifiedOwnList,
    this_device: &ThisDevice,
) -> Result<(), KeepReason> {
    let revoked_by_the_floor = || {
        held.devices()
            .added_at(&this_device.key)
            .is_some_and(|added_at| served.devices().revokes(&this_device.key, added_at))
    };
    match served.devices().status(&this_device.key) {
        Some(DeviceStatus::Active(id)) if id == this_device.listing_id => Ok(()),
        Some(DeviceStatus::Revoked(_)) => Err(KeepReason::ThisDeviceRevoked),
        None if revoked_by_the_floor() => Err(KeepReason::ThisDeviceRevoked),
        Some(DeviceStatus::Active(_) | DeviceStatus::Standby(_)) | None => {
            Err(KeepReason::ThisDeviceNotActiveHolder)
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod r_tests;
