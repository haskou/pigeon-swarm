// SPDX-License-Identifier: AGPL-3.0-only
//! What an existing device signs to list a device it links (ADR 0025 section
//! 2.8.4, A9; ADR 0014 section 2.4, "Linking order"; ADR 0011 section 2.6
//! points 2 and 4).
//!
//! Pure construction, like [`crate::recovery`]: nothing is sent and nothing is
//! stored. The existing device signs `DeviceList` v+1 with the account's own
//! keys: it keeps every entry of the list it holds (a revoked key stays
//! revoked) and adds the new device's permanent key under the lowest **free**
//! device id of that list, chosen here, in the same call that signs, so the id
//! and the list cannot disagree.
//!
//! The signer records the operation's intended change with the list (ADR 0027
//! section 2.3, card PS-829): the new key, listed, and the tombstones of the
//! offered keys the caller's base revokes (the A9 failure rule). The keep
//! observes the list with that change and nothing else is exempt.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{
            DeviceSet,
            observation::intended::{IntendedDeviceList, ListIntent},
        },
    },
};

use crate::{account::Account, device_id::lowest_free_device_id, error::CoreError};

/// A signed `DeviceList` that lists the linked device.
pub struct LinkedDeviceList {
    /// The signed record with the change the linking intended: exactly the
    /// bytes to keep and to publish.
    pub signed: IntendedDeviceList,
    /// Its version: one above the floor it was built from.
    pub version: u64,
    /// The device id the new key is listed under.
    pub device_id: DeviceId,
}

/// Signs the `DeviceList` that lists `new_device_key` under the lowest free id
/// of `listed`.
///
/// `listed` is the join of every list the caller holds for the account, with
/// `offered_revoked` revoked: the keys of earlier linkings that did not settle
/// (the failure rule). The signer records the listing of `new_device_key` and
/// those tombstones as the intended change, and nothing else.
/// `version_floor` is the highest version known to exist: the version of the
/// list just fetched, or the floor a node reported with `STALE`. The new list
/// is one above it (ADR 0014 section 2.9). Every call signs afresh, so the
/// caller keeps the bytes it publishes and does not call this again for one
/// version.
///
/// # Errors
/// [`CoreError::NoFreeDeviceId`] when every id has an active holder;
/// [`CoreError::Record`] with `DeviceKeyKnown` for a key that is listed
/// already, `DeviceListFull` at the cap of entries, `VersionExhausted` when
/// `version_floor` is `u64::MAX` and `UnknownDevice` when `listed` does not
/// revoke a key of `offered_revoked`; [`CoreError::Crypto`] when a key cannot
/// be derived.
pub fn linked_device_list(
    account: &Account,
    new_device_key: &DeviceAuthPublicKey,
    listed: &DeviceSet,
    version_floor: u64,
    offered_revoked: &[DeviceAuthPublicKey],
) -> Result<LinkedDeviceList, CoreError> {
    let version = version_floor
        .checked_add(1)
        .ok_or(RecordError::VersionExhausted)?;
    let device_id = lowest_free_device_id(listed)?;
    let mut devices = listed.clone();
    devices.add(device_id, *new_device_key)?;
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-401): lists a linked device; the SDK gates it behind the password-confirmed send"
    )]
    let intended_list = signer.device_list_with_intent(
        version,
        &devices,
        &ListIntent {
            listed: Some(new_device_key),
            revoked: offered_revoked,
        },
    )?;
    Ok(LinkedDeviceList {
        signed: intended_list,
        version,
        device_id,
    })
}

#[cfg(test)]
mod tests;
