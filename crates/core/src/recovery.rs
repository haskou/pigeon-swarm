// SPDX-License-Identifier: AGPL-3.0-only
//! What a device that recovers an existing account from its seed signs about
//! itself (spec section 3.5, flow F08; ADR 0011 section 2.6; ADR 0014 section
//! 2.4, "Linking order").
//!
//! Pure construction, like [`crate::registration`]: nothing is sent and nothing
//! is stored. The account already has an `IdentityDoc` and a `DeviceList`, so
//! the new device signs neither a first document nor a first list: it signs
//! `DeviceList` v+1 that keeps every entry of the list it fetched and adds its
//! own key under its device id, and then its own bundle. The device id was
//! chosen by the caller, once, as [`crate::device_id::lowest_free_device_id`]
//! of the verified list, and is the id of the [`Account`] passed in.

use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    device_bundle::sign_device_bundle,
    error::RecordError,
    identity_records::{RecordSigner, device_list::DeviceSet},
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
};
use pigeon_proto::directory::DeviceBundle;

use crate::{account::Account, error::CoreError, registration::FIRST_VERSION};

/// The signed `DeviceList` that lists `account`'s device key, and the version
/// it was signed at.
///
/// `listed` is the join of every list the caller holds for the account; the
/// new list keeps all of it (a revoked key stays revoked) and adds
/// `device_key` under the device id of `account`. `version_floor` is the
/// highest version known to exist: the version of the fetched list, or the
/// floor a node reported with `STALE` when that is higher. The new list is one
/// above it (ADR 0014 section 2.9). Every call signs afresh, so a caller keeps
/// the bytes it publishes and does not call this again for one version.
///
/// # Errors
/// [`CoreError::Record`] with `DeviceIdTaken` when an active key of `listed`
/// holds the id of `account` (another device took it meanwhile),
/// `DeviceKeyKnown` for a key that is listed already, `DeviceListFull` at the
/// cap of entries, and `VersionExhausted` when `version_floor` is `u64::MAX`;
/// [`CoreError::Crypto`] when a key cannot be derived.
pub fn recovery_device_list(
    account: &Account,
    device_key: &DeviceAuthKey,
    listed: &DeviceSet,
    version_floor: u64,
) -> Result<(Vec<u8>, u64), CoreError> {
    let version = version_floor
        .checked_add(1)
        .ok_or(RecordError::VersionExhausted)?;
    let mut devices = listed.clone();
    devices.add(account.device_id(), device_key.public_key()?)?;
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-401): lists the recovering device; the typed seed is its proof (flow F08)"
    )]
    let bytes = signer.device_list(version, &devices)?;
    Ok((bytes, version))
}

/// A recovering device's bundle with the private halves that go with it. No
/// `Debug`, `Clone` or `Serialize`: the private prekeys are secrets.
pub struct RecoveryBundle {
    /// The device bundle (signed prekey, Kyber prekey, registration id),
    /// signed by the device authentication key, at [`FIRST_VERSION`]: the key
    /// is new, so no node holds a floor for it (ADR 0014 section 2.9).
    pub device_bundle: DeviceBundle,
    /// The private halves of the bundle's prekeys.
    pub private_prekeys: PrivatePrekeys,
}

/// Builds and signs the bundle of `account` as the device whose authentication
/// key is `device_key`.
///
/// # Errors
/// [`CoreError`] when a key cannot be derived or a library refuses to sign.
pub fn recovery_bundle(
    account: &Account,
    device_key: &DeviceAuthKey,
    clock: &dyn Clock,
) -> Result<RecoveryBundle, CoreError> {
    let identity = account.identity()?;
    let (public_prekeys, private_prekeys) = generate_static_prekeys_with_registration_id(
        &identity,
        account.device_id(),
        account.registration_id(),
        clock,
    )?;
    let device_bundle = sign_device_bundle(device_key, FIRST_VERSION, &public_prekeys)?;
    Ok(RecoveryBundle {
        device_bundle,
        private_prekeys,
    })
}

#[cfg(test)]
mod tests;
