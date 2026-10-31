// SPDX-License-Identifier: AGPL-3.0-only
//! What an account device signs to revoke another device key (spec section
//! 3.2, "Revoking a device"; ADR 0011 section 2.6 point 1: a revoked key never
//! becomes active again).
//!
//! Pure construction, like [`crate::linked_list`]: nothing is sent and nothing
//! is stored. The caller signs `DeviceList` v+1 with the account's own keys: it
//! keeps every entry of the list it holds and marks one key revoked. Revocation
//! asks for the password or user presence first (user decision 2026-10-23, card
//! PS-226); that gate is the SDK's (`pigeon_sdk::sign_revocation`), the only
//! call of this function that `crates/sdk/clippy.toml` allows. Core holds no
//! unlock state, so it cannot check the gate itself (ADR 0004 section 2.1:
//! `core` does no direct I/O).

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
};

use crate::{account::Account, error::CoreError};

/// A signed `DeviceList` that lists one key as revoked.
pub struct RevokedDeviceList {
    /// The signed record, exactly the bytes to publish and to keep.
    pub bytes: Vec<u8>,
    /// Its version: one above the floor it was built from.
    pub version: u64,
}

/// Signs the `DeviceList` that revokes `revoked_key` on top of `listed`.
///
/// `listed` is the join of every list the caller holds for the account.
/// `version_floor` is the highest version known to exist; the new list is one
/// above it (ADR 0014 section 2.9). A key that is revoked already stays
/// revoked and the list is signed all the same; the caller decides whether a
/// new version is worth publishing.
///
/// # Errors
/// [`CoreError::Record`] with `UnknownDevice` for a key the list does not
/// hold, with `VersionExhausted` when `version_floor` is `u64::MAX`;
/// [`CoreError::Crypto`] when a key of the account cannot be derived.
pub fn revoked_device_list(
    account: &Account,
    revoked_key: &DeviceAuthPublicKey,
    listed: &DeviceSet,
    version_floor: u64,
) -> Result<RevokedDeviceList, CoreError> {
    let version = version_floor
        .checked_add(1)
        .ok_or(pigeon_crypto::error::RecordError::VersionExhausted)?;
    let mut devices = listed.clone();
    devices.revoke(revoked_key)?;
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-401): signs the user revocation; the SDK gates it behind the UserAuthorization"
    )]
    let bytes = signer.device_list(version, &devices)?;
    Ok(RevokedDeviceList { bytes, version })
}

#[cfg(test)]
mod tests;
