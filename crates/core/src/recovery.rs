// SPDX-License-Identifier: AGPL-3.0-only
//! What a device that recovers an existing account from its seed signs about
//! itself (spec section 3.5, flow F08; ADR 0011 section 2.6; ADR 0014 section
//! 2.4, "Linking order").
//!
//! Pure construction, like [`crate::registration`]: nothing is sent and nothing
//! is stored. The account already has an `IdentityDoc` and a `DeviceList`, so
//! the new device signs neither a first document nor a first list: the list
//! that adds its key under its device id is signed by
//! [`crate::own_list::sign_own_list`] with `OwnListChange::ListRecovering`, and
//! this module signs the device's own bundle. The device id was chosen by the
//! caller, once, as [`crate::device_id::lowest_free_device_id`] of the verified
//! list, and is the id of the [`Account`] passed in.

use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    device_bundle::sign_device_bundle,
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
};
use pigeon_proto::directory::DeviceBundle;

use crate::{account::Account, error::CoreError, registration::FIRST_VERSION};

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
    let device_bundle =
        sign_device_bundle(device_key, account.keys()?, FIRST_VERSION, &public_prekeys)?;
    Ok(RecoveryBundle {
        device_bundle,
        private_prekeys,
    })
}

#[cfg(test)]
mod tests;
