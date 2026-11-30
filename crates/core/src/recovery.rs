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
//! list, and is the id of the [`SigningDevice`] passed in.

use pigeon_crypto::{
    clock::Clock,
    device_bundle::sign_device_bundle,
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
};
use pigeon_proto::directory::DeviceBundle;

use crate::{account::SigningDevice, error::CoreError};

/// A recovering device's bundle with the private halves that go with it. No
/// `Debug`, `Clone` or `Serialize`: the private prekeys are secrets.
pub struct RecoveryBundle {
    /// The device bundle (signed prekey, Kyber prekey, registration id),
    /// signed by the device authentication key, at the version asked for
    /// (the key is new, so no node holds a floor for it: ADR 0014 section 2.9).
    pub device_bundle: DeviceBundle,
    /// The private halves of the bundle's prekeys.
    pub private_prekeys: PrivatePrekeys,
}

/// Builds and signs the bundle of `device` at `version`: the one construction
/// of a device bundle, for the first device of an account
/// ([`crate::registration::first_records`]), for a recovering device and for a
/// device being linked.
///
/// # Errors
/// [`CoreError`] when a key cannot be derived or a library refuses to sign.
pub fn recovery_bundle(
    device: &SigningDevice<'_>,
    version: u64,
    clock: &dyn Clock,
) -> Result<RecoveryBundle, CoreError> {
    let identity = device.seed.identity()?;
    let (public_prekeys, private_prekeys) = generate_static_prekeys_with_registration_id(
        &identity,
        device.device_id,
        device.registration_id,
        clock,
    )?;
    let device_bundle =
        sign_device_bundle(device.device_key, &device.keys, version, &public_prekeys)?;
    Ok(RecoveryBundle {
        device_bundle,
        private_prekeys,
    })
}

#[cfg(test)]
mod tests;
