// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the PS-750 fail tests (`device_auth_generate_removed`,
//! `temporary_device_key_*`, `stand_in_device_key_cannot_sign`): the two
//! constructors of `DeviceAuthKey`, its wrap and the stand-in public key are
//! callable with the same imports and argument types, so each fail test fails
//! for the reason it names and not for a typo.
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::identity_records::linking_bundle::temporary_device_key::TemporaryDeviceAuthKey;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use pigeon_crypto::registration_id::RegistrationId;

fn constructors(
    root_key: &RootKey,
    clock: &dyn Clock,
    wrapped: &WrappedDeviceAuthKey,
    registration_id: RegistrationId,
) {
    if let Ok(key) = DeviceAuthKey::generate_hedged(root_key, clock) {
        let _ = DeviceAuthKey::wrap(&key, root_key, registration_id);
        let _ = key.wrap(root_key, registration_id);
    }
    let _ = DeviceAuthKey::open_sealed(root_key, wrapped, registration_id);
    if let Ok(stand_in) = DeviceAuthPublicKey::stand_in() {
        let _ = stand_in.serialize();
    }
}

fn holds(_: &TemporaryDeviceAuthKey) {}

fn main() {
    let _ = (constructors, holds);
}
